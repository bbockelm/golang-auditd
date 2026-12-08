package main

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/collect"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// settings is auditd's resolved configuration.
type settings struct {
	db               string // AUDITD_HTCONDORDB; "" locates the local HTCondorDB
	pool             string // COLLECTOR_HOST
	constraint       string // "" when discovery is off
	static           []collect.Source
	tokenFile        string
	reverseDNS       bool
	discoverInterval time.Duration
	stateInterval    time.Duration
	statusInterval   time.Duration
	archive          store.ArchiveOptions

	rollupInterval time.Duration
	summaryMaxAge  map[string]time.Duration // per summary table; absent is no cap
	// inventoryConstraint is "" with inventory off (no collector, or the constraint is false).
	inventoryOn         bool
	inventoryConstraint string
	inventoryInterval   time.Duration
	inventoryMaxAge     time.Duration // inventory_changes retention; 0 is none
}

// DefaultSummaryMaxAge is the summary tables' retention when AUDITD_SUMMARY_MAX_AGE is unset: two
// years, or twice the raw archive's, whichever is longer.
const DefaultSummaryMaxAge = 730 * 24 * time.Hour

func get(cfg *config.Config, key string) string {
	v, _ := cfg.Get(key)
	return strings.TrimSpace(v)
}

// resolveSettings reads auditd's configuration. bad names settings whose values could not be
// parsed (the default is used for each); err is a configuration auditd cannot run with.
func resolveSettings(cfg *config.Config) (s settings, bad []string, err error) {
	s.db = get(cfg, "AUDITD_HTCONDORDB")
	s.pool = get(cfg, "COLLECTOR_HOST")
	s.tokenFile = get(cfg, "AUDITD_TOKEN_FILE")
	c, set := cfg.Get("AUDITD_SOURCES_CONSTRAINT")
	c = strings.TrimSpace(c)
	switch {
	case !set || c == "":
		c = collect.DefaultConstraint
		if s.pool == "" {
			c = "" // no collector to ask: static sources only
		}
	case strings.EqualFold(c, "false"):
		c = ""
	case s.pool == "":
		return s, nil, errors.New("AUDITD_SOURCES_CONSTRAINT needs a collector to query (COLLECTOR_HOST is unset)")
	}
	s.constraint = c
	s.reverseDNS = true
	if v := get(cfg, "AUDITD_SOURCES_REVERSE_DNS"); v != "" {
		switch strings.ToLower(v) {
		case "true", "yes", "1":
		case "false", "no", "0":
			s.reverseDNS = false
		default:
			bad = append(bad, "AUDITD_SOURCES_REVERSE_DNS="+v)
		}
	}
	seen := map[string]string{}
	for _, name := range strings.FieldsFunc(get(cfg, "AUDITD_SOURCES"), func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if prev, dup := seen[strings.ToUpper(name)]; dup {
			// Their settings are one set: HTCondor configuration names are case-insensitive.
			return s, nil, fmt.Errorf("AUDITD_SOURCES lists %q and %q, which differ only in case", prev, name)
		}
		seen[strings.ToUpper(name)] = name
		p := "AUDITD_SOURCE_" + strings.ToUpper(name) + "_"
		addr := get(cfg, p+"ADDRESS")
		if addr == "" {
			return s, nil, fmt.Errorf("%sADDRESS is required for static audit source %q", p, name)
		}
		src := collect.Source{
			Name:       name,
			Address:    addr,
			Host:       get(cfg, p+"HOST"),
			Subsys:     strings.ToUpper(get(cfg, p+"SUBSYS")),
			DaemonName: get(cfg, p+"DAEMON_NAME"),
			Static:     true,
			TokenFile:  get(cfg, p+"TOKEN_FILE"),
		}
		if src.Host == "" {
			src.Host = hostcheck.PrimaryHost(addr)
		}
		if src.DaemonName == "" {
			src.DaemonName = name
		}
		s.static = append(s.static, src)
	}
	if s.constraint == "" && len(s.static) == 0 {
		return s, nil, errors.New("nothing to collect: set COLLECTOR_HOST (sources are discovered by " +
			"AUDITD_SOURCES_CONSTRAINT) or list AUDITD_SOURCES")
	}
	dur := func(key string, def time.Duration) time.Duration {
		v := get(cfg, key)
		if v == "" {
			return def
		}
		secs, ok := parseSeconds(v)
		if !ok || secs <= 0 {
			bad = append(bad, key+"="+v)
			return def
		}
		return time.Duration(secs * float64(time.Second))
	}
	s.discoverInterval = dur("AUDITD_DISCOVER_INTERVAL", collect.DefaultDiscoverInterval)
	s.stateInterval = dur("AUDITD_STATE_INTERVAL", collect.DefaultStateInterval)
	s.statusInterval = dur("AUDITD_STATUS_INTERVAL", collect.DefaultStatusInterval)
	if v := get(cfg, "AUDITD_MAX_AGE"); v != "" {
		// An unparseable age never becomes a cap that erases the trail.
		if secs, ok := parseSeconds(v); ok && secs >= 0 {
			s.archive.MaxAge = secs
		} else {
			bad = append(bad, "AUDITD_MAX_AGE="+v)
		}
	}
	bad = append(bad, s.resolveInsights(cfg)...)
	if v := get(cfg, "AUDITD_MAX_BYTES"); v != "" {
		if n, ok := parseBytes(v); ok && n >= 0 {
			s.archive.MaxBytes = n
		} else {
			bad = append(bad, "AUDITD_MAX_BYTES="+v)
		}
	}
	return s, bad, nil
}

// resolveInsights reads the summary and inventory settings. It returns the settings whose values
// could not be parsed.
func (s *settings) resolveInsights(cfg *config.Config) (bad []string) {
	dur := func(key string, def time.Duration) time.Duration {
		v := get(cfg, key)
		if v == "" {
			return def
		}
		secs, ok := parseSeconds(v)
		if !ok || secs <= 0 {
			bad = append(bad, key+"="+v)
			return def
		}
		return time.Duration(secs * float64(time.Second))
	}
	age := func(key string, def time.Duration) time.Duration {
		v := get(cfg, key)
		if v == "" {
			return def
		}
		secs, ok := parseSeconds(v)
		if !ok || secs < 0 {
			bad = append(bad, key+"="+v)
			return def
		}
		return time.Duration(secs * float64(time.Second))
	}
	s.rollupInterval = dur("AUDITD_ROLLUP_INTERVAL", summary.DefaultInterval)
	def := max(DefaultSummaryMaxAge, 2*time.Duration(s.archive.MaxAge*float64(time.Second)))
	all := age("AUDITD_SUMMARY_MAX_AGE", def)
	s.summaryMaxAge = map[string]time.Duration{}
	for _, table := range store.SummaryTables() {
		if a := age("AUDITD_"+strings.ToUpper(table)+"_MAX_AGE", all); a > 0 {
			s.summaryMaxAge[table] = a
		}
	}
	s.inventoryInterval = dur("AUDITD_INVENTORY_INTERVAL", inventory.DefaultInterval)
	s.inventoryMaxAge = age("AUDITD_INVENTORY_MAX_AGE", all)
	ic := get(cfg, "AUDITD_INVENTORY_CONSTRAINT")
	s.inventoryOn = s.pool != "" && !strings.EqualFold(ic, "false")
	if s.inventoryOn {
		s.inventoryConstraint = ic
	}
	return bad
}

// signature changes whenever a setting that needs the collector restarted changes.
func (s settings) signature() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%s|%t|%v|%v|%v|%v|%v|%t|%s|%v|", s.db, s.pool, s.constraint, s.tokenFile, s.reverseDNS,
		s.discoverInterval, s.stateInterval, s.statusInterval, s.archive, s.rollupInterval, s.inventoryOn,
		s.inventoryConstraint, s.inventoryInterval)
	fmt.Fprintf(&b, "%v|", s.inventoryMaxAge)
	for _, t := range store.SummaryTables() {
		fmt.Fprintf(&b, "%s=%v;", t, s.summaryMaxAge[t])
	}
	for _, src := range s.static {
		fmt.Fprintf(&b, "%s=%s,%s,%s,%s,%s;", src.Name, src.Address, src.Host, src.Subsys, src.DaemonName, src.TokenFile)
	}
	return b.String()
}

// parseSeconds reads a number of seconds, optionally with a unit: s, m, h, d or w.
func parseSeconds(v string) (float64, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	mult := 1.0
	switch {
	case strings.HasSuffix(v, "w"):
		mult, v = 7*86400, strings.TrimSuffix(v, "w")
	case strings.HasSuffix(v, "d"):
		mult, v = 86400, strings.TrimSuffix(v, "d")
	case strings.HasSuffix(v, "h"):
		mult, v = 3600, strings.TrimSuffix(v, "h")
	case strings.HasSuffix(v, "m"):
		mult, v = 60, strings.TrimSuffix(v, "m")
	case strings.HasSuffix(v, "s"):
		v = strings.TrimSuffix(v, "s")
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f*mult, 0) {
		return 0, false
	}
	return f * mult, true
}

// parseBytes reads a byte count, optionally with a unit: K, M, G or T (powers of 1024; a
// trailing B is allowed).
func parseBytes(v string) (int64, bool) {
	v = strings.TrimSuffix(strings.ToUpper(strings.TrimSpace(v)), "B")
	mult := int64(1)
	if n := len(v); n > 0 {
		switch v[n-1] {
		case 'K':
			mult = 1 << 10
		case 'M':
			mult = 1 << 20
		case 'G':
			mult = 1 << 30
		case 'T':
			mult = 1 << 40
		}
		if mult > 1 {
			v = v[:n-1]
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n > math.MaxInt64/mult || n < math.MinInt64/mult {
		return 0, false
	}
	return n * mult, true
}
