// Command htcondor-audit-query answers audit questions from the tables htcondor-auditd keeps in
// an HTCondorDB. Every command takes -json.
//
//	htcondor-audit-query [-db ADDR] [-json] COMMAND [ARGS]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/logging"

	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

const usage = `htcondor-audit-query: audit questions answered from an HTCondorDB

  htcondor-audit-query [-db ADDR] [-token FILE] [-timeout DUR] [-json] [-debug] COMMAND [ARGS]

Windowed commands take -since AGE (how far back: 30m, 24h, 7d, 2w; 0 is
everything), -until AGE (how long ago the window ends), -mode
auto|raw|summary, and the paged ones -limit N and -cursor C (the "next" a
previous page printed). In mode auto a window longer than 48h, or with no
start, is read from the summary tables.

Commands:
  failed-auth [-since 24h] [-by peer|user]
        failed handshakes, failed authentication attempts and refused commands
  session <SessionRef>
        every record of one session, oldest first, and its summary
  credential <jti|cert-sha256|CredKey> [-since 0]
        where a token or certificate was used
  sources
        the audit sources and how far each has been collected
  search <query> [-since 0] [-type T[,T]] [-field all|identity|credential|error]
        full-text search of the records, newest first. A query is words that
        must all match: word, prefix*, "a phrase", -excluded
  peers [-since 24h] [-peer HOST] [-asn ASN]
        per peer host: records, failures, denials, identities, network
  networks [-since 24h] [-asn ASN[,ASN...]] [-org TEXT]
        peer activity by the peers' networks: origin AS numbers, the
        organization and country holding them, peers
  openings [-since 24h] [-protocol P] [-peer HOST]
        failed handshakes of clients that do not speak CEDAR, by the protocol
        of their first bytes (tls, http, ssh, ...), overall and per peer host
  identities [-since 24h] [-identity ID] [-established-by authentication|actor]
        per identity: how it was established, records, failures, denials,
        peers, daemons. ESTABLISHED-BY is authentication (the user, else the
        identity authentication established) or actor (the actor an
        application named, on a record with no authenticated identity)
  actors [-since 24h] [-actor A] [-on-behalf-of B]
        application events: who acted on behalf of whom, on what
  resumed-elsewhere [-since 24h]
        sessions resumed from a host other than the one that created them
  versions [FILTER...] [-absent]
        daemons in the inventory, by version. FILTER terms: condor<24.0.5,
        condor:24.0 (prefix), go>=v0.30, os:el8, arch=aarch64, subsys=schedd,
        or a word matched against names and addresses
  coverage
        daemons whose audit trail is not collected
  changes [-since 0] [-kind appear|disappear|version|os] [-daemon NAME]
        inventory changes, newest first
  text-indexes [-add]
        the audit archive's text indexes; -add adds the missing ones (needs
        ADMINISTRATOR at the HTCondorDB)

-db defaults to AUDITD_HTCONDORDB, else the local HTCondorDB (HTCONDORDB_ADDRESS_FILE,
$(LOG)/.htcondordb_address or HTCONDORDB_HOST). Reading needs READ at the HTCondorDB.

Only warnings and errors are logged to stderr; TOOL_DEBUG adds more (cedar:info
for the CEDAR handshake), and -debug logs everything.
`

// dbClient is what the commands use; *dbrpc.Client is one.
type dbClient interface {
	query.Reader
	store.TextIndexDB
}

// options are the global settings a command runs with.
type options struct {
	json      bool
	rawMaxAge time.Duration
	now       time.Time
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "htcondor-audit-query:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("htcondor-audit-query", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	dbAddr := fs.String("db", "", "HTCondorDB address")
	token := fs.String("token", "", "token file to authenticate with")
	timeout := fs.Duration("timeout", time.Minute, "how long the query may take")
	asJSON := fs.Bool("json", false, "print JSON")
	debug := fs.Bool("debug", false, "log everything, the CEDAR handshake included, to stderr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("no command")
	}
	cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: "TOOL"})
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := toolLogging(cfg, *debug); err != nil {
		return err
	}
	explicit := *dbAddr
	if explicit == "" {
		v, _ := cfg.Get("AUDITD_HTCONDORDB")
		explicit = v
	}
	opts := options{json: *asJSON, now: time.Now()}
	if v, _ := cfg.Get("AUDITD_MAX_AGE"); strings.TrimSpace(v) != "" {
		if d, ok := parseAge(v); ok {
			opts.rawMaxAge = d
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	connect := func() (dbClient, func(), error) {
		addr, err := dbconn.Locate(cfg, explicit)
		if err != nil {
			return nil, nil, err
		}
		c, closeFn, err := dbconn.Dial(ctx, cfg, addr, *token)
		if err != nil {
			return nil, nil, err
		}
		return c, closeFn, nil
	}
	return dispatch(ctx, fs.Arg(0), fs.Args()[1:], connect, out, opts)
}

// toolLogging sends what the libraries log, CEDAR's handshake steps among them, to stderr:
// warnings and errors, more where TOOL_DEBUG asks (TOOL_DEBUG = cedar:info), everything with
// -debug.
func toolLogging(cfg *config.Config, debug bool) error {
	levels := logging.ParseDestinationLevels("TOOL", cfg)
	def := logging.VerbosityWarn
	if debug {
		def = logging.VerbosityDebug
		for d := range levels {
			levels[d] = logging.VerbosityDebug
		}
	}
	if _, err := logging.New(&logging.Config{OutputPath: "stderr", DestinationLevels: levels, DefaultLevel: def}); err != nil {
		return fmt.Errorf("logging: %w", err)
	}
	return nil
}

// ageFlag is a -since or -until value: a Go duration (90m, 1h30m) or an age as parseAge reads
// it (7d, 2w, or seconds).
type ageFlag time.Duration

func (a *ageFlag) String() string { return time.Duration(*a).String() }

func (a *ageFlag) Set(v string) error {
	if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil && d >= 0 {
		*a = ageFlag(d)
		return nil
	}
	d, ok := parseAge(v)
	if !ok {
		return errors.New("want a duration such as 30m, 24h, 7d or 2w")
	}
	*a = ageFlag(d)
	return nil
}

// parseAge reads an age as auditd's settings do: seconds, or a number with s, m, h, d or w.
func parseAge(v string) (time.Duration, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	mult := time.Second
	for suffix, m := range map[string]time.Duration{"w": 7 * 24 * time.Hour, "d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second} {
		if strings.HasSuffix(v, suffix) {
			mult, v = m, strings.TrimSuffix(v, suffix)
			break
		}
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f < 0 {
		return 0, false
	}
	return time.Duration(f * float64(mult)), true
}

// cmdFlags are the flags a command may take.
type cmdFlags struct {
	fs            *flag.FlagSet
	json          *bool
	since, until  *ageFlag
	mode          *string
	limit         *int
	cursor        *string
	window, paged bool
}

func newFlags(name string, sinceDefault time.Duration, windowed, paged bool) *cmdFlags {
	c := &cmdFlags{fs: flag.NewFlagSet(name, flag.ContinueOnError), window: windowed, paged: paged}
	c.fs.SetOutput(io.Discard)
	c.json = c.fs.Bool("json", false, "print JSON")
	if windowed {
		since, until := ageFlag(sinceDefault), ageFlag(0)
		c.since, c.until = &since, &until
		c.fs.Var(c.since, "since", "how far back, e.g. 24h or 7d (0: everything)")
		c.fs.Var(c.until, "until", "how long ago the window ends")
		c.mode = c.fs.String("mode", query.ModeAuto, "auto, raw or summary")
	}
	if paged {
		c.limit = c.fs.Int("limit", query.DefaultLimit, "rows per page")
		c.cursor = c.fs.String("cursor", "", "the next page's cursor")
	}
	return c
}

// parse reads flags given before, between or after the positional arguments, and returns those.
func (c *cmdFlags) parse(args []string) ([]string, error) {
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%s: %w", c.fs.Name(), err)
		}
		args = c.fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (c *cmdFlags) windowAt(now time.Time) (query.Window, error) {
	var w query.Window
	if *c.since > 0 {
		w.Since = now.Add(-time.Duration(*c.since))
	}
	if *c.until > 0 {
		w.Until = now.Add(-time.Duration(*c.until))
	}
	w.Mode = *c.mode
	switch w.Mode {
	case query.ModeAuto, query.ModeRaw, query.ModeSummary:
		return w, nil
	}
	return w, fmt.Errorf("-mode %q: want auto, raw or summary", w.Mode)
}

func (c *cmdFlags) page() query.Page { return query.Page{Limit: *c.limit, Cursor: *c.cursor} }

// commands lists the command names, for the unknown-command error.
var commands = []string{"failed-auth", "session", "credential", "sources", "search", "peers", "networks", "openings", "identities", "actors",
	"resumed-elsewhere", "versions", "coverage", "changes", "text-indexes"}

// call is one command's parsed invocation.
type call struct {
	q    *query.Querier
	db   dbClient
	pos  []string
	w    query.Window
	page query.Page
	now  time.Time
}

// runner runs a command and returns its result and how to print it as text.
type runner func(ctx context.Context, c call) (any, func(io.Writer) error, error)

// command is one command: its arguments, its flags and what it runs.
type command struct {
	minArgs, maxArgs int // maxArgs -1: any number
	since            time.Duration
	window, paged    bool
	// setup registers the command's own flags and returns what it runs; check, when set,
	// validates them before connecting.
	setup func(fs *flag.FlagSet) (runner, func() error)
}

func result[T any](r T, err error, show func(io.Writer, T) error) (any, func(io.Writer) error, error) {
	if err != nil {
		return nil, nil, err
	}
	return r, func(out io.Writer) error { return show(out, r) }, nil
}

var commandTable = map[string]command{
	"failed-auth": {since: 24 * time.Hour, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		by := fs.String("by", "peer", "peer or user")
		check := func() error {
			if *by != "peer" && *by != "user" {
				return fmt.Errorf("-by %q: want peer or user", *by)
			}
			return nil
		}
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.FailedAuth(ctx, query.FailedAuthRequest{Window: c.w, By: *by, Page: c.page})
			return result(r, err, printFailedAuth)
		}, check
	}},
	"session": {minArgs: 1, maxArgs: 1, setup: func(*flag.FlagSet) (runner, func() error) {
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Session(ctx, query.SessionRequest{Ref: c.pos[0]})
			return result(r, err, printSession)
		}, nil
	}},
	"credential": {minArgs: 1, maxArgs: 1, window: true, setup: func(*flag.FlagSet) (runner, func() error) {
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Credential(ctx, query.CredentialRequest{Window: c.w, ID: c.pos[0]})
			return result(r, err, printCredential)
		}, nil
	}},
	"sources": {setup: func(*flag.FlagSet) (runner, func() error) {
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Sources(ctx)
			return result(r, err, func(out io.Writer, r *query.SourcesResult) error { return printSources(out, r, c.now) })
		}, nil
	}},
	"search": {minArgs: 1, maxArgs: -1, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		typeF := fs.String("type", "", "record types, comma separated")
		field := fs.String("field", query.FieldAll, "all, identity, credential or error")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			var types []string
			for _, t := range strings.Split(*typeF, ",") {
				if t = strings.TrimSpace(t); t != "" {
					types = append(types, t)
				}
			}
			r, err := c.q.Search(ctx, query.SearchRequest{Window: c.w, Query: strings.Join(c.pos, " "), Field: *field,
				Types: types, Page: c.page})
			return result(r, err, printSearch)
		}, nil
	}},
	"peers": {since: 24 * time.Hour, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		peer := fs.String("peer", "", "one peer host")
		asn := fs.String("asn", "", "peers whose address this AS number originates (AS64496 or 64496)")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Peers(ctx, query.PeersRequest{Window: c.w, Peer: *peer, ASN: *asn, Page: c.page})
			return result(r, err, printPeers)
		}, nil
	}},
	"networks": {since: 24 * time.Hour, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		asn := fs.String("asn", "", "networks one of whose AS numbers this is (AS64496 or 64496)")
		org := fs.String("org", "", "networks whose organization's name contains this text")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Networks(ctx, query.NetworksRequest{Window: c.w, ASN: *asn, ASOrg: *org, Page: c.page})
			return result(r, err, printNetworks)
		}, nil
	}},
	"openings": {since: 24 * time.Hour, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		protocol := fs.String("protocol", "", "one protocol: "+strings.Join(query.Protocols(), ", "))
		peer := fs.String("peer", "", "one peer host")
		check := func() error {
			if *protocol != "" && !slices.Contains(query.Protocols(), strings.ToLower(*protocol)) {
				return fmt.Errorf("-protocol %q: want one of %s", *protocol, strings.Join(query.Protocols(), ", "))
			}
			return nil
		}
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Openings(ctx, query.OpeningsRequest{Window: c.w, Protocol: *protocol, Peer: *peer, Page: c.page})
			return result(r, err, printOpenings)
		}, check
	}},
	"identities": {since: 24 * time.Hour, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		ident := fs.String("identity", "", "one identity")
		by := fs.String("established-by", "", "authentication or actor")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Identities(ctx, query.IdentitiesRequest{Window: c.w, Identity: *ident, EstablishedBy: *by, Page: c.page})
			return result(r, err, printIdentities)
		}, nil
	}},
	"actors": {since: 24 * time.Hour, window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		actor := fs.String("actor", "", "one actor")
		obo := fs.String("on-behalf-of", "", "one identity acted for")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Actors(ctx, query.ActorsRequest{Window: c.w, Actor: *actor, OnBehalfOf: *obo, Page: c.page})
			return result(r, err, printActors)
		}, nil
	}},
	"resumed-elsewhere": {since: 24 * time.Hour, window: true, paged: true, setup: func(*flag.FlagSet) (runner, func() error) {
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.ResumedElsewhere(ctx, query.ResumedElsewhereRequest{Window: c.w, Page: c.page})
			return result(r, err, printResumed)
		}, nil
	}},
	"versions": {maxArgs: -1, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		absent := fs.Bool("absent", false, "include daemons no longer in the collector")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Versions(ctx, query.VersionsRequest{Filter: strings.Join(c.pos, " "), Absent: *absent, Page: c.page})
			return result(r, err, printVersions)
		}, nil
	}},
	"coverage": {setup: func(*flag.FlagSet) (runner, func() error) {
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Coverage(ctx)
			return result(r, err, printCoverage)
		}, nil
	}},
	"changes": {window: true, paged: true, setup: func(fs *flag.FlagSet) (runner, func() error) {
		kind := fs.String("kind", "", "appear, disappear, version or os")
		daemon := fs.String("daemon", "", "part of a daemon's name")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := c.q.Changes(ctx, query.ChangesRequest{Since: c.w.Since, Kind: *kind, Daemon: *daemon, Page: c.page})
			return result(r, err, printChanges)
		}, nil
	}},
	"text-indexes": {setup: func(fs *flag.FlagSet) (runner, func() error) {
		add := fs.Bool("add", false, "add the missing text indexes")
		return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
			r, err := query.TextIndexes(ctx, c.db, *add)
			if r == nil {
				return nil, nil, err
			}
			// What the archive has is printed even when adding failed; the failure is the error.
			return r, func(out io.Writer) error { printTextIndexes(out, r); return err }, nil
		}, nil
	}},
}

// dispatch runs one command. connect opens the database once the arguments are known to be good.
func dispatch(ctx context.Context, cmd string, args []string, connect func() (dbClient, func(), error), out io.Writer, o options) error {
	spec, ok := commandTable[cmd]
	if !ok {
		return fmt.Errorf("unknown command %q (want %s)", cmd, strings.Join(commands, ", "))
	}
	f := newFlags(cmd, spec.since, spec.window, spec.paged)
	run, check := spec.setup(f.fs)
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if err := checkArgs(cmd, spec, len(pos)); err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	c := call{pos: pos, now: o.now}
	if spec.window {
		if c.w, err = f.windowAt(o.now); err != nil {
			return err
		}
	}
	if spec.paged {
		c.page = f.page()
	}
	db, done, err := connect()
	if err != nil {
		return err
	}
	defer done()
	c.db = db
	c.q = &query.Querier{DB: db, RawMaxAge: o.rawMaxAge, Now: func() time.Time { return o.now }}
	res, text, err := run(ctx, c)
	if err != nil {
		return err
	}
	if o.json || *f.json {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	return text(out)
}

func checkArgs(cmd string, spec command, n int) error {
	switch {
	case n >= spec.minArgs && (spec.maxArgs < 0 || n <= spec.maxArgs):
		return nil
	case spec.maxArgs == 0:
		return fmt.Errorf("%s takes no arguments", cmd)
	case spec.maxArgs == 1:
		return fmt.Errorf("%s takes one argument", cmd)
	}
	return fmt.Errorf("%s needs an argument", cmd)
}

// table returns a tabwriter on out. It buffers until Flush, which returns any write error, so the
// rows written into it are not checked one by one.
func table(out io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(out, 0, 0, 2, ' ', 0) }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func nsTime(ns int64) string { return ts(query.TimeOf(ns)) }

// basisLine says what a result was read from.
func basisLine(out io.Writer, b query.Basis) {
	line := "from " + b.Source
	if b.Table != "" {
		line += " (" + b.Table + ")"
	}
	if !b.From.IsZero() || !b.To.IsZero() {
		line += ", " + ts(b.From) + " to " + ts(b.To)
	}
	if b.Source == query.SourceSummary {
		line += ", covered through " + ts(b.CoveredThrough)
		if b.Pending > 0 {
			line += fmt.Sprintf(", %d periods pending", b.Pending)
		}
	}
	if b.Reason != "" {
		line += ": " + b.Reason
	}
	_, _ = fmt.Fprintln(out, "# "+line)
}

func nextLine(out io.Writer, p query.PageInfo) {
	if p.Next != "" {
		_, _ = fmt.Fprintf(out, "# more: -cursor %s\n", p.Next)
	}
}

func names(n summary.Names) string {
	s := strings.Join(n.List, ",")
	if n.Truncated {
		s += ",..."
	}
	return orDash(s)
}

func printFailedAuth(out io.Writer, r *query.FailedAuthResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintf(w, "%s\tHANDSHAKE\tAUTH\tAUTHZ\tTOTAL\tRATE-LIMITED\tOPENINGS\n", strings.ToUpper(r.By))
	for _, c := range r.Rows {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%s\n", orDash(c.Key), c.Handshake, c.Auth, c.Authz, c.Total, c.RateLimited,
			openings(c.Openings))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func rs(r query.Record, name string) string {
	if v, ok := r[name].(string); ok {
		return v
	}
	return ""
}

func rtime(r query.Record) string {
	if ns, ok := r[audit.AttrTime].(int64); ok {
		return query.TimeOf(ns).Format(time.RFC3339Nano)
	}
	return "-"
}

func printSession(out io.Writer, r *query.SessionResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "TIME\tHOST\tSUBSYS\tTYPE\tOUTCOME\tPEER\tUSER\tCOMMAND")
	for _, rec := range r.Records {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", rtime(rec), orDash(rs(rec, audit.AttrHost)), orDash(rs(rec, audit.AttrSubsys)),
			orDash(rs(rec, audit.AttrType)), orDash(rs(rec, audit.AttrOutcome)), orDash(rs(rec, audit.AttrPeer)),
			orDash(firstOf(rs(rec, audit.AttrUser), rs(rec, audit.AttrAuthenticatedAs))), orDash(rs(rec, audit.AttrCommandName)))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if s := r.Summary; s != nil {
		_, err := fmt.Fprintf(out, "# summary: identity %s, created from %s, first %s, last %s, %d records, %d resumptions "+
			"(%d failed), peers %s, daemons %s, ended %t %s, resumed elsewhere %t %s\n", orDash(s.Identity), orDash(s.CreatingPeer),
			nsTime(s.First), nsTime(s.Last), s.Records, s.Resumptions, s.ResumeFailures, names(s.Peers), names(s.Daemons),
			s.Ended, s.EndedReason, s.ResumedElsewhere, names(s.ElsewherePeers))
		return err
	}
	return nil
}

// recordIdentity is the identity a record names, as Identities counts it.
func recordIdentity(rec query.Record) string {
	name, _ := ingest.RecordIdentity(func(attr string) string { return rs(rec, attr) })
	return name
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func printCredential(out io.Writer, r *query.CredentialResult) error {
	basisLine(out, r.Basis)
	if s := r.Summary; s != nil {
		_, _ = fmt.Fprintf(out, "# %s: issuer %s, subject %s, %d uses (%d failed, %d denied), first %s, last %s\n"+
			"# hosts %s; daemons %s; users %s\n", s.CredKey, orDash(s.Issuer), orDash(firstOf(s.Subject, s.CertSubject)),
			s.Records, s.Failures, s.Denials, nsTime(s.First), nsTime(s.Last), names(s.Hosts), names(s.Daemons), names(s.Users))
	} else {
		_, _ = fmt.Fprintln(out, "# no uses found")
	}
	if len(r.Uses) == 0 {
		return nil
	}
	w := table(out)
	_, _ = fmt.Fprintln(w, "HOST\tSUBSYS\tDAEMON\tTYPE\tOUTCOME\tCOUNT\tFIRST\tLAST")
	for _, u := range r.Uses {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", orDash(u.Host), orDash(u.Subsys), orDash(u.DaemonName),
			orDash(u.Type), orDash(u.Outcome), u.Count, ts(u.First), ts(u.Last))
	}
	return w.Flush()
}

func printSources(out io.Writer, r *query.SourcesResult, now time.Time) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "SOURCE\tSTATE\tAPPLIED\tHEAD\tLAG\tBREAKS\tGAPS\tRATE-LIMITED\tQUEUE-DROPPED\tWRITE-LOST\tLAST RECORD\tERROR")
	num := func(rec query.Record, name string) int64 {
		v, _ := rec[name].(int64)
		return v
	}
	for _, rec := range r.Sources {
		last := "-"
		if t := num(rec, store.AttrLastRecordTime); t > 0 {
			last = now.Sub(time.Unix(t, 0)).Truncate(time.Second).String() + " ago"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n", rs(rec, ingest.AttrSource), orDash(rs(rec, store.AttrState)),
			num(rec, store.AttrAppliedSeq), num(rec, store.AttrHeadSeq), num(rec, store.AttrLagRecords),
			num(rec, store.AttrChainBreaks), num(rec, store.AttrGaps), num(rec, store.AttrRateLimited),
			num(rec, store.AttrQueueDropped), num(rec, store.AttrWriteLost), last, orDash(rs(rec, store.AttrLastError)))
	}
	return w.Flush()
}

func printSearch(out io.Writer, r *query.SearchResult) error {
	if !r.Supported {
		_, err := fmt.Fprintln(out, "# search unavailable: "+r.Message)
		return err
	}
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "TIME\tHOST\tTYPE\tOUTCOME\tPEER\tIDENTITY\tERROR")
	for _, rec := range r.Records {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", rtime(rec), orDash(rs(rec, audit.AttrHost)), orDash(rs(rec, audit.AttrType)),
			orDash(rs(rec, audit.AttrOutcome)), orDash(rs(rec, audit.AttrPeer)),
			orDash(recordIdentity(rec)), orDash(rs(rec, audit.AttrError)))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func printPeers(out io.Writer, r *query.PeersResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "PEER\tRECORDS\tFAILURES\tDENIALS\tRATE-LIMITED\tFIRST\tLAST\tOPENINGS\tIDENTITIES\tNETWORK")
	for _, p := range r.Rows {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n", p.PeerHost, p.Records, p.Failures, p.Denials, p.RateLimited,
			nsTime(p.First), nsTime(p.Last), openings(p.Openings), names(p.Identities), network(p.Network))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

// network is a peer's network as one column: "AS64497 Other GmbH (DE), AS64498 Quux (FR)".
func network(n summary.Network) string {
	if n.ASNs == "" {
		return "-"
	}
	parts := strings.Split(n.ASNs, ",")
	for i := range parts {
		parts[i] = "AS" + parts[i]
		if i < len(n.ASOrgs) && n.ASOrgs[i] != "" {
			parts[i] += " " + n.ASOrgs[i]
		}
		if i < len(n.ASCountries) && n.ASCountries[i] != "" {
			parts[i] += " (" + n.ASCountries[i] + ")"
		}
	}
	return strings.Join(parts, ", ")
}

func printNetworks(out io.Writer, r *query.NetworksResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "NETWORK\tPEERS\tRECORDS\tFAILURES\tDENIALS\tRATE-LIMITED\tFIRST\tLAST\tPEER HOSTS")
	for _, n := range r.Networks {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%s\n", network(n.Network), n.PeerCount, n.Records, n.Failures,
			n.Denials, n.RateLimited, nsTime(n.First), nsTime(n.Last), names(n.Peers))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

// openings lists opening protocols with their counts: "tls 12, http 3".
func openings(os []summary.OpeningCount) string {
	parts := make([]string, 0, len(os))
	for _, o := range os {
		parts = append(parts, fmt.Sprintf("%s %d", o.Protocol, o.Records))
	}
	return orDash(strings.Join(parts, ", "))
}

func printOpenings(out io.Writer, r *query.OpeningsResult) error {
	basisLine(out, r.Basis)
	_, _ = fmt.Fprintf(out, "# protocols: %s\n", openings(r.Protocols))
	w := table(out)
	_, _ = fmt.Fprintln(w, "PEER\tTOTAL\tOPENINGS\tRATE-LIMITED\tFIRST\tLAST")
	for _, p := range r.Peers {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\t%s\n", p.PeerHost, p.Total, openings(p.Openings), p.RateLimited,
			nsTime(p.First), nsTime(p.Last))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func printIdentities(out io.Writer, r *query.IdentitiesResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "IDENTITY\tESTABLISHED-BY\tRECORDS\tFAILURES\tDENIALS\tFIRST\tLAST\tPEERS\tDAEMONS")
	for _, p := range r.Rows {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\t%s\n", p.Identity, orDash(p.EstablishedBy), p.Records, p.Failures,
			p.Denials, nsTime(p.First), nsTime(p.Last), names(p.Peers), names(p.Daemons))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func printActors(out io.Writer, r *query.ActorsResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "ACTOR\tON BEHALF OF\tTYPE\tRECORDS\tFAILED\tDENIED\tLAST\tTARGETS")
	for _, a := range r.Rows {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\n", orDash(a.Actor), orDash(a.OnBehalfOf), a.Type, a.Records,
			a.Failures, a.Denials, nsTime(a.Last), names(a.Targets))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func printResumed(out io.Writer, r *query.ResumedElsewhereResult) error {
	basisLine(out, r.Basis)
	w := table(out)
	_, _ = fmt.Fprintln(w, "SESSION\tIDENTITY\tCREATED FROM\tRESUMED FROM\tRESUMPTIONS\tFIRST\tLAST")
	for _, s := range r.Sessions {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", s.SessionRef, orDash(s.Identity), orDash(s.CreatingPeer),
			names(s.ElsewherePeers), s.Resumptions, nsTime(s.First), nsTime(s.Last))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func printVersions(out io.Writer, r *query.VersionsResult) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "SUBSYS\tVERSION\tDAEMONS")
	for _, v := range r.ByVersion {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\n", v.Subsys, orDash(v.Version), v.Daemons)
	}
	_, _ = fmt.Fprintln(w, "\t\t")
	_, _ = fmt.Fprintln(w, "DAEMON\tVERSION\tGO\tOS\tARCH\tAUDIT\tPRESENT\tLAST SEEN")
	for _, d := range r.Daemons {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%t\t%t\t%s\n", d.Key, orDash(d.Version), orDash(d.GolangHTCondorVersion),
			orDash(d.OS), orDash(d.Arch), d.AuditStream, d.Present, ts(time.Unix(d.LastSeen, 0)))
	}
	err := w.Flush()
	if len(r.Unknown) > 0 {
		keys := make([]string, len(r.Unknown))
		for i, d := range r.Unknown {
			keys[i] = d.Key
		}
		_, _ = fmt.Fprintf(out, "# version unknown (not published): %s\n", strings.Join(keys, ", "))
	}
	nextLine(out, r.PageInfo)
	return err
}

func printCoverage(out io.Writer, r *query.CoverageResult) error {
	_, _ = fmt.Fprintf(out, "# %d daemons present, %d followed\n", r.Daemons, r.Following)
	w := table(out)
	_, _ = fmt.Fprintln(w, "DAEMON\tREASON\tGO\tVERSION\tSOURCE\tSTATE\tERROR")
	for _, g := range r.Gaps {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%t\t%s\t%s\t%s\t%s\n", g.Daemon.Key, g.Reason, g.Daemon.Go, orDash(g.Daemon.Version),
			orDash(g.Source), orDash(g.State), orDash(g.LastError))
	}
	return w.Flush()
}

func printChanges(out io.Writer, r *query.ChangesResult) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "TIME\tKIND\tDAEMON\tATTRIBUTE\tBEFORE\tAFTER")
	for _, c := range r.Changes {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", ts(time.Unix(c.Time, 0)), c.Kind, c.Key, orDash(c.Attribute),
			orDash(c.Before), orDash(c.After))
	}
	err := w.Flush()
	nextLine(out, r.PageInfo)
	return err
}

func printTextIndexes(out io.Writer, r *query.TextIndexesResult) {
	for _, p := range r.Present {
		_, _ = fmt.Fprintf(out, "present: %s\n", strings.Join(p, " "))
	}
	for _, m := range r.Missing {
		_, _ = fmt.Fprintf(out, "missing: %s\n", strings.Join(m, " "))
	}
	if len(r.Missing) > 0 && !r.Added {
		_, _ = fmt.Fprintf(out, "# add them with: %s (needs ADMINISTRATOR at the HTCondorDB)\n", store.TextIndexCommand())
	}
}
