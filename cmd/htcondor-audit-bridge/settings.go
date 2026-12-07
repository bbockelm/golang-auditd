package main

import (
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/bridge"
)

// Subsys is the bridge's HTCondor subsystem.
const Subsys = "AUDIT_BRIDGE"

// MyType is the bridge's collector ad type.
const MyType = "AuditBridge"

// ScheddSubsys is the subsystem the bridge's records name: they are the
// schedd's events.
const ScheddSubsys = "SCHEDD"

// settings are the bridge's configuration.
type settings struct {
	source      string // AUDIT_BRIDGE_SOURCE_LOG
	statePath   string // AUDIT_BRIDGE_STATE_FILE
	poll        time.Duration
	scheddName  string
	scheddHost  string
	secretAttrs []string
	timeFormat  string
	epoch       bool
	journal     audit.Options
}

func get(cfg *config.Config, key string) string {
	v, _ := cfg.Get(key)
	return strings.TrimSpace(v)
}

// dprintfDestinations are the log paths a C++ daemon's dprintf treats as a
// destination rather than a file name.
var dprintfDestinations = map[string]string{
	"SYSLOG":  "syslog",
	"1>":      "standard output",
	"2>":      "standard error",
	">BUFFER": "an in-memory buffer",
}

// resolveSettings reads the bridge's settings from cfg.
func resolveSettings(cfg *config.Config) (settings, error) {
	var s settings
	s.source = get(cfg, Subsys+"_SOURCE_LOG")
	if s.source == "" {
		if cfg.GetBool("LOG_TO_SYSLOG", false) {
			return s, fmt.Errorf("LOG_TO_SYSLOG is true, so the schedd writes its audit log to syslog; "+
				"the bridge follows a file: set %s_SOURCE_LOG to a file the schedd writes", Subsys)
		}
		s.source = get(cfg, "SCHEDD_AUDIT_LOG")
	}
	if dest, ok := dprintfDestinations[s.source]; ok {
		return s, fmt.Errorf("the source log %q sends the schedd's audit log to %s, not a file; "+
			"the bridge follows a file: set SCHEDD_AUDIT_LOG (or %s_SOURCE_LOG) to one", s.source, dest, Subsys)
	}
	if s.source == "" {
		if dir := get(cfg, "LOG"); dir != "" {
			s.source = filepath.Join(dir, "SchedAuditLog")
		}
	}
	if s.source == "" {
		return s, fmt.Errorf("no source log: set %s_SOURCE_LOG or SCHEDD_AUDIT_LOG", Subsys)
	}

	opts, err := audit.OptionsFromConfig(cfg, Subsys)
	if err != nil {
		return s, err
	}
	if opts.Path == "" {
		return s, fmt.Errorf("%s_AUDIT_LOG is empty: the bridge needs a journal to write", Subsys)
	}
	s.statePath = get(cfg, Subsys+"_STATE_FILE")
	if s.statePath == "" {
		s.statePath = bridge.DefaultStatePath(opts.Path)
	}

	s.poll = bridge.DefaultPoll
	if v := get(cfg, Subsys+"_POLL_INTERVAL"); v != "" {
		secs, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(secs) || secs <= 0 || secs > 3600 {
			return s, fmt.Errorf("%s_POLL_INTERVAL %q is not a number of seconds from 0 to 3600", Subsys, v)
		}
		s.poll = time.Duration(secs * float64(time.Second))
	}

	host := get(cfg, "FULL_HOSTNAME")
	s.scheddHost = get(cfg, Subsys+"_SCHEDD_HOST")
	if s.scheddHost == "" {
		s.scheddHost = host
	}
	s.scheddName = get(cfg, Subsys+"_SCHEDD_NAME")
	if s.scheddName == "" {
		s.scheddName = scheddName(get(cfg, "SCHEDD_NAME"), host)
	}
	s.secretAttrs = config.SplitConfigList(get(cfg, Subsys+"_SECRET_ATTRS"))
	s.timeFormat = get(cfg, "DEBUG_TIME_FORMAT")
	if v := get(cfg, "LOGS_USE_TIMESTAMP"); v != "" {
		b, ok := config.StringIsBooleanParam(v)
		if !ok {
			return s, fmt.Errorf("LOGS_USE_TIMESTAMP %q is not a boolean", v)
		}
		s.epoch = b
	}

	// The records are the schedd's: its host, subsystem and name. The
	// schedd chose which commands to log, so every level is recorded, and
	// the bridge applies no rate limit of its own.
	opts.Host = s.scheddHost
	opts.Subsys = ScheddSubsys
	opts.DaemonName = s.scheddName
	opts.CommandLevels = bridge.RecordedLevels()
	opts.RateLimit = -1
	s.journal = opts
	return s, nil
}

// scheddName is the name the C++ schedd advertises: SCHEDD_NAME, with
// "@<host>" added when it has no "@" (build_valid_daemon_name), or the host
// when SCHEDD_NAME is unset.
func scheddName(name, host string) string {
	switch {
	case name == "":
		return host
	case strings.Contains(name, "@") || host == "":
		return name
	}
	return name + "@" + host
}
