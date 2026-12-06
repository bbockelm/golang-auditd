package main

import (
	"strings"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/collect"
)

func cfgOf(t *testing.T, text string) *config.Config {
	t.Helper()
	cfg, err := config.NewFromReader(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSettings(t *testing.T) {
	s, bad, err := resolveSettings(cfgOf(t, `
COLLECTOR_HOST = cm.example.org
AUDITD_HTCONDORDB = <10.0.0.1:9618?sock=htcondordb>
AUDITD_SOURCES = ap9, cm2
AUDITD_SOURCE_AP9_ADDRESS = <10.0.0.9:9618?sock=schedd>
AUDITD_SOURCE_AP9_HOST = ap9.example.org
AUDITD_SOURCE_AP9_SUBSYS = schedd
AUDITD_SOURCE_CM2_ADDRESS = cm2.example.org:9618
AUDITD_TOKEN_FILE = /etc/condor/tokens.d/auditd
AUDITD_DISCOVER_INTERVAL = 2m
AUDITD_MAX_AGE = 400d
AUDITD_MAX_BYTES = 10G
AUDITD_STATE_INTERVAL = soon
`))
	if err != nil {
		t.Fatal(err)
	}
	if !s.reverseDNS {
		t.Error("reverse DNS is off by default")
	}
	if s.constraint != collect.DefaultConstraint || s.pool != "cm.example.org" || s.db != "<10.0.0.1:9618?sock=htcondordb>" {
		t.Errorf("settings %+v", s)
	}
	if len(s.static) != 2 {
		t.Fatalf("static %+v", s.static)
	}
	ap9, cm2 := s.static[0], s.static[1]
	if ap9.Name != "ap9" || ap9.Host != "ap9.example.org" || ap9.Subsys != "SCHEDD" || ap9.DaemonName != "ap9" || !ap9.Static {
		t.Errorf("ap9 %+v", ap9)
	}
	if cm2.Host != "cm2.example.org" {
		t.Errorf("cm2 host defaults to its address's host: %+v", cm2)
	}
	if s.discoverInterval != 2*time.Minute || s.archive.MaxAge != 400*86400 || s.archive.MaxBytes != 10<<30 {
		t.Errorf("discover %v, archive %+v", s.discoverInterval, s.archive)
	}
	if len(bad) != 1 || !strings.HasPrefix(bad[0], "AUDITD_STATE_INTERVAL") || s.stateInterval != collect.DefaultStateInterval {
		t.Errorf("bad %v, state interval %v", bad, s.stateInterval)
	}
}

func TestSettingsRefused(t *testing.T) {
	for name, text := range map[string]string{
		"nothing to collect":      "AUDITD_SOURCES_CONSTRAINT = false\n",
		"no collector":            "AUDITD_SOURCES_CONSTRAINT = MyType == \"Scheduler\"\n",
		"static with no address":  "AUDITD_SOURCES = ap9\n",
		"names differing in case": "AUDITD_SOURCES = ap9, AP9\nAUDITD_SOURCE_AP9_ADDRESS = ap9:9618\n",
	} {
		if _, _, err := resolveSettings(cfgOf(t, text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Static only, with no collector: discovery off.
	s, _, err := resolveSettings(cfgOf(t, "AUDITD_SOURCES = ap9\nAUDITD_SOURCE_AP9_ADDRESS = ap9:9618\nAUDITD_SOURCES_REVERSE_DNS = false\n"))
	if err != nil || s.constraint != "" || s.reverseDNS {
		t.Errorf("static only: %+v %v", s, err)
	}
}

func TestParseUnits(t *testing.T) {
	for in, want := range map[string]float64{"30": 30, "30s": 30, "5m": 300, "2h": 7200, "1d": 86400, "1w": 604800, "1.5": 1.5} {
		if got, ok := parseSeconds(in); !ok || got != want {
			t.Errorf("parseSeconds(%q) = %v %t", in, got, ok)
		}
	}
	for in, want := range map[string]int64{"100": 100, "4K": 4096, "2MB": 2 << 20, "1g": 1 << 30} {
		if got, ok := parseBytes(in); !ok || got != want {
			t.Errorf("parseBytes(%q) = %v %t", in, got, ok)
		}
	}
	for _, in := range []string{"", "x", "1y", "NaN", "inf", "-Inf", "1e308w"} {
		if _, ok := parseSeconds(in); ok {
			t.Errorf("parseSeconds(%q) accepted", in)
		}
	}
	for _, in := range []string{"9223372036854775807K", "9000000000T", "x"} {
		if _, ok := parseBytes(in); ok {
			t.Errorf("parseBytes(%q) accepted", in)
		}
	}
}
