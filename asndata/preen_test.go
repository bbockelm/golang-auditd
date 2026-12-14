package asndata

import "testing"

func TestPreenExposed(t *testing.T) {
	cfg := map[string]string{"SPOOL": "/var/lib/condor/spool"}
	get := func(k string) (string, bool) { v, ok := cfg[k]; return v, ok }
	dir := "/var/lib/condor/spool/" + DirName
	for _, c := range []struct {
		valid, system string
		exposed       bool
	}{
		{"", "", true},
		{"$(X) htcondor-auditd-asn", "", false}, // as the packaged file adds it
		{"a, htcondor-auditd-*", "", false},
		{"", "job_queue.log htcondor-auditd-asn", false},
		{"HTCONDOR-AUDITD-ASN", "", true}, // preen compares case included
		{"htcondor-auditd-as?", "", true}, // '?' is literal
	} {
		cfg["VALID_SPOOL_FILES"], cfg["SYSTEM_VALID_SPOOL_FILES"] = c.valid, c.system
		entry, exposed := PreenExposed(get, dir)
		if exposed != c.exposed || entry != DirName {
			t.Errorf("VALID_SPOOL_FILES %q, SYSTEM %q: %q %t, want %t", c.valid, c.system, entry, exposed, c.exposed)
		}
	}
	cfg["VALID_SPOOL_FILES"] = ""
	if _, exposed := PreenExposed(get, "/srv/asn"); exposed {
		t.Error("a directory outside SPOOL is exposed")
	}
	delete(cfg, "SPOOL")
	if _, exposed := PreenExposed(get, dir); exposed {
		t.Error("no SPOOL, exposed")
	}
}

// TestPreenMatch follows HTCondor's matches_withwildcard_impl as preen
// calls it (case-sensitive, not prefix mode).
func TestPreenMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"htc-ccb-asn", "htc-ccb-asn", true},
		{"HTC-CCB-ASN", "htc-ccb-asn", false},
		{"htc-ccb-as?", "htc-ccb-asn", false},
		{"htc-ccb-as[n]", "htc-ccb-asn", false},
		{"htc-ccb-asn", "htc-ccb-asn2", false},
		{"*", "anything", true},
		{"htc-*", "htc-ccb-asn", true},
		{"htc-*", "htc-", true},
		{"htc-*", "ht", false},
		{"*-asn", "htc-ccb-asn", true},
		{"*-asn", "htc-ccb-asn-x", false},
		{"*ccb*", "htc-ccb-asn", true},
		{"*ccb*", "htc-asn", false},
		{"htc*asn", "htc-ccb-asn", true},
		{"htc*asn", "htc-ccb-asnx", false},
		{"htc*ccb*", "htc-x-ccb-y", true},
		{"htc*ccb*", "htc-x-cb-y", false},
		{"htc-ccb-sessions.db*", "htc-ccb-sessions.db-wal", true},
		{"htc-ccb-sessions.db*", "htc-ccb-sessions.db", true},
		// A second '*' inside the pattern is literal.
		{"a*b*c", "aXbYc", false},
		{"a*b*c", "aXb*c", true},
		{"*Offline*", "xOfflineLogy", true},
	} {
		if got := preenMatch(c.pattern, c.name); got != c.want {
			t.Errorf("preenMatch(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}
