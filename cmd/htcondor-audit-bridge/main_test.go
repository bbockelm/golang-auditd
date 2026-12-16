package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/config"
)

// testConfig is a pool of one host: the bridge reads the schedd's audit log
// in dir and serves AUDIT_READ to reader, which holds READ alone.
func testConfig(t *testing.T, dir string) *config.Config {
	t.Helper()
	text := fmt.Sprintf(`
LOG = %[1]s
SPOOL = %[1]s
FULL_HOSTNAME = ap.example.org
SCHEDD_NAME = alpha
SCHEDD_AUDIT_LOG = $(LOG)/SchedAuditLog
AUDIT_BRIDGE_POLL_INTERVAL = 0.02
AUDIT_FLUSH_INTERVAL = 0
ALLOW_AUDIT = %[2]s
ALLOW_READ = *
`, dir, reader)
	cfg, err := config.NewFromReaderWithOptions(strings.NewReader(text), config.ConfigOptions{Subsystem: Subsys})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// scheddLog is what a C++ schedd writes to SCHEDD_AUDIT_LOG for a submit,
// an edit of a job's claim id and its priority, and a refused removal (the
// formats of schedd.cpp and qmgmt_receivers.cpp).
var scheddLog = []string{
	"12/06/26 10:15:02 (cid:12) Command=QMGMT_WRITE_CMD, peer=<10.0.0.5:40112?addrs=10.0.0.5-40112>",
	"12/06/26 10:15:02 (cid:12) AuthMethod=IDTOKENS, AuthId=alice@ap.example.org, CondorId=alice@ap.example.org",
	"12/06/26 10:15:02 (cid:12) Submitting new job 41.0",
	"12/06/26 10:15:02 (cid:12) Submitting new job 41.0",
	"12/06/26 10:15:03 (cid:13) Command=QMGMT_WRITE_CMD, peer=<10.0.0.5:40114>",
	"12/06/26 10:15:03 (cid:13) AuthMethod=IDTOKENS, AuthId=alice@ap.example.org, CondorId=alice@ap.example.org",
	`12/06/26 10:15:03 (cid:13) Set Attribute for job 41.0, ClaimId = "<10.0.0.9:9618>#1700000000#7#SECRETVALUE"`,
	"12/06/26 10:15:03 (cid:13) Set Attribute for job 41.0, JobPrio = 7",
	"12/06/26 10:15:04 (cid:14) Command=ACT_ON_JOBS, peer=<10.0.0.6:40200>",
	"12/06/26 10:15:04 (cid:14) AuthMethod=FS, AuthId=dave, CondorId=dave@ap.example.org",
	"12/06/26 10:15:04 (cid:14) Authorization Denied",
	"12/06/26 10:15:05 (cid:15) Command=QMGMT_WRITE_CMD, peer=<10.0.0.7:40300>",
	"12/06/26 10:15:05 (cid:15) Authentication Failed, MethodsTried=FS,IDTOKENS",
}

func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	// The schedd wrote some of its log before the bridge started.
	logPath := filepath.Join(dir, "SchedAuditLog")
	appendLines(t, logPath, scheddLog[:6]...)

	t.Cleanup(func() {
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "AuditBridgeLog")) //nolint:gosec // G304: the test's log
			t.Logf("AuditBridgeLog:\n%s", b)
		}
	})
	cfg := testConfig(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, "", "127.0.0.1:0", func(a string) { addrCh <- a }) }()
	var addr string
	select {
	case addr = <-addrCh:
	case err := <-done:
		t.Fatalf("run: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the bridge did not start")
	}
	appendLines(t, logPath, scheddLog[6:]...)

	journal := filepath.Join(dir, "AuditBridgeAuditLog")
	sec := readerSecurity(t, addr)
	var lines [][]byte
	deadline := time.Now().Add(20 * time.Second)
	for {
		lines = lines[:0]
		err := audit.ReadRemote(ctx, addr, sec, audit.ReadRequest{FromSeq: 1}, audit.ReadCallbacks{
			Line: func(raw []byte) error { lines = append(lines, append([]byte(nil), raw...)); return nil },
		})
		if err != nil {
			t.Fatalf("ReadRemote: %v", err)
		}
		if countType(t, lines, "auth.attempt") == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	var types []string
	for _, raw := range lines {
		ad := parse(t, raw)
		typ := str(ad, audit.AttrType)
		if strings.HasPrefix(typ, "audit.") {
			continue
		}
		types = append(types, typ)
		if h, s, n := str(ad, audit.AttrHost), str(ad, audit.AttrSubsys), str(ad, audit.AttrDaemonName); h != "ap.example.org" || s != "SCHEDD" || n != "alpha@ap.example.org" {
			t.Errorf("%s: Host %q Subsys %q DaemonName %q, want the schedd's", typ, h, s, n)
		}
		if strings.Contains(string(raw), "SECRETVALUE") {
			t.Errorf("a record carries the claim id: %s", raw)
		}
	}
	want := []string{
		"app.bridge.started",
		"authz.allowed", "app.schedd.new_job", "app.schedd.new_job",
		"authz.allowed", "app.schedd.set_attribute", "app.schedd.set_attribute",
		"authz.denied",
		"auth.attempt",
	}
	if strings.Join(types, " ") != strings.Join(want, " ") {
		t.Errorf("records\n got %v\nwant %v", types, want)
	}
	for _, raw := range lines {
		ad := parse(t, raw)
		if str(ad, audit.AttrType) != "app.schedd.set_attribute" {
			continue
		}
		d, err := ad.EvaluateAttr(audit.AttrDetails).ClassAdValue()
		if err != nil {
			t.Fatal(err)
		}
		if str(ad, audit.AttrActor) != "alice@ap.example.org" || str(ad, audit.AttrSubject) != "41.0" {
			t.Errorf("set_attribute Actor %q Subject %q", str(ad, audit.AttrActor), str(ad, audit.AttrSubject))
		}
		if b, _ := d.EvaluateAttrBool("Bridge"); !b {
			t.Errorf("set_attribute without Details.Bridge: %s", raw)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the bridge did not stop")
	}
	if rep := audit.Verify(journal); !rep.OK() {
		t.Errorf("Verify: %v", rep.Breaks)
	}
	if _, err := os.Stat(filepath.Join(dir, ".AuditBridgeAuditLog.bridgestate")); err != nil {
		t.Errorf("state file: %v", err)
	}
}

func TestSettings(t *testing.T) {
	cfg := testConfig(t, "/var/log/condor")
	s, err := resolveSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.source != "/var/log/condor/SchedAuditLog" || s.journal.Path != "/var/log/condor/AuditBridgeAuditLog" ||
		s.statePath != "/var/log/condor/.AuditBridgeAuditLog.bridgestate" || s.scheddName != "alpha@ap.example.org" ||
		s.journal.Subsys != "SCHEDD" || s.journal.Host != "ap.example.org" || s.poll != 20*time.Millisecond {
		t.Errorf("settings %+v", s)
	}
	for _, tc := range []struct{ name, host, want string }{
		{"", "h", "h"}, {"alpha", "h", "alpha@h"}, {"beta@x", "h", "beta@x"},
	} {
		if got := scheddName(tc.name, tc.host); got != tc.want {
			t.Errorf("scheddName(%q, %q) = %q, want %q", tc.name, tc.host, got, tc.want)
		}
	}
	cfg.Set("AUDIT_BRIDGE_POLL_INTERVAL", "soon")
	if _, err := resolveSettings(cfg); err == nil {
		t.Error("an unparseable poll interval was accepted")
	}
}

func TestSettingsRefuseNonFileSource(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"SCHEDD_AUDIT_LOG", "SYSLOG"},
		{"SCHEDD_AUDIT_LOG", "1>"},
		{"SCHEDD_AUDIT_LOG", "2>"},
		{"SCHEDD_AUDIT_LOG", ">BUFFER"},
		{"AUDIT_BRIDGE_SOURCE_LOG", "SYSLOG"},
		{"LOG_TO_SYSLOG", "true"},
	} {
		cfg := testConfig(t, "/var/log/condor")
		cfg.Set(tc.key, tc.value)
		if _, err := resolveSettings(cfg); err == nil {
			t.Errorf("%s = %s was accepted as a source log", tc.key, tc.value)
		}
	}

	// An explicit file wins over LOG_TO_SYSLOG.
	cfg := testConfig(t, "/var/log/condor")
	cfg.Set("LOG_TO_SYSLOG", "true")
	cfg.Set("AUDIT_BRIDGE_SOURCE_LOG", "/var/log/schedd-audit/SchedAuditLog")
	s, err := resolveSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.source != "/var/log/schedd-audit/SchedAuditLog" {
		t.Errorf("source %q", s.source)
	}
}

// reader is the identity the test reads the journal as.
const reader = "auditd@pool"

// readerSecurity resumes a session the bridge attributes to reader, as
// auditd's own sessions are: minted in the server's session cache and
// imported by the client.
func readerSecurity(t *testing.T, addr string) *security.SecurityConfig {
	t.Helper()
	minted, err := security.MintClaimSession(security.GetSessionCache(), security.MintClaimOptions{Sinful: "<" + addr + ">", PeerFQU: reader})
	if err != nil {
		t.Fatal(err)
	}
	cc := security.NewSessionCache()
	sid, err := security.ImportClaimSession(cc, minted.ClaimID(), security.ClaimSessionOptions{PeerFQU: "audit_bridge@pool"})
	if err != nil {
		t.Fatal(err)
	}
	return &security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthToken},
		Authentication: security.SecurityOptional,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		SessionID:      sid,
		SessionCache:   cc,
	}
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // G304: a test's own file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
}

func parse(t *testing.T, raw []byte) *classad.ClassAd {
	t.Helper()
	ad, err := audit.ParseLine(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return ad
}

func str(ad *classad.ClassAd, name string) string {
	s, _ := ad.EvaluateAttrString(name)
	return s
}

func countType(t *testing.T, lines [][]byte, typ string) int {
	n := 0
	for _, raw := range lines {
		if str(parse(t, raw), audit.AttrType) == typ {
			n++
		}
	}
	return n
}
