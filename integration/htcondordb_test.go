// Package integration runs auditd against a real HTCondorDB process.
//
// The test needs an htcondordb binary. It uses, in order: AUDITD_TEST_HTCONDORDB (a built
// binary); AUDITD_TEST_HTCONDORDB_SRC (an htcondordb checkout, built into a temporary
// directory); htcondordb on PATH. With none of them it skips, saying so. For example:
//
//	git clone https://github.com/htcondor/htcondordb /tmp/htcondordb
//	(cd /tmp/htcondordb && go build -o /tmp/htcondordb-bin ./cmd/htcondordb)
//	AUDITD_TEST_HTCONDORDB=/tmp/htcondordb-bin go test ./integration/
package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
	htcondor "github.com/htcondor/golang-htcondor"
	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/collect"
	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/internal/journaltest"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
)

const trustDomain = "auditd.test"

func htcondordbBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("AUDITD_TEST_HTCONDORDB"); p != "" {
		if _, err := os.Stat(p); err != nil { //nolint:gosec // G703: the developer names the binary to test
			t.Fatalf("AUDITD_TEST_HTCONDORDB=%s: %v", p, err)
		}
		return p
	}
	if src := os.Getenv("AUDITD_TEST_HTCONDORDB_SRC"); src != "" {
		out := filepath.Join(t.TempDir(), "htcondordb")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-buildvcs=false", "-o", out, "./cmd/htcondordb") //nolint:gosec // G204: a temporary output path
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOWORK=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building htcondordb in %s: %v\n%s", src, err, b)
		}
		return out
	}
	if p, err := exec.LookPath("htcondordb"); err == nil {
		return p
	}
	t.Skip("no htcondordb binary: set AUDITD_TEST_HTCONDORDB to a built binary, or " +
		"AUDITD_TEST_HTCONDORDB_SRC to an htcondordb checkout, or put htcondordb on PATH")
	return ""
}

// syncBuffer is a goroutine-safe output sink for a child process.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// htcondordb is a running HTCondorDB process that grants the invoking user DAEMON over FS
// authentication, and makes it the owner of auditd's tables.
type htcondordb struct {
	t        *testing.T
	bin      string
	dir      string
	conf     string
	addrFile string
	listen   string

	cmd *exec.Cmd
	out *syncBuffer
}

func startHTCondorDB(t *testing.T, bin string) *htcondordb {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	// A short path: FS authentication and the daemon's sockets live under it.
	dir, err := os.MkdirTemp("", "auditd-it")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	_ = ln.Close()
	h := &htcondordb{t: t, bin: bin, dir: dir, conf: filepath.Join(dir, "condor_config"),
		addrFile: filepath.Join(dir, "htcondordb_address"), listen: listen}
	identity := me.Username + "@" + trustDomain
	conf := fmt.Sprintf(`TRUST_DOMAIN = %[1]s
UID_DOMAIN = %[1]s
SEC_DEFAULT_AUTHENTICATION = REQUIRED
SEC_DEFAULT_AUTHENTICATION_METHODS = FS
SEC_DEFAULT_INTEGRITY = REQUIRED
SEC_DEFAULT_ENCRYPTION = REQUIRED
ALLOW_DAEMON = %[2]s@*
ALLOW_WRITE = %[2]s@*
ALLOW_READ = %[2]s@*
LOG = %[3]s
HTCONDORDB_DIR = %[3]s/db
HTCONDORDB_ADDRESS_FILE = %[4]s
`, trustDomain, me.Username, dir, h.addrFile)
	// auditd owns every table it writes; the same identity runs the exports.
	for _, table := range append(store.Tables(), store.ExportTables()...) {
		conf += fmt.Sprintf("HTCONDORDB_TABLE_%s_OWNER = %s\n", strings.ToUpper(table), identity)
	}
	if err := os.WriteFile(h.conf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	h.start()
	t.Cleanup(h.stop)
	return h
}

func (h *htcondordb) start() {
	h.t.Helper()
	_ = os.Remove(h.addrFile)
	h.out = &syncBuffer{}
	h.cmd = exec.CommandContext(context.Background(), h.bin, "-listen", h.listen) //nolint:gosec // G204: the developer names the binary to test
	h.cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+h.conf, "HTCONDORDB_ADDRESS_FILE=", "HTCONDORDB_HOST=")
	h.cmd.Stdout, h.cmd.Stderr = h.out, h.out
	if err := h.cmd.Start(); err != nil {
		h.t.Fatalf("starting htcondordb: %v", err)
	}
	journaltest.Eventually(h.t, 60*time.Second, func() bool {
		b, err := os.ReadFile(h.addrFile)
		return err == nil && len(bytes.TrimSpace(b)) > 0
	}, func() string { return "htcondordb never wrote its address file:\n" + h.logs() })
}

func (h *htcondordb) stop() {
	if h.cmd == nil || h.cmd.Process == nil {
		return
	}
	_ = h.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = h.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = h.cmd.Process.Kill()
		<-done
	}
	h.cmd = nil
}

// logs is the process's output and the tail of its log files.
func (h *htcondordb) logs() string {
	var b strings.Builder
	b.WriteString(h.out.String())
	ents, _ := os.ReadDir(h.dir)
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "Log") {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(h.dir, e.Name()))
		if len(data) > 8000 {
			data = data[len(data)-8000:]
		}
		fmt.Fprintf(&b, "\n=== %s ===\n%s", e.Name(), data)
	}
	return b.String()
}

// clientConfig is the configuration auditd runs with: FS authentication to the HTCondorDB.
func (h *htcondordb) clientConfig() *config.Config {
	h.t.Helper()
	cfg, err := config.NewFromReader(strings.NewReader(fmt.Sprintf(`TRUST_DOMAIN = %[1]s
UID_DOMAIN = %[1]s
SEC_DEFAULT_AUTHENTICATION = REQUIRED
SEC_DEFAULT_AUTHENTICATION_METHODS = FS
SEC_DEFAULT_INTEGRITY = REQUIRED
SEC_DEFAULT_ENCRYPTION = REQUIRED
HTCONDORDB_ADDRESS_FILE = %[2]s
`, trustDomain, h.addrFile)))
	if err != nil {
		h.t.Fatal(err)
	}
	return cfg
}

// dialer locates the HTCondorDB through its address file on every dial, as auditd does with
// AUDITD_HTCONDORDB unset, so it follows a restarted daemon.
func (h *htcondordb) dialer() store.Dialer {
	cfg := h.clientConfig()
	return func(ctx context.Context) (*dbrpc.Client, func(), error) {
		addr, err := htcondor.ReadAddressFile(h.addrFile)
		if err != nil {
			return nil, nil, err
		}
		return dbconn.Dial(ctx, cfg, addr, "")
	}
}

type running struct {
	svc  *collect.Service
	stop func()
}

func runAuditd(t *testing.T, dial store.Dialer, js *journaltest.Server) *running {
	t.Helper()
	conn := store.NewConn(dial, 10*time.Second)
	svc, err := collect.New(collect.Config{
		Store: store.New(conn, store.ArchiveOptions{MaxAge: 400 * 86400}),
		Discovery: &collect.Discovery{Static: []collect.Source{{Name: "testd", Address: js.Addr,
			Host: "verified.example.org", Subsys: "TESTD", DaemonName: "testd@verified.example.org"}}},
		Read:             collect.AddrReader(js.Read),
		DiscoverInterval: time.Hour,
		StateInterval:    50 * time.Millisecond,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	r := &running{svc: svc}
	stopped := false
	r.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
		conn.Close()
	}
	t.Cleanup(r.stop)
	return r
}

// TestAgainstHTCondorDB follows a real journal over AUDIT_READ into a real HTCondorDB over dbrpc
// and CEDAR: rows arrive across forced rotations; an auditd restart resumes from the cursors in
// audit_sources without storing anything twice; auditd reconnects across an HTCondorDB restart;
// lag reaches 0 each time; and the audit queries answer from the real server.
func TestAgainstHTCondorDB(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an HTCondorDB process")
	}
	h := startHTCondorDB(t, htcondordbBinary(t))
	dial := h.dialer()
	js := journaltest.Start(t)
	const host, name = "verified.example.org", "testd@verified.example.org"
	defer func() {
		if t.Failed() {
			t.Logf("htcondordb output:\n%s", h.logs())
		}
	}()

	js.Record(25)
	a := runAuditd(t, dial, js)
	db := journaltest.OpenDB(t, dial)
	db.CaughtUp("testd", js)

	startRot := js.J.Stats().RotationSeq
	js.RotateAtLeast(2)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, host, name)
	if rot, _ := db.SourceRow("testd").EvaluateAttrInt(store.AttrRotationSeq); rot < startRot+2 {
		t.Errorf("audit_sources RotationSeq %d; the journal rotated from %d to %d", rot, startRot, js.J.Stats().RotationSeq)
	}

	// auditd restarts: it reads its cursor back from audit_sources.
	a.stop()
	js.Record(15)
	a = runAuditd(t, dial, js)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, host, name)

	// The HTCondorDB restarts under auditd.
	h.stop()
	js.Record(10)
	h.start()
	db = journaltest.OpenDB(t, dial)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, host, name)
	row := db.SourceRow("testd")
	for _, attr := range []string{store.AttrChainBreaks, store.AttrGaps} {
		if n, _ := row.EvaluateAttrInt(attr); n != 0 {
			t.Errorf("%s %d", attr, n)
		}
	}

	// The queries, against the real server.
	ctx := context.Background()
	srcs, err := query.Sources(ctx, db.Client())
	if err != nil || len(srcs) != 1 {
		t.Errorf("sources: %d rows, %v", len(srcs), err)
	}
	if rows, err := query.FailedAuth(ctx, db.Client(), time.Time{}, "peer"); err != nil || len(rows) != 0 {
		t.Errorf("failed-auth: %+v, %v", rows, err)
	}
	if st := a.svc.Status(); st.Sources != 1 || st.LagRecords != 0 {
		t.Errorf("status %s", st)
	}
	applied, _ := row.EvaluateAttrInt(store.AttrAppliedSeq)
	t.Logf("journal head Seq %d, rotation %d (from %d); audit_sources AppliedSeq %d; htcondordb at %s",
		js.J.Stats().Seq, js.J.Stats().RotationSeq, startRot, applied, h.listen)
}
