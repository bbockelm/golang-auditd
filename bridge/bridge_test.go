package bridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
)

// harness is a fake schedd audit log and a bridge following it.
type harness struct {
	t       *testing.T
	dir     string
	source  string
	journal string
	j       *audit.Journal
	b       *Bridge
	cid     int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{t: t, dir: dir, source: filepath.Join(dir, "SchedAuditLog"), journal: filepath.Join(dir, "AuditBridgeAuditLog")}
	h.start()
	t.Cleanup(h.stop)
	return h
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// start opens the journal and starts a bridge, as the daemon does.
func (h *harness) start() {
	h.t.Helper()
	j, err := audit.Open(audit.Options{
		Path: h.journal, Host: "ap.example.org", Subsys: "SCHEDD", DaemonName: "ap.example.org",
		CommandLevels: RecordedLevels(), RateLimit: -1, Logger: quiet,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := New(Config{Source: h.source, Journal: j, JournalPath: h.journal,
		Header: NewHeaderParser("", false, time.UTC), Logger: quiet, MaxBatch: 8})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := b.Start(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	h.j, h.b = j, b
}

func (h *harness) stop() {
	if h.b != nil {
		h.b.Close()
		h.b = nil
	}
	if h.j != nil {
		_ = h.j.Close()
		h.j = nil
	}
}

func (h *harness) restart() {
	h.t.Helper()
	h.stop()
	h.start()
}

// settle steps the bridge until it has nothing more to do, including the
// idle polls that complete held lines.
func (h *harness) settle() {
	h.t.Helper()
	idle := 0
	for i := 0; i < 10000 && idle < 3; i++ {
		progressed, err := h.b.Step(context.Background())
		if err != nil {
			h.t.Fatal(err)
		}
		if progressed {
			idle = 0
		} else {
			idle++
		}
	}
}

// write appends lines to the file at path.
func write(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // G304: a test's own file
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// jobs writes a connection and n new jobs of cluster c to the active log.
func (h *harness) jobs(c, n int) {
	h.t.Helper()
	h.jobsTo(h.source, c, n)
}

func (h *harness) jobsTo(path string, c, n int) {
	h.t.Helper()
	h.cid++
	lines := connect(h.cid, "QMGMT_WRITE_CMD", fmt.Sprintf("user%d@example.org", c))
	for p := 0; p < n; p++ {
		lines = append(lines, hdr(h.cid, fmt.Sprintf("Submitting new job %d.%d", c, p+1)))
	}
	write(h.t, path, lines...)
}

// records reads the journal: the bridge's records, without the journal's
// own.
func (h *harness) records() []recorded {
	h.t.Helper()
	if err := h.j.Flush(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	r, err := audit.NewReader(h.journal, 1)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	var out []recorded
	for {
		l, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			h.t.Fatal(err)
		}
		if l.Ad == nil {
			continue
		}
		typ, _ := l.Ad.EvaluateAttrString(audit.AttrType)
		if strings.HasPrefix(typ, "audit.") {
			continue
		}
		rec := recorded{typ: typ}
		rec.subject, _ = l.Ad.EvaluateAttrString(audit.AttrSubject)
		rec.actor, _ = l.Ad.EvaluateAttrString(audit.AttrActor)
		if d, err := l.Ad.EvaluateAttr(audit.AttrDetails).ClassAdValue(); err == nil {
			rec.found, _ = d.EvaluateAttrString("Found")
		}
		out = append(out, rec)
	}
}

type recorded struct {
	typ, subject, actor, found string
}

// newJobs returns the subjects of the new_job records, in order.
func newJobs(rs []recorded) []string {
	var out []string
	for _, r := range rs {
		if r.typ == TypeNewJob {
			out = append(out, r.subject)
		}
	}
	return out
}

func discontinuities(rs []recorded) []string {
	var out []string
	for _, r := range rs {
		if r.typ == TypeDiscontinuity {
			out = append(out, r.found)
		}
	}
	return out
}

func wantJobs(t *testing.T, rs []recorded, clusters ...[2]int) {
	t.Helper()
	var want []string
	for _, c := range clusters {
		for p := 1; p <= c[1]; p++ {
			want = append(want, fmt.Sprintf("%d.%d", c[0], p))
		}
	}
	got := newJobs(rs)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("new jobs\n got %v\nwant %v", got, want)
	}
}

func TestTailFollows(t *testing.T) {
	h := newHarness(t)
	h.settle()
	h.jobs(1, 3)
	h.settle()
	h.jobs(2, 20)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 3}, [2]int{2, 20})
	if d := discontinuities(rs); len(d) != 0 {
		t.Errorf("discontinuities %v", d)
	}
	if rs[0].typ != TypeStarted {
		t.Errorf("first record %s, want %s", rs[0].typ, TypeStarted)
	}
	for _, r := range rs {
		if r.typ == TypeNewJob && !strings.HasPrefix(r.actor, "user") {
			t.Errorf("new job %s has Actor %q", r.subject, r.actor)
		}
	}
	if rep := audit.Verify(h.journal); !rep.OK() {
		t.Errorf("Verify: %v", rep.Breaks)
	}
}

func TestTailWaitsForSource(t *testing.T) {
	h := newHarness(t)
	h.settle()
	h.jobs(1, 2)
	h.settle()
	wantJobs(t, h.records(), [2]int{1, 2})
}

func TestTailRotationOld(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 2)
	h.settle()
	// More lines, then rotation before the bridge reads them: C++ renames
	// the log to .old and starts a new one.
	h.jobs(2, 2)
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.settle() // between the rename and the new file
	h.jobs(3, 2)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 2}, [2]int{2, 2}, [2]int{3, 2})
	if d := discontinuities(rs); len(d) != 0 {
		t.Errorf("discontinuities %v", d)
	}
}

func TestTailRotationPartialLine(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 2)
	h.settle()
	// The rotated file ends in a line without its newline: it is complete,
	// since nothing more will be written to that file.
	f, err := os.OpenFile(h.source, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: a test's own file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(hdr(h.cid, "Submitting new job 1.3")); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	h.settle()
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.jobs(2, 1)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 3}, [2]int{2, 1})
	if d := discontinuities(rs); len(d) != 0 {
		t.Errorf("discontinuities %v", d)
	}
}

func TestTailRotationTimestamped(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 2)
	h.settle()
	// Two rotations between polls (MAX_NUM_SCHEDD_AUDIT_LOG > 1).
	h.jobs(2, 2)
	if err := os.Rename(h.source, h.source+".20261206T101500"); err != nil {
		t.Fatal(err)
	}
	h.jobs(3, 2)
	if err := os.Rename(h.source, h.source+".20261206T101600"); err != nil {
		t.Fatal(err)
	}
	h.jobs(4, 2)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 2}, [2]int{2, 2}, [2]int{3, 2}, [2]int{4, 2})
	if d := discontinuities(rs); len(d) != 0 {
		t.Errorf("discontinuities %v", d)
	}
}

func TestTailTruncation(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 3)
	h.settle()
	if err := os.Truncate(h.source, 0); err != nil {
		t.Fatal(err)
	}
	h.settle()
	h.jobs(2, 1)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 3}, [2]int{2, 1})
	if d := discontinuities(rs); strings.Join(d, ",") != FoundTruncated {
		t.Errorf("discontinuities %v, want [%s]", d, FoundTruncated)
	}
}

func TestTailReplacedInPlace(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 3)
	h.settle()
	// The file is rewritten under the same inode, longer than before.
	if err := os.Truncate(h.source, 0); err != nil {
		t.Fatal(err)
	}
	h.cid = 100
	h.jobs(2, 6)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 3}, [2]int{2, 6})
	if d := discontinuities(rs); strings.Join(d, ",") != FoundReplaced {
		t.Errorf("discontinuities %v, want [%s]", d, FoundReplaced)
	}
}

func TestTailRestart(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 3)
	h.settle()
	h.restart()
	h.settle()
	h.jobs(2, 3)
	h.restart()
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 3}, [2]int{2, 3})
	if d := discontinuities(rs); len(d) != 0 {
		t.Errorf("discontinuities %v", d)
	}
	// Actors survive the restart: the connection table is in the state.
	h.write(hdr(h.cid, "Submitting new job 2.99"))
	h.restart()
	h.settle()
	rs = h.records()
	last := rs[len(rs)-1]
	if last.subject != "2.99" || last.actor != "user2@example.org" {
		t.Errorf("after restart: %+v", last)
	}
}

func (h *harness) write(lines ...string) { write(h.t, h.source, lines...) }

func TestTailRestartHeldLines(t *testing.T) {
	h := newHarness(t)
	// A connection whose lines the bridge holds when it stops.
	h.cid = 5
	h.write(connect(5, "ACT_ON_JOBS", "eve@example.org")...)
	for i := 0; i < 3; i++ {
		if _, err := h.b.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	h.restart()
	h.write(hdr(5, "Authorization Denied"))
	h.settle()
	var types []string
	for _, r := range h.records() {
		if r.typ != TypeStarted {
			types = append(types, r.typ)
		}
	}
	if strings.Join(types, ",") != "authz.denied" {
		t.Errorf("records %v, want one authz.denied", types)
	}
}

func TestTailRotatedWhileStopped(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 2)
	h.settle()
	h.stop()
	h.jobs(2, 2)
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.jobs(3, 2)
	h.start()
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 2}, [2]int{2, 2}, [2]int{3, 2})
	if d := discontinuities(rs); len(d) != 0 {
		t.Errorf("discontinuities %v", d)
	}
}

func TestTailMissedRotation(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 2)
	h.settle()
	h.stop()
	// While the bridge is stopped the schedd rotates twice with
	// MAX_NUM_SCHEDD_AUDIT_LOG = 1: the second .old replaces the file the
	// bridge was reading, so the rest of it is gone.
	h.jobs(2, 2)
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.jobs(3, 2)
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.jobs(4, 2)
	h.start()
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 2}, [2]int{3, 2}, [2]int{4, 2})
	if d := discontinuities(rs); strings.Join(d, ",") != FoundRotatedAway {
		t.Errorf("discontinuities %v, want [%s]", d, FoundRotatedAway)
	}
}

func TestTailMissedRotationLive(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 2)
	h.settle()
	// The file the bridge has open is rotated away and replaced by a
	// newer rotation before the bridge looks: it cannot place its file
	// among the rotated ones.
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.jobs(2, 2)
	if err := os.Rename(h.source, h.source+".old"); err != nil {
		t.Fatal(err)
	}
	h.jobs(3, 2)
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 2}, [2]int{2, 2}, [2]int{3, 2})
	if d := discontinuities(rs); strings.Join(d, ",") != FoundReplaced {
		t.Errorf("discontinuities %v, want [%s]", d, FoundReplaced)
	}
}

func TestTailInterruptedBatch(t *testing.T) {
	for _, k := range []int{1, 3, 7} {
		t.Run(fmt.Sprint(k), func(t *testing.T) {
			h := newHarness(t)
			h.settle()
			h.jobs(1, 20)
			// The bridge stops after writing k records of a batch of 8.
			h.b.crashAfter = k
			var err error
			for i := 0; i < 5 && err == nil; i++ {
				_, err = h.b.Step(context.Background())
			}
			if !errors.Is(err, errCrash) {
				t.Fatalf("Step = %v, want the crash", err)
			}
			h.restart()
			h.settle()
			rs := h.records()
			wantJobs(t, rs, [2]int{1, 20})
			if d := discontinuities(rs); len(d) != 0 {
				t.Errorf("discontinuities %v", d)
			}
			n := 0
			for _, r := range rs {
				if r.typ == "authz.allowed" {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%d authz.allowed records, want 1", n)
			}
		})
	}
}

func TestTailSourceChanged(t *testing.T) {
	h := newHarness(t)
	h.jobs(1, 1)
	h.settle()
	h.stop()
	h.source = filepath.Join(h.dir, "OtherAuditLog")
	h.jobs(2, 1)
	h.start()
	h.settle()
	rs := h.records()
	wantJobs(t, rs, [2]int{1, 1}, [2]int{2, 1})
	if d := discontinuities(rs); strings.Join(d, ",") != FoundSourceChanged {
		t.Errorf("discontinuities %v, want [%s]", d, FoundSourceChanged)
	}
}
