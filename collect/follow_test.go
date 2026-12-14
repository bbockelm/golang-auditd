package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/internal/journaltest"
	"github.com/bbockelm/golang-auditd/store"
)

const (
	verifiedHost = "verified.example.org"
	verifiedName = "testd@verified.example.org"
)

// following runs a Service until stop is called.
type following struct {
	svc  *Service
	stop func()
}

func follow(t *testing.T, dial store.Dialer, d *Discovery, read ReadFunc, discoverEvery time.Duration) *following {
	t.Helper()
	return followWith(t, dial, d, read, discoverEvery, nil)
}

// followWith is follow with records enriched by e.
func followWith(t *testing.T, dial store.Dialer, d *Discovery, read ReadFunc, discoverEvery time.Duration,
	e *ingest.ASNEnricher) *following {
	t.Helper()
	conn := store.NewConn(dial, 0)
	svc, err := New(Config{
		Store:            store.New(conn, store.ArchiveOptions{}),
		Discovery:        d,
		Read:             read,
		DiscoverInterval: discoverEvery,
		StateInterval:    20 * time.Millisecond,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		ASN:              e,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	f := &following{svc: svc}
	stopped := false
	f.stop = func() {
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
	t.Cleanup(f.stop)
	return f
}

func staticTestd(js *journaltest.Server) *Discovery {
	return &Discovery{Static: []Source{{Name: "testd", Address: js.Addr,
		Host: verifiedHost, Subsys: "TESTD", DaemonName: verifiedName}}}
}

// TestFollowJournal follows a real journal over AUDIT_READ into a real dbrpc server: rows arrive,
// across rotations; a restart resumes from the cursor in audit_sources without duplicates; a lost
// cursor replays without duplicates; lag reaches 0 each time.
func TestFollowJournal(t *testing.T) {
	js := journaltest.Start(t)
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)

	js.Record(20)
	f := follow(t, srv.Dial, staticTestd(js), AddrReader(js.Read), time.Hour)
	db.CaughtUp("testd", js)

	startRot := js.J.Stats().RotationSeq
	js.RotateAtLeast(2)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, verifiedHost, verifiedName)
	row := db.SourceRow("testd")
	if rot, _ := row.EvaluateAttrInt(store.AttrRotationSeq); rot < startRot+2 {
		t.Errorf("audit_sources RotationSeq %d, journal rotated to %d", rot, js.J.Stats().RotationSeq)
	}
	if breaks, _ := row.EvaluateAttrInt(store.AttrChainBreaks); breaks != 0 {
		t.Errorf("ChainBreaks %d", breaks)
	}
	if st := f.svc.Status(); st.Sources != 1 || st.ByState[store.StateFollowing] != 1 || st.LagRecords != 0 ||
		!strings.Contains(st.String(), "1 following") {
		t.Errorf("status %+v %q", st, st.String())
	}

	// Restart: the cursor comes back from audit_sources; records written while stopped arrive once.
	f.stop()
	applied, _ := db.SourceRow("testd").EvaluateAttrInt(store.AttrAppliedSeq)
	if applied != js.J.Stats().Seq {
		t.Fatalf("cursor at shutdown %d, journal head %d", applied, js.J.Stats().Seq)
	}
	js.Record(15)
	f = follow(t, srv.Dial, staticTestd(js), AddrReader(js.Read), time.Hour)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, verifiedHost, verifiedName)

	// A lost cursor replays the whole journal; the archive skips what it holds.
	f.stop()
	db.DeleteSources()
	js.Record(5)
	follow(t, srv.Dial, staticTestd(js), AddrReader(js.Read), time.Hour)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, verifiedHost, verifiedName)
}

// A daemon followed under two names (here a static source, and an ad for it at another address)
// has one owner for its stream: the other source stores nothing and shows as a duplicate of it.
func TestFollowStreamOwnedOnce(t *testing.T) {
	js := journaltest.Start(t)
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	js.Record(30)

	_, port, _ := strings.Cut(js.Addr, ":")
	ad := classad.New()
	ad.InsertAttrString("Name", "testd@localhost")
	ad.InsertAttrString("MyType", "Testd")
	ad.InsertAttrString("Machine", "localhost")
	ad.InsertAttrString("MyAddress", "<localhost:"+port+">")
	ad.InsertAttrString("AuditStreamId", js.J.Stats().StreamID)
	d := staticTestd(js)
	d.Collector = &fakeCollector{ads: []*classad.ClassAd{ad}}
	const discovered = "TESTD/testd@localhost"

	f := follow(t, srv.Dial, d, AddrReader(js.Read), time.Hour)
	var owner, other string
	journaltest.Eventually(t, 20*time.Second, func() bool {
		a, b := db.SourceRow("testd"), db.SourceRow(discovered)
		if a == nil || b == nil {
			return false
		}
		sa, _ := a.EvaluateAttrString(store.AttrState)
		sb, _ := b.EvaluateAttrString(store.AttrState)
		switch {
		case sa == store.StateFollowing && sb == store.StateDuplicate:
			owner, other = "testd", discovered
		case sb == store.StateFollowing && sa == store.StateDuplicate:
			owner, other = discovered, "testd"
		default:
			return false
		}
		return true
	}, func() string { return fmt.Sprintf("rows %v\n%v", db.SourceRow("testd"), db.SourceRow(discovered)) })
	if of, _ := db.SourceRow(other).EvaluateAttrString(store.AttrDuplicateOf); of != owner {
		t.Errorf("DuplicateOf %q, want %q", of, owner)
	}
	js.Record(10)
	db.CaughtUp(owner, js)
	host, name := verifiedHost, verifiedName
	if owner == discovered {
		host, name = "localhost", "testd@localhost"
	}
	db.CheckComplete(js, host, name)
	if st := f.svc.Status(); st.ByState[store.StateDuplicate] != 1 {
		t.Errorf("status %s", st)
	}
}

// fakeSource serves a list of journal lines as AUDIT_READ does, from the requested Seq, then
// waits as a following read does.
type fakeSource struct {
	mu     sync.Mutex
	stream string
	lines  [][]byte
	oldest int64
	reads  int
	// header, if set, replaces the header of each read.
	header func(n int, h audit.Header) audit.Header
	// silent sends the header and then nothing, not even keepalives.
	silent bool
	// once ends each read after its lines, as a read without Follow does.
	once bool
}

func (f *fakeSource) Read(ctx context.Context, _ string, req audit.ReadRequest, cb audit.ReadCallbacks) error {
	f.mu.Lock()
	f.reads++
	n, lines, oldest, stream := f.reads, f.lines, max(f.oldest, 1), f.stream
	f.mu.Unlock()
	h := audit.Header{StreamID: stream, OldestSeq: oldest, HeadSeq: int64(len(lines)),
		StreamChanged: req.StreamID != "" && req.StreamID != stream}
	from := max(req.FromSeq, 1)
	if from < oldest {
		h.Gap, h.GapFirstSeq, h.GapLastSeq = true, from, oldest-1
		from = oldest
	}
	if f.header != nil {
		h = f.header(n, h)
	}
	if err := cb.Header(h); err != nil {
		return err
	}
	if !f.silent {
		for seq := from; seq <= int64(len(lines)); seq++ {
			if err := cb.Batch(1); err != nil {
				return err
			}
			if err := cb.Line(lines[seq-1]); err != nil {
				return err
			}
		}
	}
	if f.once {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
			if !f.silent {
				if err := cb.Keepalive(); err != nil {
					return err
				}
			}
		}
	}
}

func (f *fakeSource) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// chain returns n journal lines of stream s1, each hash-chained to the one before; edit may
// change a record before it is written.
func chain(n int, edit func(seq int64, ad *classad.ClassAd)) [][]byte {
	const sid = "s1"
	var out [][]byte
	prev := []byte(sid)
	for seq := int64(1); seq <= int64(n); seq++ {
		ad := classad.New()
		ad.InsertAttrString(audit.AttrStreamID, sid)
		ad.InsertAttr(audit.AttrSeq, seq)
		sum := sha256.Sum256(prev)
		ad.InsertAttrString(audit.AttrPrevHash, hex.EncodeToString(sum[:]))
		ad.InsertAttr(audit.AttrTime, 1_800_000_000_000_000_000+seq)
		ad.InsertAttrString(audit.AttrType, "session.created")
		if edit != nil {
			edit(seq, ad)
		}
		raw := []byte(ad.String() + "\n")
		out = append(out, raw)
		prev = raw
	}
	return out
}

func staticFake() *Discovery {
	return &Discovery{Static: []Source{{Name: "fake", Address: "127.0.0.1:1", Host: "fake.example.org", Subsys: "FAKE"}}}
}

func waitApplied(t *testing.T, db *journaltest.DB, seq int64) {
	t.Helper()
	journaltest.Eventually(t, 20*time.Second, func() bool {
		row := db.SourceRow("fake")
		if row == nil {
			return false
		}
		applied, _ := row.EvaluateAttrInt(store.AttrAppliedSeq)
		return applied == seq
	}, func() string { return fmt.Sprintf("row %v", db.SourceRow("fake")) })
}

func archiveCount(t *testing.T, db *journaltest.DB, constraint string) int {
	t.Helper()
	rows, err := db.Client().ArchiveQuery(context.Background(), store.TableAudit, constraint, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

// A source that changes streams on every read is read again only after a backoff that grows.
func TestFollowStreamChangeBacksOff(t *testing.T) {
	srv := dbtest.Start(t)
	f := &fakeSource{stream: "s0", once: true, header: func(n int, h audit.Header) audit.Header {
		h.StreamID = fmt.Sprintf("s%d", n)
		h.StreamChanged = n > 1
		h.OldestSeq, h.HeadSeq, h.Gap = 0, 0, false
		return h
	}}
	run := follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	time.Sleep(2 * time.Second) // the window being measured
	run.stop()
	// Reads at 0s, 0.5s, 1.5s, 3.5s: three in two seconds.
	if n := f.count(); n < 2 || n > 4 {
		t.Errorf("%d reads in two seconds", n)
	}
}

// A read that delivers neither a batch nor a keepalive is ended after the idle timeout, and the
// source is read again.
func TestFollowIdleTimeout(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	f := &fakeSource{stream: "s1", lines: chain(3, nil), silent: true}
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	svc, err := New(Config{Store: store.New(conn, store.ArchiveOptions{}), Discovery: staticFake(), Read: AddrReader(f.Read),
		StateInterval: 20 * time.Millisecond, IdleTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	defer func() { cancel(); <-done }()
	journaltest.Eventually(t, 10*time.Second, func() bool {
		row := db.SourceRow("fake")
		if row == nil || f.count() < 2 {
			return false
		}
		e, _ := row.EvaluateAttrString(store.AttrLastError)
		return strings.Contains(e, "no records or keepalive")
	}, func() string { return fmt.Sprintf("%d reads; row %v", f.count(), db.SourceRow("fake")) })
}

// A record the HTCondorDB refuses is retried, then stored as an audit.unstorable stand-in; the
// stream goes on past it.
func TestFollowUnstorableRecord(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	deep := strings.Repeat("{", 1100) + "1" + strings.Repeat("}", 1100)
	lines := chain(6, func(seq int64, ad *classad.ClassAd) {
		if seq == 3 {
			e, err := classad.ParseExpr(deep)
			if err != nil {
				t.Fatal(err)
			}
			ad.InsertExpr("Deep", e)
		}
	})
	f := &fakeSource{stream: "s1", lines: lines}
	follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 6)
	if n := archiveCount(t, db, `Type == "audit.unstorable" && Seq == 3 && RecordType == "session.created" && Error =!= undefined`); n != 1 {
		t.Errorf("%d stand-ins for Seq 3", n)
	}
	if n := archiveCount(t, db, `Type == "session.created"`); n != 5 {
		t.Errorf("%d records stored, want 5", n)
	}
	if f.count() < maxRejections {
		t.Errorf("%d reads; the refusal was not retried", f.count())
	}
}

// A cursor written before records it covers were stored is brought up to the archive at start:
// those records are not read again, and the source's later expiry of them is not a gap.
func TestFollowCursorBehindArchive(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	lines := chain(50, nil)
	f := &fakeSource{stream: "s1", lines: lines}
	run := follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 50)
	run.stop()

	// The cursor as an earlier write left it, at Seq 10.
	st := store.New(store.NewConn(srv.Dial, 0), store.ArchiveOptions{})
	row := db.SourceRow("fake")
	cur := store.CursorFromRow(row)
	sum := sha256.Sum256(lines[9])
	cur.NextSeq, cur.PrevHash, cur.HeadSeq, cur.Records = 11, hex.EncodeToString(sum[:]), 10, 10
	store.PutCursor(row, cur)
	if err := st.WriteSources(context.Background(), map[string]*classad.ClassAd{"fake": row}, nil); err != nil {
		t.Fatal(err)
	}
	// The source has since expired everything before Seq 41.
	f.mu.Lock()
	f.oldest = 41
	f.mu.Unlock()

	follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 50)
	if n := archiveCount(t, db, `Type == "audit.gap"`); n != 0 {
		t.Errorf("%d gap rows for records the archive holds", n)
	}
	if n := archiveCount(t, db, `Type == "session.created"`); n != 50 {
		t.Errorf("%d records, want 50", n)
	}
}

func seriesOf(m *Metrics) int {
	ch := make(chan prometheus.Metric, 100)
	go func() { m.Collect(ch); close(ch) }()
	n := 0
	for pm := range ch {
		var d dto.Metric
		if err := pm.Write(&d); err == nil {
			for _, l := range d.GetLabel() {
				if l.GetName() == "source" {
					n++
				}
			}
		}
	}
	return n
}

// A discovered source that leaves the collector is stopped and forgotten: its row says absent,
// and neither its metric series nor what the archive remembered of its stream are kept.
func TestFollowSourceForgotten(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	f := &fakeSource{stream: "s1", lines: chain(5, nil)}
	fc := &fakeCollector{ads: []*classad.ClassAd{daemonAd("fake@localhost", "Fake", "localhost", "<localhost:1>", "s1")}}
	run := follow(t, srv.Dial, &Discovery{Collector: fc}, AddrReader(f.Read), 20*time.Millisecond)
	const name = "FAKE/fake@localhost"
	journaltest.Eventually(t, 10*time.Second, func() bool {
		row := db.SourceRow(name)
		if row == nil {
			return false
		}
		applied, _ := row.EvaluateAttrInt(store.AttrAppliedSeq)
		return applied == 5
	}, func() string { return fmt.Sprintf("row %v", db.SourceRow(name)) })
	if seriesOf(run.svc.metrics) == 0 || run.svc.archive.Streams() == 0 {
		t.Fatal("nothing recorded for the source while it was followed")
	}
	fc.mu.Lock()
	fc.ads = nil
	fc.mu.Unlock()
	journaltest.Eventually(t, 10*time.Second, func() bool {
		row := db.SourceRow(name)
		if row == nil {
			return false
		}
		state, _ := row.EvaluateAttrString(store.AttrState)
		return state == store.StateAbsent
	}, func() string { return fmt.Sprintf("row %v", db.SourceRow(name)) })
	if n := seriesOf(run.svc.metrics); n != 0 {
		t.Errorf("%d per-source series kept for a forgotten source", n)
	}
	if n := run.svc.archive.Streams(); n != 0 {
		t.Errorf("%d streams remembered for a forgotten source", n)
	}
}

// A source with a row that is no longer configured is marked absent even when auditd stops before
// its first audit_sources write.
func TestFollowAbsentAtShutdown(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	st := store.New(store.NewConn(srv.Dial, 0), store.ArchiveOptions{})
	ctx := context.Background()
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	row := classad.New()
	row.InsertAttrString(ingest.AttrSource, "gone")
	row.InsertAttrString(store.AttrState, store.StateFollowing)
	if err := st.WriteSources(ctx, map[string]*classad.ClassAd{"gone": row}, nil); err != nil {
		t.Fatal(err)
	}
	f := &fakeSource{stream: "s1"}
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	svc, err := New(Config{Store: store.New(conn, store.ArchiveOptions{}), Discovery: staticFake(), Read: AddrReader(f.Read),
		StateInterval: time.Hour, DiscoverInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- svc.Run(rctx) }()
	journaltest.Eventually(t, 10*time.Second, func() bool { return f.count() > 0 }, func() string { return "never read" })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if state, _ := db.SourceRow("gone").EvaluateAttrString(store.AttrState); state != store.StateAbsent {
		t.Errorf("State %q after shutdown", state)
	}
}

// A collector that does not answer never holds up following static sources or writing their
// cursors.
func TestFollowSlowDiscovery(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	f := &fakeSource{stream: "s1", lines: chain(5, nil)}
	d := staticFake()
	d.Collector, d.QueryTimeout = blockingCollector{}, time.Hour
	follow(t, srv.Dial, d, AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 5)
}
