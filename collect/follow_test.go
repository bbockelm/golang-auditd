package collect

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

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
	conn := store.NewConn(dial, 0)
	svc, err := New(Config{
		Store:            store.New(conn, store.ArchiveOptions{}),
		Discovery:        d,
		Read:             read,
		DiscoverInterval: discoverEvery,
		StateInterval:    20 * time.Millisecond,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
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
	f := follow(t, srv.Dial, staticTestd(js), js.Read, time.Hour)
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
	f = follow(t, srv.Dial, staticTestd(js), js.Read, time.Hour)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, verifiedHost, verifiedName)

	// A lost cursor replays the whole journal; the archive skips what it holds.
	f.stop()
	db.DeleteSources()
	js.Record(5)
	follow(t, srv.Dial, staticTestd(js), js.Read, time.Hour)
	db.CaughtUp("testd", js)
	db.CheckComplete(js, verifiedHost, verifiedName)
}

// A daemon listed statically and discovered under another address is followed once, as the
// static source: discovered sources wait until the static source has connected and its stream is
// known, so the discovered one never starts, and every row carries the static identity.
func TestFollowStaticAndDiscoveredOnce(t *testing.T) {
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
	fc := &fakeCollector{ads: []*classad.ClassAd{ad}}
	d.Collector = fc
	d.Resolve = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }

	f := follow(t, srv.Dial, d, js.Read, 50*time.Millisecond)
	db.CaughtUp("testd", js)
	js.Record(10)
	db.CaughtUp("testd", js)
	// Several more discovery passes, each of which could start the duplicate.
	passes := fc.count()
	journaltest.Eventually(t, 10*time.Second, func() bool { return fc.count() >= passes+3 },
		func() string { return "discovery stopped running" })
	f.svc.mu.Lock()
	n := len(f.svc.runners)
	f.svc.mu.Unlock()
	if n != 1 {
		t.Errorf("%d runners for one daemon", n)
	}
	if row := db.SourceRow("TESTD/testd@localhost"); row != nil {
		t.Errorf("the discovered duplicate was followed: %v", row)
	}
	db.CheckComplete(js, verifiedHost, verifiedName)
}
