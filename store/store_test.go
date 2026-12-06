package store

import (
	"context"
	"crypto/sha256"
	"encoding"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
)

func newStore(t *testing.T) (*Store, *dbtest.Server) {
	t.Helper()
	srv := dbtest.Start(t)
	conn := NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := New(conn, ArchiveOptions{MaxAge: 86400})
	if err := st.EnsureTables(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A second call finds the tables and changes nothing.
	if err := st.EnsureTables(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st, srv
}

// A cursor written into an audit_sources row reads back as the same State, file hash state
// included, so a restarted auditd resumes the stream and keeps checking the open file.
func TestCursorRoundTrip(t *testing.T) {
	st, _ := newStore(t)
	ctx := context.Background()

	h := sha256.New()
	h.Write([]byte("line one\n"))
	fileHash, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	want := ingest.State{
		StreamID: "stream-1", NextSeq: 42, PrevHash: "ab12", RotationSeq: 3, ExpectStart: 3,
		FileFirstSeq: 40, FileHash: fileHash, HeadSeq: 50, OldestSeq: 7,
		LastRecordTime: 1_800_000_000 * int64(time.Second),
		Records:        41, Gaps: 1, GapRecords: 2, ChainBreaks: 3, StreamChanges: 4,
	}
	row := classad.New()
	row.InsertAttrString(ingest.AttrSource, "SCHEDD/ap1")
	row.InsertAttrString(AttrState, StateFollowing)
	PutCursor(row, want)
	if err := st.WriteSources(ctx, map[string]*classad.ClassAd{"SCHEDD/ap1": row}, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := st.LoadSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := CursorFromRow(rows["SCHEDD/ap1"])
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cursor round trip:\n got %+v\nwant %+v", got, want)
	}

	// Before the first record: nothing applied reads back as nothing applied.
	if got := CursorFromRow(classad.New()); got.NextSeq != 0 || got.StreamID != "" {
		t.Errorf("empty row gives %+v", got)
	}

	// Marking the source absent keeps its cursor.
	if err := st.WriteSources(ctx, nil, []string{"SCHEDD/ap1"}); err != nil {
		t.Fatal(err)
	}
	rows, err = st.LoadSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := rows["SCHEDD/ap1"].EvaluateAttrString(AttrState); s != StateAbsent {
		t.Errorf("State %q after marking absent", s)
	}
	if got := CursorFromRow(rows["SCHEDD/ap1"]); !reflect.DeepEqual(got, want) {
		t.Errorf("cursor lost when marked absent: %+v", got)
	}
}

func recordRow(sid string, seq int64, typ string) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttrString(audit.AttrStreamID, sid)
	ad.InsertAttr(audit.AttrSeq, seq)
	ad.InsertAttrString(audit.AttrType, typ)
	ad.InsertAttrString(audit.AttrUser, fmt.Sprintf("u%d", seq))
	return ad
}

func countRows(t *testing.T, srv *dbtest.Server, sid string) int {
	t.Helper()
	a, ok := srv.Catalog.ArchiveTable(TableAudit)
	if !ok {
		t.Fatal("no audit archive")
	}
	rows, err := a.Query(fmt.Sprintf("StreamId == %s", StringLit(sid)))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for range rows {
		n++
	}
	return n
}

// The archive stores each (StreamId, Seq, Type) once: a replay in one process, and a replay by a
// new process that reads the tail back from the HTCondorDB.
func TestArchiveDedup(t *testing.T) {
	st, srv := newStore(t)
	ctx := context.Background()
	a := NewArchive(st)
	for seq := int64(1); seq <= 5; seq++ {
		if ok, err := a.Put(ctx, recordRow("s1", seq, "session.created")); err != nil || !ok {
			t.Fatalf("Put %d: %t %v", seq, ok, err)
		}
	}
	// A check row at an already-stored Seq with a new Type is stored.
	if ok, err := a.Put(ctx, recordRow("s1", 5, ingest.TypeChainBreak)); err != nil || !ok {
		t.Fatalf("check row at the tail: %t %v", ok, err)
	}
	for seq := int64(1); seq <= 5; seq++ {
		if ok, err := a.Put(ctx, recordRow("s1", seq, "session.created")); err != nil || ok {
			t.Fatalf("replayed Put %d stored: %t %v", seq, ok, err)
		}
	}

	// A new process: the tail comes from the archive.
	b := NewArchive(st)
	for seq := int64(3); seq <= 7; seq++ {
		if _, err := b.Put(ctx, recordRow("s1", seq, "session.created")); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := b.Put(ctx, recordRow("s1", 5, ingest.TypeChainBreak)); ok {
		t.Error("check row stored twice")
	}
	// Another stream is independent.
	if ok, err := b.Put(ctx, recordRow("s2", 1, "session.created")); err != nil || !ok {
		t.Fatalf("other stream: %t %v", ok, err)
	}
	if n := countRows(t, srv, "s1"); n != 8 {
		t.Errorf("stream s1 has %d rows, want 8 (Seq 1-7 and one check row)", n)
	}
}

// A connection that fails is dialed again on the next call.
func TestConnRedials(t *testing.T) {
	srv := dbtest.Start(t)
	conn := NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := New(conn, ArchiveOptions{})
	ctx := context.Background()
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	broken := conn.c
	conn.mu.Unlock()
	_ = broken.Close()
	if _, err := st.LoadSources(ctx); err == nil {
		t.Fatal("a call on a closed client succeeded")
	}
	if _, err := st.LoadSources(ctx); err != nil {
		t.Fatalf("after a redial: %v", err)
	}
	if srv.Dials() != 2 {
		t.Errorf("%d dials, want 2", srv.Dials())
	}
}
