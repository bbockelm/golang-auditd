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
	"github.com/PelicanPlatform/classad/dbrpc"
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
		Records:        41, Gaps: 1, GapRecords: 2, ChainBreaks: 3, StreamChanges: 4, ForgedNetworkAttrs: 5,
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

func recordRow(src, sid string, seq int64, typ string) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttrString(ingest.AttrSource, src)
	ad.InsertAttrString(audit.AttrStreamID, sid)
	ad.InsertAttr(audit.AttrSeq, seq)
	ad.InsertAttrString(audit.AttrType, typ)
	ad.InsertAttrString(audit.AttrUser, fmt.Sprintf("u%d", seq))
	return ad
}

// checkRow is a check row of SCHEDD/ap1's stream s.
func checkRow(seq int64, typ, key string) *classad.ClassAd {
	ad := recordRow("SCHEDD/ap1", "s", seq, typ)
	if key != "" {
		ad.InsertAttrString(ingest.AttrCheckKey, key)
	}
	return ad
}

func countRows(t *testing.T, srv *dbtest.Server, constraint string) int {
	t.Helper()
	a, ok := srv.Catalog.ArchiveTable(TableAudit)
	if !ok {
		t.Fatal("no audit archive")
	}
	rows, err := a.Query(constraint)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for range rows {
		n++
	}
	return n
}

func mustPut(t *testing.T, a *Archive, row *classad.ClassAd, want bool) {
	t.Helper()
	ok, err := a.Put(context.Background(), row)
	if err != nil || ok != want {
		t.Fatalf("Put %v: stored %t, %v; want stored %t", row, ok, err, want)
	}
}

// The archive stores each record once: a replay in one process, and a replay by a new process
// that reads the tail back from the HTCondorDB.
func TestArchiveDedup(t *testing.T) {
	st, srv := newStore(t)
	a := NewArchive(st)
	for seq := int64(1); seq <= 5; seq++ {
		mustPut(t, a, recordRow("SCHEDD/ap1", "s1", seq, "session.created"), true)
	}
	for seq := int64(1); seq <= 5; seq++ {
		mustPut(t, a, recordRow("SCHEDD/ap1", "s1", seq, "session.created"), false)
	}
	b := NewArchive(st)
	for seq := int64(3); seq <= 7; seq++ {
		mustPut(t, b, recordRow("SCHEDD/ap1", "s1", seq, "session.created"), seq > 5)
	}
	mustPut(t, b, recordRow("SCHEDD/ap1", "s2", 1, "session.created"), true)
	if n := countRows(t, srv, `StreamId == "s1"`); n != 7 {
		t.Errorf("stream s1 has %d rows, want 7", n)
	}
}

// Records from one source never affect another source's stream, in one process or after a
// restart.
func TestArchiveStreamsBelongToTheirSource(t *testing.T) {
	st, srv := newStore(t)
	a := NewArchive(st)
	mustPut(t, a, recordRow("SCHEDD/ap1", "s-ap1", 1, "auth.attempt"), true)
	mustPut(t, a, recordRow("SCHEDD/other", "s-ap1", 1_000_000, "auth.attempt"), true)
	mustPut(t, a, recordRow("SCHEDD/ap1", "s-ap1", 2, "auth.attempt"), true)
	mustPut(t, NewArchive(st), recordRow("SCHEDD/ap1", "s-ap1", 3, "auth.attempt"), true)
	if n := countRows(t, srv, `Source == "SCHEDD/ap1"`); n != 3 {
		t.Errorf("SCHEDD/ap1 has %d rows, want 3", n)
	}
}

// Check rows are identified by their key, not their Seq: two at one Seq are both stored, one
// below the record tail is stored, and only a replay of the same key is skipped -- in this
// process or the next.
func TestArchiveCheckRows(t *testing.T) {
	st, srv := newStore(t)
	a := NewArchive(st)
	const src = "SCHEDD/ap1"
	mustPut(t, a, recordRow(src, "s", 20, "session.created"), true)
	mustPut(t, a, checkRow(6, ingest.TypeChainBreak, "break/6/aa/0"), true)
	mustPut(t, a, checkRow(6, ingest.TypeChainBreak, "break/6/bb/1"), true)
	mustPut(t, a, checkRow(10, ingest.TypeGap, "gap/10-12/expired"), true)
	mustPut(t, a, checkRow(6, ingest.TypeChainBreak, "break/6/aa/0"), false)
	mustPut(t, NewArchive(st), checkRow(10, ingest.TypeGap, "gap/10-12/expired"), false)
	// A check row without a key is always stored.
	mustPut(t, a, checkRow(6, ingest.TypeChainBreak, ""), true)
	mustPut(t, a, checkRow(6, ingest.TypeChainBreak, ""), true)
	// Check rows do not move the record tail.
	mustPut(t, NewArchive(st), recordRow(src, "s", 21, "session.created"), true)
	if n := countRows(t, srv, `Type == "audit.chain_break"`); n != 4 {
		t.Errorf("%d chain_break rows, want 4", n)
	}
}

// Forget drops a source's remembered streams.
func TestArchiveForget(t *testing.T) {
	st, _ := newStore(t)
	a := NewArchive(st)
	mustPut(t, a, recordRow("A", "s1", 1, "x"), true)
	mustPut(t, a, recordRow("A", "s2", 1, "x"), true)
	mustPut(t, a, recordRow("B", "s3", 1, "x"), true)
	a.Forget("A")
	if n := a.Streams(); n != 1 {
		t.Errorf("%d streams remembered after forgetting A, want 1", n)
	}
	mustPut(t, a, recordRow("A", "s1", 1, "x"), false)
}

// A cursor behind the archive moves up to its tail, so nothing past it is read or checked again.
func TestReconcile(t *testing.T) {
	st, _ := newStore(t)
	ctx := context.Background()
	a := NewArchive(st)
	const src = "SCHEDD/ap1"
	for seq := int64(1); seq <= 6; seq++ {
		row := recordRow(src, "s", seq, "session.created")
		if seq == 6 {
			row = recordRow(src, "s", seq, audit.TypeRotated)
			row.InsertAttr(audit.AttrRotationSeq, 4)
			row.InsertAttrString(audit.AttrPosition, audit.PositionEnd)
		}
		row.InsertAttrString(ingest.AttrLineHash, fmt.Sprintf("hash%d", seq))
		row.InsertAttr(audit.AttrTime, seq*int64(time.Second))
		mustPut(t, a, row, true)
	}
	mustPut(t, a, checkRow(9, ingest.TypeGap, "gap/9-9/expired"), true)
	// Another source's rows of the same stream id do not count.
	mustPut(t, a, recordRow("other", "s", 99, "session.created"), true)

	behind := ingest.State{StreamID: "s", NextSeq: 3, PrevHash: "hash2", RotationSeq: 1, Records: 2,
		FileFirstSeq: 1, FileHash: []byte("partial")}
	got, moved, err := st.Reconcile(ctx, src, behind)
	if err != nil || !moved {
		t.Fatalf("moved %t, %v", moved, err)
	}
	if got.NextSeq != 7 || got.PrevHash != "hash6" || got.RotationSeq != 4 || got.ExpectStart != 4 ||
		got.FileHash != nil || got.FileFirstSeq != 0 || got.Records != 6 || got.LastRecordTime != 6*int64(time.Second) {
		t.Errorf("reconciled %+v", got)
	}
	if _, moved, _ := st.Reconcile(ctx, src, got); moved {
		t.Error("a cursor at the tail moved")
	}
	if _, moved, _ := st.Reconcile(ctx, src, ingest.State{}); moved {
		t.Error("a cursor with no stream moved")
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

// The server's refusal of one request leaves the shared client open; so does one call past its
// deadline. Several timeouts in a row, or a broken connection, dial again.
func TestConnKeepsClientOnRejection(t *testing.T) {
	srv := dbtest.Start(t)
	srv.Opts.TableWritable = func(table string) bool { return table != TableAudit }
	conn := NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := New(conn, ArchiveOptions{})
	ctx := context.Background()
	// Creating the archive is a write to it too: it exists before writes to it are refused.
	if _, err := srv.Catalog.CreateArchiveTable(TableAudit, ArchiveOptions{}.config()); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	err := st.Append(ctx, recordRow("A", "s", 1, "x"))
	if !Rejected(err) {
		t.Fatalf("append to a read-only table: %v", err)
	}
	if _, err := st.LoadSources(ctx); err != nil {
		t.Fatal(err)
	}
	timeout := func(context.Context, *dbrpc.Client) error { return context.DeadlineExceeded }
	for i := 0; i < maxTimeouts-1; i++ {
		_ = conn.Do(ctx, timeout)
	}
	if _, err := st.LoadSources(ctx); err != nil {
		t.Fatal(err)
	}
	if srv.Dials() != 1 {
		t.Errorf("%d dials after a refusal and isolated timeouts, want 1", srv.Dials())
	}
	for i := 0; i < maxTimeouts; i++ {
		_ = conn.Do(ctx, timeout)
	}
	if _, err := st.LoadSources(ctx); err != nil {
		t.Fatal(err)
	}
	if srv.Dials() != 2 {
		t.Errorf("%d dials after %d timeouts in a row, want 2", srv.Dials(), maxTimeouts)
	}
}
