package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/internal/journaltest"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// dropChain is a journal whose every tenth record is an audit.dropped record: rate-limited
// (Seq 10, 30, ...: 7 handshake failures from one peer), queue overflow (Seq 20, 40, ...: 3
// events) and write errors (Seq 50: 2 events).
func dropChain(n int) [][]byte {
	return chain(n, func(seq int64, ad *classad.ClassAd) {
		if seq%10 != 0 {
			return
		}
		ad.InsertAttrString(audit.AttrType, audit.TypeDropped)
		entry := `[Type = "handshake.failed"; Reason = "protocol"; Count = 7]`
		reason, total := ingest.DropRateLimited, 7
		switch {
		case seq == 50:
			entry, reason, total = `[Type = "auth.attempt"; Priority = "high"; Count = 2]`, ingest.DropWriteError, 2
		case seq%20 == 0:
			entry, reason, total = `[Type = "authz.allowed"; Priority = "low"; Count = 3]`, ingest.DropQueueFull, 3
		default:
			ad.InsertAttrString(audit.AttrPeer, "203.0.113.5")
		}
		ad.InsertAttrString(audit.AttrReason, reason)
		x, err := classad.Parse(fmt.Sprintf(`[Dropped = {%s}; DroppedTotal = %d]`, entry, total))
		if err != nil {
			panic(err)
		}
		e, _ := x.Lookup(audit.AttrDropped)
		ad.InsertExpr(audit.AttrDropped, e)
		ad.InsertAttr(audit.AttrDroppedTotal, int64(total))
	})
}

func dropCounts(t *testing.T, db *journaltest.DB) [3]int64 {
	t.Helper()
	row := db.SourceRow("fake")
	var out [3]int64
	for i, name := range []string{store.AttrRateLimited, store.AttrQueueDropped, store.AttrWriteLost} {
		out[i], _ = row.EvaluateAttrInt(name)
	}
	return out
}

func rateLimitedInArchive(t *testing.T, db *journaltest.DB) int64 {
	t.Helper()
	limited, err := summary.RateLimited(context.Background(), db.Client(), "true", nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, l := range limited {
		n += l.Count
	}
	return n
}

// A source's audit.dropped counts are counted once each: as records arrive, for records skipped
// when the cursor is behind the archive, and when a lost cursor replays the journal.
func TestFollowCountsDrops(t *testing.T) {
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	lines := dropChain(60)
	f := &fakeSource{stream: "s1", lines: lines}
	// Seq 10, 30: rate-limited 2x7; Seq 20, 40, 60: queue 3x3; Seq 50: write 2.
	want := [3]int64{14, 9, 2}

	run := follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 60)
	run.stop()
	if got := dropCounts(t, db); got != want {
		t.Errorf("counts %v, want %v", got, want)
	}

	// The cursor as an earlier write left it, at Seq 15: Seq 16-60 are in the archive already.
	st := store.New(store.NewConn(srv.Dial, 0), store.ArchiveOptions{})
	row := db.SourceRow("fake")
	cur := store.CursorFromRow(row)
	sum := sha256.Sum256(lines[14])
	cur.NextSeq, cur.PrevHash, cur.HeadSeq, cur.Records = 16, hex.EncodeToString(sum[:]), 15, 15
	cur.RateLimited, cur.QueueDropped, cur.WriteLost = 7, 0, 0
	store.PutCursor(row, cur)
	if err := st.WriteSources(context.Background(), map[string]*classad.ClassAd{"fake": row}, nil); err != nil {
		t.Fatal(err)
	}
	run = follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 60)
	run.stop()
	if got := dropCounts(t, db); got != want {
		t.Errorf("after the cursor caught up with the archive: %v, want %v", got, want)
	}

	// A lost cursor replays the journal; the archive skips what it holds, and the counts start
	// again from nothing.
	db.DeleteSources()
	run = follow(t, srv.Dial, staticFake(), AddrReader(f.Read), time.Hour)
	waitApplied(t, db, 60)
	run.stop()
	if got := dropCounts(t, db); got != want {
		t.Errorf("after a replay: %v, want %v", got, want)
	}
	if n := archiveCount(t, db, `Type == "audit.dropped"`); n != 6 {
		t.Errorf("%d audit.dropped rows, want 6", n)
	}
	if n := rateLimitedInArchive(t, db); n != want[0] {
		t.Errorf("the summaries would count %d rate-limited events, want %d", n, want[0])
	}
}
