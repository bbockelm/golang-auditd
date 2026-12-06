package journaltest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// DB reads auditd's tables through a dbrpc client, as an operator would.
type DB struct {
	t testing.TB
	c *dbrpc.Client
}

// OpenDB dials a client with dial and closes it when the test ends.
func OpenDB(t testing.TB, dial store.Dialer) *DB {
	t.Helper()
	c, closeFn, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	return &DB{t: t, c: c}
}

// Client is the underlying client.
func (d *DB) Client() *dbrpc.Client { return d.c }

// SourceRow returns a source's audit_sources row, or nil.
func (d *DB) SourceRow(name string) *classad.ClassAd {
	texts, err := d.c.QueryTable(context.Background(), store.TableSources,
		fmt.Sprintf("%s == %s", ingest.AttrSource, store.StringLit(name)), 0)
	if err != nil || len(texts) == 0 {
		return nil
	}
	ad, err := store.ParseAd(texts[0])
	if err != nil {
		d.t.Fatal(err)
	}
	return ad
}

// DeleteSources removes every audit_sources row: auditd forgets every cursor.
func (d *DB) DeleteSources() {
	d.t.Helper()
	ctx := context.Background()
	keys, err := d.c.QueryKeysTable(ctx, store.TableSources, "true")
	if err != nil {
		d.t.Fatal(err)
	}
	tx, err := d.c.BeginTable(ctx, store.TableSources)
	if err != nil {
		d.t.Fatal(err)
	}
	for _, k := range keys {
		if err := tx.DestroyClassAd(ctx, k); err != nil {
			d.t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		d.t.Fatal(err)
	}
}

// Eventually waits for cond, failing with what describe says when it never holds.
func Eventually(t testing.TB, timeout time.Duration, cond func() bool, describe func() string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", describe())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// CaughtUp waits for the source's row to show every record the journal holds applied, lag 0.
func (d *DB) CaughtUp(source string, js *Server) {
	d.t.Helper()
	head := js.J.Stats().Seq
	Eventually(d.t, 30*time.Second, func() bool {
		ad := d.SourceRow(source)
		if ad == nil {
			return false
		}
		applied, _ := ad.EvaluateAttrInt(store.AttrAppliedSeq)
		lag, _ := ad.EvaluateAttrInt(store.AttrLagRecords)
		state, _ := ad.EvaluateAttrString(store.AttrState)
		return applied == head && lag == 0 && state == store.StateFollowing
	}, func() string { return fmt.Sprintf("head %d; audit_sources row %v", head, d.SourceRow(source)) })
}

// CheckComplete checks the archive holds every record of the journal's stream exactly once, with
// no check rows, under the verified identity.
func (d *DB) CheckComplete(js *Server, host, daemonName string) {
	d.t.Helper()
	st := js.J.Stats()
	texts, err := d.c.ArchiveQuery(context.Background(), store.TableAudit,
		fmt.Sprintf("%s == %s", audit.AttrStreamID, store.StringLit(st.StreamID)), 0)
	if err != nil {
		d.t.Fatal(err)
	}
	bySeq := map[int64]int{}
	checks := 0
	var sample *classad.ClassAd
	for _, text := range texts {
		ad, err := store.ParseAd(text)
		if err != nil {
			d.t.Fatal(err)
		}
		typ, _ := ad.EvaluateAttrString(audit.AttrType)
		if typ == ingest.TypeChainBreak || typ == ingest.TypeGap || typ == ingest.TypeStreamChanged {
			checks++
			continue
		}
		seq, _ := ad.EvaluateAttrInt(audit.AttrSeq)
		bySeq[seq]++
		gotHost, _ := ad.EvaluateAttrString(audit.AttrHost)
		gotName, _ := ad.EvaluateAttrString(audit.AttrDaemonName)
		if gotHost != host || gotName != daemonName {
			d.t.Fatalf("Seq %d stored as Host %q DaemonName %q; want %q %q", seq, gotHost, gotName, host, daemonName)
		}
		sample = ad
	}
	if checks != 0 {
		d.t.Errorf("%d check rows from a journal that verifies", checks)
	}
	for seq := int64(1); seq <= st.Seq; seq++ {
		if bySeq[seq] != 1 {
			d.t.Fatalf("Seq %d stored %d times (journal head %d, %d Seq stored)", seq, bySeq[seq], st.Seq, len(bySeq))
		}
	}
	if int64(len(bySeq)) != st.Seq {
		d.t.Errorf("%d Seq stored, journal head %d", len(bySeq), st.Seq)
	}
	if sample == nil {
		d.t.Fatal("no records stored")
	}
	if lh, _ := sample.EvaluateAttrString(ingest.AttrLineHash); len(lh) != 64 {
		d.t.Errorf("LineHash %q", lh)
	}
}
