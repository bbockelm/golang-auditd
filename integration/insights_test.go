package integration

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/internal/journaltest"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// staticCollector answers every query with the same ads.
type staticCollector []*classad.ClassAd

func (c staticCollector) Query(context.Context, string, string, []string) ([]*classad.ClassAd, error) {
	return c, nil
}

// TestInsightsAgainstHTCondorDB runs the summaries, the inventory and the queries against a real
// HTCondorDB, with auditd the owner of every table. Full-text search is checked when the
// HTCondorDB evaluates textMatch; against one that does not, the search must say so rather than
// fail. Build htcondordb against a classad version with textMatch to cover both (see the README).
//
//nolint:gocyclo // one HTCondorDB process, many checks
func TestInsightsAgainstHTCondorDB(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an HTCondorDB process")
	}
	h := startHTCondorDB(t, htcondordbBinary(t))
	dial := h.dialer()
	js := journaltest.Start(t)
	defer func() {
		if t.Failed() {
			t.Logf("htcondordb output:\n%s", h.logs())
		}
	}()
	ctx := context.Background()
	for i, who := range []string{"admin@pool", "admin@pool", "lead@pool"} {
		e := audit.NewAppEvent("superuser.action", who)
		e.OnBehalfOf, e.Target, e.Subject = "condor@pool", "carol", "12.0"
		e.Peer = "<192.0.2.40:5000>"
		if i == 1 {
			e.Outcome, e.Reason, e.Error = "denied", "outside_led_project", "the job is outside every project led"
		}
		js.J.RecordApp(ctx, e)
	}
	js.Record(5)
	runAuditd(t, dial, js)
	db := journaltest.OpenDB(t, dial)
	db.CaughtUp("testd", js)

	q := &query.Querier{DB: db.Client()}
	ok, msg := q.TextSearch(ctx)
	res, err := q.Search(ctx, query.SearchRequest{Query: "outside led", Field: query.FieldError})
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		if !res.Supported || len(res.Records) != 1 {
			t.Errorf("search: %+v", res)
		}
		status, err := store.CheckTextIndexes(ctx, db.Client())
		if err != nil || len(status.Missing) != 0 {
			t.Errorf("text indexes: %+v %v", status, err)
		}
		all, err := q.Search(ctx, query.SearchRequest{Query: "carol superuser"})
		if err != nil || len(all.Records) != 3 {
			t.Errorf("textMatchAll: %d records, %v", len(all.Records), err)
		}
		t.Log("full-text search: supported by this htcondordb")
	} else {
		if res.Supported || res.Message == "" {
			t.Errorf("search on an htcondordb without textMatch: %+v", res)
		}
		t.Logf("full-text search: not supported by this htcondordb (%s); the fallback was checked", msg)
	}

	// Summaries, written by auditd's identity into tables it owns.
	conn := store.NewConn(dial, time.Minute)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	roll, err := summary.New(summary.Config{Store: st, Margin: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := roll.Once(ctx); err != nil || rep.Recomputed == 0 || rep.Pending != 0 {
		t.Fatalf("rollup: %+v %v", rep, err)
	}
	since := time.Now().Add(-time.Hour)
	raw, err := q.Actors(ctx, query.ActorsRequest{Window: query.Window{Since: since, Mode: query.ModeRaw}})
	if err != nil {
		t.Fatal(err)
	}
	sum, err := q.Actors(ctx, query.ActorsRequest{Window: query.Window{Since: since, Mode: query.ModeSummary}})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.Rows) != 3 || !reflect.DeepEqual(raw.Rows, sum.Rows) {
		t.Errorf("actors raw %+v\nsummary %+v", raw.Rows, sum.Rows)
	}
	// The app events name only their actors: identities applications named.
	rawIDs, err := q.Identities(ctx, query.IdentitiesRequest{Window: query.Window{Since: since, Mode: query.ModeRaw}})
	if err != nil {
		t.Fatal(err)
	}
	sumIDs, err := q.Identities(ctx, query.IdentitiesRequest{Window: query.Window{Since: since, Mode: query.ModeSummary}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rawIDs.Rows, sumIDs.Rows) {
		t.Errorf("identities raw %+v\nsummary %+v", rawIDs.Rows, sumIDs.Rows)
	}
	actorRecords := map[string]int64{}
	for _, r := range rawIDs.Rows {
		if r.EstablishedBy == query.EstablishedByActor {
			actorRecords[r.Identity] = r.Records
		}
	}
	// js.Record's app events are alice@pool's.
	if !reflect.DeepEqual(actorRecords, map[string]int64{"admin@pool": 2, "lead@pool": 1, "alice@pool": 5}) {
		t.Errorf("identities applications named: %v", actorRecords)
	}
	peers, err := q.Peers(ctx, query.PeersRequest{Window: query.Window{Since: since, Mode: query.ModeSummary}, Peer: "192.0.2.40"})
	if err != nil || len(peers.Rows) != 1 || peers.Rows[0].Records != 3 || peers.Rows[0].Denials != 1 {
		t.Errorf("peers %+v %v", peers, err)
	}

	// The inventory: a Go daemon followed at the static source's address, and a C++ schedd with
	// no audit stream.
	mk := func(text string) *classad.ClassAd {
		ad, err := classad.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		return ad
	}
	coll := staticCollector{
		mk(`[Name = "testd@verified.example.org"; MyType = "Generic"; Machine = "verified.example.org"; MyAddress = "<` + js.Addr + `>";
			CondorVersion = "$CondorVersion: 25.4.0 BuildID: golang-htcondor-v0.30.0 $"; GolangHTCondorVersion = "v0.30.0";
			GoStack = "golang-htcondor v0.30.0"; AuditStreamId = "s"]`),
		mk(`[Name = "ap1.example.org"; MyType = "Scheduler"; Machine = "ap1.example.org"; MyAddress = "<192.0.2.50:9618>";
			CondorVersion = "$CondorVersion: 24.0.5 2024-03-01 BuildID: 1 $"; CondorPlatform = "$CondorPlatform: x86_64_AlmaLinux8 $"]`),
	}
	inv, err := inventory.New(inventory.Config{Store: st, Collector: coll})
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := inv.Once(ctx); err != nil || len(rep.Changes) != 2 {
		t.Fatalf("inventory: %+v %v", rep, err)
	}
	cov, err := q.Coverage(ctx)
	if err != nil || cov.Daemons != 2 || cov.Following != 1 || len(cov.Gaps) != 1 || cov.Gaps[0].Reason != query.CoverageNoStream {
		t.Errorf("coverage %+v %v", cov, err)
	}
	v, err := q.Versions(ctx, query.VersionsRequest{Filter: "condor:24.0 os:el8"})
	if err != nil || len(v.Daemons) != 1 || v.Daemons[0].Name != "ap1.example.org" {
		t.Errorf("versions %+v %v", v, err)
	}
	ch, err := q.Changes(ctx, query.ChangesRequest{Kind: inventory.KindAppear})
	if err != nil || len(ch.Changes) != 2 {
		t.Errorf("changes %+v %v", ch, err)
	}
}
