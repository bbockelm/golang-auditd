package query

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

var qday = time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)

type qfix struct {
	t   *testing.T
	st  *store.Store
	c   *dbrpc.Client
	seq int64
}

func newQFix(t *testing.T) *qfix {
	t.Helper()
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	ctx := context.Background()
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	c, closeFn, err := srv.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	return &qfix{t: t, st: st, c: c}
}

func (f *qfix) add(at time.Time, attrs map[string]string) {
	f.t.Helper()
	f.addWith(at, attrs, nil)
}

// addWith adds a record with attrs, and then whatever edit does to it.
func (f *qfix) addWith(at time.Time, attrs map[string]string, edit func(*classad.ClassAd)) {
	f.t.Helper()
	f.seq++
	ad := classad.New()
	ad.InsertAttrString(audit.AttrStreamID, "s")
	ad.InsertAttrString(ingest.AttrSource, "SCHEDD/ap1")
	ad.InsertAttr(audit.AttrSeq, f.seq)
	ad.InsertAttr(audit.AttrTime, at.UnixNano())
	ad.InsertAttr(ingest.AttrIngestTime, at.Unix())
	ad.InsertAttrString(audit.AttrHost, "ap1")
	ad.InsertAttrString(audit.AttrOutcome, "success")
	for k, v := range attrs {
		ad.InsertAttrString(k, v)
	}
	if edit != nil {
		edit(ad)
	}
	ingest.Derive(ad)
	if err := f.st.Append(context.Background(), ad); err != nil {
		f.t.Fatal(err)
	}
}

// history is ten days of failures from two peers, a session resumed elsewhere, and an error.
func (f *qfix) history() {
	for d := 0; d < 10; d++ {
		at := qday.Add(time.Duration(d)*24*time.Hour + time.Hour)
		f.add(at, map[string]string{audit.AttrType: KindHandshake, audit.AttrOutcome: "failure", audit.AttrPeer: "192.0.2.1:1"})
		f.add(at.Add(time.Minute), map[string]string{audit.AttrType: KindAuthz, audit.AttrOutcome: "denied",
			audit.AttrPeer: "192.0.2.2:1", audit.AttrUser: "bob@pool"})
	}
	f.add(qday.Add(2*time.Hour), map[string]string{audit.AttrType: "session.created", audit.AttrDirection: "inbound",
		audit.AttrPeer: "192.0.2.3:1", audit.AttrSessionRef: "sr-9", audit.AttrUser: "alice@pool"})
	f.add(qday.Add(9*24*time.Hour+2*time.Hour), map[string]string{audit.AttrType: "session.resumed", audit.AttrDirection: "inbound",
		audit.AttrPeer: "203.0.113.5:1", audit.AttrSessionPeer: "192.0.2.3:1", audit.AttrSessionRef: "sr-9", audit.AttrUser: "alice@pool"})
	f.add(qday.Add(9*24*time.Hour+3*time.Hour), map[string]string{audit.AttrType: "auth.attempt", audit.AttrOutcome: "failure",
		audit.AttrError: "token signature verification failed", audit.AttrUser: "carol@pool", audit.AttrPeer: "192.0.2.4:1"})
}

func (f *qfix) rollup(now time.Time) {
	f.t.Helper()
	r, err := summary.New(summary.Config{Store: f.st, Now: func() time.Time { return now }})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := r.Once(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func TestPlan(t *testing.T) {
	now := qday.Add(10 * 24 * time.Hour)
	q := &Querier{Now: func() time.Time { return now }, RawMaxAge: 30 * 24 * time.Hour}
	cases := []struct {
		w    Window
		want string
	}{
		{Window{Since: now.Add(-time.Hour)}, SourceRaw},
		{Window{Since: now.Add(-72 * time.Hour)}, SourceSummary},
		{Window{}, SourceSummary},
		{Window{Since: now.Add(-40 * 24 * time.Hour), Until: now.Add(-39 * 24 * time.Hour)}, SourceSummary},
		{Window{Since: now.Add(-72 * time.Hour), Mode: ModeRaw}, SourceRaw},
		{Window{Since: now.Add(-time.Hour), Mode: ModeSummary}, SourceSummary},
	}
	for _, c := range cases {
		b, _, err := q.plan(c.w, store.TablePeerDaily)
		if err != nil || b.Source != c.want {
			t.Errorf("%+v: %+v %v, want %s", c.w, b, err, c.want)
		}
		if b.Source == SourceSummary && !b.From.IsZero() && b.From != summary.PeriodOf(b.From, summary.DayPeriod) {
			t.Errorf("%+v: summary window not on a day: %v", c.w, b.From)
		}
	}
	if _, _, err := q.plan(Window{Mode: "fast"}, store.TablePeerDaily); err == nil {
		t.Error("mode fast accepted")
	}
}

// The same question gives the same answer from raw records and from summaries.
//
//nolint:gocyclo // one fixture, many checks
func TestSummaryMatchesRaw(t *testing.T) {
	f := newQFix(t)
	f.history()
	now := qday.Add(10 * 24 * time.Hour)
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()
	w := func(mode string) Window { return Window{Since: qday, Mode: mode} }

	for _, by := range []string{"peer", "user"} {
		raw, err := q.FailedAuth(ctx, FailedAuthRequest{Window: w(ModeRaw), By: by})
		if err != nil {
			t.Fatal(err)
		}
		sum, err := q.FailedAuth(ctx, FailedAuthRequest{Window: w(ModeSummary), By: by})
		if err != nil {
			t.Fatal(err)
		}
		if raw.Basis.Source != SourceRaw || sum.Basis.Source != SourceSummary || sum.Basis.CoveredThrough.IsZero() {
			t.Errorf("%s: bases %+v %+v", by, raw.Basis, sum.Basis)
		}
		if !reflect.DeepEqual(raw.Rows, sum.Rows) {
			t.Errorf("%s: raw %+v\nsummary %+v", by, raw.Rows, sum.Rows)
		}
	}
	rawP, err := q.Peers(ctx, PeersRequest{Window: w(ModeRaw)})
	if err != nil {
		t.Fatal(err)
	}
	sumP, err := q.Peers(ctx, PeersRequest{Window: w(ModeSummary)})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rawP.Rows, sumP.Rows) || len(rawP.Rows) != 5 || rawP.Rows[0].Failures+rawP.Rows[0].Denials != 10 {
		t.Errorf("peers raw %+v\nsummary %+v", rawP.Rows, sumP.Rows)
	}

	// Pagination.
	p1, err := q.Peers(ctx, PeersRequest{Window: w(ModeSummary), Page: Page{Limit: 3}})
	if err != nil || len(p1.Rows) != 3 || p1.Next == "" || p1.Total != 5 {
		t.Fatalf("page 1: %+v %v", p1, err)
	}
	p2, err := q.Peers(ctx, PeersRequest{Window: w(ModeSummary), Page: Page{Limit: 3, Cursor: p1.Next}})
	if err != nil || len(p2.Rows) != 2 || p2.Next != "" || p2.Rows[0].PeerHost != sumP.Rows[3].PeerHost {
		t.Errorf("page 2: %+v %v", p2, err)
	}

	for _, mode := range []string{ModeRaw, ModeSummary} {
		re, err := q.ResumedElsewhere(ctx, ResumedElsewhereRequest{Window: w(mode)})
		if err != nil || len(re.Sessions) != 1 || re.Sessions[0].SessionRef != "sr-9" || re.Sessions[0].CreatingPeer != "192.0.2.3" {
			t.Errorf("%s: resumed elsewhere %+v %v", mode, re, err)
		}
		ids, err := q.Identities(ctx, IdentitiesRequest{Window: w(mode), Identity: "bob@pool"})
		if err != nil || len(ids.Rows) != 1 || ids.Rows[0].Denials != 10 {
			t.Errorf("%s: identities %+v %v", mode, ids, err)
		}
	}

	s, err := q.Session(ctx, SessionRequest{Ref: "sr-9"})
	if err != nil || len(s.Records) != 2 || s.Summary == nil || !s.Summary.ResumedElsewhere || s.Basis.Source != SourceRaw {
		t.Errorf("session %+v %v", s, err)
	}
	if _, err := json.Marshal(s); err != nil {
		t.Errorf("session result is not JSON: %v", err)
	}
}

// textless hides textMatch, as an HTCondorDB built before full-text search evaluates it.
type textless struct{ *dbrpc.Client }

func (t textless) ArchiveQuery(ctx context.Context, name, constraint string, limit int) ([]string, error) {
	if strings.Contains(constraint, "textMatch") {
		return nil, nil
	}
	return t.Client.ArchiveQuery(ctx, name, constraint, limit)
}

func TestSearch(t *testing.T) {
	f := newQFix(t)
	f.history()
	now := qday.Add(10 * 24 * time.Hour)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()
	res, err := q.Search(ctx, SearchRequest{Query: "signature verif*"})
	if err != nil || !res.Supported || len(res.Records) != 1 {
		t.Fatalf("search %+v %v", res, err)
	}
	if res.Records[0][audit.AttrUser] != "carol@pool" {
		t.Errorf("record %v", res.Records[0])
	}
	if res, err := q.Search(ctx, SearchRequest{Query: "bob", Field: FieldIdentity, Types: []string{KindAuthz},
		Page: Page{Limit: 4}}); err != nil || len(res.Records) != 4 || res.Next == "" {
		t.Errorf("identity search page %+v %v", res, err)
	} else {
		rest, err := q.Search(ctx, SearchRequest{Query: "bob", Field: FieldIdentity, Page: Page{Limit: 100, Cursor: res.Next}})
		if err != nil || len(rest.Records) != 6 {
			t.Errorf("next page %d records, %v", len(rest.Records), err)
		}
	}
	if res, err := q.Search(ctx, SearchRequest{Query: "bob", Field: FieldError}); err != nil || len(res.Records) != 0 {
		t.Errorf("bob in Error: %+v %v", res, err)
	}
	if _, err := q.Search(ctx, SearchRequest{Query: "x", Field: "everything"}); err == nil {
		t.Error("field everything accepted")
	}

	old := &Querier{DB: textless{f.c}, Now: func() time.Time { return now }}
	res, err = old.Search(ctx, SearchRequest{Query: "signature"})
	if err != nil || res.Supported || !strings.Contains(res.Message, "textMatch") || len(res.Records) != 0 {
		t.Errorf("without textMatch: %+v %v", res, err)
	}
}

//nolint:gocyclo // one fixture, many checks
func TestInventoryQueries(t *testing.T) {
	f := newQFix(t)
	ctx := context.Background()
	if err := f.st.EnsureTable(ctx, store.TableInventory); err != nil {
		t.Fatal(err)
	}
	if err := f.st.EnsureArchive(ctx, store.TableInventoryChanges, inventory.ChangesConfig(0)); err != nil {
		t.Fatal(err)
	}
	daemons := []inventory.Daemon{
		{Key: "SCHEDD/ap1", Name: "ap1", Subsys: "SCHEDD", MyAddress: "<192.0.2.1:9618?sock=schedd>", Version: "24.0.5",
			OS: "AlmaLinux8", Present: true},
		{Key: "STARTD/ep1", Name: "ep1", Subsys: "STARTD", MyAddress: "<192.0.2.2:9618>", Version: "23.0.1", OS: "AlmaLinux9", Present: true},
		{Key: "HTCONDORDB/db", Name: "db", Subsys: "HTCONDORDB", MyAddress: "<192.0.2.3:9618>", Version: "25.4.0", Go: true,
			GolangHTCondorVersion: "v0.29.7", AuditStream: true, Present: true},
		{Key: "COLLECTOR/cm", Name: "cm", Subsys: "COLLECTOR", MyAddress: "<192.0.2.4:9618>", Version: "25.4.0", Go: true,
			GolangHTCondorVersion: "v0.29.7", AuditStream: true, Present: true},
		{Key: "SCHEDD/gone", Name: "gone", Subsys: "SCHEDD", Version: "9.0.0", Present: false},
	}
	tx, err := f.c.BeginTable(ctx, store.TableInventory)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range daemons {
		text, err := classad.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		ad, _ := classad.Parse(text)
		if err := tx.NewClassAd(ctx, d.Key, ad.MarshalOld()); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	rows := map[string]*classad.ClassAd{}
	for name, st := range map[string]string{"HTCONDORDB/db": store.StateFollowing, "COLLECTOR/cm": store.StateError} {
		ad := classad.New()
		ad.InsertAttrString(ingest.AttrSource, name)
		ad.InsertAttrString(store.AttrState, st)
		addr := "<192.0.2.3:9618>"
		if name == "COLLECTOR/cm" {
			addr = "<192.0.2.4:9618?alias=cm>"
			ad.InsertAttrString(store.AttrLastError, "refused")
		}
		ad.InsertAttrString(store.AttrAddress, addr)
		rows[name] = ad
	}
	if err := f.st.WriteSources(ctx, rows, nil); err != nil {
		t.Fatal(err)
	}
	for i, c := range []inventory.Change{
		{Time: 100, Kind: inventory.KindAppear, Key: "SCHEDD/ap1", ChangeKey: "a"},
		{Time: 200, Kind: inventory.KindVersion, Key: "SCHEDD/ap1", Attribute: "CondorVersion", Before: "1", After: "2", ChangeKey: "b"},
		{Time: 300, Kind: inventory.KindDisappear, Key: "SCHEDD/gone", ChangeKey: "c"},
	} {
		text, _ := classad.Marshal(c)
		ad, _ := classad.Parse(text)
		if err := f.c.ArchiveAppend(ctx, store.TableInventoryChanges, ad.MarshalOld()); err != nil {
			t.Fatal(i, err)
		}
	}
	q := &Querier{DB: f.c}

	v, err := q.Versions(ctx, VersionsRequest{Filter: "condor<25 os:el"})
	if err != nil || len(v.Daemons) != 2 {
		t.Fatalf("versions %+v %v", v, err)
	}
	v, err = q.Versions(ctx, VersionsRequest{Filter: "go:v0.29"})
	if err != nil || len(v.Daemons) != 2 || len(v.Unknown) != 2 || len(v.ByVersion) != 2 {
		t.Errorf("go versions %+v %v", v, err)
	}
	if _, err := q.Versions(ctx, VersionsRequest{Filter: "condor<"}); err == nil {
		t.Error("bad filter accepted")
	}

	cov, err := q.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, g := range cov.Gaps {
		reasons[g.Daemon.Key] = g.Reason
	}
	want := map[string]string{"SCHEDD/ap1": CoverageNoStream, "STARTD/ep1": CoverageNoStream, "COLLECTOR/cm": CoverageNotLive}
	if cov.Daemons != 4 || cov.Following != 1 || !reflect.DeepEqual(reasons, want) {
		t.Errorf("coverage %+v", cov)
	}

	ch, err := q.Changes(ctx, ChangesRequest{Page: Page{Limit: 2}})
	if err != nil || len(ch.Changes) != 2 || ch.Changes[0].Time != 300 || ch.Next == "" {
		t.Fatalf("changes %+v %v", ch, err)
	}
	ch, err = q.Changes(ctx, ChangesRequest{Page: Page{Limit: 2, Cursor: ch.Next}})
	if err != nil || len(ch.Changes) != 1 || ch.Changes[0].Time != 100 {
		t.Errorf("changes page 2 %+v %v", ch, err)
	}
	ch, err = q.Changes(ctx, ChangesRequest{Kind: inventory.KindVersion, Daemon: "ap1"})
	if err != nil || len(ch.Changes) != 1 || ch.Changes[0].After != "2" {
		t.Errorf("version changes %+v %v", ch, err)
	}
	if _, err := q.Changes(ctx, ChangesRequest{Daemon: `a"p) || true || ("`}); err != nil {
		t.Errorf("quoted daemon filter: %v", err)
	}
}

func TestFailedAuthTrend(t *testing.T) {
	f := newQFix(t)
	f.history()
	now := qday.Add(10 * 24 * time.Hour)
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()

	day, err := q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Window: Window{Since: qday}, Bucket: BucketDay})
	if err != nil {
		t.Fatal(err)
	}
	if day.Basis.Source != SourceSummary || day.Basis.Table != store.TableHourly || len(day.Points) != 10 {
		t.Fatalf("daily trend %+v", day)
	}
	for i, p := range day.Points {
		auth := int64(0)
		if i == 9 {
			auth = 1 // the failed auth.attempt
		}
		if !p.Start.Equal(qday.Add(time.Duration(i)*24*time.Hour)) || p.Handshake != 1 || p.Authz != 1 || p.Auth != auth || p.Total != 2+auth {
			t.Errorf("day %d: %+v", i, p)
		}
	}
	hour, err := q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Window: Window{Since: qday, Until: qday.Add(24 * time.Hour)}})
	if err != nil || hour.Bucket != BucketHour || len(hour.Points) != 24 || hour.Points[1].Total != 2 || hour.Points[0].Total != 0 {
		t.Errorf("hourly trend %+v %v", hour, err)
	}
	// No start: from the first failure held.
	all, err := q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Bucket: BucketDay})
	if err != nil || len(all.Points) != 10 || !all.Points[0].Start.Equal(qday) {
		t.Errorf("whole trend %+v %v", all, err)
	}
	if _, err := q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Window: Window{Mode: ModeRaw}}); err == nil {
		t.Error("raw trend: want an error")
	}
	if _, err := q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Bucket: "week"}); err == nil {
		t.Error("bucket week: want an error")
	}
}

func TestTextIndexesThroughReader(t *testing.T) {
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	if err := store.New(conn, store.ArchiveOptions{}).EnsureTables(context.Background()); err != nil {
		t.Fatal(err)
	}
	q := &Querier{DB: store.Reader{Conn: conn}}
	res, err := q.TextIndexes(context.Background(), TextIndexesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Basis.Table != store.TableAudit || res.Present == nil || res.Missing == nil {
		t.Errorf("text indexes %+v", res)
	}
	if len(res.Present)+len(res.Missing) == 0 {
		t.Error("no text indexes reported present or missing")
	}
	// A reader without table diagnostics says so.
	if _, err := (&Querier{DB: readerOnly{q.DB}}).TextIndexes(context.Background(), TextIndexesRequest{}); err == nil {
		t.Error("a reader without diagnostics: want an error")
	}
}

// readerOnly has a Reader's methods and no others.
type readerOnly struct{ Reader }
