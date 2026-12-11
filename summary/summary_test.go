package summary

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/store"
)

// day0 is the start of a UTC day.
var day0 = time.Date(2027, 3, 10, 0, 0, 0, 0, time.UTC)

// ev is one fixture record; attrs are its string attributes.
type ev struct {
	at     time.Time
	ingest time.Time // zero: at
	attrs  map[string]string
	cred   map[string]string
	weight int64
	extra  string   // more attributes, as a ClassAd
	strip  []string // attributes removed after Derive, as on rows an earlier auditd stored
}

type fixture struct {
	t     *testing.T
	st    *store.Store
	srv   *dbtest.Server
	c     *dbrpc.Client
	seq   int64
	clock time.Time
}

func newFixture(t *testing.T) *fixture {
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
	return &fixture{t: t, st: st, srv: srv, c: c}
}

func (f *fixture) add(evs ...ev) {
	f.t.Helper()
	for _, e := range evs {
		f.seq++
		ad := classad.New()
		ad.InsertAttrString(audit.AttrStreamID, "s")
		ad.InsertAttrString(ingest.AttrSource, "SCHEDD/ap1")
		ad.InsertAttr(audit.AttrSeq, f.seq)
		ad.InsertAttr(audit.AttrTime, e.at.UnixNano())
		ingestAt := e.ingest
		if ingestAt.IsZero() {
			ingestAt = e.at
		}
		ad.InsertAttr(ingest.AttrIngestTime, ingestAt.Unix())
		for k, v := range map[string]string{audit.AttrHost: "ap1", audit.AttrSubsys: "SCHEDD", audit.AttrOutcome: "success"} {
			ad.InsertAttrString(k, v)
		}
		for k, v := range e.attrs {
			ad.InsertAttrString(k, v)
		}
		if e.weight > 0 {
			ad.InsertAttr(audit.AttrSampleWeight, e.weight)
		}
		if e.extra != "" {
			x, err := classad.Parse(e.extra)
			if err != nil {
				f.t.Fatal(err)
			}
			for _, name := range x.GetAttributes() {
				if v, ok := x.Lookup(name); ok {
					ad.InsertExpr(name, v)
				}
			}
		}
		if len(e.cred) > 0 {
			cred := classad.New()
			for k, v := range e.cred {
				cred.InsertAttrString(k, v)
			}
			ad.InsertAttrClassAd(audit.AttrCredential, cred)
		}
		ingest.Derive(ad)
		for _, name := range e.strip {
			ad.Delete(name)
		}
		if err := f.st.Append(context.Background(), ad); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fixture) rollup(cfg Config) *Rollup {
	f.t.Helper()
	cfg.Store = f.st
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return f.clock }
	}
	r, err := New(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) once(r *Rollup) Report {
	f.t.Helper()
	rep, err := r.Once(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return rep
}

func rowsOf[T any](f *fixture, table string) []T {
	f.t.Helper()
	texts, err := f.c.QueryTable(context.Background(), table, "true", 0)
	if err != nil {
		f.t.Fatal(err)
	}
	ads := make([]*classad.ClassAd, 0, len(texts))
	for _, text := range texts {
		ad, err := store.ParseAd(text)
		if err != nil {
			f.t.Fatal(err)
		}
		ads = append(ads, ad)
	}
	rows, err := Decode[T](ads)
	if err != nil {
		f.t.Fatal(err)
	}
	return rows
}

func at(d time.Duration) time.Time { return day0.Add(d) }

// standard is two days of records: failures from one peer, a session created on day 0 and
// resumed from elsewhere on day 1, a token used at two daemons, and app events.
func standard() []ev {
	h := time.Hour
	return []ev{
		{at: at(1 * h), attrs: map[string]string{audit.AttrType: "handshake.failed", audit.AttrOutcome: "failure",
			audit.AttrReason: "auth_failed", audit.AttrPeer: "<192.0.2.1:4001>"}},
		{at: at(1*h + time.Minute), attrs: map[string]string{audit.AttrType: "auth.attempt", audit.AttrOutcome: "failure",
			audit.AttrReason: "auth_failed", audit.AttrPeer: "192.0.2.1:4002", audit.AttrAuthenticatedAs: "unknown@pool"}},
		{at: at(2 * h), attrs: map[string]string{audit.AttrType: "authz.denied", audit.AttrOutcome: "denied",
			audit.AttrReason: "level_not_granted", audit.AttrPeer: "192.0.2.1:4003", audit.AttrUser: "bob@pool"}},
		{at: at(3 * h), weight: 4, attrs: map[string]string{audit.AttrType: "authz.allowed", audit.AttrPeer: "192.0.2.2:5000",
			audit.AttrUser: "alice@pool"}},
		{at: at(3*h + time.Second), attrs: map[string]string{audit.AttrType: "session.created", audit.AttrDirection: "inbound",
			audit.AttrPeer: "192.0.2.2:5001", audit.AttrSessionRef: "sr-1", audit.AttrUser: "alice@pool"},
			cred: map[string]string{audit.CredJti: "tok-1", audit.CredIssuer: "https://iss", audit.CredSubject: "alice"}},
		{at: at(26 * h), attrs: map[string]string{audit.AttrType: "session.resumed", audit.AttrDirection: "inbound",
			audit.AttrPeer: "198.51.100.9:6000", audit.AttrSessionPeer: "192.0.2.2:5001", audit.AttrSessionRef: "sr-1",
			audit.AttrUser: "alice@pool", audit.AttrHost: "cm", ingest.AttrSource: "COLLECTOR/cm"},
			cred: map[string]string{audit.CredJti: "tok-1", audit.CredIssuer: "https://iss", audit.CredSubject: "alice"}},
		{at: at(27 * h), attrs: map[string]string{audit.AttrType: "session.ended", audit.AttrSessionRef: "sr-1",
			audit.AttrReason: "expired"}},
		{at: at(4 * h), attrs: map[string]string{audit.AttrType: "session.created", audit.AttrDirection: "inbound",
			audit.AttrPeer: "192.0.2.5:7000", audit.AttrSessionRef: "sr-2", audit.AttrUser: "dave@pool"}},
		{at: at(5 * h), attrs: map[string]string{audit.AttrType: "session.resumed", audit.AttrDirection: "inbound",
			audit.AttrPeer: "192.0.2.5:7001", audit.AttrSessionPeer: "192.0.2.5:7000", audit.AttrSessionRef: "sr-2",
			audit.AttrUser: "dave@pool"}},
		{at: at(28 * h), attrs: map[string]string{audit.AttrType: "app.superuser.action", audit.AttrActor: "admin@pool",
			audit.AttrOnBehalfOf: "condor@pool", audit.AttrTarget: "carol", audit.AttrSubject: "12.0"}},
		{at: at(28*h + time.Minute), attrs: map[string]string{audit.AttrType: "app.superuser.action", audit.AttrActor: "admin@pool",
			audit.AttrOnBehalfOf: "condor@pool", audit.AttrTarget: "dave", audit.AttrOutcome: "denied"}},
	}
}

//nolint:gocyclo // one fixture, many checks
func TestRollup(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(30 * time.Hour)
	r := f.rollup(Config{})
	rep := f.once(r)
	if rep.Pending != 0 || rep.Recomputed == 0 {
		t.Fatalf("report %+v", rep)
	}

	hourly := rowsOf[HourlyRow](f, store.TableHourly)
	var allowed *HourlyRow
	for i := range hourly {
		if hourly[i].Type == "authz.allowed" {
			allowed = &hourly[i]
		}
	}
	if allowed == nil || allowed.Records != 1 || allowed.Events != 4 || allowed.Period != at(3*time.Hour).Unix() {
		t.Errorf("hourly authz.allowed %+v", allowed)
	}

	peers := MergePeers(rowsOf[PeerRow](f, store.TablePeerDaily))
	byPeer := map[string]PeerRow{}
	for _, p := range peers {
		byPeer[p.PeerHost] = p
	}
	if p := byPeer["192.0.2.1"]; p.Records != 3 || p.Failures != 2 || p.Denials != 1 ||
		p.First != at(time.Hour).UnixNano() || p.Last != at(2*time.Hour).UnixNano() ||
		!slices.Equal(p.Identities.List, []string{"bob@pool", "unknown@pool"}) {
		t.Errorf("peer 192.0.2.1: %+v", p)
	}

	ids := MergeIdentities(rowsOf[IdentityRow](f, store.TableIdentDaily))
	var admin *IdentityRow
	for i, id := range ids {
		switch id.Identity {
		case "alice@pool":
			if id.Records != 3 || id.EstablishedBy != ingest.EstablishedByAuthentication ||
				!slices.Equal(id.Peers.List, []string{"192.0.2.2", "198.51.100.9"}) ||
				!slices.Equal(id.Daemons.List, []string{"COLLECTOR/cm", "SCHEDD/ap1"}) {
				t.Errorf("alice: %+v", id)
			}
		case "admin@pool":
			admin = &ids[i]
		}
	}
	// The app events name only an actor.
	if admin == nil || admin.EstablishedBy != ingest.EstablishedByActor || admin.Records != 2 || admin.Denials != 1 {
		t.Errorf("admin@pool, the actor of the app events: %+v", admin)
	}

	creds := rowsOf[CredentialRow](f, store.TableCredDaily)
	if len(creds) != 2 {
		t.Fatalf("credential rows %+v", creds)
	}
	merged := MergeCredentials(creds)
	if c := merged[0]; len(merged) != 1 || c.CredKey != "jti:tok-1" || c.Records != 2 || c.Issuer != "https://iss" ||
		!slices.Equal(c.Hosts.List, []string{"ap1", "cm"}) || !slices.Equal(c.Users.List, []string{"alice@pool"}) {
		t.Errorf("credential %+v", merged)
	}

	var sessions, same []SessionRow
	for _, r := range rowsOf[SessionRow](f, store.TableSessionIdx) {
		if r.SessionRef == "sr-1" {
			sessions = append(sessions, r)
		} else {
			same = append(same, r)
		}
	}
	if len(sessions) != 2 || len(same) != 1 {
		t.Fatalf("session rows %+v %+v", sessions, same)
	}
	// Resumed from the host that created it: not elsewhere.
	if s := same[0]; s.Resumptions != 1 || s.ResumedElsewhere || len(s.ElsewherePeers.List) != 0 || s.CreatingPeer != "192.0.2.5" {
		t.Errorf("session resumed from its own host %+v", s)
	}
	s := MergeSessions(sessions)[0]
	if s.CreatingPeer != "192.0.2.2" || s.Resumptions != 1 || !s.ResumedElsewhere ||
		!slices.Equal(s.ElsewherePeers.List, []string{"198.51.100.9"}) || !s.Ended || s.EndedReason != "expired" ||
		s.Identity != "alice@pool" {
		t.Errorf("session %+v", s)
	}

	actors := rowsOf[ActorRow](f, store.TableActorDaily)
	if a := actors; len(a) != 1 || a[0].Records != 2 || a[0].Denials != 1 || a[0].Actor != "admin@pool" ||
		!slices.Equal(a[0].Targets.List, []string{"carol", "dave"}) {
		t.Errorf("actors %+v", actors)
	}
}

func tableTexts(f *fixture) map[string][]string {
	f.t.Helper()
	out := map[string][]string{}
	for _, table := range store.SummaryTables() {
		texts, err := f.c.QueryTable(context.Background(), table, "true", 0)
		if err != nil {
			f.t.Fatal(err)
		}
		norm := make([]string, 0, len(texts))
		for _, text := range texts {
			ad, err := store.ParseAd(text)
			if err != nil {
				f.t.Fatal(err)
			}
			norm = append(norm, ad.String())
		}
		slices.Sort(norm)
		out[table] = norm
	}
	return out
}

// A second run with nothing new changes nothing; recomputing every period from scratch gives the
// same rows.
func TestRollupIdempotent(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(30 * time.Hour)
	r := f.rollup(Config{})
	f.once(r)
	before := tableTexts(f)

	f.clock = f.clock.Add(time.Hour)
	if rep := f.once(r); rep.Recomputed != 0 {
		t.Errorf("a run with no new rows recomputed %d periods", rep.Recomputed)
	}
	if after := tableTexts(f); !reflect.DeepEqual(before, after) {
		t.Errorf("rows changed on a quiet run")
	}

	// Forget the state: everything is recomputed, to the same rows.
	if _, err := f.c.DeleteWhereTable(context.Background(), store.TableRollupState, "true"); err != nil {
		t.Fatal(err)
	}
	if rep := f.once(f.rollup(Config{})); rep.Recomputed == 0 {
		t.Error("nothing recomputed after the state was cleared")
	}
	if after := tableTexts(f); !reflect.DeepEqual(before, after) {
		t.Errorf("recomputing from scratch changed the rows:\nbefore %v\nafter  %v", before, after)
	}
}

// Records that arrive late for a closed period make it pending again; a budget spreads a long
// catch-up over several runs, which end with the same rows as one unbounded run.
func TestRollupCatchUp(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(30 * time.Hour)
	r := f.rollup(Config{})
	f.once(r)

	// A source caught up after downtime: day 0's records stored on day 3.
	f.clock = at(72 * time.Hour)
	f.add(ev{at: at(5 * time.Hour), ingest: f.clock, attrs: map[string]string{audit.AttrType: "authz.denied",
		audit.AttrOutcome: "denied", audit.AttrPeer: "192.0.2.1:4100", audit.AttrUser: "bob@pool"}})
	f.clock = f.clock.Add(time.Minute)
	if rep := f.once(r); rep.Recomputed != len(Tables()) {
		t.Errorf("late record: recomputed %d periods, want one per table", rep.Recomputed)
	}
	peers := MergePeers(rowsOf[PeerRow](f, store.TablePeerDaily))
	for _, p := range peers {
		if p.PeerHost == "192.0.2.1" && p.Denials != 2 {
			t.Errorf("late denial not summarized: %+v", p)
		}
	}
	want := tableTexts(f)

	// The same history caught up with a budget of one period per table per run.
	g := newFixture(t)
	g.add(standard()...)
	g.add(ev{at: at(5 * time.Hour), ingest: at(72 * time.Hour), attrs: map[string]string{audit.AttrType: "authz.denied",
		audit.AttrOutcome: "denied", audit.AttrPeer: "192.0.2.1:4100", audit.AttrUser: "bob@pool"}})
	g.clock = at(73 * time.Hour)
	small := g.rollup(Config{Budget: 1})
	runs := 0
	for {
		runs++
		rep := g.once(small)
		if rep.Pending == 0 {
			break
		}
		if runs > 50 {
			t.Fatal("catch-up never finished")
		}
		g.clock = g.clock.Add(time.Minute)
	}
	if runs < 3 {
		t.Errorf("a budget of 1 finished in %d runs", runs)
	}
	if got := tableTexts(g); !reflect.DeepEqual(got, want) {
		t.Errorf("budgeted catch-up differs:\n got %v\nwant %v", got, want)
	}
}

// A late record for a period older than the raw retention does not replace the period's rows. A
// period with no rows yet (the late record's hour) is still computed.
func TestRollupRawHorizon(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(30 * time.Hour)
	f.once(f.rollup(Config{RawMaxAge: 24 * time.Hour}))
	before := tableTexts(f)

	f.clock = at(100 * time.Hour)
	f.add(ev{at: at(6 * time.Hour), ingest: f.clock, attrs: map[string]string{audit.AttrType: "authz.denied",
		audit.AttrOutcome: "denied", audit.AttrPeer: "192.0.2.1:4100"}})
	rep := f.once(f.rollup(Config{RawMaxAge: 24 * time.Hour}))
	if rep.Skipped == 0 || rep.Pending != 0 {
		t.Errorf("report %+v", rep)
	}
	after := tableTexts(f)
	for _, table := range store.SummaryTables() {
		if table == store.TableHourly {
			if len(after[table]) != len(before[table])+1 {
				t.Errorf("hourly: %d rows, want the late record's hour added to %d", len(after[table]), len(before[table]))
			}
			continue
		}
		if !reflect.DeepEqual(before[table], after[table]) {
			t.Errorf("%s: a period before the raw retention was recomputed", table)
		}
	}
}

// The rows a query computes from the raw archive for a window equal the merged stored rows.
func TestRawEqualsSummary(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(48 * time.Hour)
	f.once(f.rollup(Config{}))
	ctx := context.Background()
	w := Window{From: day0, To: at(48 * time.Hour)}
	raw, err := Peers(ctx, f.c, w)
	if err != nil {
		t.Fatal(err)
	}
	stored := MergePeers(rowsOf[PeerRow](f, store.TablePeerDaily))
	slices.SortFunc(stored, func(a, b PeerRow) int { return cmpStr(a.PeerHost, b.PeerHost) })
	if !reflect.DeepEqual(raw, stored) {
		t.Errorf("raw %+v\nsummary %+v", raw, stored)
	}
	rawI, err := Identities(ctx, f.c, w)
	if err != nil {
		t.Fatal(err)
	}
	ids := MergeIdentities(rowsOf[IdentityRow](f, store.TableIdentDaily))
	slices.SortFunc(ids, func(a, b IdentityRow) int { return cmpStr(identityKey(a), identityKey(b)) })
	if !reflect.DeepEqual(rawI, ids) {
		t.Errorf("identities raw %+v\nsummary %+v", rawI, ids)
	}
	rawS, err := Sessions(ctx, f.c, w, "")
	if err != nil {
		t.Fatal(err)
	}
	s := MergeSessions(rowsOf[SessionRow](f, store.TableSessionIdx))
	slices.SortFunc(s, func(a, b SessionRow) int { return cmpStr(a.SessionRef, b.SessionRef) })
	if len(rawS) != 2 || !reflect.DeepEqual(rawS, s) {
		t.Errorf("sessions raw %+v\nsummary %+v", rawS, s)
	}
}

// An auditd upgraded to a table's new Version recomputes the rows it already stored, within the
// raw retention: audit_identity_daily rows written before identities applications named had rows
// (no actor rows, no EstablishedBy) are replaced by the rows a fresh rollup computes, a budget's
// worth of periods per run.
func TestRollupRedefined(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(30 * time.Hour)
	r := f.rollup(Config{})
	f.once(r)
	want := tableTexts(f)
	ctx := context.Background()

	// As the earlier auditd left them: per day, the authenticated identities' rows without
	// EstablishedBy, keyed by name, and no table version in the state.
	byPeriod := map[int64][]keyedAd{}
	for _, row := range rowsOf[IdentityRow](f, store.TableIdentDaily) {
		if row.EstablishedBy != ingest.EstablishedByAuthentication {
			continue
		}
		ad, err := toAd(row)
		if err != nil {
			t.Fatal(err)
		}
		ad.Delete("EstablishedBy")
		byPeriod[row.Period] = append(byPeriod[row.Period], keyedAd{key: rowKey(store.TableIdentDaily, row.Period, row.Identity), ad: ad})
	}
	for _, p := range []int64{day0.Unix(), day0.Add(24 * time.Hour).Unix()} {
		if err := r.writePeriod(ctx, store.TableIdentDaily, p, byPeriod[p]); err != nil {
			t.Fatal(err)
		}
	}
	_, states, err := r.loadState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	states[store.TableIdentDaily].version = 0
	if err := r.writeStates(ctx, states, f.clock, nil); err != nil {
		t.Fatal(err)
	}
	old := tableTexts(f)
	if reflect.DeepEqual(old[store.TableIdentDaily], want[store.TableIdentDaily]) {
		t.Fatal("the earlier rows are the current ones")
	}
	// Read as they are, the earlier rows are identities authentication established.
	for _, row := range MergeIdentities(rowsOf[IdentityRow](f, store.TableIdentDaily)) {
		if row.EstablishedBy != ingest.EstablishedByAuthentication {
			t.Errorf("an earlier row read as %+v", row)
		}
	}

	// No new records: only the redefined table is recomputed, one period per run.
	f.clock = f.clock.Add(time.Hour)
	small := f.rollup(Config{Budget: 1})
	if rep := f.once(small); rep.Recomputed != 1 || rep.Pending != 1 {
		t.Errorf("first run after the upgrade: %+v", rep)
	}
	if rep := f.once(small); rep.Recomputed != 1 || rep.Pending != 0 {
		t.Errorf("second run after the upgrade: %+v", rep)
	}
	if got := tableTexts(f); !reflect.DeepEqual(got, want) {
		t.Errorf("after the upgrade:\n got %v\nwant %v", got, want)
	}
	if rep := f.once(small); rep.Recomputed != 0 {
		t.Errorf("a run after the recompute recomputed %d periods", rep.Recomputed)
	}
	_, states, err = r.loadState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v := states[store.TableIdentDaily].version; v != 1 {
		t.Errorf("state version %d", v)
	}
}

func cmpStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Summary rows older than a table's retention are removed.
func TestRollupRetention(t *testing.T) {
	f := newFixture(t)
	f.add(standard()...)
	f.clock = at(30 * time.Hour)
	f.once(f.rollup(Config{}))
	f.clock = at(24*time.Hour + 40*24*time.Hour)
	rep := f.once(f.rollup(Config{MaxAge: map[string]time.Duration{store.TablePeerDaily: 40 * 24 * time.Hour}}))
	if rep.Expired == 0 {
		t.Errorf("report %+v", rep)
	}
	for _, p := range rowsOf[PeerRow](f, store.TablePeerDaily) {
		if p.Period < day0.Add(24*time.Hour).Unix() {
			t.Errorf("row of %d kept", p.Period)
		}
	}
	if len(rowsOf[HourlyRow](f, store.TableHourly)) == 0 {
		t.Error("a table without retention lost its rows")
	}
}

func TestRowRoundTrip(t *testing.T) {
	in := SessionRow{Period: 86400, SessionRef: `ref "quoted" /Expr(x)/`, Totals: Totals{Records: 3, Failures: 1, First: 5, Last: 9},
		Peers: Names{List: []string{"a", "b"}}, Daemons: Names{List: []string{}}, ElsewherePeers: Names{List: []string{"c"}, Truncated: true},
		Resumptions: 2, Ended: true, EndedReason: "expired", ResumedElsewhere: true}
	ad, err := toAd(in)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := ad.EvaluateAttrInt("Records"); !ok || v != 3 {
		t.Errorf("Records is not a top-level attribute: %s", ad)
	}
	back, err := classad.ParseOld(ad.MarshalOld())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := Decode[SessionRow]([]*classad.ClassAd{back})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rows[0], in) {
		t.Errorf("round trip:\n got %+v\nwant %+v", rows[0], in)
	}
}
