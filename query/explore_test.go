package query

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/store"
)

// explore is history plus an application event, two credentials, a second session and a gap row.
func (f *qfix) explore() {
	f.history()
	cred := func(attrs map[string]string) func(*classad.ClassAd) {
		return func(ad *classad.ClassAd) {
			c := classad.New()
			for k, v := range attrs {
				c.InsertAttrString(k, v)
			}
			ad.InsertAttrClassAd(audit.AttrCredential, c)
		}
	}
	f.add(qday.Add(3*24*time.Hour), map[string]string{audit.AttrType: "session.created", audit.AttrDirection: "inbound",
		audit.AttrPeer: "<192.0.2.7:9618>", audit.AttrSessionRef: "sr-1", audit.AttrUser: "bob@pool"})
	f.add(qday.Add(4*24*time.Hour), map[string]string{audit.AttrType: "app.schedd.hold_jobs", audit.AttrActor: "api",
		audit.AttrOnBehalfOf: "alice@pool", audit.AttrTarget: "1.0"})
	f.addWith(qday.Add(2*24*time.Hour), map[string]string{audit.AttrType: KindAuth, audit.AttrUser: "carol@pool",
		audit.AttrPeer: "192.0.2.4:1", audit.AttrAuthMethod: "IDTOKENS"},
		cred(map[string]string{audit.CredJti: "tok-1", audit.CredIssuer: "https://issuer.example", audit.CredSubject: "carol"}))
	f.addWith(qday.Add(5*24*time.Hour), map[string]string{audit.AttrType: KindAuth, audit.AttrUser: "alice@pool",
		audit.AttrPeer: "192.0.2.3:1", audit.AttrAuthMethod: "SSL"},
		cred(map[string]string{audit.CredCertSHA256: "AB:CD", audit.CredCertSubject: "/CN=alice"}))
	f.addWith(qday.Add(6*24*time.Hour), map[string]string{audit.AttrType: "audit.gap", "Reason": "expired"},
		func(ad *classad.ClassAd) {
			ad.Delete(audit.AttrSeq)
			ad.InsertAttrString(ingest.AttrCheckKey, "gap-1")
		})
}

//nolint:gocyclo // one fixture, many checks
func TestEvents(t *testing.T) {
	f := newQFix(t)
	f.explore()
	now := qday.Add(10 * 24 * time.Hour)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()
	count := func(req EventsRequest) int {
		t.Helper()
		req.Limit = MaxRecordLimit
		res, err := q.Events(ctx, req)
		if err != nil {
			t.Fatalf("%+v: %v", req, err)
		}
		if res.Basis.Source != SourceRaw || res.Basis.Table != store.TableAudit {
			t.Errorf("%+v: basis %+v", req, res.Basis)
		}
		return len(res.Records)
	}
	all := count(EventsRequest{})
	if all != 28 {
		t.Fatalf("%d records, want 28", all)
	}

	// Pages, newest first, every record once.
	seen := map[string]bool{}
	last := int64(1 << 62)
	cursor := ""
	for pages := 0; ; pages++ {
		res, err := q.Events(ctx, EventsRequest{Page: Page{Limit: 5, Cursor: cursor}})
		if err != nil || pages > 10 {
			t.Fatalf("page %d: %v", pages, err)
		}
		for _, r := range res.Records {
			tm, _ := r[audit.AttrTime].(int64)
			if tm > last {
				t.Errorf("page %d: %v after %v", pages, tm, last)
			}
			last = tm
			key := r[ingest.AttrSource].(string) + "/" + r[audit.AttrStreamID].(string)
			if s, ok := r[audit.AttrSeq]; ok {
				key += "/" + classad.NewIntValue(s.(int64)).String()
			} else {
				key += "/" + r[ingest.AttrCheckKey].(string)
			}
			if seen[key] {
				t.Errorf("%s twice", key)
			}
			seen[key] = true
		}
		if cursor = res.Next; cursor == "" {
			break
		}
	}
	if len(seen) != all {
		t.Errorf("paged through %d records of %d", len(seen), all)
	}

	for _, c := range []struct {
		req  EventsRequest
		want int
	}{
		{EventsRequest{Type: "session."}, 3},
		{EventsRequest{Type: "auth."}, 3},
		{EventsRequest{Type: "auth*"}, 13}, // auth.attempt and authz.denied
		{EventsRequest{Type: "app."}, 1},
		{EventsRequest{Outcome: []string{"denied"}}, 10},
		{EventsRequest{Outcome: []string{"denied", "failure"}}, 21},
		{EventsRequest{Peer: "192.0.2.2"}, 10},
		{EventsRequest{Peer: "<192.0.2.2:1>"}, 10},
		{EventsRequest{Identity: "alice@pool"}, 3},
		{EventsRequest{Identity: "ALICE@pool"}, 3},
		{EventsRequest{Session: "sr-9"}, 2},
		{EventsRequest{Credential: "tok-1"}, 1},
		{EventsRequest{Credential: "jti:tok-1"}, 1},
		{EventsRequest{Credential: "ab:cd"}, 1},
		{EventsRequest{Actor: "api", OnBehalfOf: "alice@pool"}, 1},
		{EventsRequest{Host: "ap1", Source: "SCHEDD/ap1"}, 28},
		{EventsRequest{Host: "ap2"}, 0},
		{EventsRequest{Subsys: "STARTD"}, 0},
		{EventsRequest{Window: Window{Since: qday.Add(9 * 24 * time.Hour)}}, 4},
		{EventsRequest{Window: Window{Until: qday.Add(24 * time.Hour)}}, 3},
		{EventsRequest{Text: "signature verif*"}, 1},
		{EventsRequest{Text: "carol", Type: "auth."}, 2},
		{EventsRequest{Identity: `a" || true || "`}, 0},
	} {
		if got := count(c.req); got != c.want {
			t.Errorf("%+v: %d records, want %d", c.req, got, c.want)
		}
	}
	res, err := q.Events(ctx, EventsRequest{Session: "sr-9", Page: Page{Limit: 1}})
	if err != nil || len(res.Records) != 1 || res.Records[0][audit.AttrType] != "session.resumed" ||
		res.Records[0][audit.AttrSessionPeer] != "192.0.2.3:1" || res.Next == "" {
		t.Errorf("newest record of sr-9: %+v %v", res, err)
	}

	for _, bad := range []EventsRequest{
		{Window: Window{Mode: ModeSummary}},
		{Window: Window{Mode: "fast"}},
		{Page: Page{Limit: MaxRecordLimit + 1}},
		{Page: Page{Cursor: "x"}},
	} {
		if _, err := q.Events(ctx, bad); !IsRequestError(err) {
			t.Errorf("%+v: %v, want a request error", bad, err)
		}
	}
	old := &Querier{DB: textless{f.c}, Now: func() time.Time { return now }}
	if _, err := old.Events(ctx, EventsRequest{Text: "signature"}); !IsRequestError(err) {
		t.Errorf("text without textMatch: %v", err)
	}
	if res, err := old.Events(ctx, EventsRequest{Type: "app."}); err != nil || len(res.Records) != 1 {
		t.Errorf("no text, without textMatch: %+v %v", res, err)
	}
}

func TestRecord(t *testing.T) {
	f := newQFix(t)
	f.explore()
	q := &Querier{DB: f.c}
	ctx := context.Background()
	res, err := q.Record(ctx, RecordRequest{Source: "SCHEDD/ap1", Stream: "s", Seq: 26})
	if err != nil || res.Record == nil || res.Basis.Source != SourceRaw {
		t.Fatalf("record 26: %+v %v", res, err)
	}
	cred, _ := res.Record[audit.AttrCredential].(map[string]any)
	if res.Record[audit.AttrSeq] != int64(26) || cred[audit.CredJti] != "tok-1" || res.Record[ingest.AttrCredKey] != "jti:tok-1" {
		t.Errorf("record 26 is not whole: %v", res.Record)
	}
	res, err = q.Record(ctx, RecordRequest{Source: "SCHEDD/ap1", Stream: "s", CheckKey: "gap-1"})
	if err != nil || res.Record == nil || res.Record[audit.AttrType] != "audit.gap" {
		t.Errorf("gap row: %+v %v", res, err)
	}
	for _, missing := range []RecordRequest{
		{Source: "SCHEDD/ap1", Stream: "s", Seq: 999},
		{Source: "SCHEDD/ap2", Stream: "s", Seq: 1},
		{Source: "SCHEDD/ap1", Stream: "s", CheckKey: "gap-2"},
	} {
		if res, err := q.Record(ctx, missing); err != nil || res.Record != nil {
			t.Errorf("%+v: %+v %v, want no record", missing, res, err)
		}
	}
	for _, bad := range []RecordRequest{{Stream: "s", Seq: 1}, {Source: "SCHEDD/ap1", Seq: 1}, {Source: "SCHEDD/ap1", Stream: "s"}} {
		if _, err := q.Record(ctx, bad); !IsRequestError(err) {
			t.Errorf("%+v: %v, want a request error", bad, err)
		}
	}
}

// Sessions and Credentials give the same answer from raw records and from summaries.
//
//nolint:gocyclo // one fixture, many checks
func TestSessionsAndCredentials(t *testing.T) {
	f := newQFix(t)
	f.explore()
	now := qday.Add(10 * 24 * time.Hour)
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()
	w := func(mode string) Window { return Window{Since: qday, Mode: mode} }

	refs := func(rows []SessionsResult) [][]string {
		var out [][]string
		for _, r := range rows {
			var rs []string
			for _, s := range r.Sessions {
				rs = append(rs, s.SessionRef)
			}
			out = append(out, rs)
		}
		return out
	}
	for _, c := range []struct {
		req  SessionsRequest
		want []string
	}{
		{SessionsRequest{}, []string{"sr-9", "sr-1"}},
		{SessionsRequest{Identity: "alice@pool"}, []string{"sr-9"}},
		{SessionsRequest{Peer: "203.0.113.5"}, []string{"sr-9"}},
		{SessionsRequest{Peer: "<192.0.2.7:9618>"}, []string{"sr-1"}},
		{SessionsRequest{Daemon: "schedd/"}, []string{"sr-9", "sr-1"}},
		{SessionsRequest{Daemon: "startd"}, nil},
	} {
		var got []SessionsResult
		for _, mode := range []string{ModeRaw, ModeSummary} {
			req := c.req
			req.Window = w(mode)
			res, err := q.Sessions(ctx, req)
			if err != nil {
				t.Fatalf("%+v: %v", req, err)
			}
			if res.Basis.Source != mode || res.Sessions == nil {
				t.Errorf("%+v: basis %+v, sessions %v", req, res.Basis, res.Sessions)
			}
			got = append(got, *res)
		}
		r := refs(got)
		if !reflect.DeepEqual(r[0], c.want) || !reflect.DeepEqual(got[0].Sessions, got[1].Sessions) {
			t.Errorf("%+v: raw %+v\nsummary %+v", c.req, got[0].Sessions, got[1].Sessions)
		}
	}
	page, err := q.Sessions(ctx, SessionsRequest{Window: w(ModeSummary), Page: Page{Limit: 1}})
	if err != nil || len(page.Sessions) != 1 || page.Next == "" || page.Total != 2 {
		t.Errorf("a page of one session: %+v %v", page, err)
	}

	keys := func(r *CredentialsResult) []string {
		var out []string
		for _, c := range r.Credentials {
			out = append(out, c.CredKey)
		}
		return out
	}
	for _, c := range []struct {
		req  CredentialsRequest
		want []string
	}{
		{CredentialsRequest{}, []string{"cert:abcd", "jti:tok-1"}},
		{CredentialsRequest{Identity: "carol@pool"}, []string{"jti:tok-1"}},
		{CredentialsRequest{Issuer: "https://issuer.example"}, []string{"jti:tok-1"}},
		{CredentialsRequest{Identity: "bob@pool"}, nil},
	} {
		var got []*CredentialsResult
		for _, mode := range []string{ModeRaw, ModeSummary} {
			req := c.req
			req.Window = w(mode)
			res, err := q.Credentials(ctx, req)
			if err != nil {
				t.Fatalf("%+v: %v", req, err)
			}
			if res.Basis.Source != mode || res.Credentials == nil {
				t.Errorf("%+v: basis %+v, credentials %v", req, res.Basis, res.Credentials)
			}
			got = append(got, res)
		}
		if !reflect.DeepEqual(keys(got[0]), c.want) || !reflect.DeepEqual(got[0].Credentials, got[1].Credentials) {
			t.Errorf("%+v: raw %+v\nsummary %+v", c.req, got[0].Credentials, got[1].Credentials)
		}
	}
	res, err := q.Credentials(ctx, CredentialsRequest{Window: w(ModeAuto), Issuer: "https://issuer.example"})
	if err != nil || len(res.Credentials) != 1 {
		t.Fatalf("credentials %+v %v", res, err)
	}
	if c := res.Credentials[0]; c.Subject != "carol" || c.Records != 1 || !reflect.DeepEqual(c.Users.List, []string{"carol@pool"}) ||
		!reflect.DeepEqual(c.Hosts.List, []string{"ap1"}) {
		t.Errorf("tok-1: %+v", c)
	}
}

// A static source whose address is not the daemon's (a Service in front of a pod) covers the
// daemon whose stream it reads; so does the owner of a duplicate source at the daemon's address.
func TestCoverageByStream(t *testing.T) {
	f := newQFix(t)
	ctx := context.Background()
	if err := f.st.EnsureTable(ctx, store.TableInventory); err != nil {
		t.Fatal(err)
	}
	daemons := []inventory.Daemon{
		{Key: "HTCONDORDB/db", Name: "db", Subsys: "HTCONDORDB", MyAddress: "<10.1.2.3:9618>", AuditStream: true,
			AuditStreamID: "stream-db", Present: true},
		{Key: "SCHEDD/ap1", Name: "ap1", Subsys: "SCHEDD", MyAddress: "<10.1.2.4:9618?sock=schedd>", AuditStream: true,
			AuditStreamID: "stream-ap1", Present: true},
		{Key: "SCHEDD/ap2", Name: "ap2", Subsys: "SCHEDD", MyAddress: "<10.1.2.5:9618>", AuditStream: true,
			AuditStreamID: "stream-ap2", Present: true},
		{Key: "STARTD/ep1", Name: "ep1", Subsys: "STARTD", MyAddress: "<10.1.2.6:9618>", AuditStream: true,
			AuditStreamID: "stream-ep1", Present: true},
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
	src := func(name, addr, state, stream, dupOf string) *classad.ClassAd {
		ad := classad.New()
		ad.InsertAttrString(ingest.AttrSource, name)
		ad.InsertAttrString(store.AttrAddress, addr)
		ad.InsertAttrString(store.AttrState, state)
		ad.InsertAttrString(store.AttrStreamID, stream)
		if dupOf != "" {
			ad.InsertAttrString(store.AttrDuplicateOf, dupOf)
		}
		return ad
	}
	rows := map[string]*classad.ClassAd{
		// db: a static source at the Service's address, reading the pod's stream.
		"db": src("db", "<auditdb.ns.svc.cluster.local:9618>", store.StateFollowing, "stream-db", ""),
		// ap1: discovered at the pod's address, a duplicate of a static source at the Service.
		"SCHEDD/ap1":  src("SCHEDD/ap1", "<10.1.2.4:9618?sock=schedd>", store.StateDuplicate, "stream-ap1", "ap1svc"),
		"ap1svc":      src("ap1svc", "<ap1.ns.svc:9618?sock=schedd>", store.StateFollowing, "stream-ap1", ""),
		"elsewhere":   src("elsewhere", "<192.0.2.9:9618>", store.StateError, "stream-ep1", ""),
		"SCHEDD/gone": src("SCHEDD/gone", "<192.0.2.10:9618>", store.StateFollowing, "stream-old", ""),
	}
	if err := f.st.WriteSources(ctx, rows, nil); err != nil {
		t.Fatal(err)
	}
	cov, err := (&Querier{DB: f.c}).Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gaps := map[string]CoverageRow{}
	for _, g := range cov.Gaps {
		gaps[g.Daemon.Key] = g
	}
	if cov.Daemons != 4 || cov.Following != 2 || len(gaps) != 2 {
		t.Errorf("coverage %+v", cov)
	}
	if g := gaps["SCHEDD/ap2"]; g.Reason != CoverageNoSource {
		t.Errorf("ap2: %+v", g)
	}
	if g := gaps["STARTD/ep1"]; g.Reason != CoverageNotLive || g.Source != "elsewhere" || g.MatchedBy != MatchStream {
		t.Errorf("ep1: %+v", g)
	}
	want := map[string]string{"HTCONDORDB/db": "db", "SCHEDD/ap1": "ap1svc", "STARTD/ep1": "elsewhere"}
	if !reflect.DeepEqual(cov.Sources, want) {
		t.Errorf("sources %v, want %v", cov.Sources, want)
	}
}
