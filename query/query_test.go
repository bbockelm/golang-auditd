package query

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/store"
)

var base = time.Unix(1_800_000_000, 0)

type rec struct {
	host, typ, outcome, peer, user, session, jti, cert string
	at                                                 time.Duration
}

func fixture(t *testing.T) DB {
	t.Helper()
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	ctx := context.Background()
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	recs := []rec{
		{host: "ap1", typ: KindHandshake, outcome: "failure", peer: "<192.0.2.1:40001>", at: -2 * time.Hour},
		{host: "ap1", typ: KindHandshake, outcome: "failure", peer: "192.0.2.1:40002", at: -time.Minute},
		{host: "ap1", typ: KindAuth, outcome: "failure", peer: "192.0.2.1:40003", user: "mallory@pool", at: -time.Minute},
		{host: "ap1", typ: KindAuth, outcome: "success", peer: "192.0.2.2:40004", user: "alice@pool", at: -time.Minute},
		{host: "cm", typ: KindAuthz, outcome: "denied", peer: "192.0.2.3:40005", user: "mallory@pool", at: -time.Minute},
		{host: "ap1", typ: "session.created", outcome: "success", peer: "192.0.2.4:1", user: "alice@pool",
			session: "s-1", jti: "tok-1", at: -30 * time.Second},
		{host: "cm", typ: "session.resumed", outcome: "success", peer: "192.0.2.4:2", user: "alice@pool",
			session: "s-1", jti: "tok-1", at: -20 * time.Second},
		{host: "ap1", typ: "session.ended", outcome: "success", session: "s-1", at: -10 * time.Second},
		{host: "ep1", typ: "session.created", outcome: "success", session: "s-2", cert: "abcdef01", at: -5 * time.Second},
	}
	for i, r := range recs {
		ad := classad.New()
		ad.InsertAttrString(audit.AttrStreamID, "stream-"+r.host)
		ad.InsertAttr(audit.AttrSeq, int64(i+1))
		ad.InsertAttr(audit.AttrTime, base.Add(r.at).UnixNano())
		ad.InsertAttrString(audit.AttrHost, r.host)
		ad.InsertAttrString(audit.AttrSubsys, "SCHEDD")
		ad.InsertAttrString(audit.AttrDaemonName, r.host)
		ad.InsertAttrString(audit.AttrType, r.typ)
		ad.InsertAttrString(audit.AttrOutcome, r.outcome)
		for name, v := range map[string]string{audit.AttrPeer: r.peer, audit.AttrUser: r.user, audit.AttrSessionRef: r.session} {
			if v != "" {
				ad.InsertAttrString(name, v)
			}
		}
		if r.jti != "" || r.cert != "" {
			cred := classad.New()
			if r.jti != "" {
				cred.InsertAttrString(audit.CredJti, r.jti)
			}
			if r.cert != "" {
				cred.InsertAttrString(audit.CredCertSHA256, r.cert)
			}
			ad.InsertAttrClassAd(audit.AttrCredential, cred)
		}
		if err := st.Append(ctx, ad); err != nil {
			t.Fatal(err)
		}
	}
	row := classad.New()
	row.InsertAttrString(ingest.AttrSource, "SCHEDD/ap1")
	row.InsertAttrString(store.AttrState, store.StateFollowing)
	if err := st.WriteSources(ctx, map[string]*classad.ClassAd{"SCHEDD/ap1": row}, nil); err != nil {
		t.Fatal(err)
	}
	c, closeFn, err := srv.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	return c
}

func TestFailedAuth(t *testing.T) {
	db := fixture(t)
	ctx := context.Background()
	rows, err := FailedAuth(ctx, db, base.Add(-time.Hour), "peer")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	// 192.0.2.1: one handshake failure in the hour (the other is older), one failed auth; the
	// successful attempt from 192.0.2.2 is not counted.
	if r := rows[0]; r.Key != "192.0.2.1" || r.Handshake != 1 || r.Auth != 1 || r.Authz != 0 {
		t.Errorf("first row %+v", r)
	}
	if r := rows[1]; r.Key != "192.0.2.3" || r.Authz != 1 {
		t.Errorf("second row %+v", r)
	}

	rows, err = FailedAuth(ctx, db, time.Time{}, "user")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, r := range rows {
		got[r.Key] = r.Total()
	}
	if got["mallory@pool"] != 2 || got[""] != 2 || len(got) != 2 {
		t.Errorf("by user %v", got)
	}
	if _, err := FailedAuth(ctx, db, time.Time{}, "host"); err == nil {
		t.Error("-by host accepted")
	}
}

func TestSession(t *testing.T) {
	ads, err := Session(context.Background(), fixture(t), "s-1")
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, ad := range ads {
		typ, _ := ad.EvaluateAttrString(audit.AttrType)
		host, _ := ad.EvaluateAttrString(audit.AttrHost)
		types = append(types, host+":"+typ)
	}
	want := []string{"ap1:session.created", "cm:session.resumed", "ap1:session.ended"}
	if len(types) != len(want) {
		t.Fatalf("timeline %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Errorf("timeline %v, want %v", types, want)
			break
		}
	}
}

func TestCredential(t *testing.T) {
	db := fixture(t)
	uses, err := Credential(context.Background(), db, "tok-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) != 2 || uses[0].Host != "cm" || uses[1].Host != "ap1" || uses[0].Count != 1 ||
		!uses[1].First.Equal(base.Add(-30*time.Second)) {
		t.Errorf("uses %+v", uses)
	}
	uses, err = Credential(context.Background(), db, "AB:CD:EF:01")
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) != 1 || uses[0].Host != "ep1" {
		t.Errorf("by certificate fingerprint: %+v", uses)
	}
}

func TestSources(t *testing.T) {
	ads, err := Sources(context.Background(), fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(ads) != 1 {
		t.Fatalf("%d rows", len(ads))
	}
	if s, _ := ads[0].EvaluateAttrString(store.AttrState); s != store.StateFollowing {
		t.Errorf("State %q", s)
	}
}

func TestRequestErrors(t *testing.T) {
	q := &Querier{}
	ctx := context.Background()
	for name, err := range map[string]error{
		"mode":     second(q.Peers(ctx, PeersRequest{Window: Window{Mode: "fast"}})),
		"by":       second(q.FailedAuth(ctx, FailedAuthRequest{By: "host"})),
		"session":  second(q.Session(ctx, SessionRequest{})),
		"field":    second(q.Search(ctx, SearchRequest{Query: "x", Field: "body"})),
		"kind":     second(q.Changes(ctx, ChangesRequest{Kind: "moved"})),
		"filter":   second(q.Versions(ctx, VersionsRequest{Filter: "condor<"})),
		"bucket":   second(q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Bucket: "week"})),
		"trendraw": second(q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Window: Window{Mode: ModeRaw}})),
	} {
		if !IsRequestError(err) {
			t.Errorf("%s: %v is not a request error", name, err)
		}
	}
	if IsRequestError(errors.New("connection reset")) {
		t.Error("a plain error is a request error")
	}
}

func second[T any](_ T, err error) error { return err }
