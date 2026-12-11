package query

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/summary"
)

// probes adds a peer opening with TLS and HTTP, the counts its source's rate limit kept out of
// the journal, and an authenticated user's refused command.
func (f *qfix) probes(day time.Time) {
	failed := func(at time.Time, opening string) {
		f.add(at, map[string]string{audit.AttrType: KindHandshake, audit.AttrOutcome: "failure", audit.AttrReason: "protocol",
			audit.AttrStage: "command", audit.AttrPeer: "203.0.113.5:4000", ingest.AttrOpening: opening})
	}
	failed(day.Add(time.Hour), "1603010200010001")
	failed(day.Add(time.Hour+time.Second), "1603010200010001")
	failed(day.Add(time.Hour+2*time.Second), "5353482d322e302d")
	dropped := func(at time.Time, entries string, total int) {
		f.addWith(at, map[string]string{audit.AttrType: audit.TypeDropped, audit.AttrReason: ingest.DropRateLimited,
			audit.AttrPeer: "203.0.113.5"}, func(ad *classad.ClassAd) {
			x, err := classad.Parse(fmt.Sprintf(`[Dropped = {%s}; DroppedTotal = %d]`, entries, total))
			if err != nil {
				f.t.Fatal(err)
			}
			for _, n := range x.GetAttributes() {
				e, _ := x.Lookup(n)
				ad.InsertExpr(n, e)
			}
		})
	}
	dropped(day.Add(time.Hour+5*time.Second), `[Type = "handshake.failed"; Reason = "protocol"; Count = 50]`, 50)
	dropped(day.Add(2*time.Hour), `[Type = "handshake.failed"; Reason = "protocol"; Count = 4],
		[Type = "authz.denied"; Reason = "level_not_granted"; Count = 6]`, 10)
	f.add(day.Add(3*time.Hour), map[string]string{audit.AttrType: KindAuthz, audit.AttrOutcome: "denied",
		audit.AttrPeer: "192.0.2.2:1", audit.AttrUser: "bob@pool"})
}

//nolint:gocyclo // one fixture, many checks
func TestRateLimitedAndOpeningsQueries(t *testing.T) {
	f := newQFix(t)
	f.probes(qday)
	now := qday.Add(30 * time.Hour)
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()

	// Raw records and summaries agree: recorded events plus those only counted.
	for _, mode := range []string{ModeRaw, ModeSummary} {
		w := Window{Since: qday, Mode: mode}
		res, err := q.FailedAuth(ctx, FailedAuthRequest{Window: w})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Rows) != 2 {
			t.Fatalf("%s: rows %+v", mode, res.Rows)
		}
		p := res.Rows[0]
		if p.Key != "203.0.113.5" || p.Handshake != 3+54 || p.Authz != 6 || p.Total != 63 || p.RateLimited != 60 ||
			!slices.Equal(p.Openings, []summary.OpeningCount{{Protocol: "tls", Records: 2}, {Protocol: "ssh", Records: 1}}) {
			t.Errorf("%s: peer %+v", mode, p)
		}
		if b := res.Rows[1]; b.Key != "192.0.2.2" || b.Total != 1 || b.RateLimited != 0 {
			t.Errorf("%s: other peer %+v", mode, b)
		}
		users, err := q.FailedAuth(ctx, FailedAuthRequest{Window: w, By: "user"})
		if err != nil {
			t.Fatal(err)
		}
		byUser := map[string]FailedAuthCount{}
		for _, r := range users.Rows {
			byUser[r.Key] = r
		}
		if a := byUser[""]; a.Total != 63 || a.RateLimited != 60 || byUser["bob@pool"].Total != 1 {
			t.Errorf("%s: by user %+v", mode, users.Rows)
		}

		peers, err := q.Peers(ctx, PeersRequest{Window: w, Peer: "203.0.113.5"})
		if err != nil {
			t.Fatal(err)
		}
		if len(peers.Rows) != 1 || peers.Rows[0].RateLimited != 60 || peers.Rows[0].Failures != 57 || peers.Rows[0].Records != 3 {
			t.Errorf("%s: peers %+v", mode, peers.Rows)
		}

		op, err := q.Openings(ctx, OpeningsRequest{Window: w})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(op.Protocols, []summary.OpeningCount{{Protocol: "tls", Records: 2}, {Protocol: "ssh", Records: 1}}) ||
			len(op.Peers) != 1 || op.Peers[0].Total != 3 || op.Peers[0].RateLimited != 54 || op.Peers[0].PeerHost != "203.0.113.5" {
			t.Errorf("%s: openings %+v", mode, op)
		}
		op, err = q.Openings(ctx, OpeningsRequest{Window: w, Protocol: "SSH"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(op.Protocols, []summary.OpeningCount{{Protocol: "ssh", Records: 1}}) || len(op.Peers) != 1 || op.Peers[0].Total != 1 {
			t.Errorf("%s: ssh openings %+v", mode, op)
		}
		if op, err = q.Openings(ctx, OpeningsRequest{Window: w, Protocol: "rdp"}); err != nil || len(op.Peers) != 0 || len(op.Protocols) != 0 {
			t.Errorf("%s: rdp openings %+v %v", mode, op, err)
		}
	}

	trend, err := q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Window: Window{Since: qday}, Bucket: BucketDay})
	if err != nil {
		t.Fatal(err)
	}
	if p := trend.Points[0]; p.Total != 64 || p.RateLimited != 60 || p.Handshake != 57 {
		t.Errorf("trend %+v", p)
	}
	trend, err = q.FailedAuthTrend(ctx, FailedAuthTrendRequest{Window: Window{Since: qday}, Bucket: BucketDay, Protocol: "tls"})
	if err != nil {
		t.Fatal(err)
	}
	if p := trend.Points[0]; p.Total != 2 || p.RateLimited != 0 {
		t.Errorf("tls trend %+v", p)
	}

	ev, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, Protocol: "TLS"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Records) != 2 || ev.Records[0][ingest.AttrOpening] != "1603010200010001" || ev.Records[0][ingest.AttrOpeningProtocol] != "tls" {
		t.Errorf("events by protocol %+v", ev.Records)
	}
}
