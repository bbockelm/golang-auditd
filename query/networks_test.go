package query

import (
	"context"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/golang-ccb/asn"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
)

// netFix stores records enriched as ingest enriches them, from a small prefix-to-AS table:
// 192.0.2.0/25 is AS64496 (Example, US), 192.0.2.128/25 is announced by AS64497 and AS64498
// (Other, DE), 203.0.113.0/24 is AS64499 with no organization known; 198.51.100.0/24 is in no
// prefix.
func netFix(t *testing.T) (*Querier, time.Time) {
	t.Helper()
	pt, err := asn.ParseTable([]string{"p"}, []io.Reader{strings.NewReader(
		"192.0.2.0\t25\t64496\n192.0.2.128\t25\t64497_64498\n203.0.113.0\t24\t64499\n")})
	if err != nil {
		t.Fatal(err)
	}
	ot, err := asn.ParseOrgTable("o", strings.NewReader("# format: aut|org_id\n64496|EX\n64497|OT\n64498|OT\n"+
		"# format: org_id|org_name|country\nEX|Example Networks|US\nOT|Other GmbH|DE\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := &ingest.ASNEnricher{}
	e.Set(&ingest.ASNData{Prefixes: pt, PrefixData: "p", Orgs: ot, OrgData: "o"})
	f := newQFix(t)
	add := func(at time.Time, typ, outcome, peer string) {
		f.addWith(at, map[string]string{audit.AttrType: typ, audit.AttrOutcome: outcome, audit.AttrPeer: peer},
			func(ad *classad.ClassAd) { e.Enrich(ad) })
	}
	for d := range 4 {
		at := qday.Add(time.Duration(d)*24*time.Hour + time.Hour)
		add(at, KindHandshake, "failure", "<192.0.2.1:1>")
		add(at.Add(time.Minute), KindHandshake, "failure", "<192.0.2.2:1>")
		add(at.Add(2*time.Minute), KindAuthz, "denied", "192.0.2.200:1")
		add(at.Add(3*time.Minute), "session.created", "success", "203.0.113.9:1")
		add(at.Add(4*time.Minute), KindHandshake, "failure", "198.51.100.7:1")
	}
	now := qday.Add(4 * 24 * time.Hour)
	f.rollup(now)
	return &Querier{DB: f.c, Now: func() time.Time { return now }}, now
}

func TestNetworks(t *testing.T) {
	q, _ := netFix(t)
	ctx := context.Background()
	var results [2][]NetworkRow
	for i, mode := range []string{ModeRaw, ModeSummary} {
		res, err := q.Networks(ctx, NetworksRequest{Window: Window{Since: qday, Mode: mode}})
		if err != nil {
			t.Fatal(err)
		}
		results[i] = res.Networks
	}
	if !reflect.DeepEqual(results[0], results[1]) {
		t.Errorf("raw %+v\nsummary %+v", results[0], results[1])
	}
	rows := results[0]
	if len(rows) != 4 {
		t.Fatalf("%d networks: %+v", len(rows), rows)
	}
	// Most failures and denials first: AS64496's two peers.
	if r := rows[0]; r.ASNs != "64496" || !reflect.DeepEqual(r.ASOrgs, []string{"Example Networks"}) ||
		!reflect.DeepEqual(r.ASCountries, []string{"US"}) || r.PeerCount != 2 ||
		r.Failures != 8 || r.Records != 8 || strings.Join(r.Peers.List, ",") != "192.0.2.1,192.0.2.2" {
		t.Errorf("first %+v", r)
	}
	byASNs := map[string]NetworkRow{}
	for _, r := range rows {
		byASNs[r.ASNs] = r
	}
	if r := byASNs["64497,64498"]; !reflect.DeepEqual(r.ASOrgs, []string{"Other GmbH", "Other GmbH"}) || r.Denials != 4 || r.PeerCount != 1 {
		t.Errorf("several origins %+v", r)
	}
	if r := byASNs["64499"]; r.ASOrgs != nil || r.Records != 4 {
		t.Errorf("no organization %+v", r)
	}
	if r := byASNs[""]; r.Failures != 4 || r.Peers.List[0] != "198.51.100.7" {
		t.Errorf("no network %+v", r)
	}

	for _, c := range []struct {
		req  NetworksRequest
		want []string
	}{
		{NetworksRequest{ASN: "AS64498"}, []string{"64497,64498"}},
		{NetworksRequest{ASN: "6449"}, nil},
		{NetworksRequest{ASN: "64498,AS64497"}, []string{"64497,64498"}}, // a set: exactly those
		{NetworksRequest{ASN: "64496,64497"}, nil},
		{NetworksRequest{ASOrg: "other"}, []string{"64497,64498"}},
		{NetworksRequest{ASOrg: "networks", ASN: "64496"}, []string{"64496"}},
		{NetworksRequest{SortBy: SortBy{Sort: "asns", Order: "asc"}}, []string{"64496", "64497,64498", "64499", ""}},
	} {
		c.req.Window = Window{Since: qday}
		res, err := q.Networks(ctx, c.req)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Networks {
			got = append(got, r.ASNs)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.req, got, c.want)
		}
	}
	if _, err := q.Networks(ctx, NetworksRequest{ASN: "ASX"}); !IsRequestError(err) {
		t.Errorf("a bad ASN: %v", err)
	}
}

func TestASNFilters(t *testing.T) {
	q, now := netFix(t)
	ctx := context.Background()
	recent := Window{Since: now.Add(-24 * time.Hour)}
	for _, c := range []struct {
		req  EventsRequest
		want int
	}{
		{EventsRequest{ASN: "64496"}, 2},
		{EventsRequest{ASN: "AS64497"}, 1},
		{EventsRequest{ASN: "as64498"}, 1},
		{EventsRequest{ASN: "6449"}, 0},
		{EventsRequest{ASN: "64498,64497"}, 1},
		{EventsRequest{ASN: "64497,64499"}, 0},
		{EventsRequest{ASOrg: "other gmbh"}, 1},
		{EventsRequest{ASOrg: "Other"}, 0}, // the whole name
		{EventsRequest{ASN: "64496", Type: "authz."}, 0},
	} {
		c.req.Window = recent
		res, err := q.Events(ctx, c.req)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Records) != c.want {
			t.Errorf("%+v: %d records, want %d", c.req, len(res.Records), c.want)
		}
		for _, r := range res.Records {
			if r[ingest.AttrPeerASNs] == nil || r[ingest.AttrPeerASOrgs] == nil {
				t.Errorf("%+v: a listed record without PeerASNs: %v", c.req, r)
			}
		}
	}
	if _, err := q.Events(ctx, EventsRequest{ASN: "0"}); !IsRequestError(err) {
		t.Errorf("ASN 0: %v", err)
	}
	for _, mode := range []string{ModeRaw, ModeSummary} {
		res, err := q.Peers(ctx, PeersRequest{Window: Window{Since: qday, Mode: mode}, ASN: "64496"})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Rows) != 2 || res.Rows[0].ASNs != "64496" || !reflect.DeepEqual(res.Rows[0].ASOrgs, []string{"Example Networks"}) {
			t.Errorf("%s: peers of AS64496 %+v", mode, res.Rows)
		}
	}
	if _, err := q.Peers(ctx, PeersRequest{ASN: "nope"}); !IsRequestError(err) {
		t.Errorf("a bad ASN: %v", err)
	}
	if !HasASN("64497,64498", 64498) || HasASN("64497,64498", 6449) || HasASN("", 1) {
		t.Error("HasASN")
	}
}

// orgFix stores three peers' records: 192.0.2.1 (AS64496, whose holder's name has quotes),
// 192.0.2.200 (AS64497 and AS64498, held by two organizations, one with "; " in its name) and
// 203.0.113.5 (AS64497 alone).
func orgFix(t *testing.T) *Querier {
	t.Helper()
	pt, err := asn.ParseTable([]string{"p"}, []io.Reader{strings.NewReader(
		"192.0.2.0\t25\t64496\n192.0.2.128\t25\t64497_64498\n203.0.113.0\t24\t64497\n")})
	if err != nil {
		t.Fatal(err)
	}
	ot, err := asn.ParseOrgTable("o", strings.NewReader("# format: aut|org_id\n64496|EX\n64497|OT\n64498|Q\n"+
		"# format: org_id|org_name|country\nEX|ACME \"Net\" Co|US\nOT|Other GmbH|DE\nQ|Quux; Ltd|FR\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := &ingest.ASNEnricher{}
	e.Set(&ingest.ASNData{Prefixes: pt, PrefixData: "p", Orgs: ot, OrgData: "o"})
	f := newQFix(t)
	at := qday.Add(time.Hour)
	for i, peer := range []string{"<192.0.2.1:1>", "<192.0.2.200:1>", "<203.0.113.5:1>"} {
		f.addWith(at.Add(time.Duration(i)*time.Minute), map[string]string{audit.AttrType: KindHandshake,
			audit.AttrOutcome: "failure", audit.AttrPeer: peer}, func(ad *classad.ClassAd) { e.Enrich(ad) })
	}
	now := qday.Add(2 * time.Hour)
	return &Querier{DB: f.c, Now: func() time.Time { return now }}
}

// TestASOrgNames: organization names with quotes or "; " are stored whole and aligned with
// their AS numbers; the events filter finds a record by any one organization of its peer's
// network, and agrees with networks.
func TestASOrgNames(t *testing.T) {
	q := orgFix(t)
	ctx := context.Background()
	res, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, ASOrg: `ACME "Net" Co`})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 1 || res.Records[0][ingest.AttrPeerASOrgs] != `ACME "Net" Co` {
		t.Errorf("asOrg with quotes: %v", res.Records)
	}
	for _, org := range []string{"Other GmbH", "Quux; Ltd", "quux; ltd"} {
		ev, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, ASOrg: org})
		if err != nil {
			t.Fatal(err)
		}
		nw, err := q.Networks(ctx, NetworksRequest{Window: Window{Since: qday, Mode: ModeRaw}, ASOrg: org})
		if err != nil {
			t.Fatal(err)
		}
		peers := 0
		for _, r := range nw.Networks {
			peers += r.PeerCount
		}
		if len(ev.Records) != peers || peers == 0 {
			t.Errorf("%s: events finds %d records, networks %d peers (each peer has one record)", org, len(ev.Records), peers)
		}
	}
	nw, err := q.Networks(ctx, NetworksRequest{Window: Window{Since: qday, Mode: ModeRaw}, ASN: "64497,64498"})
	if err != nil {
		t.Fatal(err)
	}
	if len(nw.Networks) != 1 || !reflect.DeepEqual(nw.Networks[0].ASOrgs, []string{"Other GmbH", "Quux; Ltd"}) ||
		!reflect.DeepEqual(nw.Networks[0].ASCountries, []string{"DE", "FR"}) {
		t.Errorf("the two-organization network: %+v", nw.Networks)
	}
}
