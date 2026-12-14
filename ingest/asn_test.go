package ingest

import (
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/golang-ccb/asn"
	"github.com/htcondor/golang-htcondor/audit"
)

const testPrefixes = "192.0.2.0\t24\t64496\n198.51.100.0\t24\t64497_64498\n2001:db8::\t32\t64499\n203.0.113.0\t24\t64500\n"

const testOrgs = `# format: aut|changed|aut_name|org_id|opaque_id|source
64496|20260101|EX|EX-ARIN|x|ARIN
64497|20260101|OT1|OT-RIPE|x|RIPE
64498|20260101|OT2|OT-RIPE|x|RIPE
64500|20260101|NOCC|NC-APNIC|x|APNIC
# format: org_id|changed|org_name|country|source
EX-ARIN|20260101|Example Networks, Inc.|US|ARIN
OT-RIPE|20260101|Other GmbH|DE|RIPE
NC-APNIC|20260101|No Country Org||APNIC
`

func testASNData(t *testing.T) *ASNData {
	t.Helper()
	pt, err := asn.ParseTable([]string{"p"}, []io.Reader{strings.NewReader(testPrefixes)})
	if err != nil {
		t.Fatal(err)
	}
	ot, err := asn.ParseOrgTable("o", strings.NewReader(testOrgs))
	if err != nil {
		t.Fatal(err)
	}
	return &ASNData{Prefixes: pt, PrefixData: "pfx@2026-12-09#aaaa", Orgs: ot, OrgData: "org@2026-10-01#bbbb"}
}

func attrs(ad *classad.ClassAd) map[string]string {
	out := map[string]string{}
	for _, a := range ASNAttrs() {
		if v, ok := ad.EvaluateAttrString(a); ok {
			out[a] = v
		} else if _, ok := ad.Lookup(a); ok {
			out[a] = "<not a string>"
		}
	}
	return out
}

func TestASNEnrich(t *testing.T) {
	e := &ASNEnricher{}
	e.Set(testASNData(t))
	for _, c := range []struct {
		name string
		set  map[string]string
		want map[string]string
	}{
		{"sinful peer", map[string]string{"Type": "auth.attempt", "Peer": "<192.0.2.7:9618?addrs=192.0.2.7-9618&sock=x>"},
			map[string]string{"PeerASNs": "64496", "PeerASOrg": "Example Networks, Inc.", "PeerASCountry": "US",
				"ASNPrefixData": "pfx@2026-12-09#aaaa", "ASNOrgData": "org@2026-10-01#bbbb"}},
		{"IPv6 session peer, no organization", map[string]string{"SessionPeer": "[2001:db8::1]:9618"},
			map[string]string{"SessionPeerASNs": "64499", "ASNPrefixData": "pfx@2026-12-09#aaaa"}},
		{"several origins, one organization", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "198.51.100.0/24",
			"Peer": "198.51.100.9"},
			map[string]string{"SubjectASNs": "64497,64498", "SubjectASOrg": "Other GmbH", "SubjectASCountry": "DE",
				"PeerASNs": "64497,64498", "PeerASOrg": "Other GmbH", "PeerASCountry": "DE",
				"ASNPrefixData": "pfx@2026-12-09#aaaa", "ASNOrgData": "org@2026-10-01#bbbb"}},
		{"an organization with no country", map[string]string{"Peer": "203.0.113.1"},
			map[string]string{"PeerASNs": "64500", "PeerASOrg": "No Country Org",
				"ASNPrefixData": "pfx@2026-12-09#aaaa", "ASNOrgData": "org@2026-10-01#bbbb"}},
		{"IPv4-mapped", map[string]string{"Peer": "[::ffff:192.0.2.1]:22"},
			map[string]string{"PeerASNs": "64496", "PeerASOrg": "Example Networks, Inc.", "PeerASCountry": "US",
				"ASNPrefixData": "pfx@2026-12-09#aaaa", "ASNOrgData": "org@2026-10-01#bbbb"}},
		{"address subject", map[string]string{"Subject": "2001:db8:1::5"},
			map[string]string{"SubjectASNs": "64499", "ASNPrefixData": "pfx@2026-12-09#aaaa"}},
		{"host names are not looked up", map[string]string{"Peer": "<ap1.example.org:9618>", "Subject": "alice@pool"}, map[string]string{}},
		{"an address no prefix covers", map[string]string{"Peer": "10.1.2.3:9618"}, map[string]string{}},
		{"a subject that is not an address", map[string]string{"Subject": "192.0.2.7:9618"}, map[string]string{}},
		{"the source's own are removed", map[string]string{"Peer": "10.1.2.3", "PeerASNs": "15169", "PeerASOrg": "Forged",
			"ASNPrefixData": "forged", "SubjectASCountry": "XX"}, map[string]string{}},
		{"the source's own are replaced", map[string]string{"Peer": "192.0.2.1", "PeerASNs": "15169", "SessionPeerASOrg": "Forged"},
			map[string]string{"PeerASNs": "64496", "PeerASOrg": "Example Networks, Inc.", "PeerASCountry": "US",
				"ASNPrefixData": "pfx@2026-12-09#aaaa", "ASNOrgData": "org@2026-10-01#bbbb"}},
	} {
		ad := classad.New()
		for k, v := range c.set {
			ad.InsertAttrString(k, v)
		}
		e.Enrich(ad)
		got := attrs(ad)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got[k], v)
			}
		}
		// The address attributes themselves are left as they were.
		for _, a := range AddressAttrs() {
			if v, ok := c.set[a]; ok {
				if s, _ := ad.EvaluateAttrString(a); s != v {
					t.Errorf("%s: %s changed to %q", c.name, a, s)
				}
			}
		}
	}
}

// TestASNEnrichWithoutData: no data, data with no prefix table, and a nil enricher add nothing,
// and still remove what a source wrote; without an organizations table only ASNs are added.
func TestASNEnrichWithoutData(t *testing.T) {
	forged := func() *classad.ClassAd {
		ad := classad.New()
		ad.InsertAttrString("Peer", "192.0.2.1")
		ad.InsertAttrString("PeerASNs", "1")
		ad.InsertAttrString("ASNOrgData", "x")
		return ad
	}
	var none *ASNEnricher
	empty := &ASNEnricher{}
	noPrefixes := &ASNEnricher{}
	noPrefixes.Set(&ASNData{Orgs: testASNData(t).Orgs})
	cleared := &ASNEnricher{}
	cleared.Set(testASNData(t))
	cleared.Set(nil)
	for name, e := range map[string]*ASNEnricher{"nil": none, "empty": empty, "no prefixes": noPrefixes, "cleared": cleared} {
		ad := forged()
		e.Enrich(ad)
		if got := attrs(ad); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	d := testASNData(t)
	d.Orgs, d.OrgData = nil, ""
	e := &ASNEnricher{}
	e.Set(d)
	ad := forged()
	e.Enrich(ad)
	if got := attrs(ad); len(got) != 2 || got["PeerASNs"] != "64496" || got["ASNPrefixData"] == "" {
		t.Errorf("without organizations: %v", got)
	}
}

// TestCheckerEnriches: the Checker adds the network attributes to each record row, and they
// change neither the row's LineHash nor the chain.
func TestCheckerEnriches(t *testing.T) {
	g := newGen("s1")
	g.line("handshake.failed", func(ad *classad.ClassAd) { ad.InsertAttrString(audit.AttrPeer, "<192.0.2.9:4000>") })
	g.line("handshake.failed", func(ad *classad.ClassAd) {
		ad.InsertAttrString(audit.AttrPeer, "<10.0.0.9:4000>")
		ad.InsertAttrString(AttrPeerASNs, "64496")
	})
	g.line("handshake.failed", func(ad *classad.ClassAd) { ad.InsertAttrString(audit.AttrPeer, "<192.0.2.10:4000>") })
	c := checker()
	c.ASN = &ASNEnricher{}
	c.ASN.Set(testASNData(t))
	rows, checks := feed(t, c, g.lines)
	if len(checks) != 0 || len(rows) != 3 {
		t.Fatalf("%d rows, checks %v", len(rows), checks)
	}
	want := []string{"64496", "", "64496"}
	for i, row := range rows {
		got, _ := row.EvaluateAttrString(AttrPeerASNs)
		lh, _ := row.EvaluateAttrString(AttrLineHash)
		if got != want[i] || lh != hashHex(g.lines[i]) {
			t.Errorf("row %d: PeerASNs %q LineHash %q", i, got, lh)
		}
	}
	if c.State.PrevHash != hashHex(g.prev) || c.State.ChainBreaks != 0 {
		t.Errorf("state %+v", c.State)
	}
}

// TestASNEnricherConcurrent: Set while records are enriched (run with -race).
func TestASNEnricherConcurrent(t *testing.T) {
	e := &ASNEnricher{}
	d := testASNData(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				ad := classad.New()
				ad.InsertAttrString("Peer", "192.0.2.1")
				e.Enrich(ad)
				if v, ok := ad.EvaluateAttrString(AttrPeerASNs); ok && v != "64496" {
					t.Errorf("PeerASNs %q", v)
				}
			}
		})
	}
	for i := range 200 {
		if i%2 == 0 {
			e.Set(d)
		} else {
			e.Set(nil)
		}
	}
	wg.Wait()
}

func TestDatasetIDAndParseASN(t *testing.T) {
	day := time.Date(2026, 12, 9, 23, 30, 0, 0, time.FixedZone("x", -8*3600))
	for _, c := range []struct {
		name string
		made time.Time
		sha  string
		want string
	}{
		{"routeviews-rv2-20261209-1200.pfx2as.gz", day, "3fa1c2d4e5f6a7b8c9d0", "routeviews-rv2-20261209-1200.pfx2as.gz@2026-12-10#3fa1c2d4e5f6"},
		{"mine.txt", time.Time{}, "abc", "mine.txt#abc"},
		{"bare", time.Time{}, "", "bare"},
	} {
		if got := DatasetID(c.name, c.made, c.sha); got != c.want {
			t.Errorf("DatasetID(%q) = %q, want %q", c.name, got, c.want)
		}
	}
	for in, want := range map[string]uint32{"AS64496": 64496, "as64496": 64496, "\t64496\n": 64496} {
		if n, err := ParseASN(in); err != nil || n != want {
			t.Errorf("ParseASN(%q) = %d, %v", in, n, err)
		}
	}
	for _, in := range []string{"", "AS", "0", "ASx", "-1", "4294967296"} {
		if _, err := ParseASN(in); err == nil {
			t.Errorf("ParseASN(%q) accepted", in)
		}
	}
	if FormatASNs([]uint32{1, 70000}) != "1,70000" || FormatASNs(nil) != "" {
		t.Error("FormatASNs")
	}
}

func TestExportNetwork(t *testing.T) {
	e := &ASNEnricher{}
	e.Set(testASNData(t))
	ad := classad.New()
	ad.InsertAttrString("Peer", "192.0.2.1")
	ad.InsertAttrString("SessionPeer", "203.0.113.1")
	ad.InsertAttrString("Subject", "198.51.100.0/24")
	e.Enrich(ad)
	get := func(a string) string { v, _ := ad.EvaluateAttrString(a); return v }

	shared := ExportNetwork(get, []string{"Peer", "Subject", "User"}, false)
	want := map[string]string{"PeerASNs": "64496", "SubjectASNs": "64497,64498", "ASNPrefixData": "pfx@2026-12-09#aaaa"}
	if !reflect.DeepEqual(shared, want) {
		t.Errorf("without organizations: %v, want %v", shared, want)
	}
	for k := range shared {
		if IsOrgAttr(k) {
			t.Errorf("%s exported without organizations", k)
		}
	}
	all := ExportNetwork(get, []string{"Peer", "SessionPeer"}, true)
	want = map[string]string{"PeerASNs": "64496", "PeerASOrg": "Example Networks, Inc.", "PeerASCountry": "US",
		"SessionPeerASNs": "64500", "SessionPeerASOrg": "No Country Org",
		"ASNPrefixData": "pfx@2026-12-09#aaaa", "ASNOrgData": "org@2026-10-01#bbbb"}
	if !reflect.DeepEqual(all, want) {
		t.Errorf("with organizations: %v, want %v", all, want)
	}
	// An address not exported takes its network with it; with none, nothing, not even the dataset.
	if got := ExportNetwork(get, nil, true); len(got) != 0 {
		t.Errorf("no address exported: %v", got)
	}
	// Organizations asked for but none known: no ASNOrgData.
	d := testASNData(t)
	d.Orgs = nil
	e.Set(d)
	e.Enrich(ad)
	if got := ExportNetwork(get, []string{"Peer"}, true); got["ASNOrgData"] != "" || got["PeerASNs"] != "64496" {
		t.Errorf("no organizations known: %v", got)
	}
	for attr, want := range map[string]bool{"PeerASOrg": true, "SubjectASCountry": true, "ASNOrgData": true,
		"PeerASNs": false, "ASNPrefixData": false} {
		if IsOrgAttr(attr) != want {
			t.Errorf("IsOrgAttr(%s) != %t", attr, want)
		}
	}
}
