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

const testPrefixes = "192.0.2.0\t24\t64496\n198.51.100.0\t24\t64497_64498\n2001:db8::\t32\t64499\n203.0.113.0\t24\t64500\n" +
	"192.0.3.0\t24\t64501\n"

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

// attrs are the network attributes of ad.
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

const (
	pfx = "pfx@2026-12-09#aaaa"
	org = "org@2026-10-01#bbbb"
)

func TestASNEnrich(t *testing.T) {
	e := &ASNEnricher{}
	e.Set(testASNData(t))
	ex := map[string]string{"PeerASNs": "64496", "PeerASOrgs": "Example Networks, Inc.", "PeerASCountries": "US",
		"ASNPrefixData": pfx, "ASNOrgData": org}
	for _, c := range []struct {
		name string
		set  map[string]string
		want map[string]string
	}{
		{"sinful peer", map[string]string{"Type": "auth.attempt", "Peer": "<192.0.2.7:9618?addrs=192.0.2.7-9618&sock=x>"}, ex},
		{"IPv6 session peer, no organization", map[string]string{"SessionPeer": "[2001:db8::1]:9618"},
			map[string]string{"SessionPeerASNs": "64499", "ASNPrefixData": pfx}},
		{"several origins, organizations aligned", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "198.51.100.0/24",
			"Peer": "198.51.100.9"},
			map[string]string{"SubjectASNs": "64497,64498", "SubjectASOrgs": "Other GmbH;Other GmbH", "SubjectASCountries": "DE;DE",
				"PeerASNs": "64497,64498", "PeerASOrgs": "Other GmbH;Other GmbH", "PeerASCountries": "DE;DE",
				"ASNPrefixData": pfx, "ASNOrgData": org}},
		{"an organization with no country", map[string]string{"Peer": "203.0.113.1"},
			map[string]string{"PeerASNs": "64500", "PeerASOrgs": "No Country Org",
				"ASNPrefixData": pfx, "ASNOrgData": org}},
		{"IPv4-mapped", map[string]string{"Peer": "[::ffff:192.0.2.1]:22"}, ex},
		{"a trust record's address subject", map[string]string{"Type": "app.ccb.trust.known", "Subject": "2001:db8:1::5"},
			map[string]string{"SubjectASNs": "64499", "ASNPrefixData": pfx}},
		{"a prefix spanning several origin sets", map[string]string{"Type": "app.ccb.trust.forgotten", "Subject": "192.0.0.0/22"},
			map[string]string{"SubjectASNs": "64496,64501", "SubjectASOrgs": "Example Networks, Inc.;", "SubjectASCountries": "US;",
				"ASNPrefixData": pfx, "ASNOrgData": org}},
		{"a /16 is enriched", map[string]string{"Type": "app.ccb.trust.forgotten", "Subject": "192.0.0.0/16"},
			map[string]string{"SubjectASNs": "64496,64501", "SubjectASOrgs": "Example Networks, Inc.;", "SubjectASCountries": "US;",
				"ASNPrefixData": pfx, "ASNOrgData": org}},
		{"a /32 of IPv6 is enriched", map[string]string{"Type": "app.ccb.trust.forgotten", "Subject": "2001:db8::/32"},
			map[string]string{"SubjectASNs": "64499", "ASNPrefixData": pfx}},
		{"a prefix wider than /16 is not", map[string]string{"Type": "app.ccb.trust.forgotten", "Subject": "192.0.0.0/15"}, map[string]string{}},
		{"nor everything", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "0.0.0.0/0"}, map[string]string{}},
		{"nor an IPv4-mapped /8", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "::ffff:192.0.0.0/104"}, map[string]string{}},
		{"nor IPv6 wider than /32", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "2001:d00::/24"}, map[string]string{}},
		{"nor all of IPv6", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "::/0"}, map[string]string{}},
		{"a requester's subject is not enriched", map[string]string{"Type": "app.ccb.request", "Subject": "192.0.2.1"}, map[string]string{}},
		{"nor is a subject of no type", map[string]string{"Subject": "192.0.2.1"}, map[string]string{}},
		{"host names are not looked up", map[string]string{"Peer": "<ap1.example.org:9618>", "Type": "app.ccb.lockout.end",
			"Subject": "alice@pool"}, map[string]string{}},
		{"an address no prefix covers", map[string]string{"Peer": "10.1.2.3:9618"}, map[string]string{}},
		{"a subject that is not an address", map[string]string{"Type": "app.ccb.lockout.start", "Subject": "192.0.2.7:9618"},
			map[string]string{}},
		{"the source's own are removed", map[string]string{"Peer": "10.1.2.3", "PeerASNs": "15169", "PeerASOrgs": "Forged",
			"ASNPrefixData": "forged", "SubjectASCountries": "XX"}, map[string]string{}},
		{"the source's own are replaced", map[string]string{"Peer": "192.0.2.1", "PeerASNs": "15169", "SessionPeerASOrgs": "Forged"}, ex},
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

// TestASNEnrichForged: a source's network attributes, in another case or written several times,
// are all removed and counted, and none of their values is stored.
func TestASNEnrichForged(t *testing.T) {
	e := &ASNEnricher{}
	e.Set(testASNData(t))
	for _, c := range []struct {
		line     string
		stripped int
	}{
		{`[ Type = "auth.attempt"; Peer = "10.1.2.3"; peerasns = "15169"; asnprefixdata = "forged"; PEERASORGS = "Forged" ]`, 3},
		{`[ Type = "auth.attempt"; Peer = "10.1.2.3"; PeerASNs = "15169"; peerASNs = "15170" ]`, 1}, // the parser keeps the last
		{`[ Type = "auth.attempt"; Peer = "10.1.2.3"; PeerASNs = "15169"; PeerASNs = "15170"; PeerASNs = "15171" ]`, 1},
		{`[ Type = "auth.attempt"; Peer = "192.0.2.1"; PeerASNs = "15169"; PeerASNs = "15170" ]`, 1},
		{`[ Type = "auth.attempt"; Peer = "192.0.2.1" ]`, 0},
	} {
		ad, err := classad.Parse(c.line)
		if err != nil {
			t.Fatalf("%s: %v", c.line, err)
		}
		if n := e.Enrich(ad); n != c.stripped {
			t.Errorf("%s: %d removed, want %d", c.line, n, c.stripped)
		}
		low := strings.ToLower(ad.String())
		for _, bad := range []string{"15169", "15170", "15171", "forged"} {
			if strings.Contains(low, bad) {
				t.Errorf("forged value %q survived enrichment of %s:\n%s", bad, c.line, ad.String())
			}
		}
	}
}

// TestASNAddressForms: the forms an address takes in a record.
func TestASNAddressForms(t *testing.T) {
	e := &ASNEnricher{}
	e.Set(testASNData(t))
	for _, c := range []struct {
		attr, val, want string
	}{
		{"Peer", "<192.0.2.7:9618?addrs=192.0.2.7-9618+[2001:db8::1]-9618&alias=x.example.org>", "64496"},
		{"Peer", "<[2001:db8::7]:9618?addrs=[2001:db8::7]-9618>", "64499"},
		{"Peer", "[::ffff:192.0.2.1]:22", "64496"},
		{"Peer", "::ffff:192.0.2.1", "64496"},
		{"Peer", "2001:db8::1", "64499"},
		{"Peer", "  192.0.2.1  ", "64496"},
		{"Peer", "[fe80::1%25eth0]:9618", ""},
		{"Peer", "<ap1.example.org:9618?addrs=192.0.2.7-9618>", ""},
		{"Subject", "::ffff:192.0.2.0/120", "64496"},
		{"Subject", "192.0.2.77/24", "64496"},
		{"Subject", "2001:db8::/32", "64499"},
	} {
		ad := classad.New()
		ad.InsertAttrString("Type", "app.ccb.lockout.start")
		ad.InsertAttrString(c.attr, c.val)
		e.Enrich(ad)
		got, _ := ad.EvaluateAttrString(c.attr + SuffixASNs)
		if got != c.want {
			t.Errorf("%s=%q: ASNs %q, want %q", c.attr, c.val, got, c.want)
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
	if c.State.PrevHash != hashHex(g.prev) || c.State.ChainBreaks != 0 || c.State.ForgedNetworkAttrs != 1 {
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
	ad.InsertAttrString("Type", "app.ccb.lockout.start")
	ad.InsertAttrString("Peer", "192.0.2.1")
	ad.InsertAttrString("SessionPeer", "203.0.113.1")
	ad.InsertAttrString("Subject", "198.51.100.0/24")
	e.Enrich(ad)

	shared := ExportNetwork(ad, []string{"Peer", "Subject", "User"}, false)
	want := map[string]any{"PeerASNs": "64496", "SubjectASNs": "64497,64498", "ASNPrefixData": pfx}
	if !reflect.DeepEqual(shared, want) {
		t.Errorf("without organizations: %v, want %v", shared, want)
	}
	for k := range shared {
		if IsOrgAttr(k) {
			t.Errorf("%s exported without organizations", k)
		}
	}
	all := ExportNetwork(ad, []string{"Peer", "SessionPeer"}, true)
	want = map[string]any{"PeerASNs": "64496", "PeerASOrgs": []string{"Example Networks, Inc."}, "PeerASCountries": []string{"US"},
		"SessionPeerASNs": "64500", "SessionPeerASOrgs": []string{"No Country Org"},
		"ASNPrefixData": pfx, "ASNOrgData": org}
	if !reflect.DeepEqual(all, want) {
		t.Errorf("with organizations: %v, want %v", all, want)
	}
	// An address not exported takes its network with it; with none, nothing, not even the dataset.
	if got := ExportNetwork(ad, nil, true); len(got) != 0 {
		t.Errorf("no address exported: %v", got)
	}
	// Organizations asked for but none known: no ASNOrgData.
	d := testASNData(t)
	d.Orgs = nil
	e.Set(d)
	e.Enrich(ad)
	if got := ExportNetwork(ad, []string{"Peer"}, true); got["ASNOrgData"] != nil || got["PeerASNs"] != "64496" {
		t.Errorf("no organizations known: %v", got)
	}
	for attr, want := range map[string]bool{"PeerASOrgs": true, "SubjectASCountries": true, "ASNOrgData": true,
		"peerasorgs": true, "asnorgdata": true, "PeerASNs": false, "ASNPrefixData": false} {
		if IsOrgAttr(attr) != want {
			t.Errorf("IsOrgAttr(%s) != %t", attr, want)
		}
	}
}

func TestParseASNs(t *testing.T) {
	for in, want := range map[string]string{"AS64497": "64497", "64498, as64497,64498": "64497,64498"} {
		got, err := ParseASNs(in)
		if err != nil || FormatASNs(got) != want {
			t.Errorf("ParseASNs(%q) = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", ",", "64496,x"} {
		if _, err := ParseASNs(in); err == nil {
			t.Errorf("ParseASNs(%q) accepted", in)
		}
	}
}

func TestEncodeNames(t *testing.T) {
	for _, names := range [][]string{{"Other GmbH", "Quux; Ltd"}, {"", "x"}, {"50% off; %3B"}, {"a", ""}, {"%25", ";;"}} {
		enc := EncodeNames(names)
		if got := DecodeNames(enc); !reflect.DeepEqual(got, names) {
			t.Errorf("%q encodes as %q and decodes as %q", names, enc, got)
		}
		if strings.Count(enc, ";") != len(names)-1 || strings.Contains(enc, "\\") {
			t.Errorf("%q encodes as %q", names, enc)
		}
	}
	if DecodeNames("") != nil {
		t.Error("an empty attribute decodes to names")
	}
}
