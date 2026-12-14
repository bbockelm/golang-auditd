package ingest

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/golang-ccb/asn"
	"github.com/htcondor/golang-htcondor/audit"
)

// Network attributes auditd adds to a record at ingest, for each attribute holding a peer's
// address: the autonomous systems that originate it in the RouteViews prefix-to-AS data, and the
// organizations that hold them in the AS Organizations data. They describe the address as the
// data loaded when the record was stored had it, which the dataset attributes name; an address
// is routed differently over time, and a row is never rewritten. An address the data does not
// list, a host name, and a record stored with no data loaded get none of them.
//
// For an address attribute <A> (AddressAttrs):
//
//	<A>ASNs       the origin AS numbers, ascending, comma separated: "64496", or "64496,64497"
//	              for a prefix several ASes announce
//	<A>ASOrg      the names of the organizations holding them, in the same order, repeats
//	              left out, joined by "; "
//	<A>ASCountry  their countries (ISO 3166 codes), likewise, comma separated
//
// and, once per row:
//
//	ASNPrefixData  the prefix-to-AS files the ASNs came from (see DatasetID)
//	ASNOrgData     the AS Organizations file the names and countries came from
const (
	SuffixASNs      = "ASNs"
	SuffixASOrg     = "ASOrg"
	SuffixASCountry = "ASCountry"

	AttrASNPrefixData = "ASNPrefixData"
	AttrASNOrgData    = "ASNOrgData"

	AttrPeerASNs      = "Peer" + SuffixASNs
	AttrPeerASOrg     = "Peer" + SuffixASOrg
	AttrPeerASCountry = "Peer" + SuffixASCountry
)

// AddressAttrs are the record attributes that hold a peer's address, and are enriched:
//   - Peer: the other end of a connection; for an application event, the client's address;
//   - SessionPeer: the address a security session was created with;
//   - Subject, when it is an IP address or a CIDR prefix: the source of a lockout, or a block of
//     addresses (app.ccb.lockout.*, app.ccb.trust.*). A prefix is enriched by its first address.
//
// Addresses a peer wrote into Details (a CCB registration's return address, for one) are what
// the peer claims, not where it connected from, and are not enriched.
func AddressAttrs() []string {
	return []string{audit.AttrPeer, audit.AttrSessionPeer, audit.AttrSubject}
}

// ASNAttrs are every network attribute ingest may add, in a stable order: those of each address
// attribute, then the dataset attributes.
func ASNAttrs() []string {
	var out []string
	for _, a := range AddressAttrs() {
		out = append(out, a+SuffixASNs, a+SuffixASOrg, a+SuffixASCountry)
	}
	return append(out, AttrASNPrefixData, AttrASNOrgData)
}

// ASNData is the data the network attributes are looked up in. Either table may be nil.
type ASNData struct {
	Prefixes *asn.Table
	// PrefixData names the files Prefixes was read from (AttrASNPrefixData).
	PrefixData string
	Orgs       *asn.OrgTable
	// OrgData names the file Orgs was read from (AttrASNOrgData).
	OrgData string
}

// ASNEnricher adds the network attributes from the data last set. It is safe for concurrent use:
// one is shared by every source's Checker, and Set replaces the data while they run.
type ASNEnricher struct {
	data atomic.Pointer[ASNData]
}

// Set replaces the data; nil, or data with no prefix table, stops the enrichment.
func (e *ASNEnricher) Set(d *ASNData) {
	if d != nil && d.Prefixes == nil {
		d = nil
	}
	e.data.Store(d)
}

// Data is the data in use; nil when there is none.
func (e *ASNEnricher) Data() *ASNData {
	if e == nil {
		return nil
	}
	return e.data.Load()
}

// Enrich sets a record row's network attributes from the data in use, and removes any the row
// carried: they are auditd's, not the source's.
func (e *ASNEnricher) Enrich(ad *classad.ClassAd) {
	for _, a := range ASNAttrs() {
		ad.Delete(a)
	}
	d := e.Data()
	if d == nil {
		return
	}
	var usedPrefixes, usedOrgs bool
	for _, attr := range AddressAttrs() {
		s, ok := ad.EvaluateAttrString(attr)
		if !ok {
			continue
		}
		a, ok := addressOf(attr, s)
		if !ok {
			continue
		}
		origins := d.Prefixes.Origins(a)
		if len(origins) == 0 {
			continue
		}
		usedPrefixes = true
		ad.InsertAttrString(attr+SuffixASNs, FormatASNs(origins))
		names, countries := orgsOf(d.Orgs, origins)
		if len(names) > 0 {
			ad.InsertAttrString(attr+SuffixASOrg, strings.Join(names, "; "))
			usedOrgs = true
		}
		if len(countries) > 0 {
			ad.InsertAttrString(attr+SuffixASCountry, strings.Join(countries, ","))
			usedOrgs = true
		}
	}
	if usedPrefixes && d.PrefixData != "" {
		ad.InsertAttrString(AttrASNPrefixData, d.PrefixData)
	}
	if usedOrgs && d.OrgData != "" {
		ad.InsertAttrString(AttrASNOrgData, d.OrgData)
	}
}

// addressOf reads the address an address attribute holds: an IP address, in a sinful string,
// host:port or alone, for Peer and SessionPeer; an IP address or CIDR prefix for Subject. A host
// name is not an address: no name is ever looked up.
func addressOf(attr, s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if attr == audit.AttrSubject {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().Addr(), true
		}
		a, err := netip.ParseAddr(s)
		return a, err == nil && a.Zone() == ""
	}
	a, err := netip.ParseAddr(hostOf(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone(""), true
}

// orgsOf names the organizations holding asns, and their countries, each in the order of asns
// with repeats left out.
func orgsOf(t *asn.OrgTable, asns []uint32) (names, countries []string) {
	if t == nil {
		return nil, nil
	}
	for _, n := range asns {
		o, ok := t.Lookup(n)
		if !ok {
			continue
		}
		if o.Name != "" && !slices.Contains(names, o.Name) {
			names = append(names, o.Name)
		}
		if o.Country != "" && !slices.Contains(countries, o.Country) {
			countries = append(countries, o.Country)
		}
	}
	return names, countries
}

// FormatASNs is an origin set as the ASNs attributes carry it: ascending, comma separated.
func FormatASNs(asns []uint32) string {
	parts := make([]string, len(asns))
	for i, n := range asns {
		parts[i] = strconv.FormatUint(uint64(n), 10)
	}
	return strings.Join(parts, ",")
}

// ParseASN reads an AS number as a filter gives it: "AS64496", "as64496" or "64496".
func ParseASN(s string) (uint32, error) { return asn.ParseASN(strings.TrimSpace(s)) }

// DatasetID names one data file as the dataset attributes carry it: "<name>@<date>#<sha>", the
// file's name (CAIDA's name for a downloaded file, which carries its date and time), the date the
// data was made (UTC), and the first twelve hex digits of its SHA-256. For example
// "routeviews-rv2-20261209-1200.pfx2as.gz@2026-12-09#3fa1c2d4e5f6".
func DatasetID(name string, made time.Time, sha256Hex string) string {
	id := name
	if !made.IsZero() {
		id += "@" + made.UTC().Format(time.DateOnly)
	}
	if len(sha256Hex) > 12 {
		sha256Hex = sha256Hex[:12]
	}
	if sha256Hex != "" {
		id += "#" + sha256Hex
	}
	return id
}

// ExportNetwork returns the network attributes of a stored row that a de-identified export,
// made for someone outside the site, carries along with the address attributes it exports
// (addrAttrs, of AddressAttrs; others are ignored): each one's ASNs, and ASNPrefixData when any
// is given. The organization names and countries, and ASNOrgData, come from CAIDA's AS
// Organizations data, whose license (CAIDA's Acceptable Use Agreement) does not clearly allow
// passing it on; they are carried only with withOrgs, which an export should set only when told
// to. An export that carries any of them should carry the citation CAIDA asks for (package
// asndata, Citation). get reads a string attribute of the row ("" when absent).
func ExportNetwork(get func(attr string) string, addrAttrs []string, withOrgs bool) map[string]string {
	out := map[string]string{}
	orgs := false
	for _, a := range addrAttrs {
		if !slices.Contains(AddressAttrs(), a) {
			continue
		}
		asns := get(a + SuffixASNs)
		if asns == "" {
			continue
		}
		out[a+SuffixASNs] = asns
		if withOrgs {
			for _, suffix := range []string{SuffixASOrg, SuffixASCountry} {
				if v := get(a + suffix); v != "" {
					out[a+suffix], orgs = v, true
				}
			}
		}
	}
	if len(out) == 0 {
		return out
	}
	if v := get(AttrASNPrefixData); v != "" {
		out[AttrASNPrefixData] = v
	}
	if orgs {
		if v := get(AttrASNOrgData); v != "" {
			out[AttrASNOrgData] = v
		}
	}
	return out
}

// IsOrgAttr reports whether a network attribute comes from the AS Organizations data, which a
// de-identified export leaves out unless told otherwise (ExportNetwork).
func IsOrgAttr(attr string) bool {
	return attr == AttrASNOrgData || strings.HasSuffix(attr, SuffixASOrg) || strings.HasSuffix(attr, SuffixASCountry)
}
