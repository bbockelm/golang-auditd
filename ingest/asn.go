package ingest

import (
	"fmt"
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
//	<A>ASNs         the origin AS numbers, ascending, comma separated: "64496", or
//	                "64496,64497" for a prefix several ASes announce
//	<A>ASOrgs       the name of the organization holding each of those AS numbers, in the
//	                same order, separated by ";" ("" for one the data does not name); see
//	                EncodeNames. Absent when the data names none of them.
//	<A>ASCountries  that organization's country (ISO 3166), likewise; absent when none is
//	                known
//
// The names are a string rather than a ClassAd list: the HTCondorDB's projected reads do not
// return lists intact.
//
// and, once per row:
//
//	ASNPrefixData  the prefix-to-AS files the ASNs came from (see DatasetID)
//	ASNOrgData     the AS Organizations file the names and countries came from
const (
	SuffixASNs        = "ASNs"
	SuffixASOrgs      = "ASOrgs"
	SuffixASCountries = "ASCountries"

	AttrASNPrefixData = "ASNPrefixData"
	AttrASNOrgData    = "ASNOrgData"

	AttrPeerASNs        = "Peer" + SuffixASNs
	AttrPeerASOrgs      = "Peer" + SuffixASOrgs
	AttrPeerASCountries = "Peer" + SuffixASCountries
)

// AddressAttrs are the record attributes that hold a peer's address, and are enriched:
//   - Peer: the other end of a connection; for an application event, the client's address;
//   - SessionPeer: the address a security session was created with;
//   - Subject, on the record types SubjectAddressTypes lists only, when it is an IP address or a
//     CIDR prefix: the source of a lockout, or a block of addresses. A prefix gets every AS
//     number originating any part of it; one shorter than MinSubjectBitsV4 (IPv4) or
//     MinSubjectBitsV6 (IPv6) bits gets none.
//
// A Subject of any other record type, and addresses a peer wrote into Details (a CCB
// registration's return address, for one), are what a peer claims, not where it connected from,
// and are not enriched.
func AddressAttrs() []string {
	return []string{audit.AttrPeer, audit.AttrSessionPeer, audit.AttrSubject}
}

// subjectAddressTypes are the type prefixes of the records whose Subject is an address the
// daemon itself chose: the source a CCB lockout is against, and a block CCB trusts.
var subjectAddressTypes = []string{"app.ccb.lockout.", "app.ccb.trust."}

// SubjectAddressTypes are the prefixes of the record types whose Subject, when it is an address
// or prefix, is enriched.
func SubjectAddressTypes() []string { return slices.Clone(subjectAddressTypes) }

func subjectIsAddress(typ string) bool {
	return slices.ContainsFunc(subjectAddressTypes, func(p string) bool { return strings.HasPrefix(typ, p) })
}

// ASNAttrs are every network attribute ingest may add, in a stable order: those of each address
// attribute, then the dataset attributes.
func ASNAttrs() []string {
	var out []string
	for _, a := range AddressAttrs() {
		out = append(out, a+SuffixASNs, a+SuffixASOrgs, a+SuffixASCountries)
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
// carried: they are auditd's, not the source's. It returns how many of the row's own it removed.
func (e *ASNEnricher) Enrich(ad *classad.ClassAd) (stripped int) {
	for _, a := range ASNAttrs() {
		// A source may write one several times, in any case; Delete takes each.
		for ad.Delete(a) {
			stripped++
		}
	}
	d := e.Data()
	if d == nil {
		return stripped
	}
	typ, _ := ad.EvaluateAttrString(audit.AttrType)
	var usedPrefixes, usedOrgs bool
	for _, attr := range AddressAttrs() {
		if attr == audit.AttrSubject && !subjectIsAddress(typ) {
			continue
		}
		s, ok := ad.EvaluateAttrString(attr)
		if !ok {
			continue
		}
		origins := originsOf(d.Prefixes, attr, s)
		if len(origins) == 0 {
			continue
		}
		usedPrefixes = true
		ad.InsertAttrString(attr+SuffixASNs, FormatASNs(origins))
		if names, countries, ok := orgsOf(d.Orgs, origins); ok {
			ad.InsertAttrString(attr+SuffixASOrgs, EncodeNames(names))
			if slices.ContainsFunc(countries, func(c string) bool { return c != "" }) {
				ad.InsertAttrString(attr+SuffixASCountries, EncodeNames(countries))
			}
			usedOrgs = true
		}
	}
	if usedPrefixes && d.PrefixData != "" {
		ad.InsertAttrString(AttrASNPrefixData, d.PrefixData)
	}
	if usedOrgs && d.OrgData != "" {
		ad.InsertAttrString(AttrASNOrgData, d.OrgData)
	}
	return stripped
}

// originsOf looks up what an address attribute holds: an IP address, in a sinful string,
// host:port or alone, for Peer and SessionPeer; an IP address or CIDR prefix for Subject. A host
// name is not an address: no name is ever looked up.
func originsOf(t *asn.Table, attr, s string) []uint32 {
	s = strings.TrimSpace(s)
	if attr == audit.AttrSubject {
		if p, err := netip.ParsePrefix(s); err == nil {
			if !narrowEnough(p) {
				return nil
			}
			return t.OriginsWithin(p)
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil
		}
		return t.Origins(a)
	}
	a, err := netip.ParseAddr(hostOf(s))
	if err != nil {
		return nil
	}
	return t.Origins(a.WithZone(""))
}

// The widest Subject prefixes enriched: a CCB lockout or trust block is far narrower, and a
// wider one would name a large part of the Internet's ASes in one row.
const (
	MinSubjectBitsV4 = 16
	MinSubjectBitsV6 = 32
)

// narrowEnough reports whether a Subject prefix is at least MinSubjectBitsV4 (IPv4, an
// IPv4-mapped IPv6 prefix included) or MinSubjectBitsV6 (IPv6) bits long.
func narrowEnough(p netip.Prefix) bool {
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() && bits >= 96 {
		a, bits = a.Unmap(), bits-96
	}
	if a.Is4() {
		return bits >= MinSubjectBitsV4
	}
	return bits >= MinSubjectBitsV6
}

// orgsOf names the organization holding each of asns, and its country ("" for one the table does
// not name). ok is false when it names none of them.
func orgsOf(t *asn.OrgTable, asns []uint32) (names, countries []string, ok bool) {
	if t == nil {
		return nil, nil, false
	}
	names, countries = make([]string, len(asns)), make([]string, len(asns))
	for i, n := range asns {
		if o, found := t.Lookup(n); found {
			names[i], countries[i], ok = o.Name, o.Country, true
		}
	}
	return names, countries, ok
}

// EncodeNames joins names as the ASOrgs and ASCountries attributes carry them: separated by ";",
// each with "%" written as "%25" and ";" as "%3B", so that the names can be told apart again
// (DecodeNames) whatever they hold, and a filter can match one with stringListIMember.
func EncodeNames(names []string) string {
	enc := make([]string, len(names))
	for i, n := range names {
		enc[i] = nameEscaper.Replace(n)
	}
	return strings.Join(enc, ";")
}

var (
	nameEscaper   = strings.NewReplacer("%", "%25", ";", "%3B")
	nameUnescaper = strings.NewReplacer("%3B", ";", "%3b", ";", "%25", "%")
)

// DecodeNames splits what EncodeNames made; nil for "".
func DecodeNames(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ";")
	for i, p := range parts {
		parts[i] = nameUnescaper.Replace(p)
	}
	return parts
}

// Names reads an ASOrgs or ASCountries attribute of ad; nil when absent.
func Names(ad *classad.ClassAd, attr string) []string {
	s, _ := ad.EvaluateAttrString(attr)
	return DecodeNames(s)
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

// ParseASNs reads one AS number, or several separated by commas, as a filter gives them, into an
// origin set as the ASNs attributes carry it: ascending, without repeats.
func ParseASNs(s string) ([]uint32, error) {
	var out []uint32
	for _, f := range strings.Split(s, ",") {
		n, err := ParseASN(f)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("no AS number in %q", s)
	}
	return out, nil
}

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
// made for someone outside the site, carries along with the address attributes it exports in a
// form that keeps the address's network (addrAttrs, of AddressAttrs; others are ignored): each
// one's ASNs (a string), and ASNPrefixData when any is given. An address the export drops or
// pseudonymizes should not be in addrAttrs. The organization names and countries (decoded, as
// lists of strings), and ASNOrgData, come from CAIDA's AS Organizations data, whose license (CAIDA's
// Acceptable Use Agreement) does not clearly allow passing it on; they are carried only with
// withOrgs, which an export should set only when told to, and an export that would keep an
// IsOrgAttr attribute any other way without it should refuse. An export that carries any of them
// should carry the citation CAIDA asks for (package asndata, Citation).
func ExportNetwork(ad *classad.ClassAd, addrAttrs []string, withOrgs bool) map[string]any {
	out := map[string]any{}
	orgs := false
	for _, a := range addrAttrs {
		if !slices.Contains(AddressAttrs(), a) {
			continue
		}
		asns, _ := ad.EvaluateAttrString(a + SuffixASNs)
		if asns == "" {
			continue
		}
		out[a+SuffixASNs] = asns
		if withOrgs {
			for _, suffix := range []string{SuffixASOrgs, SuffixASCountries} {
				if v := Names(ad, a+suffix); v != nil {
					out[a+suffix], orgs = v, true
				}
			}
		}
	}
	if len(out) == 0 {
		return out
	}
	if v, _ := ad.EvaluateAttrString(AttrASNPrefixData); v != "" {
		out[AttrASNPrefixData] = v
	}
	if v, _ := ad.EvaluateAttrString(AttrASNOrgData); orgs && v != "" {
		out[AttrASNOrgData] = v
	}
	return out
}

// IsOrgAttr reports whether a network attribute comes from the AS Organizations data, which a
// de-identified export leaves out unless told otherwise (ExportNetwork). It ignores case, as
// ClassAd attribute names do.
func IsOrgAttr(attr string) bool {
	a := strings.ToLower(attr)
	return a == strings.ToLower(AttrASNOrgData) || strings.HasSuffix(a, strings.ToLower(SuffixASOrgs)) ||
		strings.HasSuffix(a, strings.ToLower(SuffixASCountries))
}
