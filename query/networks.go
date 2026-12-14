package query

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// NetworksRequest asks for peer activity grouped by the peers' networks: their origin AS numbers
// as auditd recorded them at ingest. ASN keeps the networks one of whose AS numbers it is
// ("AS64496" or "64496"), or, given several separated by commas, the network of exactly those;
// ASOrg those an organization whose name contains the text (ignoring case) holds part of.
type NetworksRequest struct {
	Window
	ASN   string `json:"asn,omitempty"`
	ASOrg string `json:"asOrg,omitempty"`
	SortBy
	Page
}

// NetworkRow is one network's peers taken together: the peers whose latest record in the window
// named these origin AS numbers. A peer with no network data is in the row with no ASNs.
type NetworkRow struct {
	summary.Network
	summary.Totals
	RateLimited int64         `json:"rateLimited,omitempty"`
	Peers       summary.Names `json:"peers"`
	// PeerCount is how many peers, Peers being bounded.
	PeerCount int `json:"peerCount"`
}

// NetworksResult lists networks, most failures and denials first.
type NetworksResult struct {
	Basis    Basis        `json:"basis"`
	Networks []NetworkRow `json:"networks"`
	PageInfo
}

// asnFilter is an asn parameter: one AS number (any network it originates part of), or several
// (the network of exactly those).
type asnFilter struct {
	set []uint32
}

func parseASNFilter(s string) (asnFilter, error) {
	if strings.TrimSpace(s) == "" {
		return asnFilter{}, nil
	}
	set, err := ingest.ParseASNs(s)
	if err != nil {
		return asnFilter{}, invalid("asn: %v", err)
	}
	return asnFilter{set: set}, nil
}

// matches reports whether an ASNs attribute passes the filter.
func (f asnFilter) matches(asns string) bool {
	switch len(f.set) {
	case 0:
		return true
	case 1:
		return HasASN(asns, f.set[0])
	}
	return asns == ingest.FormatASNs(f.set)
}

// constraint selects the records whose Peer passes the filter.
func (f asnFilter) constraint() []string {
	switch len(f.set) {
	case 0:
		return nil
	case 1:
		return []string{"stringListMember(" + store.StringLit(strconv.FormatUint(uint64(f.set[0]), 10)) + ", " +
			ingest.AttrPeerASNs + ", \",\")"}
	}
	return []string{ingest.AttrPeerASNs + " == " + store.StringLit(ingest.FormatASNs(f.set))}
}

// Networks groups the peer hosts' activity (as Peers counts it) by their origin AS numbers, with
// the organization and country holding each.
func (q *Querier) Networks(ctx context.Context, req NetworksRequest) (*NetworksResult, error) {
	asn, err := parseASNFilter(req.ASN)
	if err != nil {
		return nil, err
	}
	b, w, err := q.plan(req.Window, store.TablePeerDaily)
	if err != nil {
		return nil, err
	}
	var peers []summary.PeerRow
	if b.Source == SourceRaw {
		peers, err = summary.Peers(ctx, q.DB, w)
	} else {
		peers, err = summaryRows[summary.PeerRow](ctx, q, &b, "")
		peers = summary.MergePeers(peers)
	}
	if err != nil {
		return nil, err
	}
	rows := groupNetworks(peers)
	org := strings.ToLower(strings.TrimSpace(req.ASOrg))
	rows = keep(rows, func(r NetworkRow) bool {
		return asn.matches(r.ASNs) &&
			(org == "" || slices.ContainsFunc(r.ASOrgs, func(o string) bool { return strings.Contains(strings.ToLower(o), org) }))
	})
	tag, err := sortRows(networkSorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []NetworkRow{}
	}
	res := &NetworksResult{Basis: b}
	res.Networks, res.PageInfo, err = paginate(rows, req.Page, tag)
	return res, err
}

// groupNetworks adds up peer rows by their ASNs. A network's organizations and countries are as
// its latest peer saw them.
func groupNetworks(peers []summary.PeerRow) []NetworkRow {
	idx := map[string]int{}
	var out []NetworkRow
	for _, p := range peers {
		i, ok := idx[p.ASNs]
		if !ok {
			i = len(out)
			idx[p.ASNs] = i
			out = append(out, NetworkRow{})
		}
		r := &out[i]
		r.Newer(p.Network)
		r.Records += p.Records
		r.Failures += p.Failures
		r.Denials += p.Denials
		if r.First == 0 || (p.First != 0 && p.First < r.First) {
			r.First = p.First
		}
		r.Last = max(r.Last, p.Last)
		r.RateLimited += p.RateLimited
		r.PeerCount++
		r.Peers.Add(summary.Names{List: []string{p.PeerHost}})
	}
	return out
}

// HasASN reports whether an ASNs attribute ("64496,64497") lists n.
func HasASN(asns string, n uint32) bool {
	want := strconv.FormatUint(uint64(n), 10)
	return slices.Contains(strings.Split(asns, ","), want)
}

func networkTotals(r NetworkRow) summary.Totals { return r.Totals }

// networkSorter orders Networks: most failures and denials first by default.
var networkSorter = sorter[NetworkRow]{
	keys: append([]sortKey[NetworkRow]{
		byTrouble(networkTotals),
		byText("asns", func(r NetworkRow) string { return r.ASNs }),
		byText("asOrgs", func(r NetworkRow) string { return strings.Join(r.ASOrgs, ", ") }),
		byText("asCountries", func(r NetworkRow) string { return strings.Join(r.ASCountries, ", ") }),
		byCount("peers", func(r NetworkRow) int64 { return int64(r.PeerCount) }),
	}, totalsKeys(networkTotals)...),
	tie: func(a, b NetworkRow) int { return strings.Compare(a.ASNs, b.ASNs) },
}

// SortKeys are the columns a NetworksRequest sorts by, its default first.
func (NetworksRequest) SortKeys() []string { return networkSorter.Keys() }

// asOrgConstraint selects the records whose Peer's network an organization of this name holds
// (whole, ignoring case) part of.
func asOrgConstraint(s string) []string {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return []string{"stringListIMember(" + store.StringLit(ingest.EncodeNames([]string{s})) + ", " +
		ingest.AttrPeerASOrgs + ", \";\")"}
}
