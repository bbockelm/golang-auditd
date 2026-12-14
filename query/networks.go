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
// ("AS64496" or "64496"); ASOrg those whose organization name contains the text (ignoring case).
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

// Networks groups the peer hosts' activity (as Peers counts it) by their origin AS numbers, with
// the organization and country holding them.
func (q *Querier) Networks(ctx context.Context, req NetworksRequest) (*NetworksResult, error) {
	var asn uint32
	if s := strings.TrimSpace(req.ASN); s != "" {
		n, err := ingest.ParseASN(s)
		if err != nil {
			return nil, invalid("asn: %v", err)
		}
		asn = n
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
		return (asn == 0 || HasASN(r.ASNs, asn)) && (org == "" || strings.Contains(strings.ToLower(r.ASOrg), org))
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

// groupNetworks adds up peer rows by their ASNs.
func groupNetworks(peers []summary.PeerRow) []NetworkRow {
	idx := map[string]int{}
	var out []NetworkRow
	for _, p := range peers {
		i, ok := idx[p.ASNs]
		if !ok {
			i = len(out)
			idx[p.ASNs] = i
			out = append(out, NetworkRow{Network: summary.Network{ASNs: p.ASNs}})
		}
		r := &out[i]
		// The organization and country as the latest peer saw them.
		if p.Seen >= r.Seen {
			r.Network = p.Network
		}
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
		byText("asOrg", func(r NetworkRow) string { return r.ASOrg }),
		byText("asCountry", func(r NetworkRow) string { return r.ASCountry }),
		byCount("peers", func(r NetworkRow) int64 { return int64(r.PeerCount) }),
	}, totalsKeys(networkTotals)...),
	tie: func(a, b NetworkRow) int { return strings.Compare(a.ASNs, b.ASNs) },
}

// SortKeys are the columns a NetworksRequest sorts by, its default first.
func (NetworksRequest) SortKeys() []string { return networkSorter.Keys() }

// asnConstraint selects the records whose Peer one of the AS numbers in s originates ("AS64496"
// or "64496").
func asnConstraint(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	n, err := ingest.ParseASN(s)
	if err != nil {
		return nil, invalid("asn: %v", err)
	}
	return []string{"stringListMember(" + store.StringLit(strconv.FormatUint(uint64(n), 10)) + ", " +
		ingest.AttrPeerASNs + ", \",\")"}, nil
}
