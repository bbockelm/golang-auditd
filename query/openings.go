package query

import (
	"context"
	"strings"

	cedaraudit "github.com/htcondor/cedar/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// Protocols are the protocols an opening is read as (OpeningProtocol), in the order they are
// tried.
func Protocols() []string { return ingest.Protocols() }

// OpeningsRequest asks what clients that do not speak CEDAR opened connections with: failed
// handshakes by the protocol of their first bytes (OpeningProtocol), overall and per peer host.
// Protocol keeps one protocol; Peer one host.
type OpeningsRequest struct {
	Window
	Protocol string `json:"protocol,omitempty"`
	Peer     string `json:"peer,omitempty"`
	SortBy
	Page
}

// PeerOpenings is one peer host's failed handshakes by opening protocol. RateLimited counts its
// failed handshakes the sources' rate limits only counted: their bytes were not kept, so they
// are in no protocol.
type PeerOpenings struct {
	PeerHost    string                 `json:"peerHost"`
	Total       int64                  `json:"total"`
	Openings    []summary.OpeningCount `json:"openings"`
	RateLimited int64                  `json:"rateLimited,omitempty"`
	First       int64                  `json:"first"` // Unix nanoseconds
	Last        int64                  `json:"last"`
}

// OpeningsResult is the protocols, most first, and the peers that sent them, most first.
type OpeningsResult struct {
	Basis     Basis                  `json:"basis"`
	Protocols []summary.OpeningCount `json:"protocols"`
	Peers     []PeerOpenings         `json:"peers"`
	PageInfo
}

// Openings counts failed handshakes by opening protocol, from audit_peer_daily or raw records.
func (q *Querier) Openings(ctx context.Context, req OpeningsRequest) (*OpeningsResult, error) {
	b, w, err := q.plan(req.Window, store.TablePeerDaily)
	if err != nil {
		return nil, err
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	peer := strings.ToLower(strings.TrimSpace(req.Peer))
	var rows []summary.PeerRow
	if b.Source == SourceRaw {
		rows, err = summary.Peers(ctx, q.DB, w)
	} else {
		c := ""
		if peer != "" {
			c = ingest.AttrPeerHost + " == " + store.StringLit(peer)
		}
		rows, err = summaryRows[summary.PeerRow](ctx, q, &b, c)
		rows = summary.MergePeers(rows)
	}
	if err != nil {
		return nil, err
	}
	res := &OpeningsResult{Basis: b, Protocols: []summary.OpeningCount{}}
	var peers []PeerOpenings
	var all []summary.OpeningCount
	for _, r := range rows {
		if peer != "" && !strings.EqualFold(r.PeerHost, peer) {
			continue
		}
		p := PeerOpenings{PeerHost: r.PeerHost, First: r.First, Last: r.Last, Openings: []summary.OpeningCount{}}
		for _, o := range r.Openings {
			if protocol == "" || o.Protocol == protocol {
				p.Openings = append(p.Openings, o)
				p.Total += o.Records
			}
		}
		if p.Total == 0 {
			continue
		}
		for _, c := range r.Counts {
			if c.Type == string(cedaraudit.HandshakeFailed) {
				p.RateLimited += c.RateLimited
			}
		}
		all = summary.MergeOpenings(all, p.Openings)
		peers = append(peers, p)
	}
	if all != nil {
		res.Protocols = all
	}
	if peers == nil {
		peers = []PeerOpenings{}
	}
	tag, err := sortRows(openingsSorter, peers, req.SortBy)
	if err != nil {
		return nil, err
	}
	res.Peers, res.PageInfo, err = paginate(peers, req.Page, tag)
	return res, err
}

// openingsSorter orders Openings' peers: most openings first by default. protocols sorts by the
// protocol names joined, most first.
var openingsSorter = sorter[PeerOpenings]{
	keys: []sortKey[PeerOpenings]{
		byCount("total", func(r PeerOpenings) int64 { return r.Total }),
		byText("peerHost", func(r PeerOpenings) string { return r.PeerHost }),
		byText("protocols", func(r PeerOpenings) string {
			names := make([]string, len(r.Openings))
			for i, o := range r.Openings {
				names[i] = o.Protocol
			}
			return strings.Join(names, ",")
		}),
		byCount("rateLimited", func(r PeerOpenings) int64 { return r.RateLimited }),
		byTime("first", func(r PeerOpenings) int64 { return r.First }),
		byTime("last", func(r PeerOpenings) int64 { return r.Last }),
	},
	tie: func(a, b PeerOpenings) int { return strings.Compare(a.PeerHost, b.PeerHost) },
}

// SortKeys are the columns Openings sorts its peers by, the default first.
func (OpeningsRequest) SortKeys() []string { return openingsSorter.Keys() }
