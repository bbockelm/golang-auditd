package summary

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/PelicanPlatform/classad/classad"
)

// MaxList bounds the names a summary row lists (peers, daemons, users, targets). A row that saw
// more keeps the first MaxList in sorted order and sets the list's Truncated flag.
const MaxList = 64

// Count is the records of one (Type, Outcome, Reason) within a summary row.
type Count struct {
	Type    string `classad:"Type,omitempty" json:"type,omitempty"`
	Outcome string `classad:"Outcome,omitempty" json:"outcome,omitempty"`
	Reason  string `classad:"Reason,omitempty" json:"reason,omitempty"`
	Records int64  `classad:"Records" json:"records"`
	// RateLimited counts events of this kind the source's rate limit kept out of its journal:
	// they occurred, and only their number was recorded (in audit.dropped records).
	RateLimited int64 `classad:"RateLimited,omitempty" json:"rateLimited,omitempty"`
}

// Events is every event of the kind: those recorded and those only counted.
func (c Count) Events() int64 { return c.Records + c.RateLimited }

// OpeningCount is the failed handshakes whose opening bytes were read as one protocol.
type OpeningCount struct {
	Protocol string `classad:"Protocol" json:"protocol"`
	Records  int64  `classad:"Records" json:"records"`
}

// MergeOpenings adds b's counts to a's, most first.
func MergeOpenings(a, b []OpeningCount) []OpeningCount { return mergeOpenings(a, b) }

func mergeOpenings(a, b []OpeningCount) []OpeningCount {
	idx := map[string]int{}
	out := append([]OpeningCount(nil), a...)
	for i, o := range out {
		idx[o.Protocol] = i
	}
	for _, o := range b {
		if i, ok := idx[o.Protocol]; ok {
			out[i].Records += o.Records
		} else {
			idx[o.Protocol] = len(out)
			out = append(out, o)
		}
	}
	sortOpenings(out)
	return out
}

// SortOpenings orders counts most first, and returns them.
func SortOpenings(os []OpeningCount) []OpeningCount {
	sortOpenings(os)
	return os
}

func sortOpenings(os []OpeningCount) {
	sort.Slice(os, func(i, j int) bool {
		if os[i].Records != os[j].Records {
			return os[i].Records > os[j].Records
		}
		return os[i].Protocol < os[j].Protocol
	})
}

// Names is a bounded, sorted set of names.
type Names struct {
	List      []string `classad:"List" json:"list"`
	Truncated bool     `classad:"Truncated" json:"truncated,omitempty"`
}

// Add merges o into n.
func (n *Names) Add(o Names) {
	n.List = append(n.List, o.List...)
	n.Truncated = n.Truncated || o.Truncated
	n.finish()
}

// AddName adds one name ("" is skipped).
func (n *Names) AddName(s string) {
	if s != "" {
		n.List = append(n.List, s)
	}
}

func (n *Names) finish() {
	slices.Sort(n.List)
	n.List = slices.Compact(n.List)
	if len(n.List) > MaxList {
		n.List, n.Truncated = n.List[:MaxList], true
	}
	if n.List == nil {
		n.List = []string{}
	}
}

// HourlyRow is one row of audit_hourly: the records of one hour with one (Type, Outcome, Reason,
// Subsys, Host).
type HourlyRow struct {
	Period  int64  `classad:"Period" json:"period"`
	Type    string `classad:"Type,omitempty" json:"type,omitempty"`
	Outcome string `classad:"Outcome,omitempty" json:"outcome,omitempty"`
	Reason  string `classad:"Reason,omitempty" json:"reason,omitempty"`
	Subsys  string `classad:"Subsys,omitempty" json:"subsys,omitempty"`
	Host    string `classad:"Host,omitempty" json:"host,omitempty"`
	// Opening is the protocol of the opening bytes of failed handshakes (OpeningProtocol).
	Opening string `classad:"OpeningProtocol,omitempty" json:"openingProtocol,omitempty"`
	// Records counts rows; Events counts the events they stand for (SampleWeight, else 1), and
	// the events the source's rate limit only counted (RateLimited).
	Records     int64 `classad:"Records" json:"records"`
	Events      int64 `classad:"Events" json:"events"`
	RateLimited int64 `classad:"RateLimited,omitempty" json:"rateLimited,omitempty"`
}

// Totals are the counts and times every per-day row carries.
type Totals struct {
	Records  int64 `classad:"Records" json:"records"`
	Failures int64 `classad:"Failures" json:"failures"`
	Denials  int64 `classad:"Denials" json:"denials"`
	// First and Last are the event times (Unix nanoseconds) of the earliest and latest record.
	First int64 `classad:"First" json:"first"`
	Last  int64 `classad:"Last" json:"last"`
}

func (t *Totals) add(o Totals) {
	t.Records += o.Records
	t.Failures += o.Failures
	t.Denials += o.Denials
	t.First = minTime(t.First, o.First)
	t.Last = max(t.Last, o.Last)
}

// observe counts n records with outcome, seen from first to last.
func (t *Totals) observe(outcome string, n, first, last int64) {
	t.Records += n
	switch outcome {
	case "failure":
		t.Failures += n
	case "denied":
		t.Denials += n
	}
	t.First = minTime(t.First, first)
	t.Last = max(t.Last, last)
}

func minTime(a, b int64) int64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return min(a, b)
}

// PeerRow is one row of audit_peer_daily: one peer host's records on one day.
//
// Failures and Denials include the events the source's rate limit kept out of its journal;
// RateLimited is how many of them that is (by kind in Counts). Records counts rows, and the
// audit.dropped rows that carry those counts are not among them.
type PeerRow struct {
	Period   int64  `classad:"Period" json:"period"`
	PeerHost string `classad:"PeerHost" json:"peerHost"`
	Totals
	RateLimited int64   `classad:"RateLimited,omitempty" json:"rateLimited,omitempty"`
	Counts      []Count `classad:"Counts" json:"counts"`
	Identities  Names   `classad:"Identities" json:"identities"`
	// Openings counts the peer's failed handshakes by the protocol of their opening bytes.
	Openings []OpeningCount `classad:"Openings,omitempty" json:"openings,omitempty"`
	// Network is the peer's network as its latest enriched record of the period names it (its
	// PeerASNs, PeerASOrgs and PeerASCountries); empty when no record was enriched.
	Network
}

// Network is a peer's origin AS numbers (ingest's PeerASNs: ascending, comma separated), and the
// organization holding each and its country (lists in the same order; "" where not known; absent
// when no organization data named any).
type Network struct {
	ASNs        string   `classad:"ASNs,omitempty" json:"asns,omitempty"`
	ASOrgs      []string `classad:"ASOrgs,omitempty" json:"asOrgs,omitempty"`
	ASCountries []string `classad:"ASCountries,omitempty" json:"asCountries,omitempty"`
	// Seen is the event time (Unix nanoseconds) of the latest record naming it.
	Seen int64 `classad:"NetworkSeen,omitempty" json:"-"`
}

// Newer keeps o when it was seen later. Of two seen at the same time, the one whose ASNs, then
// organizations, then countries sort later is kept, whatever the order they come in.
func (n *Network) Newer(o Network) {
	if o.ASNs == "" {
		return
	}
	if n.ASNs == "" || o.Seen > n.Seen || (o.Seen == n.Seen && o.key() > n.key()) {
		*n = o
	}
}

func (n Network) key() string {
	return n.ASNs + "\x1f" + strings.Join(n.ASOrgs, "\x1e") + "\x1f" + strings.Join(n.ASCountries, "\x1e")
}

// IdentityRow is one row of audit_identity_daily: the records on one day that name one identity,
// established one way. The identity is the record's Identity (User, else AuthenticatedAs), with
// EstablishedBy "authentication"; else its Actor, with EstablishedBy "actor" (see
// ingest.RecordIdentity).
type IdentityRow struct {
	Period   int64  `classad:"Period" json:"period"`
	Identity string `classad:"Identity" json:"identity"`
	// EstablishedBy is how the records named the identity: ingest.EstablishedByAuthentication or
	// ingest.EstablishedByActor.
	EstablishedBy string `classad:"EstablishedBy" json:"establishedBy"`
	Totals
	Counts  []Count `classad:"Counts" json:"counts"`
	Peers   Names   `classad:"Peers" json:"peers"`
	Daemons Names   `classad:"Daemons" json:"daemons"`
}

// CredentialRow is one row of audit_credential_daily: one credential's uses on one day.
type CredentialRow struct {
	Period      int64  `classad:"Period" json:"period"`
	CredKey     string `classad:"CredKey" json:"credKey"`
	Issuer      string `classad:"Issuer,omitempty" json:"issuer,omitempty"`
	Subject     string `classad:"Subject,omitempty" json:"subject,omitempty"`
	KeyID       string `classad:"KeyId,omitempty" json:"keyId,omitempty"`
	Jti         string `classad:"Jti,omitempty" json:"jti,omitempty"`
	CertSHA256  string `classad:"CertSHA256,omitempty" json:"certSHA256,omitempty"`
	CertSubject string `classad:"CertSubject,omitempty" json:"certSubject,omitempty"`
	Totals
	Hosts   Names `classad:"Hosts" json:"hosts"`
	Daemons Names `classad:"Daemons" json:"daemons"`
	Users   Names `classad:"Users" json:"users"`
}

// SessionRow is one row of audit_session_index: one session's records on one day. A session
// active on several days has a row for each; Merge joins them.
type SessionRow struct {
	Period     int64  `classad:"Period" json:"period"`
	SessionRef string `classad:"SessionRef" json:"sessionRef"`
	Identity   string `classad:"Identity,omitempty" json:"identity,omitempty"`
	// CreatingPeer is the host the session was created from: the peer of an inbound
	// session.created, else the SessionPeer of an inbound session.resumed.
	CreatingPeer string `classad:"CreatingPeer,omitempty" json:"creatingPeer,omitempty"`
	Totals
	Peers          Names  `classad:"Peers" json:"peers"`
	Daemons        Names  `classad:"Daemons" json:"daemons"`
	Resumptions    int64  `classad:"Resumptions" json:"resumptions"`
	ResumeFailures int64  `classad:"ResumeFailures" json:"resumeFailures"`
	Ended          bool   `classad:"Ended" json:"ended"`
	EndedReason    string `classad:"EndedReason,omitempty" json:"endedReason,omitempty"`
	// ResumedElsewhere is set when an inbound session.resumed came from a host other than the
	// one the session was created from; ElsewherePeers are those hosts.
	ResumedElsewhere bool  `classad:"ResumedElsewhere" json:"resumedElsewhere"`
	ElsewherePeers   Names `classad:"ElsewherePeers" json:"elsewherePeers"`
}

// ActorRow is one row of audit_actor_daily: one (Actor, OnBehalfOf, Type) of app.* events on one
// day.
type ActorRow struct {
	Period     int64  `classad:"Period" json:"period"`
	Actor      string `classad:"Actor,omitempty" json:"actor,omitempty"`
	OnBehalfOf string `classad:"OnBehalfOf,omitempty" json:"onBehalfOf,omitempty"`
	Type       string `classad:"Type" json:"type"`
	Totals
	Targets Names `classad:"Targets" json:"targets"`
}

// rowKey is a summary row's key in its table: a digest of the table, the period and the row's
// group, so a recomputed row replaces the one before it. Each part is length-prefixed: parts come
// from records (an Actor, a Type), and no choice of them makes two groups' keys the same.
//
// Changing how keys are made needs no table Version: a period is written whole, and its rows under
// keys no longer made are removed then (see writePeriod); rows are read by Period, not by key.
func rowKey(table string, period int64, parts ...string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x1f%d", table, period)
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "\x1f%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// totalsAttrs are the attributes of Totals, which a row carries at its top level.
var totalsAttrs = []string{"Records", "Failures", "Denials", "First", "Last"}

// toAd renders a row as a ClassAd, with an embedded Totals' attributes at the top level.
func toAd(v any) (*classad.ClassAd, error) {
	text, err := classad.Marshal(v)
	if err != nil {
		return nil, err
	}
	ad, err := classad.Parse(text)
	if err != nil {
		return nil, err
	}
	if nested, err := ad.EvaluateAttr("Totals").ClassAdValue(); err == nil && nested != nil {
		for _, name := range nested.GetAttributes() {
			if e, ok := nested.Lookup(name); ok {
				ad.InsertExpr(name, e)
			}
		}
		ad.Delete("Totals")
	}
	return ad, nil
}

// fromAd reads a row back; v is a pointer to a row type.
func fromAd(ad *classad.ClassAd, v any) error {
	c, err := classad.Parse(ad.String())
	if err != nil {
		return err
	}
	nested := classad.New()
	for _, name := range totalsAttrs {
		if e, ok := c.Lookup(name); ok {
			nested.InsertExpr(name, e)
		}
	}
	c.InsertAttrClassAd("Totals", nested)
	return classad.Unmarshal(c.String(), v)
}

// lower folds a name for comparison.
func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
