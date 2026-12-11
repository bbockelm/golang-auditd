package query

import (
	"cmp"
	"slices"
	"strings"

	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/summary"
)

// Sort directions.
const (
	OrderAsc  = "asc"
	OrderDesc = "desc"
)

// SortBy asks for a listing's order: the column to sort the whole result by, and the direction.
// An empty Sort is the listing's default order; an empty Order is the column's own default
// (descending for counts and times, ascending for text). A cursor holds only for the order it was
// issued under.
type SortBy struct {
	Sort  string `json:"sort,omitempty"`
	Order string `json:"order,omitempty"`
}

// sortKey is one column a listing sorts by.
type sortKey[T any] struct {
	name string
	desc bool             // its default direction
	cmp  func(a, b T) int // ascending; nil for a listing sorted by the HTCondorDB
	// empty reports a row with no value in the column: it sorts last in either direction.
	empty func(T) bool
}

// sorter is the columns a listing sorts by, its default first, and how it breaks ties: always
// ascending, whatever the direction.
type sorter[T any] struct {
	keys []sortKey[T]
	tie  func(a, b T) int
}

// Keys are the column names, the default first.
func (s sorter[T]) Keys() []string {
	out := make([]string, len(s.keys))
	for i, k := range s.keys {
		out[i] = k.name
	}
	return out
}

// sortOrder is the order a request resolved to.
type sortOrder[T any] struct {
	key  sortKey[T]
	desc bool
}

// tag is the order as a cursor carries it.
func (o sortOrder[T]) tag() string {
	if o.desc {
		return o.key.name + "." + OrderDesc
	}
	return o.key.name + "." + OrderAsc
}

// resolve finds the column and direction req asks for.
func (s sorter[T]) resolve(req SortBy) (sortOrder[T], error) {
	k := s.keys[0]
	if name := strings.TrimSpace(req.Sort); name != "" {
		i := slices.IndexFunc(s.keys, func(k sortKey[T]) bool { return k.name == name })
		if i < 0 {
			return sortOrder[T]{}, invalid("sort %q: want one of %s", name, strings.Join(s.Keys(), ", "))
		}
		k = s.keys[i]
	}
	o := sortOrder[T]{key: k, desc: k.desc}
	switch strings.TrimSpace(req.Order) {
	case "":
	case OrderAsc:
		o.desc = false
	case OrderDesc:
		o.desc = true
	default:
		return o, invalid("order %q: want asc or desc", req.Order)
	}
	return o, nil
}

// sort orders rows as o says: rows with no value in the column last, ties by s.tie.
func (s sorter[T]) sort(rows []T, o sortOrder[T]) {
	slices.SortStableFunc(rows, func(a, b T) int {
		if o.key.empty != nil {
			ea, eb := o.key.empty(a), o.key.empty(b)
			switch {
			case ea && !eb:
				return 1
			case eb && !ea:
				return -1
			}
		}
		c := o.key.cmp(a, b)
		if o.desc {
			c = -c
		}
		if c != 0 || s.tie == nil {
			return c
		}
		return s.tie(a, b)
	})
}

// sortRows sorts a listing's whole result as req asks, and returns the tag its cursors carry.
func sortRows[T any](s sorter[T], rows []T, req SortBy) (string, error) {
	o, err := s.resolve(req)
	if err != nil {
		return "", err
	}
	s.sort(rows, o)
	return o.tag(), nil
}

// compareText orders text ignoring case, then by case.
func compareText(a, b string) int {
	if c := strings.Compare(strings.ToLower(a), strings.ToLower(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// byText is a text column: ascending by default, "" last.
func byText[T any](name string, f func(T) string) sortKey[T] {
	return sortKey[T]{name: name, cmp: func(a, b T) int { return compareText(f(a), f(b)) },
		empty: func(r T) bool { return f(r) == "" }}
}

// byNames is a name list column, ordered by the list as shown: ascending by default, empty last.
func byNames[T any](name string, f func(T) summary.Names) sortKey[T] {
	return byText(name, func(r T) string { return strings.Join(f(r).List, ", ") })
}

// byCount is a count column: descending by default.
func byCount[T any](name string, f func(T) int64) sortKey[T] {
	return sortKey[T]{name: name, desc: true, cmp: func(a, b T) int { return cmp.Compare(f(a), f(b)) }}
}

// byTime is a time column (any unit): descending by default, 0 (no time) last.
func byTime[T any](name string, f func(T) int64) sortKey[T] {
	return sortKey[T]{name: name, desc: true, cmp: func(a, b T) int { return cmp.Compare(f(a), f(b)) },
		empty: func(r T) bool { return f(r) == 0 }}
}

// byFlag is a yes-or-no column: yes first by default.
func byFlag[T any](name string, f func(T) bool) sortKey[T] {
	n := func(r T) int64 {
		if f(r) {
			return 1
		}
		return 0
	}
	return byCount(name, n)
}

// byTrouble orders by failures and denials, then records: descending by default.
func byTrouble[T any](totals func(T) summary.Totals) sortKey[T] {
	return sortKey[T]{name: "trouble", desc: true, cmp: func(a, b T) int {
		x, y := totals(a), totals(b)
		if c := cmp.Compare(x.Failures+x.Denials, y.Failures+y.Denials); c != 0 {
			return c
		}
		return cmp.Compare(x.Records, y.Records)
	}}
}

// totalsKeys are the columns of summary.Totals.
func totalsKeys[T any](totals func(T) summary.Totals) []sortKey[T] {
	return []sortKey[T]{
		byCount("records", func(r T) int64 { return totals(r).Records }),
		byCount("failures", func(r T) int64 { return totals(r).Failures }),
		byCount("denials", func(r T) int64 { return totals(r).Denials }),
		byTime("first", func(r T) int64 { return totals(r).First }),
		byTime("last", func(r T) int64 { return totals(r).Last }),
	}
}

// timeSorter is a raw listing's order: by Time, read in order from the HTCondorDB.
var timeSorter = sorter[struct{}]{keys: []sortKey[struct{}]{{name: "time", desc: true}}}

// timeOrder resolves a raw listing's order.
func timeOrder(req SortBy) (sortOrder[struct{}], error) { return timeSorter.resolve(req) }

// The listings' orders.

func sessionTotals(r summary.SessionRow) summary.Totals   { return r.Totals }
func identityTotals(r summary.IdentityRow) summary.Totals { return r.Totals }
func peerTotals(r summary.PeerRow) summary.Totals         { return r.Totals }
func actorTotals(r summary.ActorRow) summary.Totals       { return r.Totals }

// sessionSorter orders Sessions and ResumedElsewhere: latest first by default.
var sessionSorter = sorter[summary.SessionRow]{
	keys: append([]sortKey[summary.SessionRow]{
		byTime("last", func(r summary.SessionRow) int64 { return r.Last }),
		byText("sessionRef", func(r summary.SessionRow) string { return r.SessionRef }),
		byText("identity", func(r summary.SessionRow) string { return r.Identity }),
		byText("creatingPeer", func(r summary.SessionRow) string { return r.CreatingPeer }),
		byNames("peers", func(r summary.SessionRow) summary.Names { return r.Peers }),
		byNames("daemons", func(r summary.SessionRow) summary.Names { return r.Daemons }),
		byNames("elsewherePeers", func(r summary.SessionRow) summary.Names { return r.ElsewherePeers }),
		byCount("resumptions", func(r summary.SessionRow) int64 { return r.Resumptions }),
		// Ended: by how the session ended; sessions still open last.
		byText("ended", func(r summary.SessionRow) string {
			if !r.Ended {
				return ""
			}
			return cmp.Or(r.EndedReason, "yes")
		}),
	}, without(totalsKeys(sessionTotals), "last")...),
	tie: func(a, b summary.SessionRow) int { return strings.Compare(a.SessionRef, b.SessionRef) },
}

// credentialSorter orders Credentials: latest use first by default. failures counts failures and
// denials.
var credentialSorter = sorter[summary.CredentialRow]{
	keys: []sortKey[summary.CredentialRow]{
		byTime("last", func(r summary.CredentialRow) int64 { return r.Last }),
		byTime("first", func(r summary.CredentialRow) int64 { return r.First }),
		byText("credKey", func(r summary.CredentialRow) string { return r.CredKey }),
		byText("issuer", func(r summary.CredentialRow) string { return r.Issuer }),
		byText("subject", func(r summary.CredentialRow) string { return cmp.Or(r.Subject, r.CertSubject) }),
		byCount("records", func(r summary.CredentialRow) int64 { return r.Records }),
		byCount("failures", func(r summary.CredentialRow) int64 { return r.Failures + r.Denials }),
		byNames("users", func(r summary.CredentialRow) summary.Names { return r.Users }),
		byNames("hosts", func(r summary.CredentialRow) summary.Names { return r.Hosts }),
		byNames("daemons", func(r summary.CredentialRow) summary.Names { return r.Daemons }),
	},
	tie: func(a, b summary.CredentialRow) int { return strings.Compare(a.CredKey, b.CredKey) },
}

// identitySorter orders Identities: most failures and denials first by default.
var identitySorter = sorter[summary.IdentityRow]{
	keys: append([]sortKey[summary.IdentityRow]{
		byTrouble(identityTotals),
		byText("identity", func(r summary.IdentityRow) string { return r.Identity }),
		byText("establishedBy", func(r summary.IdentityRow) string { return r.EstablishedBy }),
		byNames("peers", func(r summary.IdentityRow) summary.Names { return r.Peers }),
		byNames("daemons", func(r summary.IdentityRow) summary.Names { return r.Daemons }),
	}, totalsKeys(identityTotals)...),
	tie: func(a, b summary.IdentityRow) int {
		return cmp.Or(strings.Compare(a.Identity, b.Identity), strings.Compare(a.EstablishedBy, b.EstablishedBy))
	},
}

// peerSorter orders Peers: most failures and denials first by default.
var peerSorter = sorter[summary.PeerRow]{
	keys: append([]sortKey[summary.PeerRow]{
		byTrouble(peerTotals),
		byText("peerHost", func(r summary.PeerRow) string { return r.PeerHost }),
		byNames("identities", func(r summary.PeerRow) summary.Names { return r.Identities }),
	}, totalsKeys(peerTotals)...),
	tie: func(a, b summary.PeerRow) int { return strings.Compare(a.PeerHost, b.PeerHost) },
}

// actorSorter orders Actors: latest first by default.
var actorSorter = sorter[summary.ActorRow]{
	keys: append([]sortKey[summary.ActorRow]{
		byTime("last", func(r summary.ActorRow) int64 { return r.Last }),
		byText("actor", func(r summary.ActorRow) string { return r.Actor }),
		byText("onBehalfOf", func(r summary.ActorRow) string { return r.OnBehalfOf }),
		byText("type", func(r summary.ActorRow) string { return r.Type }),
		byNames("targets", func(r summary.ActorRow) summary.Names { return r.Targets }),
	}, without(totalsKeys(actorTotals), "last")...),
	tie: func(a, b summary.ActorRow) int {
		return cmp.Or(strings.Compare(a.Actor, b.Actor), strings.Compare(a.OnBehalfOf, b.OnBehalfOf),
			strings.Compare(a.Type, b.Type))
	},
}

// failedAuthSorter orders FailedAuth: most failures first by default.
var failedAuthSorter = sorter[FailedAuthCount]{
	keys: []sortKey[FailedAuthCount]{
		byCount("total", func(r FailedAuthCount) int64 { return r.Total }),
		byText("key", func(r FailedAuthCount) string { return r.Key }),
		byCount("handshake", func(r FailedAuthCount) int64 { return r.Handshake }),
		byCount("auth", func(r FailedAuthCount) int64 { return r.Auth }),
		byCount("authz", func(r FailedAuthCount) int64 { return r.Authz }),
	},
	tie: func(a, b FailedAuthCount) int { return strings.Compare(a.Key, b.Key) },
}

// daemonSorter orders Versions' daemons: by key by default. version compares versions, not
// text; os is the OS and architecture.
var daemonSorter = sorter[inventory.Daemon]{
	keys: []sortKey[inventory.Daemon]{
		byText("key", func(d inventory.Daemon) string { return d.Key }),
		byText("machine", func(d inventory.Daemon) string { return d.Machine }),
		{name: "version", cmp: func(a, b inventory.Daemon) int {
			return cmp.Or(inventory.CompareVersions(a.Version, b.Version),
				inventory.CompareVersions(a.GolangHTCondorVersion, b.GolangHTCondorVersion))
		}, empty: func(d inventory.Daemon) bool { return d.Version == "" }},
		byText("os", func(d inventory.Daemon) string { return strings.TrimSpace(d.OS + " " + d.Arch) }),
		byFlag("auditStream", func(d inventory.Daemon) bool { return d.AuditStream }),
		byTime("lastSeen", func(d inventory.Daemon) int64 { return d.LastSeen }),
	},
	tie: func(a, b inventory.Daemon) int { return strings.Compare(a.Key, b.Key) },
}

// without is keys less the one named name.
func without[T any](keys []sortKey[T], name string) []sortKey[T] {
	return slices.DeleteFunc(keys, func(k sortKey[T]) bool { return k.name == name })
}

// SortKeys are the columns a FailedAuthRequest sorts by, its default first.
func (FailedAuthRequest) SortKeys() []string { return failedAuthSorter.Keys() }

// SortKeys are the columns a PeersRequest sorts by, its default first.
func (PeersRequest) SortKeys() []string { return peerSorter.Keys() }

// SortKeys are the columns a IdentitiesRequest sorts by, its default first.
func (IdentitiesRequest) SortKeys() []string { return identitySorter.Keys() }

// SortKeys are the columns a ActorsRequest sorts by, its default first.
func (ActorsRequest) SortKeys() []string { return actorSorter.Keys() }

// SortKeys are the columns a ResumedElsewhereRequest sorts by, its default first.
func (ResumedElsewhereRequest) SortKeys() []string { return sessionSorter.Keys() }

// SortKeys are the columns a SessionsRequest sorts by, its default first.
func (SessionsRequest) SortKeys() []string { return sessionSorter.Keys() }

// SortKeys are the columns a CredentialsRequest sorts by, its default first.
func (CredentialsRequest) SortKeys() []string { return credentialSorter.Keys() }

// SortKeys are the columns a VersionsRequest sorts by, its default first.
func (VersionsRequest) SortKeys() []string { return daemonSorter.Keys() }

// SortKeys are the columns a EventsRequest sorts by, its default first.
func (EventsRequest) SortKeys() []string { return timeSorter.Keys() }

// SortKeys are the columns a SearchRequest sorts by, its default first.
func (SearchRequest) SortKeys() []string { return timeSorter.Keys() }

// SortKeys are the columns a ChangesRequest sorts by, its default first.
func (ChangesRequest) SortKeys() []string { return timeSorter.Keys() }
