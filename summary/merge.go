package summary

import (
	"fmt"
	"sort"
	"strings"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/ingest"
)

// The Merge functions join rows of several periods into one row per group, with Period 0: counts
// add, First and Last widen, and name lists are unioned (still bounded by MaxList).

func mergeCounts(a, b []Count) []Count {
	idx := map[string]int{}
	out := append([]Count(nil), a...)
	for i, c := range out {
		idx[c.Type+"\x1f"+c.Outcome+"\x1f"+c.Reason] = i
	}
	for _, c := range b {
		k := c.Type + "\x1f" + c.Outcome + "\x1f" + c.Reason
		if i, ok := idx[k]; ok {
			out[i].Records += c.Records
			out[i].RateLimited += c.RateLimited
		} else {
			idx[k] = len(out)
			out = append(out, c)
		}
	}
	sortCounts(out)
	return out
}

func mergeBy[T any](rows []T, key func(T) string, merge func(*T, T)) []T {
	idx := map[string]int{}
	var out []T
	for _, r := range rows {
		k := key(r)
		if i, ok := idx[k]; ok {
			merge(&out[i], r)
			continue
		}
		idx[k] = len(out)
		out = append(out, r)
	}
	return out
}

// MergeHourly joins hourly rows by (Type, Outcome, Reason, Subsys, Host, OpeningProtocol).
func MergeHourly(rows []HourlyRow) []HourlyRow {
	out := mergeBy(rows, hourlyKey, func(a *HourlyRow, b HourlyRow) {
		a.Records += b.Records
		a.Events += b.Events
		a.RateLimited += b.RateLimited
	})
	for i := range out {
		out[i].Period = 0
	}
	return out
}

// MergePeers joins peer rows by PeerHost.
func MergePeers(rows []PeerRow) []PeerRow {
	out := mergeBy(rows, func(r PeerRow) string { return r.PeerHost }, func(a *PeerRow, b PeerRow) {
		a.add(b.Totals)
		a.RateLimited += b.RateLimited
		a.Counts = mergeCounts(a.Counts, b.Counts)
		a.Identities.Add(b.Identities)
		a.Openings = mergeOpenings(a.Openings, b.Openings)
		a.newer(b.Network)
	})
	for i := range out {
		out[i].Period = 0
	}
	return out
}

// MergeIdentities joins identity rows by Identity and EstablishedBy. A row with no EstablishedBy,
// stored before it existed, is one authentication established.
func MergeIdentities(rows []IdentityRow) []IdentityRow {
	for i := range rows {
		if rows[i].EstablishedBy == "" {
			rows[i].EstablishedBy = ingest.EstablishedByAuthentication
		}
	}
	out := mergeBy(rows, identityKey, func(a *IdentityRow, b IdentityRow) {
		a.add(b.Totals)
		a.Counts = mergeCounts(a.Counts, b.Counts)
		a.Peers.Add(b.Peers)
		a.Daemons.Add(b.Daemons)
	})
	for i := range out {
		out[i].Period = 0
	}
	return out
}

// MergeCredentials joins credential rows by CredKey.
func MergeCredentials(rows []CredentialRow) []CredentialRow {
	out := mergeBy(rows, func(r CredentialRow) string { return r.CredKey }, func(a *CredentialRow, b CredentialRow) {
		a.add(b.Totals)
		a.Hosts.Add(b.Hosts)
		a.Daemons.Add(b.Daemons)
		a.Users.Add(b.Users)
		fill(&a.Issuer, b.Issuer)
		fill(&a.Subject, b.Subject)
		fill(&a.KeyID, b.KeyID)
		fill(&a.Jti, b.Jti)
		fill(&a.CertSHA256, b.CertSHA256)
		fill(&a.CertSubject, b.CertSubject)
	})
	for i := range out {
		out[i].Period = 0
	}
	return out
}

func fill(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

// MergeSessions joins a session's daily rows by SessionRef. The creating peer and identity come
// from the earliest row that has them.
func MergeSessions(rows []SessionRow) []SessionRow {
	sorted := append([]SessionRow(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Period < sorted[j].Period })
	out := mergeBy(sorted, func(r SessionRow) string { return r.SessionRef }, func(a *SessionRow, b SessionRow) {
		a.add(b.Totals)
		fill(&a.Identity, b.Identity)
		fill(&a.CreatingPeer, b.CreatingPeer)
		a.Peers.Add(b.Peers)
		a.Daemons.Add(b.Daemons)
		a.Resumptions += b.Resumptions
		a.ResumeFailures += b.ResumeFailures
		if b.Ended {
			a.Ended = true
			a.EndedReason = b.EndedReason
		}
		a.ResumedElsewhere = a.ResumedElsewhere || b.ResumedElsewhere
		a.ElsewherePeers.Add(b.ElsewherePeers)
	})
	for i := range out {
		out[i].Period = 0
	}
	return out
}

// MergeActors joins actor rows by (Actor, OnBehalfOf, Type).
func MergeActors(rows []ActorRow) []ActorRow {
	out := mergeBy(rows, actorKey, func(a *ActorRow, b ActorRow) {
		a.add(b.Totals)
		a.Targets.Add(b.Targets)
	})
	for i := range out {
		out[i].Period = 0
	}
	return out
}

// Decode reads summary rows of type T (one of the row types) from their ClassAds.
func Decode[T any](ads []*classad.ClassAd) ([]T, error) {
	out := make([]T, 0, len(ads))
	for _, ad := range ads {
		var v T
		if err := fromAd(ad, &v); err != nil {
			return nil, fmt.Errorf("reading a summary row: %w", err)
		}
		out = append(out, v)
	}
	return out, nil
}

// PeriodConstraint selects the summary rows of the periods that start in [from, to) (Unix
// seconds).
func PeriodConstraint(from, to int64) string {
	var parts []string
	if from > 0 {
		parts = append(parts, fmt.Sprintf("Period >= %d", from))
	}
	if to > 0 {
		parts = append(parts, fmt.Sprintf("Period < %d", to))
	}
	if len(parts) == 0 {
		return "true"
	}
	return strings.Join(parts, " && ")
}
