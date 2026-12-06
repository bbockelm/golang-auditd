package summary

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// AggDB is the part of *dbrpc.Client the summaries are computed with: server-side aggregates
// over the audit archive.
type AggDB interface {
	ArchiveAggregateBucketed(ctx context.Context, name, constraint string, groups []dbrpc.GroupCol, aggs []dbrpc.AggSpec) ([]dbrpc.AggRow, error)
}

// Window is a half-open range of event times, [From, To).
type Window struct {
	From, To time.Time
}

// Constraint selects the audit rows whose Time is in the window.
func (w Window) Constraint() string {
	return fmt.Sprintf("%s >= %d && %s < %d", audit.AttrTime, w.From.UnixNano(), audit.AttrTime, w.To.UnixNano())
}

// Outcomes counted as failures and denials.
const (
	OutcomeFailure = string(cedaraudit.Failure)
	OutcomeDenied  = string(cedaraudit.Denied)
)

// Session event types.
var sessionTypes = []string{string(cedaraudit.SessionCreated), string(cedaraudit.SessionResumed),
	string(cedaraudit.SessionResumeFailed), string(cedaraudit.SessionImported), string(cedaraudit.SessionEnded)}

type aggRow struct {
	g []string // group values; undefined is ""
	v []int64  // aggregate values; undefined is 0
}

var (
	countAll = dbrpc.AggSpec{Func: dbrpc.AggCount, Arg: "*"}
	minTimeA = dbrpc.AggSpec{Func: dbrpc.AggMin, Arg: audit.AttrTime}
	maxTimeA = dbrpc.AggSpec{Func: dbrpc.AggMax, Arg: audit.AttrTime}
)

// aggregate runs one GROUP BY over the audit archive.
func aggregate(ctx context.Context, db AggDB, constraint string, groups []string, aggs ...dbrpc.AggSpec) ([]aggRow, error) {
	cols := make([]dbrpc.GroupCol, len(groups))
	for i, g := range groups {
		cols[i] = dbrpc.GroupCol{Attr: g}
	}
	return aggregateCols(ctx, db, constraint, cols, aggs...)
}

func aggregateCols(ctx context.Context, db AggDB, constraint string, cols []dbrpc.GroupCol, aggs ...dbrpc.AggSpec) ([]aggRow, error) {
	rows, err := db.ArchiveAggregateBucketed(ctx, store.TableAudit, constraint, cols, aggs)
	if err != nil {
		return nil, err
	}
	out := make([]aggRow, 0, len(rows))
	for _, r := range rows {
		if len(r.Group) != len(cols) || len(r.Values) != len(aggs) {
			return nil, errors.New("unexpected aggregate shape")
		}
		a := aggRow{g: make([]string, len(r.Group)), v: make([]int64, len(r.Values))}
		for i, g := range r.Group {
			a.g[i] = Unquote(g)
		}
		for i, v := range r.Values {
			a.v[i] = ParseInt(v)
		}
		out = append(out, a)
	}
	return out, nil
}

// Unquote reads an aggregate's group value: a quoted string is unquoted, and undefined and error
// are "".
func Unquote(v string) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "", "undefined", "error":
		return ""
	}
	if s, err := strconv.Unquote(v); err == nil {
		return s
	}
	return v
}

// ParseInt reads an aggregate's value as an integer; undefined, and anything else that is not a
// number, is 0.
func ParseInt(v string) int64 {
	v = strings.TrimSpace(v)
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return int64(f)
	}
	return 0
}

func defined(attr string) string { return attr + " =!= undefined" }

func and(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, "("+p+")")
		}
	}
	return strings.Join(nonEmpty, " && ")
}

// oneOf selects rows whose attr is one of vals.
func oneOf(attr string, vals []string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = attr + " == " + store.StringLit(v)
	}
	return strings.Join(parts, " || ")
}

// Hourly computes the audit_hourly rows of a window: records by (Type, Outcome, Reason, Subsys,
// Host).
func Hourly(ctx context.Context, db AggDB, w Window) ([]HourlyRow, error) {
	rows, err := aggregate(ctx, db, w.Constraint(),
		[]string{audit.AttrType, audit.AttrOutcome, audit.AttrReason, audit.AttrSubsys, audit.AttrHost},
		countAll,
		dbrpc.AggSpec{Func: dbrpc.AggSum, Arg: audit.AttrSampleWeight},
		dbrpc.AggSpec{Func: dbrpc.AggCount, Arg: "*", Filter: audit.AttrSampleWeight + " is undefined"})
	if err != nil {
		return nil, err
	}
	out := make([]HourlyRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, HourlyRow{Type: r.g[0], Outcome: r.g[1], Reason: r.g[2], Subsys: r.g[3], Host: r.g[4],
			Records: r.v[0], Events: r.v[1] + r.v[2]})
	}
	sort.Slice(out, func(i, j int) bool { return hourlyKey(out[i]) < hourlyKey(out[j]) })
	return out, nil
}

func hourlyKey(r HourlyRow) string {
	return strings.Join([]string{r.Type, r.Outcome, r.Reason, r.Subsys, r.Host}, "\x1f")
}

// countsBy runs the (key, Type, Outcome, Reason) aggregate every per-day row starts from, and
// returns per key its totals and counts.
func countsBy(ctx context.Context, db AggDB, constraint, keyAttr string, withReason bool) (map[string]*Totals, map[string][]Count, error) {
	groups := []string{keyAttr, audit.AttrType, audit.AttrOutcome}
	if withReason {
		groups = append(groups, audit.AttrReason)
	}
	rows, err := aggregate(ctx, db, constraint, groups, countAll, minTimeA, maxTimeA)
	if err != nil {
		return nil, nil, err
	}
	totals := map[string]*Totals{}
	counts := map[string][]Count{}
	for _, r := range rows {
		t := totals[r.g[0]]
		if t == nil {
			t = &Totals{}
			totals[r.g[0]] = t
		}
		t.observe(r.g[2], r.v[0], r.v[1], r.v[2])
		c := Count{Type: r.g[1], Outcome: r.g[2], Records: r.v[0]}
		if withReason {
			c.Reason = r.g[3]
		}
		counts[r.g[0]] = append(counts[r.g[0]], c)
	}
	for k := range counts {
		sortCounts(counts[k])
	}
	return totals, counts, nil
}

func sortCounts(cs []Count) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Records != cs[j].Records {
			return cs[i].Records > cs[j].Records
		}
		a, b := cs[i].Type+"\x1f"+cs[i].Outcome+"\x1f"+cs[i].Reason, cs[j].Type+"\x1f"+cs[j].Outcome+"\x1f"+cs[j].Reason
		return a < b
	})
}

// namesBy returns, per key, the values of attr that rows with that key carry.
func namesBy(ctx context.Context, db AggDB, constraint string, keyAttrs []string, attr string) (map[string]*Names, error) {
	rows, err := aggregate(ctx, db, constraint, append(append([]string(nil), keyAttrs...), attr), countAll)
	if err != nil {
		return nil, err
	}
	out := map[string]*Names{}
	for _, r := range rows {
		k := strings.Join(r.g[:len(keyAttrs)], "\x1f")
		n := out[k]
		if n == nil {
			n = &Names{}
			out[k] = n
		}
		n.AddName(r.g[len(keyAttrs)])
	}
	for _, n := range out {
		n.finish()
	}
	return out, nil
}

func names(m map[string]*Names, k string) Names {
	if n := m[k]; n != nil {
		return *n
	}
	return Names{List: []string{}}
}

// Peers computes the audit_peer_daily rows of a window: per peer host, its records by Type,
// Outcome and Reason, and the identities seen from it.
func Peers(ctx context.Context, db AggDB, w Window) ([]PeerRow, error) {
	c := and(w.Constraint(), defined(ingest.AttrPeerHost))
	totals, counts, err := countsBy(ctx, db, c, ingest.AttrPeerHost, true)
	if err != nil {
		return nil, err
	}
	ids, err := namesBy(ctx, db, c, []string{ingest.AttrPeerHost}, ingest.AttrIdentity)
	if err != nil {
		return nil, err
	}
	out := make([]PeerRow, 0, len(totals))
	for k, t := range totals {
		out = append(out, PeerRow{PeerHost: k, Totals: *t, Counts: counts[k], Identities: names(ids, k)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerHost < out[j].PeerHost })
	return out, nil
}

// Identities computes the audit_identity_daily rows of a window: per identity, its records by
// Type and Outcome, and the peers and daemons it was seen at.
func Identities(ctx context.Context, db AggDB, w Window) ([]IdentityRow, error) {
	c := and(w.Constraint(), defined(ingest.AttrIdentity))
	totals, counts, err := countsBy(ctx, db, c, ingest.AttrIdentity, false)
	if err != nil {
		return nil, err
	}
	peers, err := namesBy(ctx, db, c, []string{ingest.AttrIdentity}, ingest.AttrPeerHost)
	if err != nil {
		return nil, err
	}
	daemons, err := namesBy(ctx, db, c, []string{ingest.AttrIdentity}, ingest.AttrSource)
	if err != nil {
		return nil, err
	}
	out := make([]IdentityRow, 0, len(totals))
	for k, t := range totals {
		out = append(out, IdentityRow{Identity: k, Totals: *t, Counts: counts[k], Peers: names(peers, k), Daemons: names(daemons, k)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out, nil
}

// Credentials computes the audit_credential_daily rows of a window: per credential, its uses,
// the hosts and daemons it was used at, and the users it was used as. constraint, when set,
// narrows the rows further.
func Credentials(ctx context.Context, db AggDB, w Window, constraint string) ([]CredentialRow, error) {
	c := and(w.Constraint(), defined(ingest.AttrCredKey), constraint)
	totals, _, err := countsBy(ctx, db, c, ingest.AttrCredKey, false)
	if err != nil {
		return nil, err
	}
	hosts, err := namesBy(ctx, db, c, []string{ingest.AttrCredKey}, audit.AttrHost)
	if err != nil {
		return nil, err
	}
	daemons, err := namesBy(ctx, db, c, []string{ingest.AttrCredKey}, ingest.AttrSource)
	if err != nil {
		return nil, err
	}
	users, err := namesBy(ctx, db, c, []string{ingest.AttrCredKey}, ingest.AttrIdentity)
	if err != nil {
		return nil, err
	}
	// What the credential is: the most frequent combination of its attributes.
	descAttrs := append([]string{ingest.AttrCredKey}, ingest.AttrCredIssuer, ingest.AttrCredSubject, ingest.AttrCredKeyID,
		ingest.AttrCredJti, ingest.AttrCredCertSHA256, ingest.AttrCredCertSubject)
	descs, err := aggregate(ctx, db, c, descAttrs, countAll)
	if err != nil {
		return nil, err
	}
	best := map[string]aggRow{}
	for _, r := range descs {
		if b, ok := best[r.g[0]]; !ok || r.v[0] > b.v[0] || (r.v[0] == b.v[0] && strings.Join(r.g, "\x1f") < strings.Join(b.g, "\x1f")) {
			best[r.g[0]] = r
		}
	}
	out := make([]CredentialRow, 0, len(totals))
	for k, t := range totals {
		row := CredentialRow{CredKey: k, Totals: *t, Hosts: names(hosts, k), Daemons: names(daemons, k), Users: names(users, k)}
		if d, ok := best[k]; ok {
			row.Issuer, row.Subject, row.KeyID, row.Jti, row.CertSHA256, row.CertSubject = d.g[1], d.g[2], d.g[3], d.g[4], d.g[5], d.g[6]
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CredKey < out[j].CredKey })
	return out, nil
}

// Sessions computes the audit_session_index rows of a window from its session.* records.
// constraint, when set, narrows the rows further.
func Sessions(ctx context.Context, db AggDB, w Window, constraint string) ([]SessionRow, error) {
	c := and(w.Constraint(), defined(audit.AttrSessionRef), oneOf(audit.AttrType, sessionTypes), constraint)
	groups := []string{audit.AttrSessionRef, audit.AttrType, audit.AttrDirection, ingest.AttrPeerHost, ingest.AttrSessionPeerHost,
		ingest.AttrSource, ingest.AttrIdentity, audit.AttrReason, audit.AttrOutcome}
	rows, err := aggregate(ctx, db, c, groups, countAll, minTimeA, maxTimeA)
	if err != nil {
		return nil, err
	}
	bySession := map[string][]aggRow{}
	for _, r := range rows {
		bySession[r.g[0]] = append(bySession[r.g[0]], r)
	}
	out := make([]SessionRow, 0, len(bySession))
	for ref, rs := range bySession {
		out = append(out, sessionRow(ref, rs))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SessionRef < out[j].SessionRef })
	return out, nil
}

// sessionRow builds one session's row from its groups: (SessionRef, Type, Direction, PeerHost,
// SessionPeerHost, Source, Identity, Reason, Outcome) with count, first and last.
func sessionRow(ref string, rs []aggRow) SessionRow {
	// Earliest first, so the creating record and identity come from the start of the session.
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].v[1] != rs[j].v[1] {
			return rs[i].v[1] < rs[j].v[1]
		}
		return strings.Join(rs[i].g, "\x1f") < strings.Join(rs[j].g, "\x1f")
	})
	row := SessionRow{SessionRef: ref, Peers: Names{}, Daemons: Names{}, ElsewherePeers: Names{}}
	inbound := func(r aggRow) bool { return r.g[2] == "" || r.g[2] == string(cedaraudit.Inbound) }
	for _, r := range rs {
		if r.g[1] == string(cedaraudit.SessionCreated) && inbound(r) && row.CreatingPeer == "" {
			row.CreatingPeer = r.g[3]
		}
	}
	for _, r := range rs {
		if row.CreatingPeer == "" && r.g[1] == string(cedaraudit.SessionResumed) && inbound(r) {
			row.CreatingPeer = r.g[4]
		}
	}
	for _, r := range rs {
		typ, peer, sessionPeer := r.g[1], r.g[3], r.g[4]
		row.observe(r.g[8], r.v[0], r.v[1], r.v[2])
		if row.Identity == "" {
			row.Identity = r.g[6]
		}
		row.Peers.AddName(peer)
		row.Daemons.AddName(r.g[5])
		switch typ {
		case string(cedaraudit.SessionResumed):
			row.Resumptions += r.v[0]
			from := sessionPeer
			if from == "" {
				from = row.CreatingPeer
			}
			if inbound(r) && peer != "" && from != "" && lower(peer) != lower(from) {
				row.ResumedElsewhere = true
				row.ElsewherePeers.AddName(peer)
			}
		case string(cedaraudit.SessionResumeFailed):
			row.ResumeFailures += r.v[0]
		case string(cedaraudit.SessionEnded):
			row.Ended = true
			if row.EndedReason == "" {
				row.EndedReason = r.g[7]
			}
		}
	}
	row.Peers.finish()
	row.Daemons.finish()
	row.ElsewherePeers.finish()
	return row
}

// AppPrefix starts the Type of every application event.
const AppPrefix = "app."

// appEvents selects application events.
var appEvents = fmt.Sprintf("substr(%s, 0, %d) == %s", audit.AttrType, len(AppPrefix), store.StringLit(AppPrefix))

// Actors computes the audit_actor_daily rows of a window: per (Actor, OnBehalfOf, Type) of app.*
// events, the outcomes and the targets.
func Actors(ctx context.Context, db AggDB, w Window) ([]ActorRow, error) {
	c := and(w.Constraint(), appEvents)
	keyAttrs := []string{audit.AttrActor, audit.AttrOnBehalfOf, audit.AttrType}
	rows, err := aggregate(ctx, db, c, append(append([]string(nil), keyAttrs...), audit.AttrOutcome), countAll, minTimeA, maxTimeA)
	if err != nil {
		return nil, err
	}
	targets, err := namesBy(ctx, db, c, keyAttrs, audit.AttrTarget)
	if err != nil {
		return nil, err
	}
	byKey := map[string]*ActorRow{}
	for _, r := range rows {
		k := strings.Join(r.g[:3], "\x1f")
		a := byKey[k]
		if a == nil {
			a = &ActorRow{Actor: r.g[0], OnBehalfOf: r.g[1], Type: r.g[2], Targets: names(targets, k)}
			byKey[k] = a
		}
		a.observe(r.g[3], r.v[0], r.v[1], r.v[2])
	}
	out := make([]ActorRow, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		return actorKey(out[i]) < actorKey(out[j])
	})
	return out, nil
}

func actorKey(r ActorRow) string { return r.Actor + "\x1f" + r.OnBehalfOf + "\x1f" + r.Type }
