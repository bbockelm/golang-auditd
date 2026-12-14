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
	// ArchiveQuery reads the few audit.dropped rows an aggregate cannot split (see RateLimited).
	ArchiveQuery(ctx context.Context, name, constraint string, limit int) ([]string, error)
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
// Host, OpeningProtocol), with the events the sources' rate limits only counted folded in.
func Hourly(ctx context.Context, db AggDB, w Window) ([]HourlyRow, error) {
	rows, err := aggregate(ctx, db, w.Constraint(),
		[]string{audit.AttrType, audit.AttrOutcome, audit.AttrReason, audit.AttrSubsys, audit.AttrHost, ingest.AttrOpeningProtocol},
		countAll,
		dbrpc.AggSpec{Func: dbrpc.AggSum, Arg: audit.AttrSampleWeight},
		dbrpc.AggSpec{Func: dbrpc.AggCount, Arg: "*", Filter: audit.AttrSampleWeight + " is undefined"})
	if err != nil {
		return nil, err
	}
	out := make([]HourlyRow, 0, len(rows))
	idx := map[string]int{}
	for _, r := range rows {
		h := HourlyRow{Type: r.g[0], Outcome: r.g[1], Reason: r.g[2], Subsys: r.g[3], Host: r.g[4], Opening: r.g[5],
			Records: r.v[0], Events: r.v[1] + r.v[2]}
		idx[hourlyKey(h)] = len(out)
		out = append(out, h)
	}
	limited, err := RateLimited(ctx, db, w.Constraint(), []string{audit.AttrSubsys, audit.AttrHost})
	if err != nil {
		return nil, err
	}
	for _, l := range limited {
		h := HourlyRow{Type: l.Type, Outcome: l.Outcome(), Reason: l.Reason, Subsys: l.Group[0], Host: l.Group[1]}
		i, ok := idx[hourlyKey(h)]
		if !ok {
			i = len(out)
			idx[hourlyKey(h)] = i
			out = append(out, h)
		}
		out[i].RateLimited += l.Count
		out[i].Events += l.Count
	}
	sort.Slice(out, func(i, j int) bool { return hourlyKey(out[i]) < hourlyKey(out[j]) })
	return out, nil
}

// hourlyParts are an hourly row's group values; OpeningProtocol only when set.
func hourlyParts(r HourlyRow) []string {
	parts := []string{r.Type, r.Outcome, r.Reason, r.Subsys, r.Host}
	if r.Opening != "" {
		parts = append(parts, r.Opening)
	}
	return parts
}

func hourlyKey(r HourlyRow) string {
	return strings.Join(hourlyParts(r), "\x1f")
}

// Limited is a number of events of one (Type, Reason) a source's rate limit kept out of its
// journal and counted in audit.dropped records, for one group.
type Limited struct {
	Group        []string // the group values asked for; undefined is ""
	Type, Reason string
	Count        int64
	First, Last  int64 // Time of the earliest and latest audit.dropped record counting them
}

// Outcome is the outcome the events had: a source rate-limits only failures and denials, and of
// those only authz.denied is a denial.
func (l Limited) Outcome() string {
	if l.Type == string(cedaraudit.AuthzDenied) {
		return OutcomeDenied
	}
	return OutcomeFailure
}

// rateLimitedRecords selects the audit.dropped records of events a rate limit kept out.
var rateLimitedRecords = fmt.Sprintf("%s == %s && %s == %s", audit.AttrType, store.StringLit(audit.TypeDropped),
	audit.AttrReason, store.StringLit(ingest.DropRateLimited))

// RateLimited sums, by the group attributes and by (Type, Reason), the events the rate_limited
// audit.dropped records constraint selects count. A record counting one kind, the usual case,
// is summed by the server (grouped by DroppedKinds); a record counting several, or one stored
// before auditd derived DroppedKinds, is read and split here. Each record is counted once, in
// the period of its own Time: the archive holds a record once, whatever was read again.
func RateLimited(ctx context.Context, db AggDB, constraint string, groups []string) ([]Limited, error) {
	c := and(constraint, rateLimitedRecords)
	rows, err := aggregate(ctx, db, c, append(append([]string(nil), groups...), ingest.AttrDroppedKinds),
		dbrpc.AggSpec{Func: dbrpc.AggSum, Arg: audit.AttrDroppedTotal}, minTimeA, maxTimeA)
	if err != nil {
		return nil, err
	}
	sums := map[string]*Limited{}
	var order []string
	add := func(g []string, typ, reason string, n, first, last int64) {
		k := strings.Join(append(append([]string(nil), g...), typ, reason), "\x1f")
		l := sums[k]
		if l == nil {
			l = &Limited{Group: append([]string(nil), g...), Type: typ, Reason: reason}
			sums[k] = l
			order = append(order, k)
		}
		l.Count += n
		l.First = minTime(l.First, first)
		l.Last = max(l.Last, last)
	}
	split := map[string]bool{} // DroppedKinds values to read row by row
	for _, r := range rows {
		kinds := r.g[len(groups)]
		if kinds == "" || strings.Contains(kinds, ",") {
			split[kinds] = true
			continue
		}
		typ, reason := ingest.ParseDropKind(kinds)
		add(r.g[:len(groups)], typ, reason, r.v[0], r.v[1], r.v[2])
	}
	for kinds := range split {
		sel := ingest.AttrDroppedKinds + " is undefined"
		if kinds != "" {
			sel = ingest.AttrDroppedKinds + " == " + store.StringLit(kinds)
		}
		texts, err := db.ArchiveQuery(ctx, store.TableAudit, and(c, sel), 0)
		if err != nil {
			return nil, err
		}
		for _, text := range texts {
			ad, err := store.ParseAd(text)
			if err != nil {
				return nil, fmt.Errorf("parsing an audit.dropped row: %w", err)
			}
			g := make([]string, len(groups))
			for i, attr := range groups {
				g[i], _ = ad.EvaluateAttrString(attr)
			}
			t, _ := ad.EvaluateAttrInt(audit.AttrTime)
			for _, d := range ingest.DropEntries(ad) {
				add(g, d.Type, d.Reason, d.Count, t, t)
			}
		}
	}
	out := make([]Limited, 0, len(order))
	for _, k := range order {
		out = append(out, *sums[k])
	}
	return out, nil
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
		if cs[i].Events() != cs[j].Events() {
			return cs[i].Events() > cs[j].Events()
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
// Outcome and Reason, the events its sources' rate limits only counted, its failed handshakes by
// opening protocol, and the identities seen from it.
func Peers(ctx context.Context, db AggDB, w Window) ([]PeerRow, error) {
	c := and(w.Constraint(), defined(ingest.AttrPeerHost))
	// The audit.dropped records are counted as the events they stand for, below.
	totals, counts, err := countsBy(ctx, db, and(c, audit.AttrType+" =!= "+store.StringLit(audit.TypeDropped)),
		ingest.AttrPeerHost, true)
	if err != nil {
		return nil, err
	}
	ids, err := namesBy(ctx, db, c, []string{ingest.AttrPeerHost}, ingest.AttrIdentity)
	if err != nil {
		return nil, err
	}
	limited, err := RateLimited(ctx, db, c, []string{ingest.AttrPeerHost})
	if err != nil {
		return nil, err
	}
	rateLimited := map[string]int64{}
	for _, l := range limited {
		peer := l.Group[0]
		t := totals[peer]
		if t == nil {
			t = &Totals{}
			totals[peer] = t
		}
		t.observe(l.Outcome(), 0, l.First, l.Last)
		switch l.Outcome() {
		case OutcomeFailure:
			t.Failures += l.Count
		case OutcomeDenied:
			t.Denials += l.Count
		}
		rateLimited[peer] += l.Count
		counts[peer] = mergeCounts(counts[peer], []Count{{Type: l.Type, Outcome: l.Outcome(), Reason: l.Reason, RateLimited: l.Count}})
	}
	openings, err := aggregate(ctx, db, and(c, defined(ingest.AttrOpeningProtocol)),
		[]string{ingest.AttrPeerHost, ingest.AttrOpeningProtocol}, countAll)
	if err != nil {
		return nil, err
	}
	byPeer := map[string][]OpeningCount{}
	for _, r := range openings {
		byPeer[r.g[0]] = append(byPeer[r.g[0]], OpeningCount{Protocol: r.g[1], Records: r.v[0]})
	}
	nets, err := aggregate(ctx, db, and(c, defined(ingest.AttrPeerASNs)),
		[]string{ingest.AttrPeerHost, ingest.AttrPeerASNs, ingest.AttrPeerASOrgs, ingest.AttrPeerASCountries}, maxTimeA)
	if err != nil {
		return nil, err
	}
	netOf := map[string]Network{}
	for _, r := range nets {
		n := netOf[r.g[0]]
		n.Newer(Network{ASNs: r.g[1], ASOrgs: ingest.DecodeNames(r.g[2]), ASCountries: ingest.DecodeNames(r.g[3]), Seen: r.v[0]})
		netOf[r.g[0]] = n
	}
	out := make([]PeerRow, 0, len(totals))
	for k, t := range totals {
		row := PeerRow{PeerHost: k, Totals: *t, RateLimited: rateLimited[k], Counts: counts[k], Identities: names(ids, k),
			Network: netOf[k]}
		if o := byPeer[k]; len(o) > 0 {
			sortOpenings(o)
			row.Openings = o
		}
		if row.Counts == nil {
			row.Counts = []Count{}
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerHost < out[j].PeerHost })
	return out, nil
}

// Identities computes the audit_identity_daily rows of a window: per identity a record names, and
// how it was established (ingest.RecordIdentity: the authenticated Identity, else the Actor), its
// records by Type and Outcome, and the peers and daemons it was seen at. A name established both
// ways has a row for each.
func Identities(ctx context.Context, db AggDB, w Window) ([]IdentityRow, error) {
	var out []IdentityRow
	for _, rule := range ingest.IdentityRules() {
		c := and(w.Constraint(), ingest.IdentityConstraint(rule))
		totals, counts, err := countsBy(ctx, db, c, rule.Attr, false)
		if err != nil {
			return nil, err
		}
		peers, err := namesBy(ctx, db, c, []string{rule.Attr}, ingest.AttrPeerHost)
		if err != nil {
			return nil, err
		}
		daemons, err := namesBy(ctx, db, c, []string{rule.Attr}, ingest.AttrSource)
		if err != nil {
			return nil, err
		}
		for k, t := range totals {
			out = append(out, IdentityRow{Identity: k, EstablishedBy: rule.EstablishedBy, Totals: *t, Counts: counts[k],
				Peers: names(peers, k), Daemons: names(daemons, k)})
		}
	}
	if out == nil {
		out = []IdentityRow{}
	}
	sort.Slice(out, func(i, j int) bool { return identityKey(out[i]) < identityKey(out[j]) })
	return out, nil
}

func identityKey(r IdentityRow) string { return r.Identity + "\x1f" + r.EstablishedBy }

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
