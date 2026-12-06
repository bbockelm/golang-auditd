package query

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// FailedAuthRequest asks for failed handshakes, failed authentication attempts and refused
// commands, by peer host ("peer", the default) or by identity ("user").
type FailedAuthRequest struct {
	Window
	By string `json:"by,omitempty"`
	Page
}

// FailedAuthCount is one peer's or identity's failures.
type FailedAuthCount struct {
	Key       string `json:"key"`
	Handshake int64  `json:"handshake"`
	Auth      int64  `json:"auth"`
	Authz     int64  `json:"authz"`
	Total     int64  `json:"total"`
}

// FailedAuthResult is FailedAuth's answer, most failures first.
type FailedAuthResult struct {
	Basis Basis             `json:"basis"`
	By    string            `json:"by"`
	Rows  []FailedAuthCount `json:"rows"`
	PageInfo
}

// failureKind is the FailedAuth column a count belongs in, or "".
func failureKind(typ, outcome string) string {
	switch {
	case typ == KindHandshake:
		return KindHandshake
	case typ == KindAuth && outcome == string(cedaraudit.Failure):
		return KindAuth
	case typ == KindAuthz:
		return KindAuthz
	}
	return ""
}

func (c *FailedAuthCount) add(kind string, n int64) {
	switch kind {
	case KindHandshake:
		c.Handshake += n
	case KindAuth:
		c.Auth += n
	case KindAuthz:
		c.Authz += n
	}
	c.Total = c.Handshake + c.Auth + c.Authz
}

// FailedAuth counts failures by peer host or identity.
func (q *Querier) FailedAuth(ctx context.Context, req FailedAuthRequest) (*FailedAuthResult, error) {
	by := req.By
	if by == "" {
		by = "peer"
	}
	table := store.TablePeerDaily
	switch by {
	case "peer":
	case "user":
		table = store.TableIdentDaily
	default:
		return nil, fmt.Errorf("by %q: want peer or user", by)
	}
	b, _, err := q.plan(req.Window, table, summary.Day)
	if err != nil {
		return nil, err
	}
	res := &FailedAuthResult{By: by}
	var counts []FailedAuthCount
	if b.Source == SourceRaw {
		rows, err := FailedAuth(ctx, q.DB, b.From, by)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			counts = append(counts, FailedAuthCount{Key: r.Key, Handshake: r.Handshake, Auth: r.Auth, Authz: r.Authz, Total: r.Total()})
		}
	} else {
		tally := func(key string, cs []summary.Count) {
			c := FailedAuthCount{Key: key}
			for _, n := range cs {
				c.add(failureKind(n.Type, n.Outcome), n.Records)
			}
			if c.Total > 0 {
				counts = append(counts, c)
			}
		}
		if by == "peer" {
			rows, err := summaryRows[summary.PeerRow](ctx, q, &b, "")
			if err != nil {
				return nil, err
			}
			for _, r := range summary.MergePeers(rows) {
				tally(r.PeerHost, r.Counts)
			}
		} else {
			rows, err := summaryRows[summary.IdentityRow](ctx, q, &b, "")
			if err != nil {
				return nil, err
			}
			var named FailedAuthCount
			for _, r := range summary.MergeIdentities(rows) {
				tally(r.Identity, r.Counts)
				for _, n := range r.Counts {
					named.add(failureKind(n.Type, n.Outcome), n.Records)
				}
			}
			// Records that name no identity: every failure (audit_hourly) less those that do.
			hb := Basis{Source: SourceSummary, Table: store.TableHourly, From: b.From, To: b.To}
			hourly, err := summaryRows[summary.HourlyRow](ctx, q, &hb, "")
			if err != nil {
				return nil, err
			}
			var all FailedAuthCount
			for _, h := range hourly {
				all.add(failureKind(h.Type, h.Outcome), h.Records)
			}
			anon := FailedAuthCount{Key: ""}
			anon.add(KindHandshake, all.Handshake-named.Handshake)
			anon.add(KindAuth, all.Auth-named.Auth)
			anon.add(KindAuthz, all.Authz-named.Authz)
			if anon.Total > 0 {
				counts = append(counts, anon)
			}
		}
		sort.Slice(counts, func(i, j int) bool {
			if counts[i].Total != counts[j].Total {
				return counts[i].Total > counts[j].Total
			}
			return counts[i].Key < counts[j].Key
		})
	}
	res.Basis = b
	res.Rows, res.PageInfo, err = paginate(counts, req.Page)
	return res, err
}

// SessionRequest asks for one session.
type SessionRequest struct {
	Ref string `json:"ref"`
}

// SessionResult is a session's records, oldest first, and its summary across days. Records is
// empty once the raw records have expired; the summary is kept longer.
type SessionResult struct {
	Basis   Basis               `json:"basis"`
	Records []Record            `json:"records"`
	Summary *summary.SessionRow `json:"summary,omitempty"`
}

// Session returns a session's timeline from the raw records and its summary from
// audit_session_index.
func (q *Querier) Session(ctx context.Context, req SessionRequest) (*SessionResult, error) {
	if req.Ref == "" {
		return nil, fmt.Errorf("no SessionRef")
	}
	ads, err := Session(ctx, q.DB, req.Ref)
	if err != nil {
		return nil, err
	}
	res := &SessionResult{Basis: Basis{Source: SourceRaw, Table: store.TableAudit}}
	if res.Records, err = toRecords(ads); err != nil {
		return nil, err
	}
	sb := Basis{Source: SourceSummary, Table: store.TableSessionIdx}
	rows, err := summaryRows[summary.SessionRow](ctx, q, &sb, fmt.Sprintf("%s == %s", audit.AttrSessionRef, store.StringLit(req.Ref)))
	if err != nil {
		return nil, err
	}
	if m := summary.MergeSessions(rows); len(m) > 0 {
		res.Summary = &m[0]
		if len(res.Records) == 0 {
			res.Basis = sb
			res.Basis.Reason = "no raw records: from the summary"
		}
	}
	return res, nil
}

// CredentialRequest asks where a credential was used: a token's jti, a certificate's SHA-256
// (colons allowed), or a CredKey ("jti:...", "cert:...", "key:<issuer>#<kid>").
type CredentialRequest struct {
	Window
	ID string `json:"id"`
}

// CredentialResult is a credential's uses. Uses breaks them down by daemon, type and outcome, and
// is read from raw records only.
type CredentialResult struct {
	Basis   Basis                  `json:"basis"`
	Summary *summary.CredentialRow `json:"summary,omitempty"`
	Uses    []CredentialUse        `json:"uses,omitempty"`
}

// credKeys are the CredKeys an id can stand for.
func credKeys(id string) []string {
	id = strings.TrimSpace(id)
	for _, p := range []string{"jti:", "cert:", "key:"} {
		if strings.HasPrefix(id, p) {
			return []string{id}
		}
	}
	return []string{"jti:" + id, "cert:" + ingest.NormalizeCertSHA256(id)}
}

// Credential returns where a credential was used.
func (q *Querier) Credential(ctx context.Context, req CredentialRequest) (*CredentialResult, error) {
	if strings.TrimSpace(req.ID) == "" {
		return nil, fmt.Errorf("no credential id")
	}
	b, w, err := q.plan(req.Window, store.TableCredDaily, summary.Day)
	if err != nil {
		return nil, err
	}
	keys := credKeys(req.ID)
	c := oneOf(ingest.AttrCredKey, keys)
	var rows []summary.CredentialRow
	res := &CredentialResult{}
	if b.Source == SourceRaw {
		rows, err = summary.Credentials(ctx, q.DB, w, c)
		if err != nil {
			return nil, err
		}
		uses, err := q.credentialUses(ctx, req.ID, w)
		if err != nil {
			return nil, err
		}
		res.Uses = uses
	} else {
		rows, err = summaryRows[summary.CredentialRow](ctx, q, &b, c)
		if err != nil {
			return nil, err
		}
	}
	if m := summary.MergeCredentials(rows); len(m) > 0 {
		res.Summary = &m[0]
	}
	res.Basis = b
	return res, nil
}

func oneOf(attr string, vals []string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = attr + " == " + store.StringLit(v)
	}
	return strings.Join(parts, " || ")
}

// credentialUses is Credential's breakdown within a window.
func (q *Querier) credentialUses(ctx context.Context, id string, w summary.Window) ([]CredentialUse, error) {
	switch {
	case strings.HasPrefix(id, "key:"):
		return nil, nil // an issuer and key id name no single token or certificate
	case strings.HasPrefix(id, "jti:"):
		id = strings.TrimPrefix(id, "jti:")
	case strings.HasPrefix(id, "cert:"):
		id = strings.TrimPrefix(id, "cert:")
	}
	uses, err := credentialIn(ctx, q.DB, id, w.Constraint())
	if err != nil {
		return nil, err
	}
	return uses, nil
}

// SourcesResult is the audit_sources table.
type SourcesResult struct {
	Basis   Basis    `json:"basis"`
	Sources []Record `json:"sources"`
}

// Sources returns the audit_sources rows, by name.
func (q *Querier) Sources(ctx context.Context) (*SourcesResult, error) {
	ads, err := Sources(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	recs, err := toRecords(ads)
	if err != nil {
		return nil, err
	}
	return &SourcesResult{Basis: Basis{Source: SourceTable, Table: store.TableSources}, Sources: recs}, nil
}

// PeersRequest asks for peer hosts' activity; Peer narrows it to one host.
type PeersRequest struct {
	Window
	Peer string `json:"peer,omitempty"`
	Page
}

// PeersResult lists peer hosts, most failures and denials first.
type PeersResult struct {
	Basis Basis             `json:"basis"`
	Rows  []summary.PeerRow `json:"rows"`
	PageInfo
}

// Peers returns per peer host its records by type, outcome and reason, and the identities seen
// from it.
func (q *Querier) Peers(ctx context.Context, req PeersRequest) (*PeersResult, error) {
	b, w, err := q.plan(req.Window, store.TablePeerDaily, summary.Day)
	if err != nil {
		return nil, err
	}
	var rows []summary.PeerRow
	if b.Source == SourceRaw {
		rows, err = summary.Peers(ctx, q.DB, w)
	} else {
		c := ""
		if req.Peer != "" {
			c = ingest.AttrPeerHost + " == " + store.StringLit(strings.ToLower(req.Peer))
		}
		rows, err = summaryRows[summary.PeerRow](ctx, q, &b, c)
		rows = summary.MergePeers(rows)
	}
	if err != nil {
		return nil, err
	}
	if req.Peer != "" {
		rows = keep(rows, func(r summary.PeerRow) bool { return strings.EqualFold(r.PeerHost, req.Peer) })
	}
	sortByTrouble(rows, func(r summary.PeerRow) summary.Totals { return r.Totals }, func(r summary.PeerRow) string { return r.PeerHost })
	res := &PeersResult{Basis: b}
	res.Rows, res.PageInfo, err = paginate(rows, req.Page)
	return res, err
}

func keep[T any](rows []T, f func(T) bool) []T {
	out := rows[:0]
	for _, r := range rows {
		if f(r) {
			out = append(out, r)
		}
	}
	return out
}

// sortByTrouble orders rows by failures and denials, then records, then key.
func sortByTrouble[T any](rows []T, totals func(T) summary.Totals, key func(T) string) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := totals(rows[i]), totals(rows[j])
		if fa, fb := a.Failures+a.Denials, b.Failures+b.Denials; fa != fb {
			return fa > fb
		}
		if a.Records != b.Records {
			return a.Records > b.Records
		}
		return key(rows[i]) < key(rows[j])
	})
}

// IdentitiesRequest asks for identities' activity; Identity narrows it to one.
type IdentitiesRequest struct {
	Window
	Identity string `json:"identity,omitempty"`
	Page
}

// IdentitiesResult lists identities, most failures and denials first.
type IdentitiesResult struct {
	Basis Basis                 `json:"basis"`
	Rows  []summary.IdentityRow `json:"rows"`
	PageInfo
}

// Identities returns per identity (User, else AuthenticatedAs) its records by type and outcome,
// and the peers and daemons it was seen at.
func (q *Querier) Identities(ctx context.Context, req IdentitiesRequest) (*IdentitiesResult, error) {
	b, w, err := q.plan(req.Window, store.TableIdentDaily, summary.Day)
	if err != nil {
		return nil, err
	}
	var rows []summary.IdentityRow
	if b.Source == SourceRaw {
		rows, err = summary.Identities(ctx, q.DB, w)
	} else {
		c := ""
		if req.Identity != "" {
			c = ingest.AttrIdentity + " == " + store.StringLit(req.Identity)
		}
		rows, err = summaryRows[summary.IdentityRow](ctx, q, &b, c)
		rows = summary.MergeIdentities(rows)
	}
	if err != nil {
		return nil, err
	}
	if req.Identity != "" {
		rows = keep(rows, func(r summary.IdentityRow) bool { return strings.EqualFold(r.Identity, req.Identity) })
	}
	sortByTrouble(rows, func(r summary.IdentityRow) summary.Totals { return r.Totals }, func(r summary.IdentityRow) string { return r.Identity })
	res := &IdentitiesResult{Basis: b}
	res.Rows, res.PageInfo, err = paginate(rows, req.Page)
	return res, err
}

// ActorsRequest asks who acted on behalf of whom in application events; Actor and OnBehalfOf
// narrow it.
type ActorsRequest struct {
	Window
	Actor      string `json:"actor,omitempty"`
	OnBehalfOf string `json:"onBehalfOf,omitempty"`
	Page
}

// ActorsResult lists (Actor, OnBehalfOf, Type), latest first.
type ActorsResult struct {
	Basis Basis              `json:"basis"`
	Rows  []summary.ActorRow `json:"rows"`
	PageInfo
}

// Actors returns app.* events by (Actor, OnBehalfOf, Type): outcomes, targets, first and last.
func (q *Querier) Actors(ctx context.Context, req ActorsRequest) (*ActorsResult, error) {
	b, w, err := q.plan(req.Window, store.TableActorDaily, summary.Day)
	if err != nil {
		return nil, err
	}
	var rows []summary.ActorRow
	if b.Source == SourceRaw {
		rows, err = summary.Actors(ctx, q.DB, w)
	} else {
		rows, err = summaryRows[summary.ActorRow](ctx, q, &b, "")
		rows = summary.MergeActors(rows)
	}
	if err != nil {
		return nil, err
	}
	rows = keep(rows, func(r summary.ActorRow) bool {
		return (req.Actor == "" || strings.EqualFold(r.Actor, req.Actor)) &&
			(req.OnBehalfOf == "" || strings.EqualFold(r.OnBehalfOf, req.OnBehalfOf))
	})
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Last > rows[j].Last })
	res := &ActorsResult{Basis: b}
	res.Rows, res.PageInfo, err = paginate(rows, req.Page)
	return res, err
}

// ResumedElsewhereRequest asks for sessions resumed from a host other than the one that created
// them.
type ResumedElsewhereRequest struct {
	Window
	Page
}

// ResumedElsewhereResult lists those sessions, latest first.
type ResumedElsewhereResult struct {
	Basis    Basis                `json:"basis"`
	Sessions []summary.SessionRow `json:"sessions"`
	PageInfo
}

// ResumedElsewhere returns the sessions an inbound session.resumed reached from a host other
// than the session's creating peer.
func (q *Querier) ResumedElsewhere(ctx context.Context, req ResumedElsewhereRequest) (*ResumedElsewhereResult, error) {
	b, w, err := q.plan(req.Window, store.TableSessionIdx, summary.Day)
	if err != nil {
		return nil, err
	}
	var rows []summary.SessionRow
	if b.Source == SourceRaw {
		rows, err = summary.Sessions(ctx, q.DB, w, "")
	} else {
		rows, err = summaryRows[summary.SessionRow](ctx, q, &b, "ResumedElsewhere == true")
		rows = summary.MergeSessions(rows)
	}
	if err != nil {
		return nil, err
	}
	rows = keep(rows, func(r summary.SessionRow) bool { return r.ResumedElsewhere })
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Last > rows[j].Last })
	res := &ResumedElsewhereResult{Basis: b}
	res.Sessions, res.PageInfo, err = paginate(rows, req.Page)
	return res, err
}

// TimeOf converts a Unix-nanosecond event time to a time; 0 is the zero time.
func TimeOf(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}
