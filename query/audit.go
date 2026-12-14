package query

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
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
	SortBy
	Page
}

// FailedAuthCount is one peer's or identity's failures. The counts include events the sources'
// rate limits kept out of their journals; RateLimited is how many of Total those are (counted,
// not individually recorded). Openings counts a peer's failed handshakes by the protocol of the
// bytes it opened with (recorded ones only: a rate-limited event's bytes are not kept).
type FailedAuthCount struct {
	Key         string                 `json:"key"`
	Handshake   int64                  `json:"handshake"`
	Auth        int64                  `json:"auth"`
	Authz       int64                  `json:"authz"`
	Total       int64                  `json:"total"`
	RateLimited int64                  `json:"rateLimited,omitempty"`
	Openings    []summary.OpeningCount `json:"openings,omitempty"`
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

// addEvents counts recorded events and events only counted (rate-limited) of one kind.
func (c *FailedAuthCount) addEvents(kind string, recorded, limited int64) {
	if kind == "" {
		return
	}
	c.add(kind, recorded+limited)
	c.RateLimited += limited
}

// foldRaw adds to raw-record failure counts the events the sources' rate limits only counted,
// and, by peer, the failed handshakes by opening protocol: from the records since since.
func (q *Querier) foldRaw(ctx context.Context, counts []FailedAuthCount, since time.Time, by string) ([]FailedAuthCount, error) {
	constraint := "true"
	if !since.IsZero() {
		constraint = fmt.Sprintf("%s >= %d", audit.AttrTime, since.UnixNano())
	}
	var groups []string
	if by == "peer" {
		groups = []string{ingest.AttrPeerHost}
	}
	limited, err := summary.RateLimited(ctx, q.DB, constraint, groups)
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, c := range counts {
		idx[c.Key] = i
	}
	row := func(key string) *FailedAuthCount {
		i, ok := idx[key]
		if !ok {
			i = len(counts)
			idx[key] = i
			counts = append(counts, FailedAuthCount{Key: key})
		}
		return &counts[i]
	}
	for _, l := range limited {
		key := "" // rate-limited events name no identity
		if by == "peer" {
			key = l.Group[0]
		}
		row(key).addEvents(failureKind(l.Type, l.Outcome()), 0, l.Count)
	}
	if by == "peer" {
		rows, err := q.DB.ArchiveAggregate(ctx, store.TableAudit, constraint+" && "+ingest.AttrOpeningProtocol+" =!= undefined",
			[]string{ingest.AttrPeerHost, ingest.AttrOpeningProtocol}, []dbrpc.AggSpec{{Func: dbrpc.AggCount, Arg: "*"}})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r.Group) != 2 || len(r.Values) != 1 {
				return nil, errors.New("unexpected aggregate shape")
			}
			if _, ok := idx[defined(r.Group[0])]; !ok {
				continue
			}
			c := row(defined(r.Group[0]))
			c.Openings = append(c.Openings, summary.OpeningCount{Protocol: defined(r.Group[1]), Records: summary.ParseInt(r.Values[0])})
		}
		for i := range counts {
			counts[i].Openings = summary.SortOpenings(counts[i].Openings)
		}
	}
	return counts, nil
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
		return nil, invalid("by %q: want peer or user", by)
	}
	b, _, err := q.plan(req.Window, table)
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
		if counts, err = q.foldRaw(ctx, counts, b.From, by); err != nil {
			return nil, err
		}
	} else {
		tally := func(key string, cs []summary.Count, openings []summary.OpeningCount) {
			c := FailedAuthCount{Key: key, Openings: openings}
			for _, n := range cs {
				c.addEvents(failureKind(n.Type, n.Outcome), n.Records, n.RateLimited)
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
				tally(r.PeerHost, r.Counts, r.Openings)
			}
		} else {
			rows, err := summaryRows[summary.IdentityRow](ctx, q, &b, "")
			if err != nil {
				return nil, err
			}
			var named FailedAuthCount
			for _, r := range summary.MergeIdentities(rows) {
				// By user is by the identity authentication established, as from raw records.
				if r.EstablishedBy != ingest.EstablishedByAuthentication {
					continue
				}
				tally(r.Identity, r.Counts, nil)
				for _, n := range r.Counts {
					named.addEvents(failureKind(n.Type, n.Outcome), n.Records, n.RateLimited)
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
				all.addEvents(failureKind(h.Type, h.Outcome), h.Records, h.RateLimited)
			}
			anon := FailedAuthCount{Key: "", RateLimited: all.RateLimited - named.RateLimited}
			anon.add(KindHandshake, all.Handshake-named.Handshake)
			anon.add(KindAuth, all.Auth-named.Auth)
			anon.add(KindAuthz, all.Authz-named.Authz)
			if anon.Total > 0 {
				counts = append(counts, anon)
			}
		}
	}
	tag, err := sortRows(failedAuthSorter, counts, req.SortBy)
	if err != nil {
		return nil, err
	}
	res.Basis = b
	res.Rows, res.PageInfo, err = paginate(counts, req.Page, tag)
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
		return nil, invalid("no SessionRef")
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
		return nil, invalid("no credential id")
	}
	b, w, err := q.plan(req.Window, store.TableCredDaily)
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

// PeersRequest asks for peer hosts' activity; Peer narrows it to one host, ASN to the hosts whose
// network that AS number originates.
type PeersRequest struct {
	Window
	Peer string `json:"peer,omitempty"`
	ASN  string `json:"asn,omitempty"`
	SortBy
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
	if asn != 0 {
		rows = keep(rows, func(r summary.PeerRow) bool { return HasASN(r.ASNs, asn) })
	}
	tag, err := sortRows(peerSorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	res := &PeersResult{Basis: b}
	res.Rows, res.PageInfo, err = paginate(rows, req.Page, tag)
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

// IdentitiesRequest asks for identities' activity; Identity narrows it to one name, and
// EstablishedBy ("authentication" or "actor") to the rows of one way of establishing it.
type IdentitiesRequest struct {
	Window
	Identity      string `json:"identity,omitempty"`
	EstablishedBy string `json:"establishedBy,omitempty"`
	SortBy
	Page
}

// IdentitiesResult lists identities, most failures and denials first.
type IdentitiesResult struct {
	Basis Basis                 `json:"basis"`
	Rows  []summary.IdentityRow `json:"rows"`
	PageInfo
}

// Identities returns per identity a record names, and how it was established, its records by type
// and outcome, and the peers and daemons it was seen at. The identity is the one authentication
// established (User, else AuthenticatedAs), else the Actor an application named
// (ingest.RecordIdentity); a name established both ways has a row for each.
func (q *Querier) Identities(ctx context.Context, req IdentitiesRequest) (*IdentitiesResult, error) {
	if err := checkEstablishedBy(req.EstablishedBy); err != nil {
		return nil, err
	}
	req.Identity = strings.TrimSpace(req.Identity)
	b, w, err := q.plan(req.Window, store.TableIdentDaily)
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
	rows = keep(rows, func(r summary.IdentityRow) bool {
		return (req.Identity == "" || strings.EqualFold(r.Identity, req.Identity)) &&
			(req.EstablishedBy == "" || r.EstablishedBy == req.EstablishedBy)
	})
	tag, err := sortRows(identitySorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	res := &IdentitiesResult{Basis: b}
	res.Rows, res.PageInfo, err = paginate(rows, req.Page, tag)
	return res, err
}

// How an identity was established, as IdentityRow.EstablishedBy and the requests' EstablishedBy
// name it.
const (
	EstablishedByAuthentication = ingest.EstablishedByAuthentication
	EstablishedByActor          = ingest.EstablishedByActor
)

// checkEstablishedBy refuses an EstablishedBy no identity rule has.
func checkEstablishedBy(v string) error {
	if _, ok := ingest.IdentityRuleFor(v); v != "" && !ok {
		return invalid("establishedBy %q: want %s or %s", v, EstablishedByAuthentication, EstablishedByActor)
	}
	return nil
}

// ActorsRequest asks who acted on behalf of whom in application events; Actor and OnBehalfOf
// narrow it.
type ActorsRequest struct {
	Window
	Actor      string `json:"actor,omitempty"`
	OnBehalfOf string `json:"onBehalfOf,omitempty"`
	SortBy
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
	b, w, err := q.plan(req.Window, store.TableActorDaily)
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
	tag, err := sortRows(actorSorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	res := &ActorsResult{Basis: b}
	res.Rows, res.PageInfo, err = paginate(rows, req.Page, tag)
	return res, err
}

// ResumedElsewhereRequest asks for sessions resumed from a host other than the one that created
// them.
type ResumedElsewhereRequest struct {
	Window
	SortBy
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
	b, w, err := q.plan(req.Window, store.TableSessionIdx)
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
	tag, err := sortRows(sessionSorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	res := &ResumedElsewhereResult{Basis: b}
	res.Sessions, res.PageInfo, err = paginate(rows, req.Page, tag)
	return res, err
}

// TimeOf converts a Unix-nanosecond event time to a time; 0 is the zero time.
func TimeOf(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}
