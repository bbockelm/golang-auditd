package query

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// MaxRecordLimit is the most raw records one page of Events may hold.
const MaxRecordLimit = 1000

// EventsRequest lists raw audit records, newest first. Every filter given must hold. Type is a
// prefix of the record's Type ("auth.", "app.", or a whole type; a trailing * is ignored);
// Outcome is any of the outcomes listed. Peer is a host, or an address whose host is used.
// Credential is a token's jti, a certificate's SHA-256 fingerprint or a CredKey. Text is a
// full-text query over every string attribute, as Search takes it. Protocol keeps failed
// handshakes whose opening bytes were read as that protocol (OpeningProtocol: tls, http, ssh, ...).
// Identity keeps the records that name the identity as Identities counts them: authentication
// established it (User, else AuthenticatedAs), else an application named it (Actor).
// EstablishedBy ("authentication" or "actor") keeps the records whose identity was established
// that way. Identity compares as ClassAd strings do, ignoring case; with IdentityExact it must
// match exactly, as an Identities row (grouped by the exact name) counts the records. ASN keeps
// the records whose Peer that AS number originates (or, given several separated by commas,
// exactly those), and ASOrg those whose Peer's network an organization of that name (whole,
// ignoring case) holds part of, as auditd recorded them at ingest (PeerASNs, PeerASOrgs).
type EventsRequest struct {
	Window
	Type          string   `json:"type,omitempty"`
	Outcome       []string `json:"outcome,omitempty"`
	Host          string   `json:"host,omitempty"`
	Source        string   `json:"source,omitempty"`
	Subsys        string   `json:"subsys,omitempty"`
	Identity      string   `json:"identity,omitempty"`
	IdentityExact bool     `json:"identityExact,omitempty"`
	EstablishedBy string   `json:"establishedBy,omitempty"`
	Peer          string   `json:"peer,omitempty"`
	Actor         string   `json:"actor,omitempty"`
	OnBehalfOf    string   `json:"onBehalfOf,omitempty"`
	Session       string   `json:"session,omitempty"`
	Credential    string   `json:"credential,omitempty"`
	Text          string   `json:"text,omitempty"`
	Protocol      string   `json:"protocol,omitempty"`
	ASN           string   `json:"asn,omitempty"`
	ASOrg         string   `json:"asOrg,omitempty"`
	SortBy
	Page
}

// EventsResult is a page of records, newest first, each projected to the attributes a listing
// shows; Record returns one whole.
type EventsResult struct {
	Basis   Basis    `json:"basis"`
	Records []Record `json:"records"`
	PageInfo
}

// eventAttrs are the attributes an Events record carries: Search's, and what identifies a check
// row and a session's other end.
var eventAttrs = append(append([]string(nil), searchAttrs...), audit.AttrDirection, audit.AttrSessionPeer,
	ingest.AttrSessionPeerHost, audit.AttrStage, ingest.AttrCheckKey, ingest.AttrCredJti, ingest.AttrCredCertSHA256)

// eventsConstraint is the constraint an EventsRequest's filters make, without the window.
func eventsConstraint(req EventsRequest) ([]string, error) {
	var parts []string
	eq := func(attr, v string) {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, attr+" == "+store.StringLit(v))
		}
	}
	if t := strings.TrimSuffix(strings.TrimSpace(req.Type), "*"); t != "" {
		parts = append(parts, fmt.Sprintf("substr(%s, 0, %d) == %s", audit.AttrType, len(t), store.StringLit(t)))
	}
	if len(req.Outcome) > 0 {
		parts = append(parts, "("+oneOf(audit.AttrOutcome, req.Outcome)+")")
	}
	eq(audit.AttrHost, req.Host)
	eq(ingest.AttrSource, req.Source)
	eq(audit.AttrSubsys, req.Subsys)
	parts = append(parts, identityConstraint(req.Identity, req.IdentityExact, req.EstablishedBy)...)
	if p := strings.TrimSpace(req.Peer); p != "" {
		eq(ingest.AttrPeerHost, hostcheck.PrimaryHost(p))
	}
	eq(audit.AttrActor, req.Actor)
	eq(audit.AttrOnBehalfOf, req.OnBehalfOf)
	eq(audit.AttrSessionRef, req.Session)
	if c := strings.TrimSpace(req.Credential); c != "" {
		parts = append(parts, "("+oneOf(ingest.AttrCredKey, credKeys(c))+")")
	}
	eq(ingest.AttrOpeningProtocol, strings.ToLower(req.Protocol))
	parts = append(parts, asOrgConstraint(req.ASOrg)...)
	asn, err := parseASNFilter(req.ASN)
	return append(parts, asn.constraint()...), err
}

// identityConstraint selects the records that name identity (any, when "") established as
// establishedBy (either, when ""), as ingest.RecordIdentity establishes it. The name is compared
// ignoring case unless exact.
func identityConstraint(identity string, exact bool, establishedBy string) []string {
	op := " == "
	if exact {
		op = " =?= "
	}
	identity = strings.TrimSpace(identity)
	if identity == "" && establishedBy == "" {
		return nil
	}
	var alts []string
	for _, r := range ingest.IdentityRules() {
		if establishedBy != "" && r.EstablishedBy != establishedBy {
			continue
		}
		c := ingest.IdentityConstraint(r)
		if identity != "" {
			c += " && " + r.Attr + op + store.StringLit(identity)
		}
		alts = append(alts, "("+c+")")
	}
	if len(alts) == 0 {
		return []string{"false"}
	}
	return []string{"(" + strings.Join(alts, " || ") + ")"}
}

// Events lists raw records, newest first, one page at a time. It reads the raw archive only, so
// Mode "summary" is refused.
func (q *Querier) Events(ctx context.Context, req EventsRequest) (*EventsResult, error) {
	if err := checkEstablishedBy(req.EstablishedBy); err != nil {
		return nil, err
	}
	switch req.Mode {
	case "", ModeAuto, ModeRaw:
	case ModeSummary:
		return nil, invalid("events reads raw records only")
	default:
		return nil, invalid("mode %q: want auto, raw or summary", req.Mode)
	}
	if req.Limit > MaxRecordLimit {
		return nil, invalid("limit %d: at most %d records a page", req.Limit, MaxRecordLimit)
	}
	order, err := timeOrder(req.SortBy)
	if err != nil {
		return nil, err
	}
	until := req.Until
	if until.IsZero() || until.After(q.now()) {
		until = q.now()
	}
	res := &EventsResult{Basis: Basis{Source: SourceRaw, Table: store.TableAudit, From: req.Since, To: until,
		Reason: "a listing of records reads raw records"}, Records: []Record{}}
	parts := []string{fmt.Sprintf("%s < %d", audit.AttrTime, until.UnixNano())}
	if !req.Since.IsZero() {
		parts = append(parts, fmt.Sprintf("%s >= %d", audit.AttrTime, req.Since.UnixNano()))
	}
	filters, err := eventsConstraint(req)
	if err != nil {
		return nil, err
	}
	parts = append(parts, filters...)
	if text := strings.TrimSpace(req.Text); text != "" {
		if ok, msg := q.TextSearch(ctx); !ok {
			return nil, invalid("text: %s", msg)
		}
		parts = append(parts, store.TextMatch(store.TextAll, text))
	}
	ads, info, err := topK(ctx, q.DB, store.TableAudit, strings.Join(parts, " && "), eventAttrs, audit.AttrTime, order, req.Page)
	if err != nil {
		return nil, err
	}
	res.PageInfo = info
	res.Records, err = toRecords(ads)
	return res, err
}

// RecordRequest asks for one row of the audit archive, whole: a record by its Source, StreamId
// and Seq, or a check row (audit.gap, audit.chain_break, ...) by its Source, StreamId and
// CheckKey.
type RecordRequest struct {
	Source   string `json:"source"`
	Stream   string `json:"stream"`
	Seq      int    `json:"seq,omitempty"`
	CheckKey string `json:"checkKey,omitempty"`
}

// RecordResult is the row, or no row when the archive does not hold it (it may have expired).
type RecordResult struct {
	Basis  Basis  `json:"basis"`
	Record Record `json:"record,omitempty"`
}

// Record returns one row of the audit archive with every attribute it has.
func (q *Querier) Record(ctx context.Context, req RecordRequest) (*RecordResult, error) {
	if strings.TrimSpace(req.Source) == "" || strings.TrimSpace(req.Stream) == "" {
		return nil, invalid("a record is named by its source and stream")
	}
	parts := []string{ingest.AttrSource + " == " + store.StringLit(req.Source),
		audit.AttrStreamID + " == " + store.StringLit(req.Stream)}
	switch {
	case req.CheckKey != "":
		parts = append(parts, ingest.AttrCheckKey+" == "+store.StringLit(req.CheckKey))
	case req.Seq > 0:
		parts = append(parts, fmt.Sprintf("%s == %d && %s is undefined", audit.AttrSeq, req.Seq, ingest.AttrCheckKey))
	default:
		return nil, invalid("a record is named by its seq, a check row by its checkKey")
	}
	texts, err := q.DB.ArchiveQuery(ctx, store.TableAudit, strings.Join(parts, " && "), 1)
	if err != nil {
		return nil, err
	}
	ads, err := parseAll(texts)
	if err != nil {
		return nil, err
	}
	res := &RecordResult{Basis: Basis{Source: SourceRaw, Table: store.TableAudit, Reason: "one record, whole"}}
	if len(ads) > 0 {
		res.Record, err = toRecord(ads[0])
	}
	return res, err
}

// SessionsRequest lists security sessions. Identity keeps those of one identity, Peer those that
// came from a host (created from it, or seen from it), Daemon those seen at a daemon whose source
// name contains the text (ignoring case).
type SessionsRequest struct {
	Window
	Identity string `json:"identity,omitempty"`
	Peer     string `json:"peer,omitempty"`
	Daemon   string `json:"daemon,omitempty"`
	SortBy
	Page
}

// SessionsResult lists sessions, latest first.
type SessionsResult struct {
	Basis    Basis                `json:"basis"`
	Sessions []summary.SessionRow `json:"sessions"`
	PageInfo
}

// Sessions lists the sessions active in a window, from audit_session_index or raw records.
func (q *Querier) Sessions(ctx context.Context, req SessionsRequest) (*SessionsResult, error) {
	b, w, err := q.plan(req.Window, store.TableSessionIdx)
	if err != nil {
		return nil, err
	}
	var rows []summary.SessionRow
	if b.Source == SourceRaw {
		rows, err = summary.Sessions(ctx, q.DB, w, "")
	} else {
		c := ""
		if req.Identity != "" {
			c = ingest.AttrIdentity + " == " + store.StringLit(req.Identity)
		}
		rows, err = summaryRows[summary.SessionRow](ctx, q, &b, c)
		rows = summary.MergeSessions(rows)
	}
	if err != nil {
		return nil, err
	}
	peer := ""
	if p := strings.TrimSpace(req.Peer); p != "" {
		peer = hostcheck.PrimaryHost(p)
	}
	daemon := strings.ToLower(strings.TrimSpace(req.Daemon))
	rows = keep(rows, func(r summary.SessionRow) bool {
		return (req.Identity == "" || strings.EqualFold(r.Identity, req.Identity)) &&
			(peer == "" || strings.EqualFold(r.CreatingPeer, peer) || hasName(r.Peers, peer) || hasName(r.ElsewherePeers, peer)) &&
			(daemon == "" || slices.ContainsFunc(r.Daemons.List, func(d string) bool { return strings.Contains(strings.ToLower(d), daemon) }))
	})
	tag, err := sortRows(sessionSorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []summary.SessionRow{}
	}
	res := &SessionsResult{Basis: b}
	res.Sessions, res.PageInfo, err = paginate(rows, req.Page, tag)
	return res, err
}

// CredentialsRequest lists the credentials (tokens and certificates) used in a window. Identity
// keeps those used as an identity; Issuer those of one issuer.
type CredentialsRequest struct {
	Window
	Identity string `json:"identity,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	SortBy
	Page
}

// CredentialsResult lists credentials, latest use first.
type CredentialsResult struct {
	Basis       Basis                   `json:"basis"`
	Credentials []summary.CredentialRow `json:"credentials"`
	PageInfo
}

// Credentials lists credentials by CredKey: issuer, subject, uses, first and last, hosts, daemons
// and users, from audit_credential_daily or raw records.
func (q *Querier) Credentials(ctx context.Context, req CredentialsRequest) (*CredentialsResult, error) {
	b, w, err := q.plan(req.Window, store.TableCredDaily)
	if err != nil {
		return nil, err
	}
	issuer := strings.TrimSpace(req.Issuer)
	var rows []summary.CredentialRow
	if b.Source == SourceRaw {
		c := ""
		if issuer != "" {
			c = ingest.AttrCredIssuer + " == " + store.StringLit(issuer)
		}
		rows, err = summary.Credentials(ctx, q.DB, w, c)
	} else {
		c := ""
		if issuer != "" {
			c = "Issuer == " + store.StringLit(issuer)
		}
		rows, err = summaryRows[summary.CredentialRow](ctx, q, &b, c)
		rows = summary.MergeCredentials(rows)
	}
	if err != nil {
		return nil, err
	}
	rows = keep(rows, func(r summary.CredentialRow) bool {
		return (issuer == "" || strings.EqualFold(r.Issuer, issuer)) && (req.Identity == "" || hasName(r.Users, req.Identity))
	})
	tag, err := sortRows(credentialSorter, rows, req.SortBy)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []summary.CredentialRow{}
	}
	res := &CredentialsResult{Basis: b}
	res.Credentials, res.PageInfo, err = paginate(rows, req.Page, tag)
	return res, err
}

// hasName reports whether a name list holds name, ignoring case.
func hasName(n summary.Names, name string) bool {
	return slices.ContainsFunc(n.List, func(s string) bool { return strings.EqualFold(s, name) })
}
