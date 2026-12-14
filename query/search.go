package query

import (
	"context"
	"fmt"
	"strings"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// Search fields: which attributes a query is matched against.
const (
	FieldAll        = "all"        // every string attribute (textMatchAll)
	FieldIdentity   = "identity"   // User, AuthenticatedAs, Actor, OnBehalfOf, Target, Subject, Peer
	FieldCredential = "credential" // the flat credential attributes
	FieldError      = "error"      // Error
)

// SearchFields maps a field name to the attributes it searches.
func SearchFields() map[string][]string {
	return map[string][]string{FieldAll: store.TextAll, FieldIdentity: store.TextIdentity,
		FieldCredential: store.TextCredential, FieldError: store.TextError}
}

// SearchRequest is a full-text search of the audit archive. Query is a list of terms that must
// all match: word, prefix*, "a phrase", -excluded. Types narrows it to record types.
type SearchRequest struct {
	Window
	Query string   `json:"query"`
	Field string   `json:"field,omitempty"`
	Types []string `json:"types,omitempty"`
	SortBy
	Page
}

// SearchResult is the matching records, newest first. Supported is false when the HTCondorDB
// cannot evaluate textMatch; Message then says why, and Records is empty.
type SearchResult struct {
	Basis     Basis    `json:"basis"`
	Supported bool     `json:"supported"`
	Message   string   `json:"message,omitempty"`
	Records   []Record `json:"records"`
	PageInfo
}

// searchAttrs are the attributes a search result carries.
var searchAttrs = []string{audit.AttrTime, audit.AttrType, audit.AttrOutcome, audit.AttrReason, audit.AttrError,
	audit.AttrHost, audit.AttrSubsys, audit.AttrDaemonName, audit.AttrPeer, ingest.AttrPeerHost, audit.AttrUser,
	audit.AttrAuthenticatedAs, ingest.AttrIdentity, audit.AttrAuthMethod, audit.AttrSessionRef, audit.AttrCommandName,
	audit.AttrActor, audit.AttrOnBehalfOf, audit.AttrTarget, audit.AttrSubject, ingest.AttrCredKey, ingest.AttrCredIssuer,
	ingest.AttrCredSubject, ingest.AttrSource, audit.AttrStreamID, audit.AttrSeq, ingest.AttrOpening, ingest.AttrOpeningProtocol,
	audit.AttrDroppedTotal, ingest.AttrPeerASNs, ingest.AttrPeerASOrgs, ingest.AttrPeerASCountries}

// textProbe is true on any row of a server that evaluates textMatch, and false (an unknown
// function is an error) on one that does not.
const textProbe = `textMatch("auditd text search probe", "probe") =?= true`

// TextSearch reports whether the HTCondorDB evaluates full-text search. dbrpc advertises no
// feature for it, so it is asked: a constraint true on any row of a server with textMatch, false
// on one without. An empty archive is taken to support it (there is nothing to find either way).
// The answer is kept for the Querier's life.
func (q *Querier) TextSearch(ctx context.Context) (bool, string) {
	q.textOnce.Do(func() {
		q.textOK, q.textMsg = probeText(ctx, q.DB)
	})
	return q.textOK, q.textMsg
}

func probeText(ctx context.Context, db DB) (bool, string) {
	const upgrade = "full-text search needs an HTCondorDB built with a classad version that has textMatch " +
		"(github.com/PelicanPlatform/classad after v0.51.0)"
	rows, err := db.ArchiveQuery(ctx, store.TableAudit, "true", 1)
	if err != nil {
		return false, "could not read the audit archive: " + err.Error()
	}
	if len(rows) == 0 {
		return true, ""
	}
	hit, err := db.ArchiveQuery(ctx, store.TableAudit, textProbe, 1)
	if err != nil {
		return false, upgrade + ": " + err.Error()
	}
	if len(hit) == 0 {
		return false, upgrade
	}
	return true, ""
}

// Search runs a full-text search. A server without textMatch is not an error: the result says
// so.
func (q *Querier) Search(ctx context.Context, req SearchRequest) (*SearchResult, error) {
	if strings.TrimSpace(req.Query) == "" {
		return nil, invalid("no search query")
	}
	field := req.Field
	if field == "" {
		field = FieldAll
	}
	attrs, ok := SearchFields()[field]
	if !ok {
		return nil, invalid("field %q: want all, identity, credential or error", field)
	}
	if req.Mode == ModeSummary {
		return nil, invalid("search reads raw records only")
	}
	order, err := timeOrder(req.SortBy)
	if err != nil {
		return nil, err
	}
	until := req.Until
	if until.IsZero() || until.After(q.now()) {
		until = q.now()
	}
	res := &SearchResult{Basis: Basis{Source: SourceRaw, Table: store.TableAudit, From: req.Since, To: until,
		Reason: "text search reads raw records"}, Records: []Record{}}
	if res.Supported, res.Message = q.TextSearch(ctx); !res.Supported {
		return res, nil
	}
	parts := []string{store.TextMatch(attrs, req.Query), fmt.Sprintf("%s < %d", audit.AttrTime, until.UnixNano())}
	if !req.Since.IsZero() {
		parts = append(parts, fmt.Sprintf("%s >= %d", audit.AttrTime, req.Since.UnixNano()))
	}
	if len(req.Types) > 0 {
		parts = append(parts, "("+oneOf(audit.AttrType, req.Types)+")")
	}
	ads, info, err := topK(ctx, q.DB, store.TableAudit, strings.Join(parts, " && "), searchAttrs, audit.AttrTime, order, req.Page)
	if err != nil {
		return nil, err
	}
	res.PageInfo = info
	res.Records, err = toRecords(ads)
	return res, err
}

// TextIndexesResult is the audit archive's text indexes.
type TextIndexesResult struct {
	Basis   Basis      `json:"basis"`
	Present [][]string `json:"present"`
	Missing [][]string `json:"missing"`
	Added   bool       `json:"added,omitempty"`
}

// TextIndexes reads the audit archive's text indexes and, with add, adds the missing ones (which
// needs ADMINISTRATOR or DAEMON at the HTCondorDB).
func TextIndexes(ctx context.Context, db store.TextIndexDB, add bool) (*TextIndexesResult, error) {
	st, err := store.CheckTextIndexes(ctx, db)
	if err != nil {
		return nil, err
	}
	res := &TextIndexesResult{Basis: Basis{Source: SourceTable, Table: store.TableAudit, Reason: "the archive's diagnostics"},
		Present: st.Present, Missing: st.Missing}
	if add && len(st.Missing) > 0 {
		if err := store.AddTextIndexes(ctx, db, st.Missing); err != nil {
			return res, err
		}
		if st, err = store.CheckTextIndexes(ctx, db); err != nil {
			return res, err
		}
		res.Present, res.Missing, res.Added = st.Present, st.Missing, true
	}
	if res.Present == nil {
		res.Present = [][]string{}
	}
	if res.Missing == nil {
		res.Missing = [][]string{}
	}
	return res, nil
}
