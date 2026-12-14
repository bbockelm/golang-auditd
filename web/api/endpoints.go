// Package api serves query.Querier over HTTP (/api/v1/...), as an OpenAPI document, and as MCP
// tools. One table of endpoints drives all three: each endpoint is one Querier method, its
// parameters are the fields of the method's request struct, and its result is the method's
// result, Basis included.
//
// The package reaches the HTCondorDB only through the Querier interface; it imports no store,
// collector or writer package (a test checks).
package api

import (
	"context"
	"fmt"
	"reflect"

	"github.com/bbockelm/golang-auditd/query"
)

// Querier is what the API reads with; *query.Querier is one.
type Querier interface {
	FailedAuth(context.Context, query.FailedAuthRequest) (*query.FailedAuthResult, error)
	FailedAuthTrend(context.Context, query.FailedAuthTrendRequest) (*query.FailedAuthTrendResult, error)
	Session(context.Context, query.SessionRequest) (*query.SessionResult, error)
	Sessions(context.Context, query.SessionsRequest) (*query.SessionsResult, error)
	Credential(context.Context, query.CredentialRequest) (*query.CredentialResult, error)
	Credentials(context.Context, query.CredentialsRequest) (*query.CredentialsResult, error)
	Sources(context.Context) (*query.SourcesResult, error)
	Search(context.Context, query.SearchRequest) (*query.SearchResult, error)
	Events(context.Context, query.EventsRequest) (*query.EventsResult, error)
	Record(context.Context, query.RecordRequest) (*query.RecordResult, error)
	Peers(context.Context, query.PeersRequest) (*query.PeersResult, error)
	Networks(context.Context, query.NetworksRequest) (*query.NetworksResult, error)
	Openings(context.Context, query.OpeningsRequest) (*query.OpeningsResult, error)
	Identities(context.Context, query.IdentitiesRequest) (*query.IdentitiesResult, error)
	Actors(context.Context, query.ActorsRequest) (*query.ActorsResult, error)
	ResumedElsewhere(context.Context, query.ResumedElsewhereRequest) (*query.ResumedElsewhereResult, error)
	Versions(context.Context, query.VersionsRequest) (*query.VersionsResult, error)
	Coverage(context.Context) (*query.CoverageResult, error)
	Changes(context.Context, query.ChangesRequest) (*query.ChangesResult, error)
	TextIndexes(context.Context, query.TextIndexesRequest) (*query.TextIndexesResult, error)
}

var _ Querier = (*query.Querier)(nil)

// Endpoint is one Querier method: GET /api/v1/<Name>, and the MCP tool <Tool>.
type Endpoint struct {
	Name        string
	Tool        string
	Title       string
	Description string
	Params      []Param
	Result      reflect.Type
	call        func(ctx context.Context, q Querier, req reflect.Value) (any, error)
	request     reflect.Type // nil: the method takes no request
}

// endpoint builds an Endpoint from a Querier method taking Req.
func endpoint[Req, Res any](name, tool, title, desc string, required []string,
	call func(Querier, context.Context, Req) (*Res, error)) Endpoint {
	rt := reflect.TypeFor[Req]()
	return Endpoint{
		Name: name, Tool: tool, Title: title, Description: desc,
		Params:  paramsOf(rt, required),
		Result:  reflect.TypeFor[Res](),
		request: rt,
		call: func(ctx context.Context, q Querier, req reflect.Value) (any, error) {
			return call(q, ctx, req.Interface().(Req))
		},
	}
}

// noRequest builds an Endpoint from a Querier method that takes no request.
func noRequest[Res any](name, tool, title, desc string, call func(Querier, context.Context) (*Res, error)) Endpoint {
	return Endpoint{
		Name: name, Tool: tool, Title: title, Description: desc,
		Params: []Param{},
		Result: reflect.TypeFor[Res](),
		call: func(ctx context.Context, q Querier, _ reflect.Value) (any, error) {
			return call(q, ctx)
		},
	}
}

const basisNote = " Every result carries a basis: whether it was read from raw records, a summary table " +
	"or a table, which table, the window answered, why, and for a summary how current it is (coveredThrough)."

const windowNote = " A window with no start, one longer than 48 hours, or one reaching past the raw " +
	"archive's retention is answered from daily summaries; a shorter one from raw records."

const sortNote = " sort and order choose another order, applied to the whole result before it is paged."

const timeOrderNote = " order=asc lists oldest first."

// Endpoints is every endpoint, in the order the API documents them.
var Endpoints = []Endpoint{
	endpoint("failed-auth", "failed_auth", "Failed authentication",
		"Failed security handshakes, failed authentication attempts and refused commands, counted by peer host "+
			"(by=peer) or by identity (by=user), most failures first. Counts include events a source's rate limit "+
			"counted without recording them (rateLimited says how many); by peer, openings counts failed handshakes "+
			"by the protocol of the peer's first bytes."+sortNote+windowNote+basisNote,
		nil, Querier.FailedAuth),
	endpoint("failed-auth-trend", "failed_auth_trend", "Failed authentication over time",
		"Failed handshakes, failed authentication attempts and refused commands per hour or per day, oldest "+
			"first, from the audit_hourly summary. protocol counts only failed handshakes whose opening bytes were "+
			"read as that protocol."+basisNote,
		nil, Querier.FailedAuthTrend),
	endpoint("session", "session", "Session timeline",
		"Every record of one security session across daemons, oldest first, and the session's summary "+
			"(peers, daemons, resumptions, how it ended). ref is the SessionRef the records carry. The records "+
			"are empty once the raw archive has expired them; the summary is kept longer."+basisNote,
		[]string{"ref"}, Querier.Session),
	endpoint("sessions", "sessions", "Sessions",
		"Security sessions active in a window, latest first: identity, the peer that created each, peers, daemons, "+
			"resumptions and how it ended. identity, peer (created from or seen from the host) and daemon (a source "+
			"whose name contains the text) narrow it. Each sessionRef is what the session tool takes."+
			sortNote+windowNote+basisNote,
		nil, Querier.Sessions),
	endpoint("credential", "credential", "Credential use",
		"Where a credential was used: a token's jti, a certificate's SHA-256 fingerprint (colons allowed), or a "+
			"CredKey (jti:..., cert:..., key:<issuer>#<kid>). Gives uses, hosts, daemons, users, first and last "+
			"seen; from raw records also a breakdown by daemon, type and outcome."+windowNote+basisNote,
		[]string{"id"}, Querier.Credential),
	endpoint("credentials", "credentials", "Credentials",
		"Tokens and certificates used in a window, latest use first, by CredKey: issuer, subject, uses, failures, "+
			"first and last, and the hosts, daemons and identities they were used at. identity and issuer narrow it. "+
			"Each credKey is what the credential tool takes."+sortNote+" sort=failures counts failures and denials."+
			windowNote+basisNote,
		nil, Querier.Credentials),
	noRequest("sources", "sources", "Audit sources",
		"The daemons whose audit journals are collected: state (following, catching_up, error, ...), lag, "+
			"last error, counts of records, gaps and chain breaks."+basisNote,
		Querier.Sources),
	endpoint("search", "search", "Search records",
		"Full-text search of the raw audit records, newest first. query is words that must all match: word, "+
			"prefix*, \"a phrase\", -excluded. field narrows the attributes searched; types narrows record "+
			"types (for example auth.attempt, authz.denied, app.*). supported is false, with a message, when "+
			"the HTCondorDB cannot search text."+timeOrderNote+basisNote,
		[]string{"query"}, Querier.Search),
	endpoint("events", "events", "Audit events",
		fmt.Sprintf("Raw audit records, newest first, a page at a time (at most %d a page). Filters that must all "+
			"hold: type (a prefix of the record type: auth., app., session.created), outcome (any of those listed), "+
			"host, source, subsys, identity (the identity authentication established, else the actor an application "+
			"named, as identities counts it; identityExact=true matches it case included), establishedBy "+
			"(authentication or actor), peer, actor, onBehalfOf, "+
			"session (a SessionRef), credential (a jti, "+
			"certificate fingerprint or CredKey), protocol (the protocol of a failed handshake's opening bytes), "+
			"asn (an AS number, AS64496 or 64496, originating the peer's address; several, comma separated: "+
			"exactly that set), asOrg (the whole name of an organization holding part of the peer's network) and text (a full-text query, as search takes it). Each record "+
			"carries the attributes a listing shows; the record tool returns one whole, by its source, streamId "+
			"and seq (or checkKey). Reads raw records only, so the window reaches back as far as the raw archive "+
			"does.", query.MaxRecordLimit)+timeOrderNote+basisNote,
		nil, Querier.Events),
	endpoint("record", "record", "Audit record",
		"One row of the raw audit archive with every attribute it has (Details and Credential included): a "+
			"record by source, stream and seq, or a check row (audit.gap, audit.chain_break, ...) by source, "+
			"stream and checkKey. record is absent when the archive no longer holds it."+basisNote,
		[]string{"source", "stream"}, Querier.Record),
	endpoint("peers", "peers", "Peer hosts",
		"Per peer host: records, failures, denials, first and last seen, counts by type, outcome and reason, "+
			"failed handshakes by opening protocol, and the identities seen from it; most failures and denials "+
			"first. Failures, denials and counts include events a source's rate limit counted without recording "+
			"them (rateLimited); and the peer's network (asns, asOrgs, asCountries) as its latest record named it. asn "+
			"keeps the peers one of whose origin AS numbers it is (several, comma separated: exactly that set)."+sortNote+windowNote+basisNote,
		nil, Querier.Peers),
	endpoint("networks", "networks", "Networks",
		"Peer activity grouped by the peers' networks: the AS numbers originating their addresses (asns, "+
			"ascending, comma separated; several when a prefix has several origins), with the organization "+
			"and country holding each, in the same order (asOrgs, asCountries). Each row adds up its peers' records, failures, "+
			"denials, first and last, and lists the peers. auditd records a peer's network when it stores a "+
			"record, from the RouteViews prefix-to-AS and CAIDA AS Organizations data then loaded; a peer whose "+
			"records were stored without that data is in the row with no asns. asn (AS64496 or 64496; several, "+
			"comma separated: exactly that set) and asOrg (part of an organization's name) narrow it."+sortNote+windowNote+basisNote,
		nil, Querier.Networks),
	endpoint("openings", "openings", "Connection openings",
		"Failed handshakes of clients that did not speak CEDAR, by the protocol of the first bytes they sent "+
			"(tls, http, http2-preface, ssh, rdp, smb, redis, cedar, other-text, other-binary): totals per protocol "+
			"and per peer host, most first. protocol and peer narrow it. A peer's rateLimited counts failed "+
			"handshakes its sources counted without recording them, whose bytes are not known."+windowNote+basisNote,
		nil, Querier.Openings),
	endpoint("identities", "identities", "Identities",
		"Per identity the records name, and how it was established (establishedBy): authentication (the "+
			"record's user, else the identity authentication established) or actor (the actor an application "+
			"named, on a record with no authenticated identity). A name established both ways has a row for "+
			"each. Records, failures, denials, counts by type and outcome, and the peers and daemons it was seen "+
			"at; most failures and denials first. identity and establishedBy narrow it."+sortNote+windowNote+basisNote,
		nil, Querier.Identities),
	endpoint("actors", "actors", "Actors",
		"Application events (app.*) by who acted (actor), on whose behalf (onBehalfOf) and type: outcomes, "+
			"targets, first and last; latest first."+sortNote+windowNote+basisNote,
		nil, Querier.Actors),
	endpoint("resumed-elsewhere", "resumed_elsewhere", "Sessions resumed elsewhere",
		"Security sessions resumed from a host other than the one that created them, latest first."+
			sortNote+windowNote+basisNote,
		nil, Querier.ResumedElsewhere),
	endpoint("versions", "versions", "Daemon versions",
		"Daemons in the pool inventory that match a filter, and counts by version. Filter terms must all hold: "+
			"condor<24.0.5 (operators = != < <= > >=), condor:24.0 (a version prefix), go>=v0.30, cedar:0.7, "+
			"classad<0.51, os:el8, arch=aarch64, subsys=schedd, type=scheduler, or a word matched against names, "+
			"machines and addresses. Daemons that publish no version a term names are listed as unknown. The "+
			"daemons are listed by key."+sortNote+basisNote,
		nil, Querier.Versions),
	noRequest("coverage", "coverage", "Audit coverage",
		"Present daemons whose audit trail is not collected: no_stream (the daemon publishes no audit stream), "+
			"no_source (it does, and no source follows it), not_live (its source is not following)."+basisNote,
		Querier.Coverage),
	endpoint("changes", "changes", "Inventory changes",
		"Changes to the pool inventory, newest first: daemons appearing and disappearing, and version and OS "+
			"changes."+timeOrderNote+basisNote,
		nil, Querier.Changes),
	endpoint("text-indexes", "text_indexes", "Text indexes",
		"The audit archive's full-text indexes: which are present and which are missing (searches without "+
			"them scan)."+basisNote,
		nil, Querier.TextIndexes),
}

// Lookup returns the endpoint named name.
func Lookup(name string) (*Endpoint, bool) {
	for i := range Endpoints {
		if Endpoints[i].Name == name {
			return &Endpoints[i], true
		}
	}
	return nil, false
}
