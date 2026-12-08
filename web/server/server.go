// Package server is auditd's web tier: the UI, the JSON API and MCP on one HTTP handler, each
// behind sign-in and the access policy, and every use of them recorded in the daemon's own audit
// journal.
//
// It reaches the HTCondorDB only through the api.Querier it is given; it imports no store,
// collector or writer package (a test checks).
package server

import (
	"context"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bbockelm/golang-auditd/web/api"
	"github.com/bbockelm/golang-auditd/web/auth"
	"github.com/bbockelm/golang-auditd/web/ui"
)

// Recorder takes application events; *audit.Journal is one (and a nil one records nothing).
type Recorder interface {
	RecordApp(context.Context, audit.AppEvent)
}

// Options configure a Server.
type Options struct {
	Querier api.Querier
	// Auth configures sign-in and the policy. Its Events and SessionCookie are set here.
	Auth auth.Config
	// Journal records every access.
	Journal Recorder
	Runner  api.RunnerOptions
	Version string
	Logger  *slog.Logger
	// UI is the static export to serve (ui.DistFS() when nil).
	UI fs.FS
}

// Server is the web tier.
type Server struct {
	auth    *auth.Provider
	runner  *api.Runner
	journal Recorder
	log     *slog.Logger
	handler http.Handler
}

// Event types this package records, all application events of the daemon's journal.
const (
	TypeQuery       = "app.auditd.web.query"
	TypeView        = "app.auditd.web.view"
	TypeLogin       = "app.auditd.web.login"
	TypeLogout      = "app.auditd.web.logout"
	TypeDenied      = "app.auditd.web.denied"
	TypeLoginFailed = "app.auditd.web.login_failed"
	TypeTool        = "app.auditd.mcp.call"
	TypeGrant       = "app.auditd.mcp.grant"
)

// Outcomes, as the journal spells them.
const (
	outcomeSuccess = "success"
	outcomeFailure = "failure"
	outcomeDenied  = "denied"
)

type peerKey struct{}

// New builds the web tier.
func New(ctx context.Context, o Options) (*Server, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &Server{journal: o.Journal, log: o.Logger}
	if s.journal == nil {
		s.journal = (*audit.Journal)(nil)
	}
	o.Auth.SessionCookie = api.SessionCookieName
	o.Auth.Events = s.authEvent
	o.Auth.Logger = o.Logger
	p, err := auth.New(ctx, o.Auth)
	if err != nil {
		return nil, err
	}
	s.auth = p
	ro := o.Runner
	ro.Observe = s.observe
	s.runner = api.NewRunner(o.Querier, ro)
	mcpSrv, err := api.NewMCPServer(s.runner, o.Version)
	if err != nil {
		return nil, err
	}
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	p.Register(mux)
	mux.Handle(api.Prefix, p.RequireSession(true, api.Handler(s.runner)))
	mux.Handle(auth.MCPPath, p.ProtectMCP(mcpHandler))
	mux.Handle("/", p.RequireSession(false, s.views(ui.Handler(o.UI))))
	s.handler = s.withPeer(mux)
	return s, nil
}

// Handler is the web tier's HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// withPeer records the client's address for the access log.
func (s *Server) withPeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := s.auth.ClientAddr(r)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peer)))
	})
}

func peerOf(ctx context.Context) string {
	p, _ := ctx.Value(peerKey{}).(string)
	return p
}

// views records each page of the UI a signed-in user opens (not its scripts and styles).
func (s *Server) views(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if page, ok := ui.PageView(r); ok {
			id, _ := auth.IdentityFrom(r.Context())
			e := audit.NewAppEvent(TypeView, id.Username)
			e.Outcome, e.Peer, e.Subject = outcomeSuccess, peerOf(r.Context()), page
			s.journal.RecordApp(r.Context(), e)
		}
		next.ServeHTTP(w, r)
	})
}

// observe records each API call and MCP tool call.
func (s *Server) observe(ctx context.Context, c api.Call) {
	id, _ := auth.IdentityFrom(ctx)
	typ := TypeQuery
	if c.Via == "mcp" {
		typ = TypeTool
	}
	e := audit.NewAppEvent(typ, id.Username)
	e.Peer, e.Subject = peerOf(ctx), c.Endpoint
	e.Outcome = outcomeSuccess
	details := map[string]any{"Status": int64(c.Status), "ElapsedMs": c.Elapsed.Milliseconds()}
	if c.Err != nil {
		e.Outcome, e.Error = outcomeFailure, c.Err.Error()
	}
	if id.ClientID != "" {
		details["ClientId"] = id.ClientID
	}
	if len(c.Args) > 0 {
		args := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(c.Args)) {
			args[k] = strings.Join(c.Args[k], ",")
		}
		details["Args"] = args
	}
	e.Details = details
	s.journal.RecordApp(ctx, e)
	if c.Err != nil {
		s.log.Info("an audit query failed", "via", c.Via, "endpoint", c.Endpoint, "user", id.Username, "status", c.Status, "err", c.Err)
	}
}

// authEvent records sign-ins, sign-outs, refusals and grants.
func (s *Server) authEvent(ctx context.Context, ev auth.Event) {
	var typ, outcome string
	switch ev.Type {
	case auth.EventLogin:
		typ, outcome = TypeLogin, outcomeSuccess
	case auth.EventLogout:
		typ, outcome = TypeLogout, outcomeSuccess
	case auth.EventDenied:
		typ, outcome = TypeDenied, outcomeDenied
	case auth.EventLoginFailed:
		typ, outcome = TypeLoginFailed, outcomeFailure
	case auth.EventGrant:
		typ, outcome = TypeGrant, outcomeSuccess
	case auth.EventGrantDenied:
		typ, outcome = TypeGrant, outcomeDenied
	default:
		return
	}
	e := audit.NewAppEvent(typ, ev.Identity.Username)
	e.Time = time.Now()
	e.Outcome, e.Peer, e.Reason, e.Subject = outcome, ev.Peer, ev.Reason, ev.Path
	details := map[string]any{}
	if ev.Identity.Subject != "" {
		details["IdpSubject"] = ev.Identity.Subject
	}
	if ev.Identity.ClientID != "" {
		details["ClientId"] = ev.Identity.ClientID
	}
	if len(ev.Identity.Groups) > 0 {
		details["Groups"] = slices.Clone(ev.Identity.Groups)
	}
	if len(ev.Identity.Claims) > 0 {
		details["Claims"] = slices.Clone(ev.Identity.Claims)
	}
	if len(details) > 0 {
		e.Details = details
	}
	s.journal.RecordApp(ctx, e)
	s.log.Info("web access", "event", ev.Type, "user", ev.Identity.Username, "peer", ev.Peer, "reason", ev.Reason)
}
