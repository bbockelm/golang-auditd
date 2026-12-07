package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/web/api"
	"github.com/bbockelm/golang-auditd/web/auth"
	"github.com/bbockelm/golang-auditd/web/internal/oidctest"
	"github.com/bbockelm/golang-auditd/web/server"
)

var (
	alice = oidctest.User{Sub: "alice-sub", Username: "alice"}
	carol = oidctest.User{Sub: "carol-sub", Username: "carol", Groups: []string{"staff"}}
)

// stack is the web tier over a real Querier and an in-process HTCondorDB, recording into a real
// journal.
type stack struct {
	t       *testing.T
	idp     *oidctest.Provider
	srv     *httptest.Server
	journal *audit.Journal
}

func newStack(t *testing.T) *stack {
	t.Helper()
	db := dbtest.Start(t)
	conn := store.NewConn(db.Dial, 0)
	t.Cleanup(conn.Close)
	if err := store.New(conn, store.ArchiveOptions{}).EnsureTables(t.Context()); err != nil {
		t.Fatal(err)
	}
	j, err := audit.Open(audit.Options{Path: filepath.Join(t.TempDir(), "AuditdAuditLog"), Host: "auditd.example.org",
		Subsys: "AUDITD", DaemonName: "auditd", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	s := &stack{t: t, idp: oidctest.Start(t), journal: j}
	h := http.NotFoundHandler()
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(s.srv.Close)
	web, err := server.New(t.Context(), server.Options{
		Querier: &query.Querier{DB: store.Reader{Conn: conn}},
		Auth: auth.Config{PublicURL: s.srv.URL, Issuer: s.idp.Server.URL, ClientID: s.idp.ClientID,
			ClientSecret: s.idp.ClientSecret, AllowedUsers: []string{"alice"}, ConsentDelay: -1},
		Journal: j,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		UI: fstest.MapFS{
			"index.html":           {Data: []byte("<!doctype html><title>Overview</title>")},
			"search.html":          {Data: []byte("<!doctype html><title>Search</title>")},
			"_next/static/app.js":  {Data: []byte("console.log(1)")},
			"404.html":             {Data: []byte("<!doctype html><title>Not found</title>")},
			"session/index.html":   {Data: []byte("<!doctype html><title>Session</title>")},
			"inventory/index.html": {Data: []byte("<!doctype html><title>Inventory</title>")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h = web.Handler()
	return s
}

func (s *stack) get(b *http.Client, path string) (int, string) {
	s.t.Helper()
	r := oidctest.Get(s.t, b, s.srv.URL+path)
	return r.Status, r.Body
}

// records flushes the journal and returns its application records.
func (s *stack) records() []map[string]any {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.journal.Flush(ctx); err != nil {
		s.t.Fatal(err)
	}
	f, err := os.Open(s.journal.Path())
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		ad, err := audit.ParseLine(sc.Bytes())
		if err != nil {
			continue
		}
		var m map[string]any
		b, _ := ad.MarshalJSON()
		_ = json.Unmarshal(b, &m)
		if typ, _ := m[audit.AttrType].(string); strings.HasPrefix(typ, "app.") {
			out = append(out, m)
		}
	}
	return out
}

func has(recs []map[string]any, typ, actor, subject string) bool {
	return slices.ContainsFunc(recs, func(m map[string]any) bool {
		return m[audit.AttrType] == typ && m[audit.AttrActor] == actor && (subject == "" || m[audit.AttrSubject] == subject)
	})
}

// TestAccessIsJournaled: signing in, opening pages and querying are each recorded in the daemon's
// journal, as is a refusal; the UI's scripts are not.
func TestAccessIsJournaled(t *testing.T) {
	s := newStack(t)
	s.idp.SignIn(alice)
	b := oidctest.Browser(t, s.srv)
	if r := oidctest.Login(t, b, s.srv.URL, "/search"); oidctest.HopTarget(r.Body) != "/search" {
		t.Fatalf("sign-in: %s", r.Body)
	}
	for path, want := range map[string]string{"/": "Overview", "/search": "Search", "/session?ref=x": "Session",
		"/_next/static/app.js": "console", "/nowhere": "Not found"} {
		if _, body := s.get(b, path); !strings.Contains(body, want) {
			t.Errorf("%s: %s", path, body)
		}
	}
	status, body := s.get(b, api.Prefix+"sources")
	if status != http.StatusOK || !strings.Contains(body, `"table":"audit_sources"`) {
		t.Errorf("sources: %d %s", status, body)
	}
	if status, _ := s.get(b, api.Prefix+"failed-auth?by=host"); status != http.StatusBadRequest {
		t.Errorf("bad request: %d", status)
	}
	s.idp.SignIn(carol)
	if r := oidctest.Login(t, oidctest.Browser(t, s.srv), s.srv.URL, "/"); r.Status != http.StatusForbidden {
		t.Errorf("carol: %d", r.Status)
	}

	recs := s.records()
	for _, w := range []struct{ typ, actor, subject string }{
		{server.TypeLogin, "alice", ""},
		{server.TypeView, "alice", "/"},
		{server.TypeView, "alice", "/search"},
		{server.TypeView, "alice", "/session"},
		{server.TypeQuery, "alice", "sources"},
		{server.TypeQuery, "alice", "failed-auth"},
		{server.TypeDenied, "carol", ""},
	} {
		if !has(recs, w.typ, w.actor, w.subject) {
			t.Errorf("no %s record by %s for %q in %v", w.typ, w.actor, w.subject, recs)
		}
	}
	if has(recs, server.TypeView, "alice", "/_next/static/app.js") {
		t.Error("a script load was recorded as a page view")
	}
	for _, m := range recs {
		if m[audit.AttrType] == server.TypeQuery && m[audit.AttrSubject] == "failed-auth" && m[audit.AttrOutcome] != "failure" {
			t.Errorf("a refused query recorded as %v", m[audit.AttrOutcome])
		}
	}
}

// TestMCPTools lists the tools and calls them through the MCP SDK's client, authorized by the
// SDK's own OAuth flow.
func TestMCPTools(t *testing.T) {
	s := newStack(t)
	s.idp.SignIn(alice)
	redirect := "http://127.0.0.1:61113/callback"
	oauth, err := mcpauth.NewAuthorizationCodeHandler(&mcpauth.AuthorizationCodeHandlerConfig{
		RedirectURL: redirect, Client: s.srv.Client(),
		DynamicClientRegistrationConfig: &mcpauth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{redirect}, ClientName: "tools test", TokenEndpointAuthMethod: "none",
		}},
		AuthorizationCodeFetcher: func(_ context.Context, args *mcpauth.AuthorizationArgs) (*mcpauth.AuthorizationResult, error) {
			q := s.idp.Approve(t, oidctest.Browser(t, s.srv), s.srv.URL, args.URL).Query()
			return &mcpauth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "tools-test", Version: "0"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: s.srv.URL + auth.MCPPath, HTTPClient: s.srv.Client(), OAuthHandler: oauth}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || tool.Description == "" || tool.InputSchema == nil {
			t.Errorf("tool %s: %+v", tool.Name, tool)
		}
	}
	if len(names) != len(api.Endpoints) || !slices.Contains(names, "failed_auth") || !slices.Contains(names, "resumed_elsewhere") {
		t.Errorf("tools %v", names)
	}

	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "sources"})
	if err != nil || res.IsError {
		t.Fatalf("sources: %v %+v", err, res)
	}
	m, _ := res.StructuredContent.(map[string]any)
	if basis, _ := m["basis"].(map[string]any); basis["table"] != "audit_sources" {
		t.Errorf("sources: %v", res.StructuredContent)
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "failed_auth",
		Arguments: map[string]any{"since": "24h", "by": "user", "limit": 10}})
	if err != nil || res.IsError {
		t.Fatalf("failed_auth: %v %+v", err, res)
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "search", Arguments: map[string]any{
		"query": "alice", "types": []string{"auth.attempt"}}})
	if err != nil || res.IsError {
		t.Fatalf("search: %v %+v", err, res)
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "failed_auth", Arguments: map[string]any{"by": "host"}})
	if err != nil || !res.IsError {
		t.Errorf("a bad argument: %v %+v", err, res)
	}

	recs := s.records()
	if !has(recs, server.TypeTool, "alice", "sources") || !has(recs, server.TypeGrant, "alice", "") {
		t.Errorf("records %v", recs)
	}
}

// TestContainment: the web tier reaches the HTCondorDB only through query.Querier. None of its
// packages imports a package of this module but query and its own, nor a dbrpc or catalog package.
func TestContainment(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	cmd := exec.CommandContext(t.Context(), "go", "list", "-f", `{{.ImportPath}}: {{join .Imports " "}}`,
		"github.com/bbockelm/golang-auditd/web/...")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	const module = "github.com/bbockelm/golang-auditd/"
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg, imports, _ := strings.Cut(line, ": ")
		checked++
		for _, imp := range strings.Fields(imports) {
			switch {
			case imp == module+"query", strings.HasPrefix(imp, module+"web/"):
			case strings.HasPrefix(imp, module):
				t.Errorf("%s imports %s: the web tier may reach the HTCondorDB only through query.Querier", pkg, imp)
			case strings.HasPrefix(imp, "github.com/PelicanPlatform/classad/dbrpc"),
				strings.HasPrefix(imp, "github.com/PelicanPlatform/classad/db"),
				strings.HasPrefix(imp, "github.com/htcondor/cedar"):
				t.Errorf("%s imports %s directly", pkg, imp)
			}
		}
	}
	if checked < 5 {
		t.Errorf("checked %d packages:\n%s", checked, out)
	}
}
