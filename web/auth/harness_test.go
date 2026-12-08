package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/bbockelm/golang-auditd/web/internal/oidctest"
)

// harness is a Provider behind a TLS test server, with a fake upstream provider, a page and an API
// endpoint behind RequireSession, and an MCP stand-in behind ProtectMCP.
type harness struct {
	t   *testing.T
	idp *oidctest.Provider
	srv *httptest.Server
	p   *Provider

	mu     sync.Mutex
	events []Event
	inner  http.Handler // what ProtectMCP guards; nil is the identity echo
}

// setMCP replaces what ProtectMCP guards.
func (h *harness) setMCP(inner http.Handler) {
	h.mu.Lock()
	h.inner = inner
	h.mu.Unlock()
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, nil)
}

// newHarnessWith is newHarness with the configuration changed by edit first.
func newHarnessWith(t *testing.T, edit func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, idp: oidctest.Start(t)}
	handler := http.NotFoundHandler()
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(h.srv.Close)
	cfg := Config{
		PublicURL: h.srv.URL, Issuer: h.idp.Server.URL, ClientID: h.idp.ClientID, ClientSecret: h.idp.ClientSecret,
		AllowedUsers: []string{"alice"}, AllowedGroups: []string{"auditors"}, SessionCookie: "__Host-test-session",
		ConsentDelay: -1,
		Events: func(_ context.Context, e Event) {
			h.mu.Lock()
			h.events = append(h.events, e)
			h.mu.Unlock()
		},
	}
	if edit != nil {
		edit(&cfg)
	}
	p, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.p = p
	mux := http.NewServeMux()
	p.Register(mux)
	who := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFrom(r.Context())
		_ = json.NewEncoder(w).Encode(id)
	})
	mux.Handle("/api/v1/who", p.RequireSession(true, who))
	mux.Handle(MCPPath, p.ProtectMCP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		inner := h.inner
		h.mu.Unlock()
		if inner == nil {
			inner = who
		}
		inner.ServeHTTP(w, r)
	})))
	mux.Handle("/", p.RequireSession(false, who))
	handler = mux
	return h
}

func (h *harness) eventTypes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, e := range h.events {
		out = append(out, e.Type+":"+e.Identity.Username)
	}
	return out
}

// get fetches path with b, without following redirects.
func (h *harness) get(b *http.Client, path string, header http.Header) oidctest.Result {
	h.t.Helper()
	return oidctest.Do(h.t, oidctest.NoRedirect(b), http.MethodGet, h.srv.URL+path, nil, header)
}

// signIn signs a new browser in as u and returns it and the callback's response.
func (h *harness) signIn(u oidctest.User) (*http.Client, oidctest.Result) {
	h.t.Helper()
	h.idp.SignIn(u)
	b := oidctest.Browser(h.t, h.srv)
	return b, oidctest.Login(h.t, b, h.srv.URL, "/page")
}

// approve allows an MCP client's authorization in b and returns the client's redirect URI.
func (h *harness) approve(b *http.Client, authorizeURL string) *url.URL {
	h.t.Helper()
	return h.idp.Approve(h.t, b, h.srv.URL, authorizeURL)
}

// register registers a public client with one redirect URI and returns its id.
func (h *harness) register(redirect string) string {
	h.t.Helper()
	res := oidctest.PostJSON(h.t, h.srv.Client(), h.srv.URL+registerPath,
		`{"redirect_uris":["`+redirect+`"],"client_name":"test client","token_endpoint_auth_method":"none"}`)
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal([]byte(res.Body), &out); err != nil || res.Status != http.StatusCreated {
		h.t.Fatalf("register: %d %v", res.Status, err)
	}
	return out.ClientID
}

func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// token runs the whole authorization for u through client and returns the token response.
func (h *harness) token(u oidctest.User) map[string]any {
	h.t.Helper()
	const redirect = "http://127.0.0.1:61111/callback"
	client := h.register(redirect)
	verifier := strings.Repeat("v", 50)
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"st-123456"},
		"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}, "scope": {ScopeRead},
		"resource": {h.srv.URL + MCPPath}}
	h.idp.SignIn(u)
	back := h.approve(oidctest.Browser(h.t, h.srv), h.srv.URL+authorizePath+"?"+q.Encode())
	if back.Query().Get("state") != "st-123456" || back.Query().Get("code") == "" {
		h.t.Fatalf("redirect %s", back)
	}
	res := oidctest.PostForm(h.t, h.srv.Client(), h.srv.URL+tokenPath, url.Values{"grant_type": {"authorization_code"},
		"code": {back.Query().Get("code")}, "redirect_uri": {redirect}, "client_id": {client}, "code_verifier": {verifier},
		"resource": {h.srv.URL + MCPPath}})
	var tok map[string]any
	if err := json.Unmarshal([]byte(res.Body), &tok); err != nil || res.Status != http.StatusOK {
		h.t.Fatalf("token: %d %s", res.Status, res.Body)
	}
	return tok
}
