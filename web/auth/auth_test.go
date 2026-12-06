package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/bbockelm/golang-auditd/web/internal/oidctest"
)

var (
	alice = oidctest.User{Sub: "alice-sub", Username: "alice", Email: "alice@example.org"}
	bob   = oidctest.User{Sub: "bob-sub", Username: "bob", Groups: []string{"staff", "auditors"}}
	carol = oidctest.User{Sub: "carol-sub", Username: "carol", Groups: []string{"staff"}}
)

func TestUnauthenticated(t *testing.T) {
	h := newHarness(t)
	b := oidctest.Browser(t, h.srv)
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusUnauthorized || !strings.Contains(r.Body, "sign in") {
		t.Errorf("API without a session: %d %s", r.Status, r.Body)
	}
	if r := h.get(b, "/page?x=1", nil); r.Status != http.StatusFound || r.Location() != LoginPath+"?return_to="+url.QueryEscape("/page?x=1") {
		t.Errorf("page without a session: %d -> %q", r.Status, r.Location())
	}
	r := h.get(b, MCPPath, nil)
	if wa := r.Header.Get("WWW-Authenticate"); r.Status != http.StatusUnauthorized ||
		!strings.Contains(wa, `resource_metadata="`+h.srv.URL+PRMResourcePath+`"`) {
		t.Errorf("MCP without a token: %d %q", r.Status, wa)
	}
	if r := h.get(b, MCPPath, http.Header{"Authorization": {"Bearer auditd_at_nonsense"}}); r.Status != http.StatusUnauthorized {
		t.Errorf("MCP with an unknown token: %d", r.Status)
	}
	// A session cookie this server did not issue is no session.
	made := &http.Cookie{Name: "__Host-test-session", Value: "made-up", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	b.Jar.SetCookies(mustURL(h.srv.URL), []*http.Cookie{made})
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusUnauthorized {
		t.Errorf("API with an unknown session: %d", r.Status)
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestBrowserSignIn(t *testing.T) {
	h := newHarness(t)
	b, cb := h.signIn(alice)
	if cb.Status != http.StatusOK || oidctest.HopTarget(cb.Body) != "/page" {
		t.Fatalf("callback: %d %s", cb.Status, cb.Body)
	}
	i := slices.IndexFunc(cb.Cookies, func(c *http.Cookie) bool { return c.Name == "__Host-test-session" })
	if i < 0 {
		t.Fatalf("no session cookie in %v", cb.Header["Set-Cookie"])
	}
	c := cb.Cookies[i]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 {
		t.Errorf("session cookie flags: %+v", c)
	}
	if len(c.Value) < 40 {
		t.Errorf("session id %q is short", c.Value)
	}
	r := h.get(b, "/api/v1/who", nil)
	var id Identity
	if err := json.Unmarshal([]byte(r.Body), &id); err != nil || r.Status != http.StatusOK || id.Username != "alice" || id.Subject != "alice-sub" {
		t.Fatalf("API with a session: %d %s", r.Status, r.Body)
	}
	if r := h.get(b, WhoAmIPath, nil); r.Status != http.StatusOK {
		t.Errorf("whoami: %d", r.Status)
	}
	// Signing out ends the session.
	oidctest.PostForm(t, b, h.srv.URL+LogoutPath, nil)
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusUnauthorized {
		t.Errorf("API after signing out: %d", r.Status)
	}
	if got := h.eventTypes(); !slices.Equal(got, []string{"login:alice", "logout:alice"}) {
		t.Errorf("events %v", got)
	}
}

func TestGroupMemberGetsIn(t *testing.T) {
	h := newHarness(t)
	b, cb := h.signIn(bob)
	if cb.Status != http.StatusOK || oidctest.HopTarget(cb.Body) == "" {
		t.Fatalf("callback: %d %s", cb.Status, cb.Body)
	}
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusOK || !strings.Contains(r.Body, "auditors") {
		t.Errorf("group member: %d %s", r.Status, r.Body)
	}
	// Groups that only userinfo carries count too.
	u := bob
	u.GroupsInUserinfo = true
	b, cb = h.signIn(u)
	if cb.Status != http.StatusOK {
		t.Fatalf("callback with groups in userinfo: %d", cb.Status)
	}
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusOK {
		t.Errorf("group member from userinfo: %d", r.Status)
	}
}

func TestNotAllowedGets403(t *testing.T) {
	h := newHarness(t)
	b, cb := h.signIn(carol)
	if cb.Status != http.StatusForbidden || !strings.Contains(cb.Body, "Access denied") {
		t.Fatalf("callback for carol: %d %s", cb.Status, cb.Body)
	}
	if slices.ContainsFunc(cb.Cookies, func(c *http.Cookie) bool { return c.Name == "__Host-test-session" }) {
		t.Error("carol got a session cookie")
	}
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusUnauthorized {
		t.Errorf("API for carol: %d", r.Status)
	}
	if got := h.eventTypes(); !slices.Equal(got, []string{"denied:carol"}) {
		t.Errorf("events %v", got)
	}

	// A user removed from the policy after signing in is refused on the next request.
	b, _ = h.signIn(alice)
	h.p.cfg.AllowedUsers = nil
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusForbidden {
		t.Errorf("API for a user no longer allowed: %d", r.Status)
	}
}

func TestSignInBoundToBrowser(t *testing.T) {
	h := newHarness(t)
	h.idp.SignIn(alice)
	start := h.get(oidctest.Browser(t, h.srv), LoginPath, nil)
	if start.Status != http.StatusFound || !strings.HasPrefix(start.Location(), h.idp.Server.URL) {
		t.Fatalf("login start: %d %s", start.Status, start.Location())
	}
	// Another browser completes the sign-in the first one started.
	if r := oidctest.Get(t, oidctest.Browser(t, h.srv), start.Location()); r.Status != http.StatusBadRequest {
		t.Errorf("callback in another browser: %d", r.Status)
	}
	// An off-site return_to is not followed.
	r := oidctest.Login(t, oidctest.Browser(t, h.srv), h.srv.URL, url.QueryEscape("https://elsewhere.example/"))
	if got := oidctest.HopTarget(r.Body); got != "/" {
		t.Errorf("off-site return_to went to %q", got)
	}
}

func TestPKCERequired(t *testing.T) {
	h := newHarness(t)
	const redirect = "http://127.0.0.1:61111/callback"
	client := h.register(redirect)
	b := oidctest.Browser(t, h.srv)
	for name, q := range map[string]url.Values{
		"no challenge": {"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"s-12345678"}},
		"plain": {"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"s-12345678"},
			"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"plain"}},
	} {
		if r := h.get(b, authorizePath+"?"+q.Encode(), nil); r.Status < 400 || strings.HasPrefix(r.Location(), h.idp.Server.URL) {
			t.Errorf("%s: %d %s %s", name, r.Status, r.Location(), r.Body)
		}
	}
	// With S256 the browser is sent to sign in.
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"s-12345678"},
		"code_challenge": {challenge(strings.Repeat("v", 50))}, "code_challenge_method": {"S256"}}
	if r := h.get(b, authorizePath+"?"+q.Encode(), nil); r.Status != http.StatusFound || !strings.HasPrefix(r.Location(), h.idp.Server.URL) {
		t.Errorf("S256: %d %s", r.Status, r.Body)
	}
}

func TestBearerTokens(t *testing.T) {
	h := newHarness(t)
	tok := h.token(alice)
	at, _ := tok["access_token"].(string)
	if at == "" || tok["refresh_token"] == nil {
		t.Fatalf("token response %v", tok)
	}
	bearer := http.Header{"Authorization": {"Bearer " + at}}
	b := oidctest.Browser(t, h.srv)
	if r := h.get(b, MCPPath, bearer); r.Status != http.StatusOK || !strings.Contains(r.Body, `"username":"alice"`) ||
		!strings.Contains(r.Body, `"clientId":"dcr_`) {
		t.Fatalf("MCP with a token: %d %s", r.Status, r.Body)
	}
	// A bearer token is not a browser session.
	if r := h.get(b, "/api/v1/who", bearer); r.Status != http.StatusUnauthorized {
		t.Errorf("API with a bearer token: %d", r.Status)
	}

	// The same token, had it been issued for another resource, is refused.
	h.p.store.AccessTokens = retarget(t, h.p.store.AccessTokens, "https://elsewhere.example/mcp")
	if r := h.get(b, MCPPath, bearer); r.Status != http.StatusUnauthorized || !strings.Contains(r.Header.Get("WWW-Authenticate"), "resource_metadata") {
		t.Errorf("MCP with another resource's token: %d", r.Status)
	}

	// A token whose user the policy no longer admits is refused with 403.
	tok = h.token(bob)
	bearer = http.Header{"Authorization": {"Bearer " + tok["access_token"].(string)}}
	h.p.cfg.AllowedGroups = []string{"other"}
	if r := h.get(b, MCPPath, bearer); r.Status != http.StatusForbidden {
		t.Errorf("MCP for a user no longer allowed: %d", r.Status)
	}
	// And so is the refresh.
	refresh := oidctest.PostForm(t, h.srv.Client(), h.srv.URL+tokenPath, url.Values{"grant_type": {"refresh_token"},
		"refresh_token": {tok["refresh_token"].(string)}, "client_id": {clientOf(t, h)}})
	if refresh.Status == http.StatusOK {
		t.Error("refresh for a user no longer allowed succeeded")
	}
}

// clientOf is the client id of the latest registered client.
func clientOf(t *testing.T, h *harness) string {
	t.Helper()
	var id string
	var latest int64
	for k, c := range h.p.store.Clients {
		if rc, ok := c.(*oauth2.DefaultRegisteredClient); ok && rc.ClientIDIssuedAt.UnixNano() >= latest {
			id, latest = k, rc.ClientIDIssuedAt.UnixNano()
		}
	}
	return id
}

// retarget rewrites every stored access token's audience and resource to resource.
func retarget(t *testing.T, tokens map[string]oauth2.Requester, resource string) map[string]oauth2.Requester {
	t.Helper()
	for _, req := range tokens {
		var r *oauth2.Request
		switch v := req.(type) {
		case *oauth2.Request:
			r = v
		case *oauth2.AccessRequest:
			r = &v.Request
		case *oauth2.AuthorizeRequest:
			r = &v.Request
		default:
			t.Fatalf("stored token request is a %T", req)
		}
		r.GrantedAudience = oauth2.Arguments{resource}
		r.GrantedResource = oauth2.Arguments{resource}
	}
	return tokens
}

func TestRegistration(t *testing.T) {
	h := newHarness(t)
	for name, body := range map[string]string{ //nolint:gosec // client metadata documents, not credentials
		"no redirect":   `{"redirect_uris":[]}`,
		"plain http":    `{"redirect_uris":["http://client.example/cb"]}`,
		"fragment":      `{"redirect_uris":["https://client.example/cb#x"]}`,
		"user info":     `{"redirect_uris":["https://a@client.example/cb"]}`,
		"implicit":      `{"redirect_uris":["https://client.example/cb"],"response_types":["token"]}`,
		"client creds":  `{"redirect_uris":["https://client.example/cb"],"grant_types":["client_credentials"]}`,
		"not json":      `redirect_uris=x`,
		"unknown authn": `{"redirect_uris":["https://client.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`,
	} {
		if r := oidctest.PostJSON(t, h.srv.Client(), h.srv.URL+registerPath, body); r.Status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Status)
		}
	}
	// The metadata documents name this server.
	var md map[string]any
	_ = json.Unmarshal([]byte(oidctest.Get(t, h.srv.Client(), h.srv.URL+asMetadataPath).Body), &md)
	if md["issuer"] != h.srv.URL || md["registration_endpoint"] != h.srv.URL+registerPath ||
		!slices.Contains(toStrings(md["code_challenge_methods_supported"]), "S256") ||
		slices.Contains(toStrings(md["code_challenge_methods_supported"]), "plain") {
		t.Errorf("authorization server metadata %v", md)
	}
	var prm map[string]any
	_ = json.Unmarshal([]byte(oidctest.Get(t, h.srv.Client(), h.srv.URL+PRMResourcePath).Body), &prm)
	if prm["resource"] != h.srv.URL+MCPPath || !slices.Equal(toStrings(prm["authorization_servers"]), []string{h.srv.URL}) {
		t.Errorf("protected resource metadata %v", prm)
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, e := range l {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// TestMCPSDKClient drives the MCP Go SDK's OAuth client: discovery from the 401, metadata, dynamic
// registration, authorization with PKCE and the resource indicator, the token, and the call.
func TestMCPSDKClient(t *testing.T) {
	h := newHarness(t)
	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	type out struct {
		User string `json:"user"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "whoami", Description: "Who is calling"},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, out, error) {
			id, _ := IdentityFrom(ctx)
			return nil, out{User: id.Username}, nil
		})
	h.setMCP(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))

	redirect := "http://127.0.0.1:61112/callback"
	h.idp.SignIn(alice)
	handler, err := mcpauth.NewAuthorizationCodeHandler(&mcpauth.AuthorizationCodeHandlerConfig{
		RedirectURL: redirect, RequestRefreshToken: true, Client: h.srv.Client(),
		DynamicClientRegistrationConfig: &mcpauth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{redirect}, ClientName: "go-sdk test", TokenEndpointAuthMethod: "none",
			GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"},
		}},
		AuthorizationCodeFetcher: func(_ context.Context, args *mcpauth.AuthorizationArgs) (*mcpauth.AuthorizationResult, error) {
			q := h.approve(oidctest.Browser(t, h.srv), args.URL).Query()
			return &mcpauth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "sdk-test", Version: "0"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: h.srv.URL + MCPPath, HTTPClient: h.srv.Client(), OAuthHandler: handler}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "whoami"})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	if m, _ := res.StructuredContent.(map[string]any); m["user"] != "alice" {
		t.Errorf("whoami %v", res.StructuredContent)
	}
	if got := h.eventTypes(); !slices.Contains(got, "grant:alice") {
		t.Errorf("events %v", got)
	}
}
