package auth

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"golang.org/x/crypto/bcrypt"

	"github.com/bbockelm/golang-auditd/web/internal/respond"
)

// consentRequest is a signed-in user's pending decision on an MCP client.
type consentRequest struct {
	BindingHash    string
	AuthorizeQuery string
	Identity       Identity
	ShownAt        time.Time
}

// maxAuthorizeQuery bounds an authorization request.
const maxAuthorizeQuery = 8 << 10

// authorizeParams are the authorization request parameters kept, with their longest value and how
// many values each may have. Anything else is dropped (RFC 6749 section 3.1).
var authorizeParams = map[string]struct{ maxLen, maxCount int }{
	"response_type":         {32, 1},
	"response_mode":         {32, 1},
	"client_id":             {2048, 1},
	"redirect_uri":          {2048, 1},
	"scope":                 {512, 1},
	"state":                 {512, 1},
	"code_challenge":        {128, 1},
	"code_challenge_method": {16, 1},
	"resource":              {2048, 4},
	"prompt":                {64, 1},
}

// authorizeQuery reduces a request to the canonical authorization request kept while the user signs
// in. Unknown scopes are dropped, and the read scope is implied: it is all a grant here can carry.
func authorizeQuery(form url.Values) (url.Values, bool) {
	q := url.Values{}
	for name, limit := range authorizeParams {
		vals := form[name]
		if len(vals) > limit.maxCount {
			return nil, false
		}
		for _, v := range vals {
			if len(v) > limit.maxLen {
				return nil, false
			}
		}
		if len(vals) > 0 {
			q[name] = slices.Clone(vals)
		}
	}
	scopes := []string{ScopeRead}
	for _, s := range strings.Fields(q.Get("scope")) {
		if slices.Contains(requestableScopes(), s) && !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	q.Set("scope", strings.Join(scopes, " "))
	return q, true
}

// authorizeRequest parses an authorization request from its canonical query. It is parsed again at
// each step, so the client is checked again.
func (p *Provider) authorizeRequest(ctx context.Context, query string) (oauth2.AuthorizeRequester, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.PublicURL+authorizePath+"?"+query, nil)
	if err != nil {
		return nil, err
	}
	return p.oauth.NewAuthorizeRequest(ctx, r)
}

func (p *Provider) authorizeFailed(ctx context.Context, w http.ResponseWriter, ar oauth2.AuthorizeRequester, err error) {
	if ar == nil || reflect.ValueOf(ar).IsNil() {
		(&htmlAuthorizeErrors{p: p}).WriteErrorFieldResponse(ctx, w, nil, oauth2.ErrorToRFC6749Error(err))
		return
	}
	p.oauth.WriteAuthorizeError(ctx, w, ar, err)
}

// handleAuthorize checks an MCP client's authorization request (PKCE S256 is required) and sends
// the browser to the upstream provider to sign in.
func (p *Provider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pageHeaders(w)
	refuse := func(status int, code string) {
		p.message(w, status, messagePage{Title: "Authorization failed",
			Message: "The application's authorization request was refused: " + code + "."})
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		refuse(http.StatusMethodNotAllowed, "invalid_request")
		return
	}
	if !p.loginLimit.allow(p.ClientAddr(r)) {
		refuse(http.StatusTooManyRequests, "temporarily_unavailable")
		return
	}
	if len(r.URL.RawQuery) > maxAuthorizeQuery {
		refuse(http.StatusRequestURITooLong, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizeQuery)
	if err := r.ParseForm(); err != nil {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	for param, code := range map[string]string{"request": "request_not_supported", "request_uri": "request_uri_not_supported"} {
		if r.Form.Has(param) {
			refuse(http.StatusBadRequest, code)
			return
		}
	}
	q, ok := authorizeQuery(r.Form)
	if !ok {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	query := q.Encode()
	ar, err := p.authorizeRequest(ctx, query)
	if err != nil {
		rfc := oauth2.ErrorToRFC6749Error(err)
		p.log.Info("an authorization request was refused", "client_id", q.Get("client_id"), "error", rfc.ErrorField, "debug", rfc.DebugField)
		p.authorizeFailed(ctx, w, ar, err)
		return
	}
	if slices.Contains(strings.Fields(q.Get("prompt")), "none") {
		p.oauth.WriteAuthorizeError(ctx, w, ar, oauth2.ErrLoginRequired)
		return
	}
	p.startLogin(w, r, "", query)
}

// toConsent records a signed-in, allowed user's pending decision and shows the consent page.
func (p *Provider) toConsent(w http.ResponseWriter, r *http.Request, l pendingLogin, id Identity) {
	ctx := r.Context()
	if _, err := p.authorizeRequest(ctx, l.AuthorizeQuery); err != nil {
		p.authorizeFailed(ctx, w, nil, err)
		return
	}
	consentID := randomToken(32)
	if err := p.consents.put(consentID, consentRequest{BindingHash: l.BindingHash, AuthorizeQuery: l.AuthorizeQuery, Identity: id}, loginTTL); err != nil {
		p.message(w, http.StatusServiceUnavailable, messagePage{Title: "Busy", Message: "Too many authorizations are in progress."})
		return
	}
	http.Redirect(w, r, consentPath+"?consent="+url.QueryEscape(consentID), http.StatusFound)
}

// handleConsent shows the consent page (GET) and records the decision (POST).
func (p *Provider) handleConsent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pageHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		p.message(w, http.StatusMethodNotAllowed, messagePage{Title: "Bad request", Message: "GET or POST only."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		p.message(w, http.StatusBadRequest, messagePage{Title: "Bad request", Message: "The request could not be read."})
		return
	}
	expired := messagePage{Title: "Request expired", Message: "This authorization has expired or was already decided. Start again from your MCP client."}
	wrongBrowser := messagePage{Title: "Request refused", Message: "This authorization was not started in this browser. Start again from your MCP client."}
	consentID := r.Form.Get("consent")
	c, ok := p.consents.get(consentID)
	if consentID == "" || !ok {
		p.message(w, http.StatusBadRequest, expired)
		return
	}
	binding, err := r.Cookie(bindingCookie)
	if err != nil || !p.boundToBrowser(r, c.BindingHash) {
		p.message(w, http.StatusBadRequest, wrongBrowser)
		return
	}
	ar, err := p.authorizeRequest(ctx, c.AuthorizeQuery)
	if err != nil {
		p.authorizeFailed(ctx, w, nil, err)
		return
	}
	if r.Method == http.MethodGet {
		if c.ShownAt.IsZero() {
			p.consents.update(consentID, func(v *consentRequest) { v.ShownAt = time.Now() })
		}
		p.renderConsent(w, ar, c, consentID, binding.Value, "")
		return
	}
	if !hmac.Equal([]byte(r.PostForm.Get("csrf")), []byte(keyedHash(p.csrfKey, consentID, binding.Value))) {
		p.message(w, http.StatusForbidden, messagePage{Title: "Request refused", Message: "The consent form could not be verified. Start again from your MCP client."})
		return
	}
	action := r.PostForm.Get("action")
	if action == "approve" && (c.ShownAt.IsZero() || time.Since(c.ShownAt) < p.consentDelay) {
		if c.ShownAt.IsZero() {
			p.consents.update(consentID, func(v *consentRequest) { v.ShownAt = time.Now() })
		}
		p.renderConsent(w, ar, c, consentID, binding.Value, "Please review this request before allowing it.")
		return
	}
	if c, ok = p.consents.take(consentID); !ok {
		p.message(w, http.StatusBadRequest, expired)
		return
	}
	switch action {
	case "approve":
	case "deny":
		p.event(ctx, r, Event{Type: EventGrantDenied, Identity: withClient(c.Identity, ar)})
		p.message(w, http.StatusOK, messagePage{Title: "Access denied",
			Message: "You denied the application access. You can close this window."})
		return
	default:
		p.message(w, http.StatusBadRequest, messagePage{Title: "Bad request", Message: "Unknown decision."})
		return
	}
	if !p.cfg.Allowed(c.Identity) {
		p.denied(w, r, c.Identity)
		return
	}
	for _, s := range ar.GetRequestedScopes() {
		if slices.Contains(requestableScopes(), s) {
			ar.GrantScope(s)
		}
	}
	ar.GrantResource(p.cfg.resource())
	resp, err := p.oauth.NewAuthorizeResponse(ctx, ar, newSession(c.Identity))
	if err != nil {
		p.oauth.WriteAuthorizeError(ctx, w, ar, err)
		return
	}
	p.event(ctx, r, Event{Type: EventGrant, Identity: withClient(c.Identity, ar)})
	p.oauth.WriteAuthorizeResponse(ctx, w, ar, resp)
}

func withClient(id Identity, ar oauth2.AuthorizeRequester) Identity {
	id.ClientID = ar.GetClient().GetID()
	return id
}

const (
	maxRedirectURIs  = 10
	maxClientName    = 200
	clientSecretCost = 10
)

// registrationRequest is the RFC 7591 metadata this server honours.
type registrationRequest struct {
	RedirectURIs            []string        `json:"redirect_uris"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	ClientName              string          `json:"client_name"`
	ClientURI               string          `json:"client_uri"`
	Scope                   json.RawMessage `json:"scope"`
	ApplicationType         string          `json:"application_type"`
}

func regError(w http.ResponseWriter, status int, code, desc string) {
	respond.JSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// clientMetadata checks a registration request and returns the metadata to keep.
func clientMetadata(req *registrationRequest) (*oauth2.ClientRegistrationMetadata, string, string) {
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		return nil, "invalid_redirect_uri", fmt.Sprintf("between 1 and %d redirect_uris are required", maxRedirectURIs)
	}
	for _, u := range req.RedirectURIs {
		if err := validateRedirectURI(u); err != nil {
			return nil, "invalid_redirect_uri", err.Error()
		}
	}
	// A registration that names no method gets a public client: MCP clients are native or browser
	// applications that cannot keep a secret.
	method := req.TokenEndpointAuthMethod
	if method == "" {
		method = "none"
	}
	if !slices.Contains(clientAuthMethods, method) {
		return nil, "invalid_client_metadata", "token_endpoint_auth_method must be none, client_secret_basic or client_secret_post"
	}
	grants := req.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code", "refresh_token"}
	}
	for _, g := range grants {
		if g != "authorization_code" && g != "refresh_token" {
			return nil, "invalid_client_metadata", "grant_types may only contain authorization_code and refresh_token"
		}
	}
	if !slices.Contains(grants, "authorization_code") {
		return nil, "invalid_client_metadata", "grant_types must include authorization_code"
	}
	responses := req.ResponseTypes
	if len(responses) == 0 {
		responses = []string{"code"}
	}
	if len(responses) != 1 || responses[0] != "code" {
		return nil, "invalid_client_metadata", `response_types must be ["code"]`
	}
	if utf8.RuneCountInString(req.ClientName) > maxClientName {
		return nil, "invalid_client_metadata", "client_name is too long"
	}
	if req.ClientURI != "" {
		if u, err := url.Parse(req.ClientURI); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || !isASCII(u.Hostname()) {
			return nil, "invalid_client_metadata", "client_uri must be an https URL with an ASCII host"
		}
	}
	if t := req.ApplicationType; t != "" && t != "web" && t != "native" {
		return nil, "invalid_client_metadata", "application_type must be web or native"
	}
	return &oauth2.ClientRegistrationMetadata{
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: method,
		GrantTypes:              grants,
		ResponseTypes:           responses,
		ClientName:              sanitizeDisplay(req.ClientName, maxClientName),
		ClientURI:               req.ClientURI,
		ApplicationType:         inferApplicationType(req.ApplicationType, req.RedirectURIs),
		Scope:                   strings.Join(requestableScopes(), " "),
	}, "", ""
}

// handleRegister serves RFC 7591 dynamic client registration. Anyone may register a client; what
// it can obtain still needs an allowed user to sign in and consent.
func (p *Provider) handleRegister(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method != http.MethodPost {
		respond.Error(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		regError(w, http.StatusUnsupportedMediaType, "invalid_client_metadata", "the request must be application/json")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req registrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		regError(w, http.StatusBadRequest, "invalid_client_metadata", "the body is not a JSON client metadata document")
		return
	}
	md, code, desc := clientMetadata(&req)
	if md == nil {
		regError(w, http.StatusBadRequest, code, desc)
		return
	}
	if !p.registerLimit.allow(p.ClientAddr(r)) {
		regError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many client registrations from this address")
		return
	}
	id := "dcr_" + randomToken(18)
	var secret string
	var cs oauth2.ClientSecret
	if md.TokenEndpointAuthMethod != "none" {
		secret = randomToken(32)
		hash, err := bcrypt.GenerateFromPassword([]byte(secret), clientSecretCost)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "server_error")
			return
		}
		cs = oauth2.NewBCryptClientSecret(string(hash))
	}
	c, err := rfc7591.NewDefaultClientRegistrationStrategy().NewClient(ctx, id, cs, md)
	if err != nil {
		regError(w, http.StatusBadRequest, "invalid_client_metadata", oauth2.ErrorToRFC6749Error(err).GetDescription())
		return
	}
	rc, ok := c.(*oauth2.DefaultRegisteredClient)
	if !ok {
		respond.Error(w, http.StatusInternalServerError, "server_error")
		return
	}
	rc.ClientIDIssuedAt = time.Now().UTC()
	rc.Scopes = requestableScopes()
	rc.Resource = []string{p.cfg.resource()}
	if err := p.addClient(ctx, rc); err != nil {
		regError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "too many registered clients; try again later")
		return
	}
	p.log.Info("an MCP client registered", "client_id", id, "client_name", md.ClientName, "auth_method", md.TokenEndpointAuthMethod)
	resp := map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        rc.ClientIDIssuedAt.Unix(),
		"redirect_uris":              md.RedirectURIs,
		"token_endpoint_auth_method": md.TokenEndpointAuthMethod,
		"grant_types":                md.GrantTypes,
		"response_types":             md.ResponseTypes,
		"scope":                      md.Scope,
	}
	if md.ClientName != "" {
		resp["client_name"] = md.ClientName
	}
	if md.ApplicationType != "" {
		resp["application_type"] = md.ApplicationType
	}
	if secret != "" {
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}
	respond.JSON(w, http.StatusCreated, resp)
}

// addClient stores a registered client, refusing when maxClients are already registered.
func (p *Provider) addClient(ctx context.Context, c oauth2.Client) error {
	p.clientsMu.Lock()
	defer p.clientsMu.Unlock()
	if p.clientCount >= maxClients {
		return errNoClientRoom
	}
	if err := p.store.CreateClient(ctx, c); err != nil {
		return err
	}
	p.clientCount++
	return nil
}

// validateRedirectURI accepts https URIs, http URIs on the loopback interface (RFC 8252 section
// 7.3), and private-use URI schemes of native apps (section 7.1). Fragments are never allowed.
func validateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("redirect URI %q is not an absolute URI", raw)
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return fmt.Errorf("redirect URI %q has user information", raw)
	}
	if !isASCII(raw) {
		return fmt.Errorf("redirect URI %q is not ASCII; use the punycode form of the host", raw)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect URI %q has a fragment", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("redirect URI %q has no host", raw)
		}
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(host, "localhost") {
			return fmt.Errorf("redirect URI %q: plain http is only allowed for loopback addresses", raw)
		}
	case "javascript", "data", "file", "vbscript", "blob", "about", "ftp", "ws", "wss":
		return fmt.Errorf("redirect URI %q uses a scheme that cannot be a redirect", raw)
	}
	return nil
}
