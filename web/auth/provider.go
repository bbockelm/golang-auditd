package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/cimd"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/storage"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/bbockelm/golang-auditd/web/internal/respond"
)

// defaultConsentDelay is how long the consent page must have been shown before an approval counts:
// a faster one is a click meant for something else.
const defaultConsentDelay = time.Second

// Bounds on in-memory state.
const (
	maxSessions        = 10000
	maxPendingLogins   = 2000
	maxPendingConsents = 2000
	maxClients         = 1000
)

// Provider signs browsers in, is the OAuth authorization server for MCP clients, and checks their
// bearer tokens.
type Provider struct {
	cfg   Config
	log   *slog.Logger
	up    *upstream
	ocfg  *oauth2.Config
	oauth oauth2.Provider
	store *storage.MemoryStore

	csrfKey, bindingKey, sessionKey []byte
	consentDelay                    time.Duration

	logins   *ttlMap[pendingLogin]
	consents *ttlMap[consentRequest]
	sessions *ttlMap[session]

	loginLimit, registerLimit, tokenLimit *limiter

	clientsMu   sync.Mutex
	clientCount int
}

func randomKey() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// New builds a Provider. It does not contact the upstream provider; discovery happens on the first
// sign-in.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	p := &Provider{
		cfg: cfg, log: cfg.Logger, up: &upstream{cfg: &cfg},
		csrfKey: randomKey(), bindingKey: randomKey(), sessionKey: randomKey(),
		consentDelay: defaultConsentDelay,
		logins:       newTTLMap[pendingLogin](maxPendingLogins),
		consents:     newTTLMap[consentRequest](maxPendingConsents),
		sessions:     newTTLMap[session](maxSessions),
		loginLimit:   newLimiter(30.0/60, 30),
		// Registration is unauthenticated: a few clients per address per hour.
		registerLimit: newLimiter(20.0/3600, 10),
		tokenLimit:    newLimiter(120.0/60, 60),
		store:         storage.NewMemoryStore(),
	}
	p.up.cfg = &p.cfg
	if cfg.ConsentDelay != 0 {
		p.consentDelay = max(cfg.ConsentDelay, 0)
	}
	ocfg := &oauth2.Config{
		AccessTokenLifespan:   cfg.AccessTokenLifetime,
		RefreshTokenLifespan:  cfg.RefreshTokenLifetime,
		AuthorizeCodeLifespan: 10 * time.Minute,
		Issuer:                cfg.PublicURL,
		EndpointURLs: oauth2.EndpointURLs{
			Authorization: cfg.PublicURL + authorizePath,
			Token:         cfg.PublicURL + tokenPath,
			Revocation:    cfg.PublicURL + revokePath,
			Registration:  cfg.PublicURL + registerPath,
		},
		// Tokens are kept in memory only, so the signing secret need not outlive the process.
		GlobalSecret:       randomKey(),
		ScopeStrategy:      oauth2.ExactScopeStrategy,
		AudienceStrategy:   oauth2.ExactAudienceStrategy,
		ResourceStrategy:   oauth2.ExactResourceStrategy,
		RefreshTokenScopes: []string{}, // every grant gets a refresh token: MCP clients expect one
		ScopesSupported:    []string{ScopeRead, scopeOfflineAccess},
		ProtectedResources: []string{cfg.resource()},
		ProtectedResourceMetadataURL: func(context.Context, *http.Request) string {
			return cfg.PublicURL + PRMResourcePath
		},
		AuthorizeErrorRedirectPolicy:        neverRedirectErrors{},
		AuthorizeErrorFieldResponseStrategy: &htmlAuthorizeErrors{p: p},
		TokenEndpointAuthMethods:            clientAuthMethods,
		RevocationEndpointAuthMethods:       clientAuthMethods,
	}
	// OAuth 2.1: PKCE with S256 on every authorization, exact redirect URIs, refresh rotation, and a
	// grant that ends RefreshTokenLifetime after the user signed in.
	compose.ApplyOAuth21Profile(ocfg)
	p.ocfg = ocfg

	cimdClient := oauth2.NewSpecialUseAddressGuardedHTTPClient()
	resolver, err := cimd.NewResolver(cimd.Config{
		Storage:    p.store,
		HTTPClient: cimdClient,
		Validators: []oauth2.ClientRegistrationValidator{localhostTolerantValidator{inner: rfc7591.NewLocalMetadataDocumentValidator(ocfg)}},
		Strategy:   cimdClientStrategy{resource: cfg.resource()},
		Filter:     nativeAppFilter{},
		Policy: func(_ context.Context, id *url.URL) error {
			if !isASCII(id.String()) {
				return oauth2.ErrInvalidClient.WithHint("The client identifier URL is not ASCII.")
			}
			return nil
		},
		Scopes:                   requestableScopes(),
		GrantTypes:               []string{"authorization_code", "refresh_token"},
		ResponseTypes:            []string{"code"},
		TokenEndpointAuthMethods: []string{"none"},
	})
	if err != nil {
		return nil, fmt.Errorf("client metadata document resolver: %w", err)
	}
	ocfg.ClientIDMetadataDocumentResolver = resolver
	ocfg.ClientIDMetadataDocumentHTTPClient = cimdClient

	p.oauth = compose.Compose(ocfg, p.store, hoauth2.NewHMACCoreStrategy(ocfg, "auditd_%s_"),
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2PKCEFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
	)
	if err := compose.ValidateOAuth21Profile(ctx, ocfg); err != nil {
		return nil, fmt.Errorf("the authorization server does not meet OAuth 2.1: %w", err)
	}
	return p, nil
}

var clientAuthMethods = []string{"none", "client_secret_basic", "client_secret_post"}

func requestableScopes() []string { return []string{ScopeRead, scopeOfflineAccess} }

// Register adds the sign-in, authorization server and metadata endpoints to mux. The UI, the API
// and /mcp are the caller's: wrap them with RequireSession and ProtectMCP.
func (p *Provider) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+LoginPath, p.handleLogin)
	mux.HandleFunc("GET "+CallbackPath, p.handleCallback)
	mux.HandleFunc("POST "+LogoutPath, p.handleLogout)
	mux.Handle("GET "+WhoAmIPath, p.RequireSession(true, http.HandlerFunc(p.handleWhoAmI)))

	prm := mcpauth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               p.cfg.resource(),
		AuthorizationServers:   []string{p.cfg.PublicURL},
		ScopesSupported:        []string{ScopeRead},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "HTCondor audit trail",
		ResourceDocumentation:  p.cfg.PublicURL + "/",
	})
	for _, path := range []string{PRMPath, PRMResourcePath} {
		mux.Handle(path, prm)
	}
	cors := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// No cookies are involved, so any origin may call these: browser-based MCP clients do.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc(asMetadataPath, cors(p.handleASMetadata))
	mux.HandleFunc(tokenPath, cors(p.handleToken))
	mux.HandleFunc(registerPath, cors(p.handleRegister))
	mux.HandleFunc(revokePath, cors(p.handleRevoke))
	mux.HandleFunc(authorizePath, p.handleAuthorize)
	mux.HandleFunc(consentPath, p.handleConsent)
}

func (p *Provider) handleASMetadata(w http.ResponseWriter, r *http.Request) {
	md, err := p.oauth.NewOAuth2AuthorizationServerMetadata(r.Context())
	if err != nil {
		p.log.Error("building authorization server metadata failed", "err", err)
		respond.Error(w, http.StatusInternalServerError, "server_error")
		return
	}
	// Registration is this package's handler; introspection and request objects are not served.
	md.RegistrationEndpoint = p.cfg.PublicURL + registerPath
	md.RFC9101JWTSecuredAuthorizationRequestMetadata = nil
	md.IntrospectionEndpoint = ""
	md.IntrospectionEndpointAuthMethodsSupported = nil
	md.IntrospectionEndpointAuthSigningAlgValuesSupported = nil
	p.oauth.WriteDiscoveryResponse(r.Context(), w, md)
}

// handleToken serves the token endpoint: authorization code and refresh token grants. A refresh
// checks the policy again, so an identity removed from it loses its grants.
func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method != http.MethodPost {
		respond.Error(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if !p.tokenLimit.allow(p.ClientAddr(r)) {
		respond.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	ar, err := p.oauth.NewAccessRequest(ctx, r, &oauth2.DefaultSession{})
	if err != nil {
		rfc := oauth2.ErrorToRFC6749Error(err)
		p.log.Info("a token request was refused", "client_id", r.PostFormValue("client_id"), "error", rfc.ErrorField, "debug", rfc.DebugField)
		p.oauth.WriteAccessError(ctx, w, ar, err)
		return
	}
	if ar.GetGrantTypes().ExactOne("refresh_token") {
		id := identityFromSession(ar.GetSession())
		if !p.cfg.Allowed(id) {
			_ = p.store.RevokeRefreshToken(ctx, ar.GetID())
			_ = p.store.RevokeAccessToken(ctx, ar.GetID())
			p.event(ctx, r, Event{Type: EventDenied, Identity: id, Reason: "refresh refused: not an allowed user or group member"})
			p.oauth.WriteAccessError(ctx, w, ar, oauth2.ErrInvalidGrant.WithHint("The grant is no longer authorized; sign in again."))
			return
		}
	}
	resp, err := p.oauth.NewAccessResponse(ctx, ar)
	if err != nil {
		p.oauth.WriteAccessError(ctx, w, ar, err)
		return
	}
	p.oauth.WriteAccessResponse(ctx, w, ar, resp)
}

func (p *Provider) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respond.Error(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if !p.tokenLimit.allow(p.ClientAddr(r)) {
		respond.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	p.oauth.WriteRevocationResponse(r.Context(), w, p.oauth.NewRevocationRequest(r.Context(), r))
}

// Session extra claim names.
const (
	extraEmail  = "email"
	extraName   = "name"
	extraGroups = "groups"
)

func newSession(id Identity) *oauth2.DefaultSession {
	groups := make([]any, len(id.Groups))
	for i, g := range id.Groups {
		groups[i] = g
	}
	return &oauth2.DefaultSession{Subject: id.Subject, Username: id.Username,
		Extra: map[string]any{extraEmail: id.Email, extraName: id.Name, extraGroups: groups}}
}

func identityFromSession(s oauth2.Session) Identity {
	if s == nil {
		return Identity{}
	}
	id := Identity{Subject: s.GetSubject(), Username: s.GetUsername()}
	if ds, ok := s.(*oauth2.DefaultSession); ok {
		id.Email, _ = ds.Extra[extraEmail].(string)
		id.Name, _ = ds.Extra[extraName].(string)
		id.Groups = groupList(ds.Extra[extraGroups])
	}
	return id
}

// VerifyToken is the MCP SDK's TokenVerifier for /mcp: the token must be an access token this
// server issued, unexpired and unrevoked, for this resource (its audience), with the read scope.
// Any other token unwraps to the SDK's ErrInvalidToken, which is a 401.
func (p *Provider) VerifyToken(ctx context.Context, token string, r *http.Request) (*mcpauth.TokenInfo, error) {
	invalid := func(why string) error { return fmt.Errorf("%w: %s", mcpauth.ErrInvalidToken, why) }
	use, ar, err := p.oauth.IntrospectToken(ctx, token, oauth2.AccessToken, &oauth2.DefaultSession{})
	if err != nil {
		if rfc := oauth2.ErrorToRFC6749Error(err); rfc.ErrorField == oauth2.ErrServerError.ErrorField {
			return nil, fmt.Errorf("introspecting a token: %s", rfc.DebugField)
		}
		return nil, invalid("the access token is unknown, expired, revoked or malformed")
	}
	if use != oauth2.AccessToken {
		return nil, invalid("the credential is not an access token")
	}
	if _, err := oauth2.ValidateBearerAuthorization(ctx, p.ocfg, p.store, r, ar, token, oauth2.BearerAuthorization{
		Audiences: []string{p.cfg.resource()},
		Scopes:    []string{ScopeRead},
	}); err != nil {
		return nil, invalid("the access token is not for this resource: " + oauth2.ErrorToRFC6749Error(err).GetDescription())
	}
	id := identityFromSession(ar.GetSession())
	id.ClientID = ar.GetClient().GetID()
	return &mcpauth.TokenInfo{
		Scopes:     slices.Clone(ar.GetGrantedScopes()),
		Expiration: ar.GetSession().GetExpiresAt(oauth2.AccessToken),
		UserID:     id.Subject,
		Extra:      map[string]any{"identity": id},
	}, nil
}

// ProtectMCP requires a bearer token for this resource (through the MCP SDK's middleware, which
// answers 401 with a WWW-Authenticate naming the protected resource metadata), then the policy:
// a token whose user is not allowed gets 403. next sees the identity through IdentityFrom.
func (p *Provider) ProtectMCP(next http.Handler) http.Handler {
	allowed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := mcpauth.TokenInfoFromContext(r.Context())
		var id Identity
		if info != nil {
			id, _ = info.Extra["identity"].(Identity)
		}
		if !p.cfg.Allowed(id) {
			p.event(r.Context(), r, Event{Type: EventDenied, Identity: id, Reason: "not an allowed user or group member"})
			respond.Error(w, http.StatusForbidden, "not an allowed user or group member")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
	return mcpauth.RequireBearerToken(p.VerifyToken, &mcpauth.RequireBearerTokenOptions{
		ResourceMetadataURL: p.cfg.PublicURL + PRMResourcePath,
		Scopes:              []string{ScopeRead},
	})(allowed)
}

// neverRedirectErrors keeps authorization errors on this server's pages.
type neverRedirectErrors struct{}

func (neverRedirectErrors) TrustAuthorizeErrorRedirectURI(context.Context, oauth2.AuthorizeRequester, error) bool {
	return false
}

// cimdClientStrategy gives clients from metadata documents this server's scopes and resource.
type cimdClientStrategy struct{ resource string }

func (s cimdClientStrategy) NewClient(ctx context.Context, rec *oauth2.ClientIDMetadataDocumentRecord) (oauth2.Client, error) {
	c, err := cimd.DefaultClientStrategy{}.NewClient(ctx, rec)
	if err != nil {
		return nil, err
	}
	cc, ok := c.(*cimd.Client)
	if !ok {
		return nil, fmt.Errorf("client metadata document %s: unexpected client type %T", rec.ID, c)
	}
	cc.Scopes = requestableScopes()
	cc.Resource = []string{s.resource}
	return cc, nil
}

// nativeAppFilter marks a client whose redirect URIs are all loopback http or private-use schemes
// as a native application when its metadata does not say (RFC 8252).
type nativeAppFilter struct{}

func (nativeAppFilter) FilterClientRegistrationMetadata(_ context.Context, _ oauth2.Client, md *oauth2.ClientRegistrationMetadata) error {
	md.ApplicationType = inferApplicationType(md.ApplicationType, md.RedirectURIs)
	return nil
}

func inferApplicationType(declared string, redirectURIs []string) string {
	if declared != "" || len(redirectURIs) == 0 {
		return declared
	}
	for _, raw := range redirectURIs {
		if u, err := url.Parse(raw); err != nil || strings.EqualFold(u.Scheme, "https") {
			return declared
		}
	}
	return "native"
}

// localhostTolerantValidator refuses redirect URIs with user information or non-ASCII characters,
// and validates a native client's http://localhost redirect URIs as if they named 127.0.0.1, which
// is what native MCP clients publish.
type localhostTolerantValidator struct {
	inner oauth2.ClientRegistrationValidator
}

func (v localhostTolerantValidator) ValidateClientRegistrationMetadata(ctx context.Context, client oauth2.Client, md *oauth2.ClientRegistrationMetadata) error {
	for _, raw := range md.RedirectURIs {
		if u, err := url.Parse(raw); err == nil && (u.User != nil || strings.Contains(u.Host, "@")) {
			return oauth2.ErrInvalidRedirectURI.WithHintf("The redirect URI '%s' has user information.", raw)
		}
		if !isASCII(raw) {
			return oauth2.ErrInvalidRedirectURI.WithHintf("The redirect URI '%s' is not ASCII.", raw)
		}
	}
	if md.ApplicationType != "native" {
		return v.inner.ValidateClientRegistrationMetadata(ctx, client, md)
	}
	orig := md.RedirectURIs
	checked := make([]string, len(orig))
	for i, raw := range orig {
		checked[i] = raw
		if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && strings.EqualFold(u.Hostname(), "localhost") {
			u.Host = "127.0.0.1"
			if port := u.Port(); port != "" {
				u.Host += ":" + port
			}
			checked[i] = u.String()
		}
	}
	md.RedirectURIs = checked
	err := v.inner.ValidateClientRegistrationMetadata(ctx, client, md)
	md.RedirectURIs = orig
	return err
}

var errNoClientRoom = errors.New("too many registered clients")
