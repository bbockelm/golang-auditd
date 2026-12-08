// Package auth signs people in to auditd's web interface and authorizes MCP clients.
//
// Browsers sign in at an upstream OpenID provider (authorization code with PKCE, a nonce, and an ID
// token the provider signs) and get a session cookie. MCP clients follow the MCP authorization
// specification: auditd is an OAuth 2.1 authorization server (RFC 8414 metadata, PKCE S256
// required, RFC 8707 resource indicators, RFC 7591 dynamic client registration, client ID metadata
// documents, RFC 7009 revocation), built on authelia.com/provider/oauth2, and /mcp is a protected
// resource whose RFC 9728 metadata and bearer check come from the MCP Go SDK. Signing in to
// authorize a client goes through the same upstream provider.
//
// Either way, only identities named in AllowedUsers, or members of a group in AllowedGroups, get
// in; everyone else gets 403. The policy is checked at sign-in, on every token refresh, and on every
// request. Requirements, when set, must also hold of the sign-in's claims.
//
// State (sessions, registered clients, grants) is kept in memory: a restart signs everyone out and
// MCP clients authorize again.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
)

// Paths this package serves.
const (
	LoginPath    = "/auth/login"
	CallbackPath = "/auth/callback"
	LogoutPath   = "/auth/logout"
	WhoAmIPath   = "/auth/whoami"

	MCPPath       = "/mcp"
	oauthPrefix   = "/oauth2"
	authorizePath = oauthPrefix + "/authorize"
	tokenPath     = oauthPrefix + "/token"
	registerPath  = oauthPrefix + "/register"
	revokePath    = oauthPrefix + "/revoke"
	consentPath   = oauthPrefix + "/consent"

	// PRMPath is the protected resource metadata (RFC 9728); PRMResourcePath is its
	// path-specific location for /mcp.
	PRMPath         = "/.well-known/oauth-protected-resource"
	PRMResourcePath = PRMPath + MCPPath
	asMetadataPath  = "/.well-known/oauth-authorization-server"
)

// ScopeRead is the one scope an MCP grant carries: read the audit trail.
const ScopeRead = "audit:read"

const scopeOfflineAccess = "offline_access"

// Config configures a Provider.
type Config struct {
	// PublicURL is the origin clients reach auditd's web interface at, with no path: the OAuth
	// issuer, and the base of the redirect URI registered at the upstream provider
	// (PublicURL + CallbackPath).
	PublicURL string

	// The upstream OpenID provider and auditd's client there.
	Issuer       string
	ClientID     string
	ClientSecret string
	// Scopes requested upstream (default openid, profile, email).
	Scopes []string
	// UsernameClaim names a user (default preferred_username). A sign-in without it is refused.
	UsernameClaim string
	// GroupsClaim holds a user's groups (default groups).
	GroupsClaim string
	// Requirements is a ClassAd expression over a sign-in's claims; only a sign-in for which it
	// is true gets in. Empty: no requirement beyond AllowedUsers and AllowedGroups.
	Requirements string
	requirements *classad.Expr

	// AllowedUsers and AllowedGroups are who may get in.
	AllowedUsers  []string
	AllowedGroups []string

	// SessionCookie is the browser session cookie's name; it must start with __Host-.
	SessionCookie string

	SessionLifetime      time.Duration // default 8h
	AccessTokenLifetime  time.Duration // default 1h
	RefreshTokenLifetime time.Duration // default 7d; also the longest a grant lives

	// TrustedProxies are the reverse proxies whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix

	// Events, when set, is told of sign-ins, sign-outs, refusals and grants.
	Events func(context.Context, Event)
	Logger *slog.Logger

	// HTTPClient makes the calls to the upstream provider (default: a client with a timeout).
	HTTPClient *http.Client
	// ConsentDelay is how long the consent page must be shown before an approval counts (0: one
	// second; negative: none).
	ConsentDelay time.Duration
}

func (c *Config) defaults() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the public URL must be an origin such as https://audit.example.org")
	}
	if u.Scheme != "https" {
		return errors.New("the public URL must be https: the session cookie is sent over https only")
	}
	c.PublicURL = strings.TrimSuffix(c.PublicURL, "/")
	if c.Issuer == "" || c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("the OpenID provider's issuer, client id and client secret are required")
	}
	if len(c.AllowedUsers) == 0 && len(c.AllowedGroups) == 0 {
		return errors.New("no allowed users or groups: nobody could sign in")
	}
	if !strings.HasPrefix(c.SessionCookie, "__Host-") {
		return errors.New("the session cookie's name must start with __Host-")
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "profile", "email"}
	}
	if !slices.Contains(c.Scopes, "openid") {
		c.Scopes = append([]string{"openid"}, c.Scopes...)
	}
	if c.UsernameClaim == "" {
		c.UsernameClaim = "preferred_username"
	}
	if r := strings.TrimSpace(c.Requirements); r != "" {
		expr, err := classad.ParseExpr(r)
		if err != nil {
			return fmt.Errorf("the sign-in requirements are not a ClassAd expression: %w", err)
		}
		c.requirements = expr
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	if c.SessionLifetime <= 0 {
		c.SessionLifetime = 8 * time.Hour
	}
	if c.AccessTokenLifetime <= 0 {
		c.AccessTokenLifetime = time.Hour
	}
	if c.RefreshTokenLifetime <= 0 {
		c.RefreshTokenLifetime = 7 * 24 * time.Hour
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	return nil
}

// resource is the protected resource: the MCP endpoint.
func (c *Config) resource() string { return c.PublicURL + MCPPath }

// Identity is a signed-in user.
type Identity struct {
	Subject  string   `json:"sub"`
	Username string   `json:"username"`
	Email    string   `json:"email,omitempty"`
	Name     string   `json:"name,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	// Claims names the claims the provider sent at sign-in, for the access log.
	Claims []string `json:"claims,omitempty"`
	// ClientID is the MCP client a request came through; empty for a browser.
	ClientID string `json:"clientId,omitempty"`
}

type identityKey struct{}

// IdentityFrom returns the identity this package attached to a request's context.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// WithIdentity returns ctx carrying id.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// Allowed reports whether the policy admits id: its username is an allowed user (ignoring case),
// or one of its groups is an allowed group (exactly).
func (c *Config) Allowed(id Identity) bool {
	if id.Username != "" && slices.ContainsFunc(c.AllowedUsers, func(u string) bool { return strings.EqualFold(u, id.Username) }) {
		return true
	}
	for _, g := range id.Groups {
		if slices.Contains(c.AllowedGroups, g) {
			return true
		}
	}
	return false
}

// Event types.
const (
	EventLogin       = "login"        // a browser signed in
	EventLogout      = "logout"       // a browser signed out
	EventDenied      = "denied"       // an identity the policy does not admit was refused
	EventLoginFailed = "login_failed" // the upstream sign-in did not complete
	EventGrant       = "grant"        // a user authorized an MCP client
	EventGrantDenied = "grant_denied" // a user declined to authorize an MCP client
)

// Event is something the access log should hold.
type Event struct {
	Type     string
	Identity Identity
	Peer     string
	Path     string
	Reason   string
}

func (p *Provider) event(ctx context.Context, r *http.Request, e Event) {
	if e.Peer == "" && r != nil {
		e.Peer = p.ClientAddr(r)
	}
	if e.Path == "" && r != nil {
		e.Path = r.URL.Path
	}
	if p.cfg.Events != nil {
		p.cfg.Events(ctx, e)
	}
}
