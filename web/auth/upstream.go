package auth

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/coreos/go-oidc/v3/oidc"
	xoauth2 "golang.org/x/oauth2"
)

// upstream is the OpenID provider people sign in at. Discovery runs on first use; a failure is
// remembered briefly so an outage does not send every request to the provider.
type upstream struct {
	cfg *Config

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	failErr  error
	failedAt time.Time
}

const discoveryRetryWait = 30 * time.Second

func (u *upstream) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, u.cfg.HTTPClient)
}

func (u *upstream) get(ctx context.Context) (*oidc.Provider, *oidc.IDTokenVerifier, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.provider != nil {
		return u.provider, u.verifier, nil
	}
	if u.failErr != nil && time.Since(u.failedAt) < discoveryRetryWait {
		return nil, nil, u.failErr
	}
	dctx, cancel := context.WithTimeout(u.ctx(context.WithoutCancel(ctx)), 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(dctx, u.cfg.Issuer)
	if err != nil {
		u.failErr, u.failedAt = fmt.Errorf("discovering %s: %w", u.cfg.Issuer, err), time.Now()
		return nil, nil, u.failErr
	}
	u.provider, u.verifier, u.failErr = p, p.Verifier(&oidc.Config{ClientID: u.cfg.ClientID}), nil
	return u.provider, u.verifier, nil
}

func (u *upstream) oauthConfig(p *oidc.Provider) *xoauth2.Config {
	return &xoauth2.Config{
		ClientID:     u.cfg.ClientID,
		ClientSecret: u.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  u.cfg.PublicURL + CallbackPath,
		Scopes:       u.cfg.Scopes,
	}
}

// pendingLogin is a sign-in sent to the upstream provider and not yet back.
type pendingLogin struct {
	BindingHash  string
	Nonce        string
	PKCEVerifier string
	// ReturnTo is where a browser sign-in goes after; AuthorizeQuery, for an MCP client's
	// authorization, is its canonical authorization request.
	ReturnTo       string
	AuthorizeQuery string
}

// authCodeURL starts a sign-in at the upstream provider.
func (u *upstream) authCodeURL(ctx context.Context, state string, l pendingLogin) (string, error) {
	p, _, err := u.get(ctx)
	if err != nil {
		return "", err
	}
	return u.oauthConfig(p).AuthCodeURL(state, oidc.Nonce(l.Nonce), xoauth2.S256ChallengeOption(l.PKCEVerifier)), nil
}

// errRequirements is login's error for a sign-in the configured requirements refuse. login
// returns the identity with it, for the access log.
var errRequirements = errors.New("the sign-in does not satisfy the requirements")

// login finishes a sign-in: it redeems the code with the PKCE verifier, verifies the ID token and
// its nonce, and reads the user's claims: the ID token's, and userinfo's where the ID token lacks
// one. The username is the configured claim's value, and a sign-in without it is refused. When
// the configuration has requirements, login returns errRequirements unless they evaluate to true
// over the claims.
func (u *upstream) login(ctx context.Context, code string, l pendingLogin) (Identity, error) {
	p, verifier, err := u.get(ctx)
	if err != nil {
		return Identity{}, err
	}
	ctx = u.ctx(ctx)
	tok, err := u.oauthConfig(p).Exchange(ctx, code, xoauth2.VerifierOption(l.PKCEVerifier))
	if err != nil {
		return Identity{}, fmt.Errorf("redeeming the authorization code: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, errors.New("the token response has no id_token")
	}
	idt, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("verifying the ID token: %w", err)
	}
	if !hmac.Equal([]byte(idt.Nonce), []byte(l.Nonce)) {
		return Identity{}, errors.New("the ID token's nonce is not this sign-in's")
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("reading the ID token's claims: %w", err)
	}
	if p.UserInfoEndpoint() != "" {
		ui, err := p.UserInfo(ctx, xoauth2.StaticTokenSource(tok))
		if err != nil {
			return Identity{}, fmt.Errorf("fetching userinfo: %w", err)
		}
		if ui.Subject != idt.Subject {
			return Identity{}, errors.New("userinfo names another subject than the ID token")
		}
		more := map[string]any{}
		if err := ui.Claims(&more); err != nil {
			return Identity{}, fmt.Errorf("reading userinfo claims: %w", err)
		}
		for k, v := range more {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	id := Identity{Subject: idt.Subject, Username: str(u.cfg.UsernameClaim), Email: str("email"), Name: str("name"),
		Groups: groupList(claims[u.cfg.GroupsClaim]), Claims: claimNames(claims)}
	if r := u.cfg.requirements; r != nil {
		if ok, err := r.Eval(claimsAd(claims)).BoolValue(); err != nil || !ok {
			return id, errRequirements
		}
	}
	if id.Username == "" {
		return id, fmt.Errorf("the identity provider sent no %s claim", u.cfg.UsernameClaim)
	}
	return id, nil
}

// claimsAd is claims as a ClassAd, for the requirements. A claim a ClassAd cannot hold is left
// out, so the requirements see it as UNDEFINED.
func claimsAd(claims map[string]any) *classad.ClassAd {
	ad := classad.New()
	for k, v := range claims {
		_ = ad.Set(k, v)
	}
	return ad
}

// claimNames is the sorted names of claims.
func claimNames(claims map[string]any) []string {
	names := make([]string, 0, len(claims))
	for k := range claims {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// groupList reads a groups claim: a list of strings, or one string of comma- or space-separated
// names.
func groupList(v any) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, s := range t {
			add(s)
		}
	case string:
		for _, s := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
			add(s)
		}
	}
	return out
}
