// Package oidctest is a minimal OpenID provider for tests: discovery, an authorization endpoint
// that signs in whoever the test chose, a token endpoint that checks the client and PKCE, JWKS and
// userinfo.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// User is who the provider signs in.
type User struct {
	Sub      string
	Username string // preferred_username
	Email    string
	Groups   []string
	// GroupsInUserinfo puts the groups claim in userinfo only.
	GroupsInUserinfo bool
	// Userinfo holds more claims, which only userinfo carries.
	Userinfo map[string]any
}

// Provider is the fake OpenID provider.
type Provider struct {
	t      testing.TB
	Server *httptest.Server
	key    *rsa.PrivateKey

	ClientID, ClientSecret string

	mu     sync.Mutex
	user   User
	codes  map[string]code
	access map[string]User
	// Refuse, when set, is the error the authorization endpoint answers with.
	Refuse string
}

type code struct {
	user                          User
	nonce, challenge, redirectURI string
}

// Start runs a provider until the test ends.
func Start(t testing.TB) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &Provider{t: t, key: key, ClientID: "auditd-client", ClientSecret: "auditd-secret",
		codes: map[string]code{}, access: map[string]User{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.Server.URL,
			"authorization_endpoint":                f.Server.URL + "/authorize",
			"token_endpoint":                        f.Server.URL + "/token",
			"jwks_uri":                              f.Server.URL + "/jwks",
			"userinfo_endpoint":                     f.Server.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", f.authorize)
	mux.HandleFunc("POST /token", f.token)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		u, ok := f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		info := map[string]any{"sub": u.Sub, "email": u.Email, "groups": u.Groups}
		for k, v := range u.Userinfo {
			info[k] = v
		}
		_ = json.NewEncoder(w).Encode(info)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Server.Close)
	return f
}

// SignIn sets who the next authorization signs in.
func (f *Provider) SignIn(u User) {
	f.mu.Lock()
	f.user = u
	f.mu.Unlock()
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != f.ClientID {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	back := redirect.Query()
	back.Set("state", q.Get("state"))
	f.mu.Lock()
	if f.Refuse != "" {
		back.Set("error", f.Refuse)
	} else {
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			f.mu.Unlock()
			http.Error(w, "PKCE missing", http.StatusBadRequest)
			return
		}
		c := random()
		f.codes[c] = code{user: f.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
		back.Set("code", c)
	}
	f.mu.Unlock()
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound) //nolint:gosec // a test provider redirects where the test asks
}

func (f *Provider) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id != f.ClientID || secret != f.ClientSecret {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	c, ok := f.codes[r.PostFormValue("code")]
	delete(f.codes, r.PostFormValue("code"))
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || r.PostFormValue("redirect_uri") != c.redirectURI {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	claims := map[string]any{
		"iss": f.Server.URL, "sub": c.user.Sub, "aud": f.ClientID, "nonce": c.nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		"email": c.user.Email, "preferred_username": c.user.Username,
	}
	if !c.user.GroupsInUserinfo {
		claims["groups"] = c.user.Groups
	}
	at := random()
	f.mu.Lock()
	f.access[at] = c.user
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(claims)})
}

func (f *Provider) sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		f.t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}
