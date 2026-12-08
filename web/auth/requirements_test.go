package auth

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const uwIDP = "https://login.wisc.edu/idp/shibboleth"

// TestRequirements: with requirements set, only a sign-in whose claims (userinfo's included) make
// them true gets in. A claim the provider did not send makes them UNDEFINED, which refuses.
func TestRequirements(t *testing.T) {
	h := newHarnessWith(t, func(c *Config) { c.Requirements = `idp == "` + uwIDP + `"` })

	u := alice
	u.Userinfo = map[string]any{"idp": uwIDP}
	b, cb := h.signIn(u)
	if cb.Status != http.StatusOK {
		t.Fatalf("alice from the required provider: %d %s", cb.Status, cb.Body)
	}
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusOK {
		t.Errorf("API for alice: %d", r.Status)
	}

	for name, info := range map[string]map[string]any{
		"another provider": {"idp": "https://idp.example.org"},
		"no idp claim":     nil,
	} {
		u := alice
		u.Userinfo = info
		b, cb := h.signIn(u)
		if cb.Status != http.StatusForbidden || !strings.Contains(cb.Body, "may not sign in here") {
			t.Errorf("%s: callback %d %s", name, cb.Status, cb.Body)
		}
		if slices.ContainsFunc(cb.Cookies, func(c *http.Cookie) bool { return c.Name == "__Host-test-session" }) {
			t.Errorf("%s: got a session cookie", name)
		}
		if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusUnauthorized {
			t.Errorf("%s: API %d", name, r.Status)
		}
	}
	if got := h.eventTypes(); !slices.Equal(got, []string{"login:alice", "denied:alice", "denied:alice"}) {
		t.Errorf("events %v", got)
	}
}

func TestRequirementsMalformed(t *testing.T) {
	cfg := Config{PublicURL: "https://audit.example.org", Issuer: "https://idp.example.org", ClientID: "c", ClientSecret: "s",
		AllowedUsers: []string{"alice"}, SessionCookie: "__Host-s", Requirements: `idp == `}
	if _, err := New(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "requirements") {
		t.Errorf("New with malformed requirements: %v", err)
	}
}

// TestUsernameClaimRequired: the username comes from the configured claim only. A sign-in without
// it is refused, even when another claim (email here) would match an allowed user.
func TestUsernameClaimRequired(t *testing.T) {
	h := newHarnessWith(t, func(c *Config) { c.AllowedUsers = []string{"alice@example.org"} })
	u := alice
	u.Username = ""
	b, cb := h.signIn(u)
	if cb.Status == http.StatusOK {
		t.Fatalf("a sign-in without preferred_username got in: %s", cb.Body)
	}
	if r := h.get(b, "/api/v1/who", nil); r.Status != http.StatusUnauthorized {
		t.Errorf("API: %d", r.Status)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.events) != 1 || h.events[0].Type != EventLoginFailed || !strings.Contains(h.events[0].Reason, "preferred_username") {
		t.Errorf("events %+v", h.events)
	}
}

// TestClaimNamesRecorded: a sign-in's event names the claims the provider sent, ID token's and
// userinfo's.
func TestClaimNamesRecorded(t *testing.T) {
	h := newHarness(t)
	u := alice
	u.Userinfo = map[string]any{"idp": uwIDP}
	if _, cb := h.signIn(u); cb.Status != http.StatusOK {
		t.Fatalf("callback: %d", cb.Status)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.events) != 1 {
		t.Fatalf("events %+v", h.events)
	}
	got := h.events[0].Identity.Claims
	for _, want := range []string{"idp", "preferred_username", "sub"} {
		if !slices.Contains(got, want) {
			t.Errorf("claims %v lack %s", got, want)
		}
	}
	if !slices.IsSorted(got) {
		t.Errorf("claims %v are not sorted", got)
	}
}
