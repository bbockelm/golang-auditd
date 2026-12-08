package auth

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bbockelm/golang-auditd/web/internal/respond"
)

// bindingCookie ties the steps of one sign-in together: the start, the upstream callback and (for
// an MCP client) the consent decision must come from the browser that started it.
const bindingCookie = "__Host-auditd-login"

// loginTTL bounds a sign-in, from its start through the provider and the consent page.
const loginTTL = 15 * time.Minute

// session is a signed-in browser.
type session struct {
	Identity Identity
}

// ensureBinding returns the browser's binding cookie, setting one when it has none.
func (p *Provider) ensureBinding(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(bindingCookie); err == nil && len(c.Value) >= 32 && len(c.Value) <= 64 {
		return c.Value
	}
	v := randomToken(32)
	http.SetCookie(w, &http.Cookie{
		Name: bindingCookie, Value: v, Path: "/", MaxAge: int(loginTTL.Seconds()),
		Secure: true, HttpOnly: true,
		// Lax: the provider's redirect back to the callback is a cross-site navigation, which must
		// carry it.
		SameSite: http.SameSiteLaxMode,
	})
	return v
}

func (p *Provider) bindingHash(v string) string { return keyedHash(p.bindingKey, v) }

// boundToBrowser reports whether r carries the binding cookie whose hash is want.
func (p *Provider) boundToBrowser(r *http.Request, want string) bool {
	c, err := r.Cookie(bindingCookie)
	if err != nil || c.Value == "" {
		return false
	}
	return keyedHash(p.bindingKey, c.Value) == want
}

// startLogin sends the browser to the upstream provider.
func (p *Provider) startLogin(w http.ResponseWriter, r *http.Request, returnTo, authorizeQuery string) {
	binding := p.ensureBinding(w, r)
	state := randomToken(32)
	l := pendingLogin{BindingHash: p.bindingHash(binding), Nonce: randomToken(32), PKCEVerifier: randomToken(48),
		ReturnTo: returnTo, AuthorizeQuery: authorizeQuery}
	target, err := p.up.authCodeURL(r.Context(), state, l)
	if err != nil {
		p.log.Error("the OpenID provider cannot be reached", "err", err)
		p.message(w, http.StatusBadGateway, messagePage{Title: "Sign-in unavailable",
			Message: "The identity provider could not be reached. Try again later."})
		return
	}
	if err := p.logins.put(state, l, loginTTL); err != nil {
		p.message(w, http.StatusServiceUnavailable, messagePage{Title: "Busy",
			Message: "Too many sign-ins are in progress. Try again in a few minutes."})
		return
	}
	pageHeaders(w)
	http.Redirect(w, r, target, http.StatusFound)
}

// handleLogin starts a browser sign-in. return_to is a local path to come back to.
func (p *Provider) handleLogin(w http.ResponseWriter, r *http.Request) {
	returnTo := r.URL.Query().Get("return_to")
	if !safeLocalPath(returnTo) {
		returnTo = "/"
	}
	if _, ok := p.sessionOf(r); ok {
		http.Redirect(w, r, returnTo, http.StatusFound) //nolint:gosec // returnTo passed safeLocalPath: a path on this origin
		return
	}
	if !p.loginLimit.allow(p.ClientAddr(r)) {
		p.message(w, http.StatusTooManyRequests, messagePage{Title: "Too many requests",
			Message: "Too many sign-ins from your address. Try again in a minute."})
		return
	}
	p.startLogin(w, r, returnTo, "")
}

// handleCallback finishes a sign-in at the upstream provider: a browser's, which gets a session,
// or an MCP client authorization's, which goes on to the consent page.
func (p *Provider) handleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pageHeaders(w)
	q := r.URL.Query()
	restart := "Start again from the page or the application you were using."
	l, ok := p.logins.take(q.Get("state"))
	if !ok {
		p.message(w, http.StatusBadRequest, messagePage{Title: "Sign-in failed",
			Message: "This sign-in has expired or was already used.", Detail: restart})
		return
	}
	if !p.boundToBrowser(r, l.BindingHash) {
		p.event(ctx, r, Event{Type: EventLoginFailed, Reason: "the callback came from another browser"})
		p.message(w, http.StatusBadRequest, messagePage{Title: "Sign-in failed",
			Message: "This sign-in was not started in this browser.", Detail: restart})
		return
	}
	if e := q.Get("error"); e != "" {
		p.event(ctx, r, Event{Type: EventLoginFailed, Reason: "the identity provider answered " + e})
		p.message(w, http.StatusForbidden, messagePage{Title: "Sign-in failed",
			Message: "The identity provider did not complete the sign-in (" + e + ").", Detail: q.Get("error_description")})
		return
	}
	id, err := p.up.login(ctx, q.Get("code"), l)
	if errors.Is(err, errRequirements) {
		p.event(ctx, r, Event{Type: EventDenied, Identity: id, Reason: "the sign-in does not satisfy the requirements"})
		p.message(w, http.StatusForbidden, messagePage{Title: "Access denied",
			Message: "This account may not sign in here."})
		return
	}
	if err != nil {
		p.log.Warn("a sign-in could not be verified", "err", err)
		p.event(ctx, r, Event{Type: EventLoginFailed, Reason: err.Error()})
		p.message(w, http.StatusBadGateway, messagePage{Title: "Sign-in failed",
			Message: "The sign-in with the identity provider could not be verified.", Detail: restart})
		return
	}
	if !p.cfg.Allowed(id) {
		p.denied(w, r, id)
		return
	}
	if l.AuthorizeQuery != "" {
		p.toConsent(w, r, l, id)
		return
	}
	sid := randomToken(32)
	if err := p.sessions.put(keyedHash(p.sessionKey, sid), session{Identity: id}, p.cfg.SessionLifetime); err != nil {
		p.message(w, http.StatusServiceUnavailable, messagePage{Title: "Busy", Message: "Too many sessions are open. Try again later."})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: p.cfg.SessionCookie, Value: sid, Path: "/", MaxAge: int(p.cfg.SessionLifetime.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	p.event(ctx, r, Event{Type: EventLogin, Identity: id})
	p.hop(w, l.ReturnTo)
}

// denied refuses an identity the policy does not admit.
func (p *Provider) denied(w http.ResponseWriter, r *http.Request, id Identity) {
	p.event(r.Context(), r, Event{Type: EventDenied, Identity: id, Reason: "not an allowed user or group member"})
	p.message(w, http.StatusForbidden, messagePage{
		Title:   "Access denied",
		Message: "You signed in as " + id.Username + ", who may not read this pool's audit trail.",
		Detail:  "Access is limited to the users and groups the administrators allow.",
	})
}

// handleLogout ends the browser's session.
func (p *Provider) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(p.cfg.SessionCookie); err == nil {
		key := keyedHash(p.sessionKey, c.Value)
		if s, ok := p.sessions.take(key); ok {
			p.event(r.Context(), r, Event{Type: EventLogout, Identity: s.Identity})
		}
	}
	http.SetCookie(w, &http.Cookie{Name: p.cfg.SessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	p.message(w, http.StatusOK, messagePage{Title: "Signed out", Message: "You are signed out.",
		Link: LoginPath, LinkText: "Sign in again"})
}

// sessionOf returns the browser's session.
func (p *Provider) sessionOf(r *http.Request) (session, bool) {
	c, err := r.Cookie(p.cfg.SessionCookie)
	if err != nil || c.Value == "" {
		return session{}, false
	}
	return p.sessions.get(keyedHash(p.sessionKey, c.Value))
}

// RequireSession lets through requests from a signed-in browser whose identity the policy admits,
// with the identity in the request's context. Without a session, an API request (api) gets 401
// and a page request is sent to sign in; an identity the policy no longer admits gets 403.
func (p *Provider) RequireSession(api bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.sessionOf(r)
		switch {
		case !ok && api:
			w.Header().Set("WWW-Authenticate", `Cookie realm="auditd", login="`+LoginPath+`"`)
			respond.Error(w, http.StatusUnauthorized, "sign in at "+LoginPath)
			return
		case !ok:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "sign in first", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, LoginPath+"?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		case !p.cfg.Allowed(s.Identity):
			p.event(r.Context(), r, Event{Type: EventDenied, Identity: s.Identity, Reason: "not an allowed user or group member"})
			respond.Error(w, http.StatusForbidden, "not an allowed user or group member")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), s.Identity)))
	})
}

// handleWhoAmI returns the signed-in identity.
func (p *Provider) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	respond.JSON(w, http.StatusOK, id)
}

// safeLocalPath reports whether s is a path on this origin: it starts with one slash, and has no
// backslash or control character a browser could read as another origin.
func safeLocalPath(s string) bool {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\") {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "" && u.Host == ""
}
