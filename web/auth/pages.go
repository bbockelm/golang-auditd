package auth

import (
	"bytes"
	"context"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/cimd"
	"golang.org/x/net/idna"
)

var pages = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · HTCondor audit</title>
<style>
:root{color-scheme:light dark;--bg:#f5f6f8;--fg:#1d2330;--card:#fff;--line:#d9dde4;--muted:#5a6372;--accent:#1f5fbf;--warn-bg:#fff4e5;--warn-line:#f0c27a}
@media (prefers-color-scheme: dark){:root{--bg:#14171c;--fg:#e4e7ec;--card:#1d2128;--line:#343a45;--muted:#9aa3b2;--accent:#5b93e8;--warn-bg:#3a2c14;--warn-line:#8a6420}}
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:16px}
main{max-width:34rem;margin:8vh auto;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:24px 28px}
h1{font-size:1.3rem;margin:0 0 12px}
p{line-height:1.5}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 12px;margin:16px 0;overflow-wrap:anywhere}
dt{color:var(--muted)}
dd{margin:0}
.muted{color:var(--muted);font-size:.9rem}
.actions{display:flex;gap:12px;margin-top:20px}
button{font:inherit;padding:8px 18px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
a{color:var(--accent)}
code{overflow-wrap:anywhere}
.warn{background:var(--warn-bg);border:1px solid var(--warn-line);border-radius:6px;padding:8px 12px}
@keyframes arm{from{pointer-events:none;opacity:.45}to{pointer-events:auto;opacity:1}}
button.delayed{animation:arm 0s linear 1s both}
</style></head><body><main>{{end}}
{{define "foot"}}</main></body></html>{{end}}

{{define "message"}}{{template "head" .}}
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
{{if .Detail}}<p class="muted">{{.Detail}}</p>{{end}}
{{if .Link}}<p><a href="{{.Link}}">{{.LinkText}}</a></p>{{end}}
{{template "foot" .}}{{end}}

{{define "consent"}}{{template "head" .}}
<h1>Allow an application to read the audit trail as you?</h1>
{{if .Note}}<p class="warn">{{.Note}}</p>{{end}}
<p>If you allow it, your browser is sent to <strong><code>{{.ReturnHost}}</code></strong>{{if .Loopback}}, an application on this computer{{end}}.</p>
{{if .HostWarning}}<p class="warn">{{.HostWarning}}</p>{{end}}
<p>You are signed in as <strong>{{.User}}</strong>. The application will be able to read this pool's audit
records and summaries (who signed in where, sessions, credentials, the daemon inventory) as you, until the grant expires.</p>
<dl>
<dt>Returns to</dt><dd><code>{{.RedirectURI}}</code></dd>
<dt>Application</dt><dd>{{.ClientName}} <span class="muted">(unverified name)</span></dd>
<dt>Client ID</dt><dd><code>{{.ClientID}}</code></dd>
</dl>
<p class="warn">{{.ClientWarning}}</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="consent" value="{{.ConsentID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="actions">
<button class="primary delayed" type="submit" name="action" value="approve">Allow</button>
<button type="submit" name="action" value="deny">Deny</button>
</div>
</form>
{{template "foot" .}}{{end}}

{{define "hop"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0; url={{.}}"><title>Signing you in</title></head>
<body><p>Signing you in&hellip; <a href="{{.}}">continue</a> if nothing happens.</p></body></html>{{end}}
`))

type messagePage struct {
	Title, Message, Detail string
	Link, LinkText         string
}

type consentPage struct {
	Title         string
	Note          string
	ReturnHost    string
	Loopback      bool
	HostWarning   string
	RedirectURI   string
	ClientName    string
	ClientID      string
	ClientWarning string
	User          string
	Action        string
	ConsentID     string
	CSRF          string
}

// pageHeaders go with every page this package serves: no framing, no referrer (codes and states
// stay out of other sites' logs), no caching.
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
}

func (p *Provider) render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		p.log.Error("rendering a page failed", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pageHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (p *Provider) message(w http.ResponseWriter, status int, m messagePage) {
	p.render(w, status, "message", m)
}

// hop sends the browser to a local path with a page rather than a redirect: the session cookie is
// SameSite=Strict, and this response ends a chain the upstream provider started, so a redirect
// would arrive without it.
func (p *Provider) hop(w http.ResponseWriter, to string) {
	p.render(w, http.StatusOK, "hop", to)
}

// htmlAuthorizeErrors shows authorization errors to the user: no client's redirect URI is trusted
// enough to receive one automatically.
type htmlAuthorizeErrors struct{ p *Provider }

func (h *htmlAuthorizeErrors) WriteErrorFieldResponse(_ context.Context, w http.ResponseWriter, _ oauth2.AuthorizeRequester, rfc *oauth2.RFC6749Error) {
	status := rfc.CodeField
	if status < 400 {
		status = http.StatusBadRequest
	}
	page := messagePage{
		Title:   "Authorization failed",
		Message: "The application's authorization request was refused: " + rfc.ErrorField + ".",
		Detail:  rfc.GetDescription(),
	}
	if rfc.ErrorField == oauth2.ErrInvalidClient.ErrorField || rfc.ErrorField == oauth2.ErrTemporarilyUnavailable.ErrorField {
		// What went wrong fetching a client's metadata document stays in the log.
		h.p.log.Info("an MCP client could not be resolved", "error", rfc.ErrorField, "debug", rfc.DebugField)
		status = http.StatusBadRequest
		page.Message = "The application's authorization request was refused: invalid_client."
		page.Detail = "The application could not be identified: its client ID is unknown, or its client metadata could not be used."
	}
	h.p.message(w, status, page)
}

func (p *Provider) renderConsent(w http.ResponseWriter, ar oauth2.AuthorizeRequester, c consentRequest, consentID, binding, note string) {
	redirect := *ar.GetRedirectURI()
	host, unusual := displayHost(redirect.Hostname())
	if port := redirect.Port(); port != "" {
		redirect.Host = net.JoinHostPort(host, port)
	} else {
		redirect.Host = host
	}
	redirect.User = nil
	page := consentPage{
		Title:       "Authorize application",
		Note:        note,
		ReturnHost:  host,
		Loopback:    isLoopbackHost(host),
		RedirectURI: redirect.String(),
		ClientID:    ar.GetClient().GetID(),
		User:        c.Identity.Username,
		Action:      consentPath,
		ConsentID:   consentID,
		CSRF:        keyedHash(p.csrfKey, consentID, binding),
	}
	if unusual {
		page.HostWarning = "The return address uses non-ASCII characters; it is shown in its encoded form. Allow this only if you recognize it."
	}
	name, metadataDocument := clientName(ar.GetClient())
	page.ClientName = sanitizeDisplay(name, maxClientName)
	if page.ClientName == "" {
		page.ClientName = "(no name given)"
	}
	if metadataDocument {
		if u, err := url.Parse(page.ClientID); err == nil {
			docHost, _ := displayHost(u.Hostname())
			page.ClientWarning = "This application is identified by a document published at " + docHost + ". Its name comes from that document."
		}
	} else {
		page.ClientWarning = "This application registered itself with this server, and nothing about it has been checked: " +
			"anyone can register any name. Allow it only if you started connecting an MCP client just now and the return " +
			"address above belongs to that client."
	}
	p.render(w, http.StatusOK, "consent", page)
}

func clientName(c oauth2.Client) (name string, metadataDocument bool) {
	switch t := c.(type) {
	case *oauth2.DefaultRegisteredClient:
		return t.ClientName, false
	case *cimd.Client:
		if t.DefaultRegisteredClient != nil {
			return t.ClientName, true
		}
		return "", true
	}
	return "", false
}

// displayHost returns host in ASCII, and whether it was not ASCII to begin with.
func displayHost(host string) (string, bool) {
	if host == "" {
		return host, false
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		ascii, err = idna.Punycode.ToASCII(host)
		if err != nil {
			return "(invalid host)", true
		}
	}
	return ascii, !isASCII(host) || strings.Contains(strings.ToLower(ascii), "xn--")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isLoopbackHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

// sanitizeDisplay drops control and format characters, folds whitespace, and truncates.
func sanitizeDisplay(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == unicode.ReplacementChar:
			continue
		case unicode.IsSpace(r):
			space = true
			continue
		}
		if n >= maxRunes {
			break
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
		n++
	}
	return b.String()
}
