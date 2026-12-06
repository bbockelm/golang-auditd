package oidctest

import (
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// Browser is an HTTP client with a cookie jar that trusts srv's certificate.
func Browser(t testing.TB, srv *httptest.Server) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Transport: srv.Client().Transport}
}

// NoRedirect is c, not following redirects.
func NoRedirect(c *http.Client) *http.Client {
	nc := *c
	nc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &nc
}

// Result is a response, read and closed.
type Result struct {
	Status  int
	Header  http.Header
	Cookies []*http.Cookie
	Body    string
}

// Location is the response's Location header.
func (r Result) Location() string { return r.Header.Get("Location") }

// Do sends a request with c and reads the response.
func Do(t testing.TB, c *http.Client, method, target string, body io.Reader, header http.Header) Result {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return Result{Status: resp.StatusCode, Header: resp.Header, Cookies: resp.Cookies(), Body: string(b)}
}

// Get is Do with GET.
func Get(t testing.TB, c *http.Client, target string) Result {
	t.Helper()
	return Do(t, c, http.MethodGet, target, nil, nil)
}

// PostForm posts a form.
func PostForm(t testing.TB, c *http.Client, target string, v url.Values) Result {
	t.Helper()
	return Do(t, c, http.MethodPost, target, strings.NewReader(v.Encode()),
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}})
}

// PostJSON posts a JSON document.
func PostJSON(t testing.TB, c *http.Client, target, body string) Result {
	t.Helper()
	return Do(t, c, http.MethodPost, target, strings.NewReader(body), http.Header{"Content-Type": {"application/json"}})
}

var hopRE = regexp.MustCompile(`url=([^"]+)"`)

// Login signs b in at base (auditd's web interface) as whoever the provider signs in next, and
// returns the callback's response. A successful browser sign-in answers with a page that sends
// the browser on; Login does not follow it.
func Login(t testing.TB, b *http.Client, base, returnTo string) Result {
	t.Helper()
	return Get(t, b, base+"/auth/login?return_to="+returnTo)
}

// HopTarget is where a sign-in's closing page sends the browser.
func HopTarget(body string) string {
	m := hopRE.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

var (
	consentRE = regexp.MustCompile(`name="consent" value="([^"]+)"`)
	csrfRE    = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
)

// Approve follows an MCP client's authorization URL at base through the provider's sign-in to the
// consent page, allows it, and returns where the authorization server sent the browser: the
// client's redirect URI, with the code. Redirects to hosts other than base's and the provider's
// are not followed.
func (f *Provider) Approve(t testing.TB, b *http.Client, base, authorizeURL string) *url.URL {
	t.Helper()
	ours := map[string]bool{mustHost(t, base): true, mustHost(t, f.Server.URL): true}
	nb := *b
	nb.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if !ours[req.URL.Host] {
			return http.ErrUseLastResponse
		}
		return nil
	}
	page := Get(t, &nb, authorizeURL)
	cm, sm := consentRE.FindStringSubmatch(page.Body), csrfRE.FindStringSubmatch(page.Body)
	if page.Status != http.StatusOK || cm == nil || sm == nil {
		t.Fatalf("no consent page: %d %s", page.Status, page.Body)
	}
	res := PostForm(t, &nb, base+"/oauth2/consent", url.Values{"consent": {html.UnescapeString(cm[1])},
		"csrf": {html.UnescapeString(sm[1])}, "action": {"approve"}})
	if res.Status != http.StatusFound && res.Status != http.StatusSeeOther {
		t.Fatalf("consent answered %d", res.Status)
	}
	u, err := url.Parse(res.Location())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustHost(t testing.TB, s string) string {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}
