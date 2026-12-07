package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

var export = fstest.MapFS{
	"index.html":              {Data: []byte("<!doctype html>overview")},
	"search.html":             {Data: []byte("<!doctype html>search")},
	"search.txt":              {Data: []byte("payload")},
	"search/__next._tree.txt": {Data: []byte("segment")},
	"_next/static/a.js":       {Data: []byte("js")},
	"404.html":                {Data: []byte("<!doctype html>not found")},
}

func TestHandler(t *testing.T) {
	h := Handler(export)
	for path, want := range map[string]struct {
		status int
		body   string
	}{
		"/":                  {200, "overview"},
		"/search":            {200, "search"},
		"/search.html":       {200, "search"},
		"/_next/static/a.js": {200, "js"},
		"/nowhere":           {404, "not found"},
		"/../index.html":     {400, "invalid"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if rec.Code != want.status || !strings.Contains(rec.Body.String(), want.body) {
			t.Errorf("%s: %d %q", path, rec.Code, rec.Body.String())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != CSP {
			t.Errorf("%s: CSP %q", path, csp)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

func TestPageView(t *testing.T) {
	for _, c := range []struct {
		path    string
		headers map[string]string
		page    string
		ok      bool
	}{
		{"/", nil, "/", true},
		{"/search", nil, "/search", true},
		{"/search.html", nil, "/search", true},
		{"/search.txt", map[string]string{"RSC": "1"}, "/search", true},
		{"/index.txt", map[string]string{"RSC": "1"}, "/", true},
		{"/search.txt", map[string]string{"RSC": "1", "Next-Router-Prefetch": "1"}, "", false},
		{"/search.txt", nil, "", false},
		{"/search/__next._tree.txt", map[string]string{"RSC": "1"}, "", false},
		{"/_next/static/a.js", nil, "", false},
		{"/icon.svg", nil, "", false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, c.path, nil)
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		if page, ok := PageView(r); page != c.page || ok != c.ok {
			t.Errorf("%s %v: %q %v", c.path, c.headers, page, ok)
		}
	}
}

func TestPlaceholder(t *testing.T) {
	if DistFS() != nil {
		t.Skip("built with the frontend")
	}
	rec := httptest.NewRecorder()
	Handler(nil).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "embed_frontend") {
		t.Errorf("placeholder: %d %s", rec.Code, rec.Body.String())
	}
}
