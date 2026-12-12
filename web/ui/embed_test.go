//go:build embed_frontend

package ui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestEmbeddedExport checks the export embedded in this binary has every page.
func TestEmbeddedExport(t *testing.T) {
	fsys := DistFS()
	if fsys == nil {
		t.Fatal("no embedded export")
	}
	for _, page := range []string{"/", "/search", "/session", "/credential", "/identities", "/actors", "/resumed",
		"/inventory", "/sources"} {
		name, ok := Resolve(fsys, page)
		if !ok {
			t.Errorf("%s is not in the export", page)
			continue
		}
		if b, err := fs.ReadFile(fsys, name); err != nil || len(b) == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestEmbeddedIcon checks the export serves the HTCondor mark at /icon.svg as SVG, and that the
// pages link to it.
func TestEmbeddedIcon(t *testing.T) {
	fsys := DistFS()
	if fsys == nil {
		t.Fatal("no embedded export")
	}
	w := httptest.NewRecorder()
	Handler(fsys).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/icon.svg", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /icon.svg = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "svg") {
		t.Errorf("Content-Type = %q, want SVG", ct)
	}
	if body := w.Body.String(); !strings.Contains(body, "<svg") || !strings.Contains(body, "#ce1f44") {
		t.Errorf("/icon.svg is not the HTCondor mark: %.120s", body)
	}
	index, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(index), `rel="icon" href="/icon.svg`) {
		t.Error("index.html does not link the icon")
	}
}
