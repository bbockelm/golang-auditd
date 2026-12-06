//go:build embed_frontend

package ui

import (
	"io/fs"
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
