// Package ui serves the web interface: a Next.js static export embedded in the binary when it is
// built with -tags embed_frontend, and a placeholder page otherwise.
package ui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// CSP is the web interface's content security policy. The export's bootstrap scripts are inline;
// nothing is loaded from another origin.
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

// Handler serves fsys (DistFS when nil).
func Handler(fsys fs.FS) http.Handler {
	if fsys == nil {
		fsys = DistFS()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", CSP)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if fsys == nil {
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(placeholder))
			return
		}
		name, ok := Resolve(fsys, r.URL.Path)
		if !ok {
			h.Set("Cache-Control", "no-store")
			if isFile(fsys, "404.html") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				b, _ := fs.ReadFile(fsys, "404.html")
				_, _ = w.Write(b)
				return
			}
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(name, "_next/static/") {
			h.Set("Cache-Control", "private, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		http.ServeFileFS(w, r, fsys, name) //nolint:gosec // name comes from Resolve, which accepts only clean relative paths that exist
	})
}

// Resolve maps a URL path to a file of the export: the file itself, <path>.html, or
// <path>/index.html.
func Resolve(fsys fs.FS, urlPath string) (string, bool) {
	p := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if p == "" || p == "." {
		p = "index.html"
	}
	for _, elem := range strings.Split(p, "/") {
		if elem == ".." || elem == "" {
			return "", false
		}
	}
	for _, c := range []string{p, p + ".html", p + "/index.html"} {
		if isFile(fsys, c) {
			return c, true
		}
	}
	return "", false
}

// PageView reports whether a request opens a page, and which: a document load (a path with no
// extension, or .html), or the client-side navigation that fetches a page's payload (<page>.txt
// with the RSC header). Scripts, styles, payload segments and prefetches are not views.
func PageView(r *http.Request) (string, bool) {
	p := path.Clean("/" + r.URL.Path)
	if strings.HasPrefix(p, "/_next/") || strings.HasPrefix(path.Base(p), "__next.") {
		return "", false
	}
	switch path.Ext(p) {
	case "", ".html":
		return strings.TrimSuffix(p, ".html"), true
	case ".txt":
		if r.Header.Get("RSC") != "1" || r.Header.Get("Next-Router-Prefetch") != "" {
			return "", false
		}
		p = strings.TrimSuffix(p, ".txt")
		if p == "/index" {
			p = "/"
		}
		return p, true
	}
	return "", false
}

func isFile(fsys fs.FS, name string) bool {
	st, err := fs.Stat(fsys, name)
	return err == nil && !st.IsDir()
}

const placeholder = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>HTCondor audit</title></head>
<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 16px">
<h1>HTCondor audit</h1>
<p>This htcondor-auditd was built without its web interface (build with <code>-tags embed_frontend</code> after
<code>make frontend</code>). The JSON API at <a href="/api/v1/openapi.json">/api/v1/</a> and the MCP endpoint at
<code>/mcp</code> work regardless.</p>
</body></html>`
