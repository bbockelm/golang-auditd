//go:build embed_frontend

package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var content embed.FS

// DistFS is the embedded static export (web/frontend/out, copied to web/ui/dist before building).
func DistFS() fs.FS {
	sub, err := fs.Sub(content, "dist")
	if err != nil {
		return nil
	}
	return sub
}
