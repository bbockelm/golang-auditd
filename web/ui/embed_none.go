//go:build !embed_frontend

package ui

import "io/fs"

// DistFS is nil: this binary was built without -tags embed_frontend, so it serves a placeholder
// page; the API and MCP work regardless.
func DistFS() fs.FS { return nil }
