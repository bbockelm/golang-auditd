// Package dbtest runs an in-process HTCondorDB-shaped dbrpc server for tests: a real db.Catalog
// served by a real dbrpc.Server, reached over a pipe.
package dbtest

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/PelicanPlatform/classad/db"
	"github.com/PelicanPlatform/classad/dbrpc"
)

// Server is a catalog served over dbrpc.
type Server struct {
	Catalog *db.Catalog
	srv     *dbrpc.Server
	// Opts are the options each connection is served with; set before dialing.
	Opts dbrpc.ServeOptions

	mu    sync.Mutex
	dials int
}

// Start opens a catalog in a temporary directory and serves it until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	cat, err := db.OpenCatalog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Catalog: cat, srv: dbrpc.NewServerCatalog(cat), Opts: dbrpc.ServeOptions{}}
	t.Cleanup(func() {
		s.srv.Close()
		_ = cat.Close()
	})
	return s
}

// Dial connects a new client, as a store.Dialer does.
func (s *Server) Dial(_ context.Context) (*dbrpc.Client, func(), error) {
	s.mu.Lock()
	s.dials++
	opts := s.Opts
	s.mu.Unlock()
	a, b := net.Pipe()
	go func() { _ = s.srv.ServeConnOpts(dbrpc.NewStreamConn(b), opts) }()
	c := dbrpc.NewClient(dbrpc.NewStreamConn(a))
	return c, func() { _ = c.Close() }, nil
}

// Dials is how many times Dial was called.
func (s *Server) Dials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials
}
