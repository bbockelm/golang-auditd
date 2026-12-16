// Package journaltest serves a real golang-htcondor audit journal over AUDIT_READ for tests, as a
// Go daemon serves it: to one reader identity, which holds READ and DAEMON, through a session the
// server issued.
package journaltest

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/authz"
)

// Reader is the identity the server grants READ and DAEMON to.
const Reader = "reader@pool"

// Server is a journal served over AUDIT_READ.
type Server struct {
	t     testing.TB
	J     *audit.Journal
	Addr  string
	cache *security.SessionCache
}

// Start opens a journal that rotates every few dozen records and serves it until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	j, err := audit.Open(audit.Options{
		Path:    filepath.Join(t.TempDir(), "TestdAuditLog"),
		MaxSize: 8 << 10,
		MaxNum:  20,
		Host:    "claimed.example.org", Subsys: "TESTD", DaemonName: "claimed",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	js := &Server{t: t, J: j, cache: security.NewSessionCache()}
	srv := cedarserver.New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityOptional,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		SessionCache:   js.cache,
	})
	srv.Authorizer = func(perm, _, user string) bool {
		return user == Reader && (perm == "READ" || perm == "DAEMON")
	}
	rs := audit.NewReadServer(j, 0)
	rs.SetKeepalive(100 * time.Millisecond)
	rs.Register(srv, func() *authz.Policy { return nil })
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	js.Addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		_ = j.Close()
		cancel()
		_ = ln.Close()
		<-served
	})
	return js
}

// sec resumes a session the server attributes to Reader.
func (js *Server) sec() (*security.SecurityConfig, error) {
	minted, err := security.MintClaimSession(js.cache, security.MintClaimOptions{Sinful: "<127.0.0.1:1>", PeerFQU: Reader})
	if err != nil {
		return nil, err
	}
	cc := security.NewSessionCache()
	sid, err := security.ImportClaimSession(cc, minted.ClaimID(), security.ClaimSessionOptions{PeerFQU: "testd@pool"})
	if err != nil {
		return nil, err
	}
	return &security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthToken},
		Authentication: security.SecurityOptional,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		SessionID:      sid,
		SessionCache:   cc,
	}, nil
}

// Read is a collect.ReadFunc that reads this journal as Reader.
func (js *Server) Read(ctx context.Context, addr string, req audit.ReadRequest, cb audit.ReadCallbacks) error {
	sec, err := js.sec()
	if err != nil {
		return err
	}
	return audit.ReadRemote(ctx, addr, sec, req, cb)
}

// Record writes n application events and syncs them.
func (js *Server) Record(n int) {
	js.t.Helper()
	for i := 0; i < n; i++ {
		e := audit.NewAppEvent("test", "alice@pool")
		e.Subject = fmt.Sprintf("job-%d", i)
		e.Details = map[string]any{"Padding": "padding-padding-padding-padding-padding-padding"}
		js.J.RecordApp(context.Background(), e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := js.J.Flush(ctx); err != nil {
		js.t.Fatal(err)
	}
}

// RotateAtLeast records until the journal has rotated n more times.
func (js *Server) RotateAtLeast(n int64) {
	js.t.Helper()
	start := js.J.Stats().RotationSeq
	for js.J.Stats().RotationSeq < start+n {
		js.Record(10)
	}
}
