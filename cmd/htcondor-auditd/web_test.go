package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"

	"github.com/bbockelm/golang-auditd/collect"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/internal/journaltest"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/web/api"
)

func TestWebSettings(t *testing.T) {
	if _, on, _, err := resolveWebSettings(cfgOf(t, "COLLECTOR_HOST = cm\n")); on || err != nil {
		t.Errorf("unset AUDITD_HTTP_ADDRESS: on %v, %v", on, err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws, on, bad, err := resolveWebSettings(cfgOf(t, `
AUDITD_HTTP_ADDRESS = 127.0.0.1:8443
AUDITD_WEB_PUBLIC_URL = https://audit.example.org
AUDITD_WEB_TLS_CERT = /etc/pki/audit.crt
AUDITD_WEB_TLS_KEY = /etc/pki/audit.key
AUDITD_WEB_OIDC_ISSUER = https://idp.example.org
AUDITD_WEB_OIDC_CLIENT_ID = auditd
AUDITD_WEB_OIDC_CLIENT_SECRET_FILE = `+secret+`
AUDITD_WEB_OIDC_SCOPES = openid email org.cilogon.userinfo
AUDITD_WEB_OIDC_GROUPS_CLAIM = isMemberOf
AUDITD_WEB_ALLOWED_USERS = alice@example.org, bob@example.org
AUDITD_WEB_ALLOWED_GROUPS = CO:auditors
AUDITD_WEB_TRUSTED_PROXIES = 10.0.0.0/8 192.0.2.7
AUDITD_WEB_REQUEST_TIMEOUT = 30s
AUDITD_WEB_MAX_QUERIES = many
AUDITD_WEB_SESSION_LIFETIME = 2h
`))
	if err != nil || !on {
		t.Fatalf("on %v, %v", on, err)
	}
	a := ws.auth
	if ws.address != "127.0.0.1:8443" || ws.certFile == "" || a.ClientSecret != "s3cret" || a.GroupsClaim != "isMemberOf" ||
		len(a.Scopes) != 3 || len(a.AllowedUsers) != 2 || a.AllowedGroups[0] != "CO:auditors" || len(a.TrustedProxies) != 2 ||
		ws.timeout != 30*time.Second || a.SessionLifetime != 2*time.Hour || ws.maxQueries != api.DefaultMaxConcurrent {
		t.Errorf("settings %+v", ws)
	}
	if len(bad) != 1 || bad[0] != "AUDITD_WEB_MAX_QUERIES=many" {
		t.Errorf("bad %v", bad)
	}

	if err := os.Chmod(secret, 0o644); err != nil { //nolint:gosec // a secret file others can read, which must be refused
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"no public URL":       "AUDITD_HTTP_ADDRESS = :8443\n",
		"cert without key":    "AUDITD_HTTP_ADDRESS = :8443\nAUDITD_WEB_PUBLIC_URL = https://a.example\nAUDITD_WEB_TLS_CERT = /c\n",
		"readable secret":     "AUDITD_HTTP_ADDRESS = :8443\nAUDITD_WEB_PUBLIC_URL = https://a.example\nAUDITD_WEB_OIDC_CLIENT_SECRET_FILE = " + secret + "\n",
		"bad trusted proxies": "AUDITD_HTTP_ADDRESS = :8443\nAUDITD_WEB_PUBLIC_URL = https://a.example\nAUDITD_WEB_TRUSTED_PROXIES = proxy\n",
	} {
		if _, _, _, err := resolveWebSettings(cfgOf(t, text)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// stalled is a Reader whose calls hang until their deadline (every other call) or fail at once.
type stalled struct {
	query.Reader
	n atomic.Int64
}

var errStalled = errors.New("the HTCondorDB is not answering")

func (s *stalled) wait(ctx context.Context) error {
	if s.n.Add(1)%2 == 0 {
		return errStalled
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s *stalled) ArchiveQuery(ctx context.Context, _, _ string, _ int) ([]string, error) {
	return nil, s.wait(ctx)
}

func (s *stalled) QueryTable(ctx context.Context, _, _ string, _ int) ([]string, error) {
	return nil, s.wait(ctx)
}

func (s *stalled) ArchiveAggregate(ctx context.Context, _, _ string, _ []string, _ []dbrpc.AggSpec) ([]dbrpc.AggRow, error) {
	return nil, s.wait(ctx)
}

// TestCollectionWhileWebStalls: collection keeps applying records while the API is flooded with
// requests that hang until their deadline or fail, and while real queries load the same
// HTCondorDB.
func TestCollectionWhileWebStalls(t *testing.T) {
	js := journaltest.Start(t)
	db := dbtest.Start(t)
	check := journaltest.OpenDB(t, db.Dial)

	// Collection, as auditd runs it: its own connection.
	conn := store.NewConn(db.Dial, 0)
	svc, err := collect.New(collect.Config{
		Store: store.New(conn, store.ArchiveOptions{}),
		Discovery: &collect.Discovery{Static: []collect.Source{{Name: "testd", Address: js.Addr,
			Host: "testd.example.org", Subsys: "TESTD", DaemonName: "testd"}}},
		Read: collect.AddrReader(js.Read), StateInterval: 20 * time.Millisecond, DiscoverInterval: time.Hour,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		conn.Close()
	})

	// The web tier: one API over a stalled reader, one over the real HTCondorDB on a connection
	// of its own, both with short deadlines and few slots.
	webConn := store.NewConn(db.Dial, 0)
	t.Cleanup(webConn.Close)
	opts := api.RunnerOptions{Timeout: 300 * time.Millisecond, MaxConcurrent: 2}
	stuck := httptest.NewServer(api.Handler(api.NewRunner(&query.Querier{DB: &stalled{Reader: store.Reader{Conn: webConn}}}, opts)))
	t.Cleanup(stuck.Close)
	live := httptest.NewServer(api.Handler(api.NewRunner(&query.Querier{DB: store.Reader{Conn: webConn}}, opts)))
	t.Cleanup(live.Close)

	var statuses sync.Map
	var requests atomic.Int64
	flood, stopFlood := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			paths := []string{"peers?mode=raw&since=1h", "sources", "failed-auth?since=1h", "search?query=job&since=1h"}
			base := stuck.URL
			if i%4 == 0 {
				base = live.URL
			}
			for k := 0; flood.Err() == nil; k++ {
				req, _ := http.NewRequestWithContext(flood, http.MethodGet, base+api.Prefix+paths[k%len(paths)], nil)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					continue
				}
				_ = resp.Body.Close()
				requests.Add(1)
				n, _ := statuses.LoadOrStore(resp.StatusCode, new(atomic.Int64))
				n.(*atomic.Int64).Add(1)
			}
		})
	}
	t.Cleanup(func() { stopFlood(); wg.Wait() })

	// Records keep arriving and being applied, batch after batch, each within a few seconds.
	for batch := range 5 {
		js.Record(40)
		start := time.Now()
		check.CaughtUp("testd", js)
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("batch %d took %v to apply while the API stalled", batch, took)
		}
	}
	stopFlood()
	wg.Wait()
	check.CheckComplete(js, "testd.example.org", "testd")

	count := func(code int) int64 {
		if n, ok := statuses.Load(code); ok {
			return n.(*atomic.Int64).Load()
		}
		return 0
	}
	t.Logf("%d API requests: 200=%d 502=%d 503=%d 504=%d", requests.Load(), count(200), count(502), count(503), count(504))
	if count(http.StatusGatewayTimeout)+count(http.StatusServiceUnavailable) == 0 || count(http.StatusBadGateway) == 0 || count(http.StatusOK) == 0 {
		t.Error("the API was not both stalled and failing, and answering from the live HTCondorDB, during the test")
	}
}
