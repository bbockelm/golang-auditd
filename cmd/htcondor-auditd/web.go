package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/web/api"
	"github.com/bbockelm/golang-auditd/web/auth"
	"github.com/bbockelm/golang-auditd/web/server"
)

// webSettings are the web interface's settings, read at startup.
type webSettings struct {
	address           string
	certFile, keyFile string
	auth              auth.Config
	timeout           time.Duration
	maxQueries        int
}

func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// resolveWebSettings reads the web settings. on is false when AUDITD_HTTP_ADDRESS is unset; err is
// a configuration the web interface cannot run with.
func resolveWebSettings(cfg *config.Config) (ws webSettings, on bool, bad []string, err error) {
	ws.address = get(cfg, "AUDITD_HTTP_ADDRESS")
	if ws.address == "" {
		return ws, false, nil, nil
	}
	dur := func(key string, def time.Duration) time.Duration {
		v := get(cfg, key)
		if v == "" {
			return def
		}
		secs, ok := parseSeconds(v)
		if !ok || secs <= 0 {
			bad = append(bad, key+"="+v)
			return def
		}
		return time.Duration(secs * float64(time.Second))
	}
	ws.certFile, ws.keyFile = get(cfg, "AUDITD_WEB_TLS_CERT"), get(cfg, "AUDITD_WEB_TLS_KEY")
	if (ws.certFile == "") != (ws.keyFile == "") {
		return ws, true, bad, errors.New("set both AUDITD_WEB_TLS_CERT and AUDITD_WEB_TLS_KEY, or neither (behind a proxy that terminates TLS)")
	}
	a := auth.Config{
		PublicURL:            get(cfg, "AUDITD_WEB_PUBLIC_URL"),
		Issuer:               get(cfg, "AUDITD_WEB_OIDC_ISSUER"),
		ClientID:             get(cfg, "AUDITD_WEB_OIDC_CLIENT_ID"),
		Scopes:               splitList(get(cfg, "AUDITD_WEB_OIDC_SCOPES")),
		UsernameClaim:        get(cfg, "AUDITD_WEB_OIDC_USERNAME_CLAIM"),
		GroupsClaim:          get(cfg, "AUDITD_WEB_OIDC_GROUPS_CLAIM"),
		Requirements:         get(cfg, "AUDITD_WEB_OIDC_REQUIREMENTS"),
		AllowedUsers:         splitList(get(cfg, "AUDITD_WEB_ALLOWED_USERS")),
		AllowedGroups:        splitList(get(cfg, "AUDITD_WEB_ALLOWED_GROUPS")),
		SessionLifetime:      dur("AUDITD_WEB_SESSION_LIFETIME", 8*time.Hour),
		AccessTokenLifetime:  dur("AUDITD_WEB_ACCESS_TOKEN_LIFETIME", time.Hour),
		RefreshTokenLifetime: dur("AUDITD_WEB_REFRESH_TOKEN_LIFETIME", 7*24*time.Hour),
	}
	if a.PublicURL == "" {
		return ws, true, bad, errors.New("AUDITD_WEB_PUBLIC_URL is required with AUDITD_HTTP_ADDRESS")
	}
	if f := get(cfg, "AUDITD_WEB_OIDC_CLIENT_SECRET_FILE"); f != "" {
		if a.ClientSecret, err = readSecretFile(f); err != nil {
			return ws, true, bad, fmt.Errorf("AUDITD_WEB_OIDC_CLIENT_SECRET_FILE: %w", err)
		}
	}
	for _, p := range splitList(get(cfg, "AUDITD_WEB_TRUSTED_PROXIES")) {
		pfx, perr := netip.ParsePrefix(p)
		if perr != nil {
			addr, aerr := netip.ParseAddr(p)
			if aerr != nil {
				return ws, true, bad, fmt.Errorf("AUDITD_WEB_TRUSTED_PROXIES: %q is neither an address nor a CIDR", p)
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		a.TrustedProxies = append(a.TrustedProxies, pfx)
	}
	ws.auth = a
	ws.timeout = dur("AUDITD_WEB_REQUEST_TIMEOUT", api.DefaultTimeout)
	ws.maxQueries = api.DefaultMaxConcurrent
	if v := get(cfg, "AUDITD_WEB_MAX_QUERIES"); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			ws.maxQueries = n
		} else {
			bad = append(bad, "AUDITD_WEB_MAX_QUERIES="+v)
		}
	}
	return ws, true, bad, nil
}

// readSecretFile reads a secret from a file other users cannot read.
func readSecretFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Mode().Perm()&0o007 != 0 {
		return "", fmt.Errorf("%s is readable by other users; make it 0600 or 0640", path)
	}
	b, err := os.ReadFile(path) //nolint:gosec // an administrator's configured path
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return s, nil
}

// webCallTimeout bounds one HTCondorDB call of the web tier; requests have their own deadline.
const webCallTimeout = 2 * time.Minute

// startWeb serves the web interface when AUDITD_HTTP_ADDRESS is set, until the returned func is
// called. It reads the HTCondorDB as auditd does (the same configuration and identity), over a
// connection of its own, so a slow or failing web query never holds the connection collection
// writes on.
func startWeb(ctx context.Context, cfg *config.Config, cfgNow func() *config.Config, journal server.Recorder, log *slog.Logger) (func(), error) {
	ws, on, bad, err := resolveWebSettings(cfg)
	for _, k := range bad {
		log.Error("unparseable web setting; using the default", "setting", k)
	}
	if err != nil || !on {
		return func() {}, err
	}
	s, _, err := resolveSettings(cfg)
	if err != nil {
		return nil, err
	}
	conn := store.NewConn(dbconn.Dialer(cfgNow, func(c *config.Config) string { return get(c, "AUDITD_HTCONDORDB") }), webCallTimeout)
	q := &query.Querier{DB: store.Reader{Conn: conn}, RawMaxAge: time.Duration(s.archive.MaxAge * float64(time.Second))}
	srv, err := server.New(ctx, server.Options{
		Querier: q, Auth: ws.auth, Journal: journal, Logger: log, Version: version(),
		Runner: api.RunnerOptions{Timeout: ws.timeout, MaxConcurrent: ws.maxQueries},
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("web interface: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", ws.address)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("AUDITD_HTTP_ADDRESS: %w", err)
	}
	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      ws.timeout + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		var err error
		if ws.certFile != "" {
			log.Info("serving the web interface over TLS", "address", ln.Addr().String(), "public_url", ws.auth.PublicURL)
			err = hs.ServeTLS(ln, ws.certFile, ws.keyFile)
		} else {
			log.Info("serving the web interface over plain HTTP, for a proxy that terminates TLS",
				"address", ln.Addr().String(), "public_url", ws.auth.PublicURL)
			err = hs.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("the web interface stopped", "err", err)
		}
	}()
	return func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		conn.Close()
	}, nil
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "devel"
}
