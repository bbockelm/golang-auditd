// Command htcondor-auditd collects the audit journals of Go HTCondor daemons into an
// HTCondorDB. It follows each daemon's journal over AUDIT_READ, checks the hash chain as it goes,
// and stores every record in the HTCondorDB's audit archive, with one audit_sources row per
// daemon holding its cursor and status. It runs under condor_master as subsystem AUDITD, or
// standalone.
//
//	htcondor-auditd [-listen ADDR] [-local-name NAME]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/cedar/commands"
	cedarserver "github.com/htcondor/cedar/server"
	htcondor "github.com/htcondor/golang-htcondor"
	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/bbockelm/golang-auditd/collect"
	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
	"github.com/bbockelm/golang-auditd/store"
)

// Subsys is auditd's HTCondor subsystem.
const Subsys = "AUDITD"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "htcondor-auditd:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:0", "command socket address when not given one by condor_master")
	localName := flag.String("local-name", "", "HTCondor local name of this instance")
	flag.Parse()

	cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: Subsys, LocalName: *localName})
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	d, err := daemon.New(daemon.Options{Subsys: Subsys, LocalName: *localName, Config: cfg})
	if err != nil {
		return err
	}
	log := d.Slog()
	slog.SetDefault(log)

	// The command socket: condor_ping, condor_reconfig, condor_off, and AUDIT_READ of auditd's
	// own journal.
	sec, err := htcondor.GetServerSecurityConfig(d.Config(), commands.DC_NOP, "DAEMON")
	if err != nil {
		return fmt.Errorf("building security config: %w", err)
	}
	srv := cedarserver.New(sec)
	az, err := d.NewAuthz(daemon.AuthzOptions{})
	if err != nil {
		return fmt.Errorf("building authorization policy: %w", err)
	}
	srv.Authorizer = az.Authorize
	d.RegisterDefaultCommands(srv)
	ln, err := d.Listener(func() (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(context.Background(), "tcp", *listen)
	})
	if err != nil {
		return fmt.Errorf("command socket: %w", err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	metrics := collect.NewMetrics()
	mgr := newManager(ctx, metrics, log)
	if err := mgr.apply(cfg); err != nil {
		return err
	}
	defer mgr.stop()
	d.OnReconfig(func(c *config.Config) {
		if err := mgr.apply(c); err != nil {
			log.Error("reconfigure: keeping the running collector", "err", err)
		}
	})

	if addr := get(cfg, "AUDITD_METRICS_ADDRESS"); addr != "" {
		stopMetrics := serveMetrics(addr, metrics, log)
		defer stopMetrics()
	}

	log.Info("htcondor-auditd ready", "command_address", ln.Addr().String())
	return d.Serve(ctx, ln, az.Serve(srv, log))
}

// serveMetrics serves /metrics on addr until the returned func is called.
func serveMetrics(addr string, m *collect.Metrics, log *slog.Logger) func() {
	reg := prometheus.NewRegistry()
	reg.MustRegister(m)
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	hs := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Info("serving Prometheus metrics", "address", addr)
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("metrics endpoint failed", "err", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
	}
}

// manager runs the collector and restarts it when a reconfigure changes its settings. Every
// source resumes from its cursor in audit_sources.
type manager struct {
	parent  context.Context
	metrics *collect.Metrics
	log     *slog.Logger
	// cfg is the latest applied configuration; connections take their security settings from it.
	cfg atomic.Pointer[config.Config]

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	conn   *store.Conn
	sig    string
}

func newManager(parent context.Context, m *collect.Metrics, log *slog.Logger) *manager {
	return &manager{parent: parent, metrics: m, log: log}
}

// apply reconciles the running collector with cfg.
func (m *manager) apply(cfg *config.Config) error {
	s, bad, err := resolveSettings(cfg)
	if err != nil {
		return err
	}
	for _, k := range bad {
		m.log.Error("unparseable setting; using the default", "setting", k)
	}
	m.cfg.Store(cfg)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil && s.signature() == m.sig {
		return nil
	}
	m.stopLocked()

	conn := store.NewConn(dbconn.Dialer(m.cfg.Load, func(c *config.Config) string { return get(c, "AUDITD_HTCONDORDB") }), 0)
	disc := &collect.Discovery{Constraint: s.constraint, Static: s.static,
		Lookups: hostcheck.Lookups{SkipReverse: !s.reverseDNS}}
	if s.constraint != "" {
		disc.Collector = collect.PoolCollector{Address: s.pool}
	}
	svc, err := collect.New(collect.Config{
		Store:            store.New(conn, s.archive),
		Discovery:        disc,
		Read:             m.read,
		DiscoverInterval: s.discoverInterval,
		StateInterval:    s.stateInterval,
		StatusInterval:   s.statusInterval,
		Metrics:          m.metrics,
		Logger:           m.log,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(m.parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := svc.Run(ctx); err != nil && ctx.Err() == nil {
			m.log.Error("collector stopped", "err", err)
		}
	}()
	m.cancel, m.done, m.conn, m.sig = cancel, done, conn, s.signature()
	db := s.db
	if db == "" {
		db = "(local HTCondorDB)"
	}
	m.log.Info("collecting audit journals", "htcondordb", db, "constraint", s.constraint,
		"static_sources", len(s.static), "token_file", s.tokenFile != "")
	return nil
}

// read is auditd's AUDIT_READ: the client security configuration current at the time of the
// call, at DAEMON level, with AUDITD_TOKEN_FILE as its only token when set.
func (m *manager) read(ctx context.Context, addr string, req audit.ReadRequest, cb audit.ReadCallbacks) error {
	cfg := m.cfg.Load()
	sec, err := htcondor.GetSecurityConfig(cfg, commands.AUDIT_READ, "CLIENT")
	if err != nil {
		return fmt.Errorf("security config: %w", err)
	}
	if tf := get(cfg, "AUDITD_TOKEN_FILE"); tf != "" {
		sec.TokenFile, sec.TokenDir = tf, ""
	}
	return audit.ReadRemote(ctx, addr, sec, req, cb)
}

func (m *manager) stopLocked() {
	if m.cancel != nil {
		m.cancel()
		<-m.done
	}
	if m.conn != nil {
		m.conn.Close()
	}
	m.cancel, m.done, m.conn, m.sig = nil, nil, nil, ""
}

func (m *manager) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}
