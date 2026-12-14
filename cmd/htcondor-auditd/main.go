// Command htcondor-auditd collects the audit journals of Go HTCondor daemons into an
// HTCondorDB. It follows each daemon's journal over AUDIT_READ, checks the hash chain as it goes,
// and stores every record in the HTCondorDB's audit archive, with one audit_sources row per
// daemon holding its cursor and status. It runs under condor_master as subsystem AUDITD, or
// standalone. With AUDITD_HTTP_ADDRESS set it also serves a web interface, a JSON API and an MCP
// endpoint over what it collected.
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

	"github.com/bbockelm/golang-auditd/asndata"
	"github.com/bbockelm/golang-auditd/collect"
	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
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
	// The network attributes' data outlives a collector restart: it is loaded once, and kept
	// current by its own downloads.
	enricher := &ingest.ASNEnricher{}
	asnSvc := asndata.New(enricher, asndata.Options{Logger: log})
	asnDone := make(chan struct{})
	go func() {
		defer close(asnDone)
		asnSvc.Run(ctx)
	}()
	defer func() { cancel(); <-asnDone }()
	mgr := newManager(ctx, metrics, log)
	mgr.asn, mgr.enricher = asnSvc, enricher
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

	// The web interface, API and MCP, when AUDITD_HTTP_ADDRESS is set. They read the HTCondorDB
	// through query.Querier only, on a connection of their own, with per-request deadlines.
	stopWeb, err := startWeb(ctx, cfg, mgr.cfg.Load, d.Audit(), log)
	if err != nil {
		return err
	}
	defer stopWeb()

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
	// asn keeps the data enricher adds the network attributes from; nil in tests that do not
	// need it.
	asn      *asndata.Service
	enricher *ingest.ASNEnricher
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
	if m.asn != nil {
		as, abad, note := resolveASN(cfg)
		for _, k := range abad {
			m.log.Error("unusable ASN data setting", "setting", k)
		}
		if note != "" {
			m.log.Warn(note)
		}
		if as.Download.Active() {
			if entry, exposed := asndata.PreenExposed(cfg.Get, as.Download.Dir); exposed {
				// A packaged configuration names it, but an upgrade keeps an administrator's
				// edited copy as it was.
				m.log.Warn("condor_preen will remove the ASN download directory from SPOOL; add it to VALID_SPOOL_FILES",
					"path", as.Download.Dir, "config", "VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) "+entry)
			}
		}
		m.asn.Configure(as)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil && s.signature() == m.sig {
		return nil
	}
	m.stopLocked()

	dialer := dbconn.Dialer(m.cfg.Load, func(c *config.Config) string { return get(c, "AUDITD_HTCONDORDB") })
	conn := store.NewConn(dialer, 0)
	// Rollups and the inventory run long aggregates; they use a connection of their own.
	aux := store.NewConn(dialer, auxCallTimeout)
	auxStore := store.New(aux, s.archive)
	rollup, err := summary.New(summary.Config{Store: auxStore, Interval: s.rollupInterval,
		RawMaxAge: time.Duration(s.archive.MaxAge * float64(time.Second)), MaxAge: s.summaryMaxAge, Logger: m.log})
	if err != nil {
		return err
	}
	var inv *inventory.Service
	if s.inventoryOn {
		inv, err = inventory.New(inventory.Config{Store: auxStore, Collector: collect.PoolCollector{Address: s.pool},
			Constraint: s.inventoryConstraint, Interval: s.inventoryInterval, MaxAge: s.inventoryMaxAge,
			Logger: m.log})
		if err != nil {
			return err
		}
	}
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
		ASN:              m.enricher,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(m.parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Go(func() { rollup.Run(ctx) })
		if inv != nil {
			wg.Go(func() { inv.Run(ctx) })
		}
		wg.Go(func() { checkTextIndexes(ctx, auxStore, m.log) })
		if err := svc.Run(ctx); err != nil && ctx.Err() == nil {
			m.log.Error("collector stopped", "err", err)
		}
		wg.Wait()
		aux.Close()
	}()
	m.cancel, m.done, m.conn, m.sig = cancel, done, conn, s.signature()
	db := s.db
	if db == "" {
		db = "(local HTCondorDB)"
	}
	m.log.Info("collecting audit journals", "htcondordb", db, "constraint", s.constraint,
		"static_sources", len(s.static), "token_file", s.tokenFile != "", "inventory", s.inventoryOn,
		"rollup_interval", s.rollupInterval)
	return nil
}

// auxCallTimeout bounds one call of the rollups and the inventory.
const auxCallTimeout = 5 * time.Minute

// checkTextIndexes waits until the audit archive can be read, then checks its text indexes. It
// adds missing ones when auditd may (ADMINISTRATOR or DAEMON at the HTCondorDB), and otherwise
// logs how an operator adds them.
func checkTextIndexes(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTimer(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		status, err := st.CheckTextIndexes(ctx)
		if err != nil {
			t.Reset(30 * time.Second)
			continue
		}
		if len(status.Missing) == 0 {
			return
		}
		if err := st.AddTextIndexes(ctx, status.Missing); err == nil {
			log.Info("added text indexes to the audit archive", "indexes", fmt.Sprint(status.Missing))
			return
		}
		log.Warn("the audit archive lacks text indexes; search scans instead. An operator with ADMINISTRATOR at "+
			"the HTCondorDB adds them with: "+store.TextIndexCommand(), "missing", fmt.Sprint(status.Missing),
			"present", fmt.Sprint(status.Present))
		return
	}
}

// read is auditd's AUDIT_READ: the client security configuration current at the time of the
// call, at DAEMON level. The only token offered is src's own token file when it has one, else
// AUDITD_TOKEN_FILE's when that is set.
func (m *manager) read(ctx context.Context, src collect.Source, req audit.ReadRequest, cb audit.ReadCallbacks) error {
	cfg := m.cfg.Load()
	sec, err := htcondor.GetSecurityConfig(cfg, commands.AUDIT_READ, "CLIENT")
	if err != nil {
		return fmt.Errorf("security config: %w", err)
	}
	if tf := readTokenFile(src, get(cfg, "AUDITD_TOKEN_FILE")); tf != "" {
		sec.TokenFile, sec.TokenDir = tf, ""
	}
	return audit.ReadRemote(ctx, src.Address, sec, req, cb)
}

// readTokenFile is the token file AUDIT_READ offers src: its own, else the default (which may
// be "", for the client's usual token directory).
func readTokenFile(src collect.Source, def string) string {
	if src.TokenFile != "" {
		return src.TokenFile
	}
	return def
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
