// Package collect follows daemons' audit journals over AUDIT_READ into an HTCondorDB: one runner
// per source, reading from the cursor kept in the source's audit_sources row, checking each line
// (package ingest) and storing it in the audit archive (package store).
package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// Defaults.
const (
	DefaultDiscoverInterval = 60 * time.Second
	DefaultStateInterval    = 5 * time.Second
	DefaultStatusInterval   = 5 * time.Minute

	// deferredDiscoverInterval is how soon a discovery pass that held back discovered sources is
	// run again.
	deferredDiscoverInterval = 250 * time.Millisecond
)

// Config configures a Service.
type Config struct {
	Store     *store.Store
	Discovery *Discovery
	Read      ReadFunc
	// DiscoverInterval is how often the collector is asked for sources; StateInterval how often
	// audit_sources (each source's cursor and status) is written; StatusInterval how often a
	// status line is logged.
	DiscoverInterval time.Duration
	StateInterval    time.Duration
	StatusInterval   time.Duration
	Metrics          *Metrics     // nil makes a private set
	Logger           *slog.Logger // nil discards
}

// Service follows the audit journals of the sources Discovery finds into the audit table, and
// keeps one audit_sources row per source.
type Service struct {
	cfg     Config
	log     *slog.Logger
	metrics *Metrics
	archive *store.Archive

	mu      sync.Mutex
	runners map[string]*runnerHandle
	// cursors is the last known state of every source with a row, running or not.
	cursors map[string]ingest.State
	// absent are sources with a row and no runner; pending are those whose row does not say so
	// yet, with the row to write (nil: only the State changes).
	absent  map[string]bool
	pending map[string]*classad.ClassAd
}

type runnerHandle struct {
	r      *runner
	cancel context.CancelFunc
	done   chan struct{}
}

// New checks cfg.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Discovery == nil || cfg.Read == nil {
		return nil, errors.New("collect: Store, Discovery and Read are required")
	}
	if cfg.DiscoverInterval <= 0 {
		cfg.DiscoverInterval = DefaultDiscoverInterval
	}
	if cfg.StateInterval <= 0 {
		cfg.StateInterval = DefaultStateInterval
	}
	if cfg.StatusInterval <= 0 {
		cfg.StatusInterval = DefaultStatusInterval
	}
	s := &Service{cfg: cfg, log: cfg.Logger, metrics: cfg.Metrics, archive: store.NewArchive(cfg.Store),
		runners: map[string]*runnerHandle{}, cursors: map[string]ingest.State{},
		absent: map[string]bool{}, pending: map[string]*classad.ClassAd{}}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if s.metrics == nil {
		s.metrics = NewMetrics()
	}
	return s, nil
}

// Metrics returns the service's metric set.
func (s *Service) Metrics() *Metrics { return s.metrics }

// Run creates the tables, reads every source's cursor back from audit_sources, and follows the
// sources until ctx ends; it then stops every runner, writes their cursors and returns. It waits
// for the HTCondorDB while it cannot be reached.
func (s *Service) Run(ctx context.Context) error {
	if err := s.start(ctx); err != nil {
		return err
	}
	defer s.shutdown()

	// A deferred pass (static sources not yet tried) is retried soon, not at the next interval.
	disc := time.NewTimer(0)
	defer disc.Stop()
	state := time.NewTicker(s.cfg.StateInterval)
	defer state.Stop()
	status := time.NewTicker(s.cfg.StatusInterval)
	defer status.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-disc.C:
			next := s.cfg.DiscoverInterval
			if s.discover(ctx) {
				next = min(next, deferredDiscoverInterval)
			}
			disc.Reset(next)
			s.refresh(ctx)
		case <-state.C:
			s.refresh(ctx)
		case <-status.C:
			s.logStatus()
		}
	}
}

// start creates the tables and loads the cursors, retrying until the HTCondorDB answers.
func (s *Service) start(ctx context.Context) error {
	backoff := initialBackoff
	for {
		err := s.load(ctx)
		if err == nil {
			return nil
		}
		s.log.Warn("cannot reach the HTCondorDB; retrying", "err", err, "retry_in", backoff.String())
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (s *Service) load(ctx context.Context) error {
	if err := s.cfg.Store.EnsureTables(ctx); err != nil {
		return err
	}
	rows, err := s.cfg.Store.LoadSources(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, ad := range rows {
		s.cursors[name] = store.CursorFromRow(ad)
		s.absent[name] = true
		if state, _ := ad.EvaluateAttrString(store.AttrState); state != store.StateAbsent {
			s.pending[name] = nil
		}
	}
	s.log.Info("read the sources' cursors from the HTCondorDB", "sources", len(rows))
	return nil
}

// staticStreams is the stream each static source is known to serve.
func (s *Service) staticStreams() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for _, src := range s.cfg.Discovery.Static {
		if h, ok := s.runners[src.Name]; ok {
			if st, _, _ := h.r.snapshot(); st.StreamID != "" {
				out[src.Name] = st.StreamID
				continue
			}
		}
		if c, ok := s.cursors[src.Name]; ok && c.StreamID != "" {
			out[src.Name] = c.StreamID
		}
	}
	return out
}

// discover runs one discovery pass and reconciles the runners with it. Static sources start
// first. Until each has had its first answer (and so its stream is known), no new discovered
// source starts: one might be the same daemon under another address, and two runners would store
// its records under two identities. deferred reports a pass that held discovered sources back.
func (s *Service) discover(ctx context.Context) (deferred bool) {
	snap, err := s.cfg.Discovery.Discover(ctx, s.staticStreams())
	if err != nil {
		s.log.Warn("discovery failed; keeping the sources already followed", "err", err)
	}
	for _, rej := range snap.Rejected {
		s.metrics.RejectedSources.WithLabelValues(rej.Reason).Inc()
		s.log.Warn("not following a source", "source", rej.Name, "address", rej.Address, "reason", rej.Reason, "detail", rej.Detail)
	}
	s.metrics.DuplicateSources.Set(float64(len(snap.Duplicates)))
	for _, dup := range snap.Duplicates {
		s.log.Debug("source reaches a daemon already followed", "source", dup.Name, "followed_as", dup.Of, "matched_by", dup.By)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(snap.Sources))
	for name := range snap.Sources {
		names = append(names, name)
	}
	sort.Strings(names)
	reconcile := func(static bool) {
		for _, name := range names {
			src := snap.Sources[name]
			if src.Static != static {
				continue
			}
			h, ok := s.runners[name]
			if ok && h.r.source().sameIdentity(src) {
				h.r.setSource(src)
				continue
			}
			if !ok && deferred {
				continue
			}
			if ok {
				s.stopLocked(name, false)
			}
			s.startLocked(ctx, src)
		}
	}
	reconcile(true)
	for _, src := range s.cfg.Discovery.Static {
		h, ok := s.runners[src.Name]
		if ok && !h.r.attempted.Load() && s.cursors[src.Name].StreamID == "" {
			deferred = true
		}
	}
	reconcile(false)
	for name := range s.runners {
		if _, ok := snap.Sources[name]; ok {
			continue
		}
		// A static source dropped from the configuration always stops; a discovered one only
		// when the collector answered without it.
		if !snap.Known && !s.runners[name].r.source().Static {
			continue
		}
		s.log.Info("source no longer listed; stopping (its cursor is kept)", "source", name)
		s.stopLocked(name, true)
	}
	return deferred
}

func (s *Service) startLocked(ctx context.Context, src Source) {
	cursor := s.cursors[src.Name]
	r := newRunner(src, cursor, s.cfg.Read, s.archive, s.metrics, s.log)
	rctx, cancel := context.WithCancel(ctx)
	h := &runnerHandle{r: r, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(h.done)
		r.run(rctx)
	}()
	s.runners[src.Name] = h
	delete(s.absent, src.Name)
	delete(s.pending, src.Name)
	s.log.Info("following a source", "source", src.Name, "address", src.Address, "static", src.Static,
		"stream", cursor.StreamID, "from_seq", max(cursor.NextSeq, 1))
}

// stopLocked stops a runner and keeps its state. absent marks the source absent in its row.
func (s *Service) stopLocked(name string, absent bool) {
	h, ok := s.runners[name]
	if !ok {
		return
	}
	h.cancel()
	<-h.done
	delete(s.runners, name)
	st, stat, lag := h.r.snapshot()
	s.cursors[name] = st
	s.metrics.forget(name)
	if absent {
		s.absent[name] = true
		s.pending[name] = sourceRow(h.r.source(), st, stat, lag, store.StateAbsent, time.Now())
	}
}

// shutdown stops every runner and writes their final rows.
func (s *Service) shutdown() {
	s.logStatus()
	s.mu.Lock()
	rows := map[string]*classad.ClassAd{}
	now := time.Now()
	for name, h := range s.runners {
		h.cancel()
		<-h.done
		st, stat, lag := h.r.snapshot()
		rows[name] = sourceRow(h.r.source(), st, stat, lag, stateName(stat, lag), now)
		s.metrics.forget(name)
	}
	s.runners = map[string]*runnerHandle{}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), store.DefaultCallTimeout)
	defer cancel()
	if err := s.cfg.Store.WriteSources(ctx, rows, nil); err != nil {
		s.log.Warn("writing audit_sources at shutdown failed; the next start replays from the last cursor written", "err", err)
	}
}

// refresh writes audit_sources and the gauges.
func (s *Service) refresh(ctx context.Context) {
	s.mu.Lock()
	now := time.Now()
	counts := map[string]int{}
	rows := map[string]*classad.ClassAd{}
	for name, h := range s.runners {
		st, stat, lag := h.r.snapshot()
		state := stateName(stat, lag)
		counts[state]++
		s.metrics.LagRecords.WithLabelValues(name).Set(float64(lag))
		rows[name] = sourceRow(h.r.source(), st, stat, lag, state, now)
	}
	var markAbsent []string
	for name, row := range s.pending {
		if row != nil {
			rows[name] = row
		} else {
			markAbsent = append(markAbsent, name)
		}
	}
	pending := s.pending
	s.pending = map[string]*classad.ClassAd{}
	counts[store.StateAbsent] = len(s.absent)
	s.mu.Unlock()

	if err := s.cfg.Store.WriteSources(ctx, rows, markAbsent); err != nil {
		s.log.Warn("writing audit_sources failed", "err", err)
		s.mu.Lock()
		for name, row := range pending {
			if _, superseded := s.pending[name]; !superseded && s.absent[name] {
				s.pending[name] = row
			}
		}
		s.mu.Unlock()
	}
	for _, state := range store.States() {
		s.metrics.SourcesByState.WithLabelValues(state).Set(float64(counts[state]))
	}
}

// Status summarizes the sources followed.
type Status struct {
	Sources     int
	ByState     map[string]int
	Records     int64 // records applied, over every source's stream
	ChainBreaks int64
	Gaps        int64
	LagRecords  int64 // summed over the sources
	MaxLag      int64
	MaxLagFrom  string
}

// Status returns the current summary.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Status{ByState: map[string]int{}}
	for name, h := range s.runners {
		st, stat, lag := h.r.snapshot()
		out.Sources++
		out.ByState[stateName(stat, lag)]++
		out.Records += st.Records
		out.ChainBreaks += st.ChainBreaks
		out.Gaps += st.Gaps
		out.LagRecords += lag
		if lag > out.MaxLag || (lag == out.MaxLag && lag > 0 && name < out.MaxLagFrom) {
			out.MaxLag, out.MaxLagFrom = lag, name
		}
	}
	out.ByState[store.StateAbsent] = len(s.absent)
	return out
}

// String is the status line.
func (st Status) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d sources", st.Sources)
	for _, state := range store.States() {
		if n := st.ByState[state]; n > 0 {
			fmt.Fprintf(&b, ", %d %s", n, state)
		}
	}
	fmt.Fprintf(&b, "; %d records, %d chain breaks, %d gaps; lag %d records", st.Records, st.ChainBreaks, st.Gaps, st.LagRecords)
	if st.MaxLag > 0 {
		fmt.Fprintf(&b, " (most: %s, %d)", st.MaxLagFrom, st.MaxLag)
	}
	return b.String()
}

func (s *Service) logStatus() {
	st := s.Status()
	s.log.Info("status: "+st.String(), "sources", st.Sources, "records", st.Records, "chain_breaks", st.ChainBreaks,
		"gaps", st.Gaps, "lag_records", st.LagRecords)
}

// sourceRow is a source's audit_sources row: identity, status and cursor.
func sourceRow(src Source, st ingest.State, stat status, lag int64, state string, now time.Time) *classad.ClassAd {
	ad := classad.New()
	str := func(name, v string) {
		if v != "" {
			ad.InsertAttrString(name, v)
		}
	}
	putTime := func(name string, t time.Time) {
		if !t.IsZero() {
			ad.InsertAttr(name, t.Unix())
		}
	}
	str(ingest.AttrSource, src.Name)
	str(store.AttrAddress, src.Address)
	str(store.AttrHost, src.Host)
	str(store.AttrSubsys, src.Subsys)
	str(store.AttrDaemonName, src.DaemonName)
	ad.InsertAttrBool(store.AttrStatic, src.Static)
	store.PutCursor(ad, st)
	// HeadSeq here includes what the collector ad reported.
	ad.InsertAttr(store.AttrHeadSeq, st.AppliedSeq()+lag)
	ad.InsertAttr(store.AttrLagRecords, lag)
	str(store.AttrState, state)
	ad.InsertAttrBool(store.AttrConnected, stat.connected)
	str(store.AttrLastError, stat.lastError)
	putTime(store.AttrLastErrorTime, stat.lastErrorTime)
	putTime(store.AttrLastConnected, stat.lastConnected)
	putTime(store.AttrUpdateTime, now)
	return ad
}
