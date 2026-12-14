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
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// Defaults.
const (
	DefaultDiscoverInterval = 60 * time.Second
	DefaultStateInterval    = 5 * time.Second
	DefaultStatusInterval   = 5 * time.Minute
	// DefaultIdleTimeout ends a read that delivers neither a batch nor a keepalive for three of
	// the source's keepalive intervals.
	DefaultIdleTimeout = 3 * audit.DefaultReadKeepalive
)

// Config configures a Service.
type Config struct {
	Store     *store.Store
	Discovery *Discovery
	Read      ReadFunc
	// DiscoverInterval is how often the collector is asked for sources; StateInterval how often
	// audit_sources (each source's cursor and status) is written; StatusInterval how often a
	// status line is logged; IdleTimeout how long a read may go without a batch or keepalive.
	DiscoverInterval time.Duration
	StateInterval    time.Duration
	StatusInterval   time.Duration
	IdleTimeout      time.Duration
	Metrics          *Metrics     // nil makes a private set
	Logger           *slog.Logger // nil discards
	// ASN adds the network attributes (ASNs, organizations) to each record as it is stored; nil
	// adds none.
	ASN *ingest.ASNEnricher
}

// Service follows the audit journals of the sources Discovery finds into the audit table, and
// keeps one audit_sources row per source.
type Service struct {
	cfg     Config
	log     *slog.Logger
	metrics *Metrics
	archive *store.Archive
	streams *registry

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
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	s := &Service{cfg: cfg, log: cfg.Logger, metrics: cfg.Metrics, archive: store.NewArchive(cfg.Store),
		streams: newRegistry(), runners: map[string]*runnerHandle{}, cursors: map[string]ingest.State{},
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
// for the HTCondorDB while it cannot be reached. Discovery runs on its own, so a slow collector
// or DNS never delays writing audit_sources.
func (s *Service) Run(ctx context.Context) error {
	if err := s.start(ctx); err != nil {
		return err
	}
	defer s.shutdown()
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.discoverLoop(ctx) })

	state := time.NewTicker(s.cfg.StateInterval)
	defer state.Stop()
	status := time.NewTicker(s.cfg.StatusInterval)
	defer status.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-state.C:
			s.refresh(ctx)
		case <-status.C:
			s.logStatus()
		}
	}
}

func (s *Service) discoverLoop(ctx context.Context) {
	// Static sources start at once, without waiting for the collector.
	s.apply(ctx, s.cfg.Discovery.StaticSnapshot())
	for {
		s.discover(ctx)
		t := time.NewTimer(s.cfg.DiscoverInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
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

// load reads the cursors back, each brought up to what the archive holds of its source's stream,
// and records which source owns each stream.
func (s *Service) load(ctx context.Context) error {
	if err := s.cfg.Store.EnsureTables(ctx); err != nil {
		return err
	}
	rows, err := s.cfg.Store.LoadSources(ctx)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(rows))
	for name := range rows {
		names = append(names, name)
	}
	sort.Strings(names)
	cursors := map[string]ingest.State{}
	for _, name := range names {
		cur := store.CursorFromRow(rows[name])
		rec, moved, err := s.cfg.Store.Reconcile(ctx, name, cur)
		if err != nil {
			return err
		}
		if moved {
			s.log.Info("the archive holds records past a source's cursor; resuming after them", "source", name,
				"stream", rec.StreamID, "cursor_seq", cur.AppliedSeq(), "archive_seq", rec.AppliedSeq())
		}
		cursors[name] = rec
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		s.cursors[name] = cursors[name]
		s.streams.seed(name, cursors[name].StreamID)
		s.absent[name] = true
		if state, _ := rows[name].EvaluateAttrString(store.AttrState); state != store.StateAbsent {
			s.pending[name] = nil
		}
	}
	s.log.Info("read the sources' cursors from the HTCondorDB", "sources", len(rows))
	return nil
}

// discover runs one discovery pass and reconciles the runners with it. Runners that stop are
// waited for outside the lock, so writing audit_sources never waits on them.
func (s *Service) discover(ctx context.Context) {
	snap, err := s.cfg.Discovery.Discover(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.log.Warn("discovery failed; keeping the sources already followed", "err", err)
	}
	for _, rej := range snap.Rejected {
		s.metrics.RejectedSources.WithLabelValues(rej.Reason).Inc()
		s.log.Warn("not following a source", "source", rej.Name, "address", rej.Address, "reason", rej.Reason, "detail", rej.Detail)
	}
	s.metrics.DuplicateSources.Set(float64(len(snap.Duplicates)))
	for _, dup := range snap.Duplicates {
		s.log.Debug("discovered source at a static source's address", "source", dup.Name, "followed_as", dup.Of)
	}
	s.apply(ctx, snap)
}

// apply reconciles the runners with a snapshot. Sources missing from a snapshot that is not
// Known are kept, unless they are static.
func (s *Service) apply(ctx context.Context, snap Snapshot) {

	type stopping struct {
		h      *runnerHandle
		absent bool
	}
	stops := map[string]stopping{}
	var starts []Source
	s.mu.Lock()
	names := make([]string, 0, len(snap.Sources))
	for name := range snap.Sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		src := snap.Sources[name]
		h, ok := s.runners[name]
		if ok && h.r.source().sameIdentity(src) {
			h.r.setSource(src)
			continue
		}
		if ok {
			stops[name] = stopping{h: h}
		}
		starts = append(starts, src)
	}
	for name, h := range s.runners {
		if _, ok := snap.Sources[name]; ok {
			continue
		}
		// A static source dropped from the configuration always stops; a discovered one only
		// when the collector answered without it.
		if !snap.Known && !h.r.source().Static {
			continue
		}
		s.log.Info("source no longer listed; stopping (its cursor is kept)", "source", name)
		stops[name] = stopping{h: h, absent: true}
	}
	for name := range stops {
		delete(s.runners, name)
	}
	s.mu.Unlock()

	for _, st := range stops {
		st.h.cancel()
	}
	for _, st := range stops {
		<-st.h.done
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for name, st := range stops {
		s.finishLocked(name, st.h, st.absent)
	}
	if ctx.Err() != nil {
		return
	}
	for _, src := range starts {
		s.startLocked(ctx, src)
	}
}

func (s *Service) startLocked(ctx context.Context, src Source) {
	cursor := s.cursors[src.Name]
	name := src.Name
	claim := func(stream string) (string, bool) { return s.streams.claim(name, stream) }
	r := newRunner(src, cursor, s.cfg.Read, s.archive, claim, s.cfg.IdleTimeout, s.metrics, s.log)
	r.chk.ASN = s.cfg.ASN
	rctx, cancel := context.WithCancel(ctx)
	h := &runnerHandle{r: r, cancel: cancel, done: make(chan struct{})}
	s.streams.setActive(name, true)
	go func() {
		defer close(h.done)
		r.run(rctx)
	}()
	s.runners[name] = h
	delete(s.absent, name)
	delete(s.pending, name)
	s.log.Info("following a source", "source", name, "address", src.Address, "static", src.Static,
		"stream", cursor.StreamID, "from_seq", max(cursor.NextSeq, 1))
}

// finishLocked records a stopped runner's state and forgets what was kept for it. absent marks
// the source absent in its row.
func (s *Service) finishLocked(name string, h *runnerHandle, absent bool) {
	st, stat, lag := h.r.snapshot()
	s.cursors[name] = st
	s.streams.setActive(name, false)
	s.archive.Forget(name)
	s.metrics.forget(name)
	if absent {
		s.absent[name] = true
		s.pending[name] = sourceRow(h.r.source(), st, stat, lag, store.StateAbsent, time.Now())
	}
}

// shutdown stops every runner and writes their final rows and any absent marks not yet written.
func (s *Service) shutdown() {
	s.logStatus()
	s.mu.Lock()
	handles := s.runners
	s.runners = map[string]*runnerHandle{}
	s.mu.Unlock()
	for _, h := range handles {
		h.cancel()
	}
	for _, h := range handles {
		<-h.done
	}

	s.mu.Lock()
	rows := map[string]*classad.ClassAd{}
	now := time.Now()
	for name, h := range handles {
		st, stat, lag := h.r.snapshot()
		rows[name] = sourceRow(h.r.source(), st, stat, lag, stateName(stat, lag), now)
		s.cursors[name] = st
		s.streams.setActive(name, false)
		s.archive.Forget(name)
		s.metrics.forget(name)
	}
	var markAbsent []string
	for name, row := range s.pending {
		if row != nil {
			rows[name] = row
		} else {
			markAbsent = append(markAbsent, name)
		}
	}
	s.pending = map[string]*classad.ClassAd{}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), store.DefaultCallTimeout)
	defer cancel()
	if err := s.cfg.Store.WriteSources(ctx, rows, markAbsent); err != nil {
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
	str(store.AttrDuplicateOf, stat.duplicateOf)
	ad.InsertAttrBool(store.AttrConnected, stat.connected)
	str(store.AttrLastError, stat.lastError)
	putTime(store.AttrLastErrorTime, stat.lastErrorTime)
	putTime(store.AttrLastConnected, stat.lastConnected)
	putTime(store.AttrUpdateTime, now)
	return ad
}
