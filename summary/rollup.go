// Package summary keeps auditd's summary tables: counts and first and last seen per period, by
// peer, identity, credential, session and actor, computed from the audit archive with server-side
// aggregates and kept longer than the raw records.
//
// A period is recomputed whole from the archive and its rows replaced, so recomputing is
// idempotent. Which periods to recompute follows from IngestTime: every period holding a row
// stored since the last run (less a margin for appends in flight) is pending, and pending periods
// are recomputed, newest first, until none is left. The open period is pending whenever records
// arrive; a closed one only when records for it arrive late, as when a source is caught up after
// downtime. The pending set and the IngestTime watermark are rows of audit_rollup_state, so a
// restarted auditd carries on where it stopped.
//
// A pending period that starts before the raw archive's age retention and already has summary
// rows is not recomputed: part of it may have been evicted from the archive, and recomputing would
// replace complete rows with partial ones.
//
// A table's Version numbers the definition of its rows. When it is above the version
// audit_rollup_state records for the table, as after an upgrade that changes what the rows hold,
// every period the archive holds rows for becomes pending, so the table's existing rows are
// recomputed under the new definition; except the oldest such period when it already has rows,
// since records before the oldest the archive holds may have been evicted from it, whatever the
// archive's retention.
package summary

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/backoff"
	"github.com/bbockelm/golang-auditd/store"
)

// Defaults.
const (
	DefaultInterval = 5 * time.Minute
	// DefaultMargin is how far behind a run's start the IngestTime watermark is left, for rows
	// stamped before the run but appended after it.
	DefaultMargin = 10 * time.Minute
	// DefaultBudget bounds the periods of one table recomputed per run, so a long catch-up does
	// not hold up retention and the newest periods.
	DefaultBudget = 96
)

// audit_rollup_state attributes. The watermark row's key is WatermarkKey; each table's row is
// keyed by the table's name.
const (
	WatermarkKey        = "watermark"
	AttrIngestedThrough = "IngestedThrough" // Unix seconds: rows stored before it are pending or done
	AttrTable           = "Table"
	AttrPending         = "Pending"        // the starts of the pending periods, Unix seconds
	AttrCoveredThrough  = "CoveredThrough" // Unix seconds: the start of the last run that left nothing pending
	AttrLastRun         = "LastRun"
	AttrLastError       = "LastError"
	AttrSkipped         = "Skipped" // pending periods not recomputed because they start before raw retention
	AttrPeriodSeconds   = "PeriodSeconds"
	AttrVersion         = "Version" // the Table.Version the pending set was last brought up to
)

// Config configures a Rollup.
type Config struct {
	Store *store.Store
	// Interval between runs; Margin and Budget as DefaultMargin and DefaultBudget.
	Interval time.Duration
	Margin   time.Duration
	Budget   int
	// RawMaxAge is the audit archive's age retention (0: none).
	RawMaxAge time.Duration
	// MaxAge is each summary table's retention, by name (0 or absent: none).
	MaxAge map[string]time.Duration
	Logger *slog.Logger
	// Now is the clock (time.Now by default).
	Now func() time.Time
}

// Rollup keeps the summary tables.
type Rollup struct {
	cfg    Config
	log    *slog.Logger
	tables []Table
	ready  bool
}

// New checks cfg.
func New(cfg Config) (*Rollup, error) {
	if cfg.Store == nil {
		return nil, errors.New("summary: Store is required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Margin <= 0 {
		cfg.Margin = DefaultMargin
	}
	if cfg.Budget <= 0 {
		cfg.Budget = DefaultBudget
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	r := &Rollup{cfg: cfg, log: cfg.Logger, tables: Tables()}
	if r.log == nil {
		r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return r, nil
}

// Run runs the rollup every Interval until ctx ends.
func (r *Rollup) Run(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	retry := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rep, err := r.Once(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			retry = backoff.Next(retry, r.cfg.Interval)
			r.log.Error("summary rollup failed; retrying", "err", err, "retry_in", retry)
			t.Reset(retry)
			continue
		case rep.Recomputed > 0 || rep.Skipped > 0:
			r.log.Info("summary rollup", "recomputed", rep.Recomputed, "pending", rep.Pending, "skipped", rep.Skipped,
				"expired_rows", rep.Expired)
		}
		retry = 0
		t.Reset(r.cfg.Interval)
	}
}

// Report is what one run did.
type Report struct {
	Recomputed int // periods recomputed, over every table
	Pending    int // periods still pending after the run
	Skipped    int // pending periods not recomputed: before raw retention, with rows already
	Expired    int // summary rows removed by retention
}

// tableState is one table's audit_rollup_state row.
type tableState struct {
	pending        map[int64]bool
	coveredThrough int64
	skipped        int64
	version        int
}

// EnsureTables creates the summary tables and audit_rollup_state.
func (r *Rollup) EnsureTables(ctx context.Context) error {
	names := []string{store.TableRollupState}
	for _, t := range r.tables {
		names = append(names, t.Name)
	}
	return r.cfg.Store.EnsureTable(ctx, names...)
}

// Once runs the rollup once: it finds the periods that received rows, recomputes pending periods,
// and applies retention.
func (r *Rollup) Once(ctx context.Context) (Report, error) {
	var rep Report
	if !r.ready {
		if err := r.EnsureTables(ctx); err != nil {
			return rep, err
		}
		r.ready = true
	}
	start := r.cfg.Now()
	watermark, states, err := r.loadState(ctx)
	if err != nil {
		return rep, err
	}
	hours, err := r.dirtyHours(ctx, watermark)
	if err != nil {
		return rep, fmt.Errorf("finding the periods with new rows: %w", err)
	}
	for _, t := range r.tables {
		st := states[t.Name]
		for _, h := range hours {
			st.pending[PeriodOf(time.Unix(0, h), t.Period).Unix()] = true
		}
	}
	// With no watermark, hours is already every hour the archive holds.
	redefined, kept, err := r.redefine(ctx, states, hours, watermark == 0)
	if err != nil {
		return rep, fmt.Errorf("finding the periods of a redefined table: %w", err)
	}
	rep.Skipped += kept
	if len(hours) > 0 || redefined {
		if err := r.writeStates(ctx, states, start, nil); err != nil {
			return rep, err
		}
	}
	next := start.Add(-r.cfg.Margin).Unix()
	if next > watermark {
		if err := r.writeWatermark(ctx, next); err != nil {
			return rep, err
		}
	}

	errs := map[string]error{}
	for _, t := range r.tables {
		n, skipped, err := r.recompute(ctx, t, states[t.Name], start)
		rep.Recomputed += n
		rep.Skipped += skipped
		if err != nil {
			errs[t.Name] = err
		}
		rep.Pending += len(states[t.Name].pending)
		if len(states[t.Name].pending) == 0 && err == nil {
			states[t.Name].coveredThrough = start.Unix()
		}
	}
	if err := r.writeStates(ctx, states, start, errs); err != nil {
		return rep, err
	}
	rep.Expired = r.expire(ctx, start)
	var all []error
	for name, err := range errs {
		all = append(all, fmt.Errorf("%s: %w", name, err))
	}
	return rep, errors.Join(all...)
}

// dirtyHours returns the starts (Unix nanoseconds) of the hours holding rows stored at or after
// watermark (Unix seconds); 0 means every row.
func (r *Rollup) dirtyHours(ctx context.Context, watermark int64) ([]int64, error) {
	constraint := defined(audit.AttrTime)
	if watermark > 0 {
		constraint = and(constraint, fmt.Sprintf("%s >= %d", ingest.AttrIngestTime, watermark))
	}
	var rows []aggRow
	err := r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		var err error
		rows, err = aggregateCols(ctx, c, constraint, []dbrpc.GroupCol{{Attr: audit.AttrTime, BucketWidth: int64(HourPeriod)}}, countAll)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]int64, 0, len(rows))
	for _, row := range rows {
		if row.v[0] > 0 {
			out = append(out, PeriodOf(time.Unix(0, ParseInt(row.g[0])), HourPeriod).UnixNano())
		}
	}
	return out, nil
}

// redefine makes every period the archive holds rows for pending in each table whose Version is
// above the version its state records, and brings the state up to the Version. The oldest such
// period keeps the rows it has: the archive may have evicted part of it. It reports whether any
// table was redefined, and how many periods it kept. all, when read is set, is every hour the
// archive holds.
func (r *Rollup) redefine(ctx context.Context, states map[string]*tableState, all []int64, read bool) (changed bool, kept int, err error) {
	for _, t := range r.tables {
		st := states[t.Name]
		if st.version >= t.Version {
			continue
		}
		if !read {
			if all, err = r.dirtyHours(ctx, 0); err != nil {
				return false, kept, err
			}
			read = true
		}
		if len(all) > 0 {
			oldest := PeriodOf(time.Unix(0, slices.Min(all)), t.Period).Unix()
			has, err := r.hasRows(ctx, t.Name, oldest)
			if err != nil {
				return false, kept, err
			}
			for _, h := range all {
				p := PeriodOf(time.Unix(0, h), t.Period).Unix()
				if p == oldest && has {
					continue
				}
				st.pending[p] = true
			}
			if has && !st.pending[oldest] {
				r.log.Warn("not recomputing a redefined summary table's oldest period: the archive may no longer hold all of it",
					"table", t.Name, "period", time.Unix(oldest, 0).UTC().Format(time.RFC3339))
				st.skipped++
				kept++
			}
		}
		r.log.Info("summary table redefined; recomputing every period the archive holds", "table", t.Name,
			"from_version", st.version, "to_version", t.Version, "pending", len(st.pending))
		st.version = t.Version
		changed = true
	}
	return changed, kept, nil
}

// recompute recomputes up to Budget of a table's pending periods, newest first, removing each
// from st as it is written. It returns how many it recomputed and how many it skipped.
func (r *Rollup) recompute(ctx context.Context, t Table, st *tableState, now time.Time) (done, skipped int, err error) {
	periods := make([]int64, 0, len(st.pending))
	for p := range st.pending {
		periods = append(periods, p)
	}
	sort.Slice(periods, func(i, j int) bool { return periods[i] > periods[j] })
	for _, p := range periods {
		if done >= r.cfg.Budget || ctx.Err() != nil {
			break
		}
		from := time.Unix(p, 0)
		if r.cfg.RawMaxAge > 0 && from.Before(now.Add(-r.cfg.RawMaxAge)) {
			has, err := r.hasRows(ctx, t.Name, p)
			if err != nil {
				return done, skipped, err
			}
			if has {
				r.log.Warn("not recomputing a summary period that starts before the audit archive's retention",
					"table", t.Name, "period", from.UTC().Format(time.RFC3339))
				delete(st.pending, p)
				st.skipped++
				skipped++
				continue
			}
		}
		var rows []keyedAd
		err := r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
			var err error
			rows, err = t.rows(ctx, c, Window{From: from, To: from.Add(t.Period)})
			return err
		})
		if err != nil {
			return done, skipped, fmt.Errorf("computing %s: %w", from.UTC().Format(time.RFC3339), err)
		}
		if err := r.writePeriod(ctx, t.Name, p, rows); err != nil {
			return done, skipped, fmt.Errorf("writing %s: %w", from.UTC().Format(time.RFC3339), err)
		}
		delete(st.pending, p)
		done++
	}
	return done, skipped, nil
}

func (r *Rollup) hasRows(ctx context.Context, table string, period int64) (bool, error) {
	var has bool
	err := r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		rows, err := c.QueryTable(ctx, table, fmt.Sprintf("Period == %d", period), 1)
		has = len(rows) > 0
		return err
	})
	return has, err
}

// writePeriod replaces a period's rows with rows, in one transaction. A row the HTCondorDB
// refuses is logged and left out.
func (r *Rollup) writePeriod(ctx context.Context, table string, period int64, rows []keyedAd) error {
	return r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		old, err := c.QueryKeysTable(ctx, table, fmt.Sprintf("Period == %d", period))
		if err != nil {
			return err
		}
		keep := map[string]bool{}
		items := make([]dbrpc.AdKV, 0, len(rows))
		for _, row := range rows {
			keep[row.key] = true
			items = append(items, dbrpc.AdKV{Key: row.key, Ad: row.ad.MarshalOld()})
		}
		tx, err := c.BeginTable(ctx, table)
		if err != nil {
			return err
		}
		for _, k := range old {
			if !keep[k] {
				if err := tx.DestroyClassAd(ctx, k); err != nil {
					_ = tx.Abort(ctx)
					return err
				}
			}
		}
		if len(items) > 0 {
			rejects, err := tx.NewClassAdBatchPipelined(ctx, items, 256)
			if err != nil {
				_ = tx.Abort(ctx)
				return err
			}
			for _, rej := range rejects {
				r.log.Error("summary row refused by the HTCondorDB", "table", table, "period", period, "err", rej.Err)
			}
		}
		return tx.Commit(ctx)
	})
}

// expire removes summary rows older than each table's retention. It returns how many it removed.
func (r *Rollup) expire(ctx context.Context, now time.Time) int {
	removed := 0
	for _, t := range r.tables {
		age := r.cfg.MaxAge[t.Name]
		if age <= 0 {
			continue
		}
		cutoff := PeriodOf(now.Add(-age), t.Period).Unix()
		err := r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
			n, err := c.DeleteWhereTable(ctx, t.Name, fmt.Sprintf("Period < %d", cutoff))
			removed += n
			return err
		})
		if err != nil && ctx.Err() == nil {
			r.log.Error("summary retention failed", "table", t.Name, "err", err)
		}
	}
	return removed
}

func (r *Rollup) loadState(ctx context.Context) (int64, map[string]*tableState, error) {
	var watermark int64
	states := map[string]*tableState{}
	for _, t := range r.tables {
		states[t.Name] = &tableState{pending: map[int64]bool{}}
	}
	err := r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		texts, err := c.QueryTable(ctx, store.TableRollupState, "true", 0)
		if err != nil {
			return err
		}
		for _, text := range texts {
			ad, err := store.ParseAd(text)
			if err != nil {
				return fmt.Errorf("parsing an %s row: %w", store.TableRollupState, err)
			}
			if v, ok := ad.EvaluateAttrInt(AttrIngestedThrough); ok {
				watermark = v
				continue
			}
			name, _ := ad.EvaluateAttrString(AttrTable)
			st := states[name]
			if st == nil {
				continue
			}
			st.coveredThrough, _ = ad.EvaluateAttrInt(AttrCoveredThrough)
			st.skipped, _ = ad.EvaluateAttrInt(AttrSkipped)
			if v, ok := ad.EvaluateAttrInt(AttrVersion); ok {
				st.version = int(v)
			}
			if l, err := ad.EvaluateAttr(AttrPending).ListValue(); err == nil {
				for _, v := range l {
					if n, err := v.IntValue(); err == nil {
						st.pending[n] = true
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, nil, fmt.Errorf("reading %s: %w", store.TableRollupState, err)
	}
	return watermark, states, nil
}

func (r *Rollup) writeStates(ctx context.Context, states map[string]*tableState, now time.Time, errs map[string]error) error {
	return r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		tx, err := c.BeginTable(ctx, store.TableRollupState)
		if err != nil {
			return err
		}
		for _, t := range r.tables {
			st := states[t.Name]
			ad := classad.New()
			ad.InsertAttrString(AttrTable, t.Name)
			ad.InsertAttr(AttrPeriodSeconds, int64(t.Period/time.Second))
			pending := make([]int64, 0, len(st.pending))
			for p := range st.pending {
				pending = append(pending, p)
			}
			slices.Sort(pending)
			_ = ad.Set(AttrPending, pending)
			if st.coveredThrough > 0 {
				ad.InsertAttr(AttrCoveredThrough, st.coveredThrough)
			}
			ad.InsertAttr(AttrSkipped, st.skipped)
			// Never above the table's own version: an earlier auditd run after a later one keeps
			// the rows of its own definition, which the later one must recompute when it runs again.
			if v := min(st.version, t.Version); v > 0 {
				ad.InsertAttr(AttrVersion, int64(v))
			}
			ad.InsertAttr(AttrLastRun, now.Unix())
			if err := errs[t.Name]; err != nil {
				ad.InsertAttrString(AttrLastError, truncate(err.Error(), 1024))
			}
			if err := tx.NewClassAd(ctx, t.Name, ad.MarshalOld()); err != nil {
				_ = tx.Abort(ctx)
				return err
			}
		}
		return tx.Commit(ctx)
	})
}

func (r *Rollup) writeWatermark(ctx context.Context, v int64) error {
	return r.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		tx, err := c.BeginTable(ctx, store.TableRollupState)
		if err != nil {
			return err
		}
		ad := classad.New()
		ad.InsertAttr(AttrIngestedThrough, v)
		if err := tx.NewClassAd(ctx, WatermarkKey, ad.MarshalOld()); err != nil {
			_ = tx.Abort(ctx)
			return err
		}
		return tx.Commit(ctx)
	})
}

func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// State is a summary table's progress, as audit_rollup_state records it.
type State struct {
	Table string `json:"table"`
	// CoveredThrough is when the last run that left nothing pending started: every row stored
	// before it, less the margin, is summarized.
	CoveredThrough time.Time `json:"coveredThrough"`
	Pending        int       `json:"pending"`
	LastRun        time.Time `json:"lastRun"`
	LastError      string    `json:"lastError,omitempty"`
}

// ReadState reads one table's progress from audit_rollup_state rows; ok is false when there is
// none.
func ReadState(rows []*classad.ClassAd, table string) (State, bool) {
	for _, ad := range rows {
		name, _ := ad.EvaluateAttrString(AttrTable)
		if name != table {
			continue
		}
		st := State{Table: table}
		if v, ok := ad.EvaluateAttrInt(AttrCoveredThrough); ok && v > 0 {
			st.CoveredThrough = time.Unix(v, 0).UTC()
		}
		if v, ok := ad.EvaluateAttrInt(AttrLastRun); ok && v > 0 {
			st.LastRun = time.Unix(v, 0).UTC()
		}
		if l, err := ad.EvaluateAttr(AttrPending).ListValue(); err == nil {
			st.Pending = len(l)
		}
		st.LastError, _ = ad.EvaluateAttrString(AttrLastError)
		return st, true
	}
	return State{}, false
}
