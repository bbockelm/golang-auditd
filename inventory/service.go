package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/collections"
	"github.com/PelicanPlatform/classad/db"
	"github.com/PelicanPlatform/classad/dbrpc"

	"github.com/bbockelm/golang-auditd/collect"
	"github.com/bbockelm/golang-auditd/internal/backoff"
	"github.com/bbockelm/golang-auditd/store"
)

// Defaults.
const (
	DefaultInterval     = 15 * time.Minute
	DefaultQueryTimeout = 2 * time.Minute
)

// Config configures a Service.
type Config struct {
	Store     *store.Store
	Collector collect.CollectorQuerier
	// Constraint is ANDed with DefaultConstraint.
	Constraint string
	Interval   time.Duration
	// MaxAge is the retention of inventory_changes, by Time (0: none). Applied when the archive
	// is created.
	MaxAge time.Duration
	Logger *slog.Logger
	Now    func() time.Time
}

// Service snapshots the collector into the inventory tables.
type Service struct {
	cfg   Config
	log   *slog.Logger
	ready bool
}

// New checks cfg.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Collector == nil {
		return nil, errors.New("inventory: Store and Collector are required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Service{cfg: cfg, log: cfg.Logger}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return s, nil
}

// ChangesConfig is the inventory_changes archive's configuration.
func ChangesConfig(maxAge time.Duration) db.ArchiveConfig {
	cfg := db.ArchiveConfig{CategoricalAttrs: []string{"Key", "Kind", "ChangeKey", "Subsys"}, ZoneAttrs: []string{"Time"}}
	if maxAge > 0 {
		cfg.Retention = collections.Retention{MaxAge: maxAge.Seconds(), MaxAgeAttr: "Time"}
	}
	return cfg
}

// EnsureTables creates inventory and inventory_changes.
func (s *Service) EnsureTables(ctx context.Context) error {
	if err := s.cfg.Store.EnsureTable(ctx, store.TableInventory); err != nil {
		return err
	}
	return s.cfg.Store.EnsureArchive(ctx, store.TableInventoryChanges, ChangesConfig(s.cfg.MaxAge))
}

// Run snapshots every Interval until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	retry := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rep, err := s.Once(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			retry = backoff.Next(retry, s.cfg.Interval)
			s.log.Error("inventory snapshot failed; retrying", "err", err, "retry_in", retry)
			t.Reset(retry)
			continue
		case len(rep.Changes) > 0:
			s.log.Info("inventory", "daemons", rep.Daemons, "changes", len(rep.Changes))
		}
		retry = 0
		t.Reset(s.cfg.Interval)
	}
}

// Report is one snapshot's outcome.
type Report struct {
	Daemons int      // daemons in the snapshot
	Changes []Change // changes found (and stored, or already stored)
}

func (s *Service) constraint() string {
	c := DefaultConstraint()
	if extra := strings.TrimSpace(s.cfg.Constraint); extra != "" {
		c = "(" + c + ") && (" + extra + ")"
	}
	return c
}

// Once takes one snapshot: it queries the collector, records the changes since the inventory, and
// writes the inventory. A failed collector query changes nothing: absence from a query that did
// not answer says nothing.
func (s *Service) Once(ctx context.Context) (Report, error) {
	var rep Report
	if !s.ready {
		if err := s.EnsureTables(ctx); err != nil {
			return rep, err
		}
		s.ready = true
	}
	qctx, cancel := context.WithTimeout(ctx, DefaultQueryTimeout)
	ads, err := s.cfg.Collector.Query(qctx, "Any", s.constraint(), Projection)
	cancel()
	if err != nil {
		return rep, fmt.Errorf("querying the collector: %w", err)
	}
	now := s.cfg.Now().Unix()
	cur := Snapshot(ads)
	prev, err := s.load(ctx)
	if err != nil {
		return rep, err
	}
	rep.Daemons = len(cur)
	rep.Changes = Diff(prev, cur, now)
	// Changes first: if writing the inventory fails, the next snapshot finds the same changes
	// with the same keys, and they are not stored twice.
	for _, c := range rep.Changes {
		if err := s.putChange(ctx, c); err != nil {
			return rep, err
		}
	}
	if err := s.write(ctx, Merge(prev, cur, now)); err != nil {
		return rep, err
	}
	return rep, nil
}

func (s *Service) load(ctx context.Context) (map[string]Daemon, error) {
	out := map[string]Daemon{}
	err := s.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		texts, err := c.QueryTable(ctx, store.TableInventory, "true", 0)
		if err != nil {
			return err
		}
		for _, text := range texts {
			ad, err := store.ParseAd(text)
			if err != nil {
				return err
			}
			var d Daemon
			if err := classad.Unmarshal(ad.String(), &d); err != nil {
				return err
			}
			if d.Key != "" {
				out[d.Key] = d
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", store.TableInventory, err)
	}
	return out, nil
}

func (s *Service) putChange(ctx context.Context, c Change) error {
	text, err := classad.Marshal(c)
	if err != nil {
		return err
	}
	ad, err := classad.Parse(text)
	if err != nil {
		return err
	}
	return s.cfg.Store.Do(ctx, func(ctx context.Context, cl *dbrpc.Client) error {
		held, err := cl.ArchiveQuery(ctx, store.TableInventoryChanges, "ChangeKey == "+store.StringLit(c.ChangeKey), 1)
		if err != nil {
			return err
		}
		if len(held) > 0 {
			return nil
		}
		return cl.ArchiveAppend(ctx, store.TableInventoryChanges, ad.MarshalOld())
	})
}

func (s *Service) write(ctx context.Context, rows map[string]Daemon) error {
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	items := make([]dbrpc.AdKV, 0, len(keys))
	for _, k := range keys {
		text, err := classad.Marshal(rows[k])
		if err != nil {
			return err
		}
		ad, err := classad.Parse(text)
		if err != nil {
			return err
		}
		items = append(items, dbrpc.AdKV{Key: k, Ad: ad.MarshalOld()})
	}
	return s.cfg.Store.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		tx, err := c.BeginTable(ctx, store.TableInventory)
		if err != nil {
			return err
		}
		rejects, err := tx.NewClassAdBatchPipelined(ctx, items, 256)
		if err != nil {
			_ = tx.Abort(ctx)
			return err
		}
		for _, r := range rejects {
			s.log.Error("inventory row refused by the HTCondorDB", "key", keys[r.Index], "err", r.Err)
		}
		return tx.Commit(ctx)
	})
}
