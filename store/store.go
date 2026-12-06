package store

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/collections"
	"github.com/PelicanPlatform/classad/db"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
)

// auditd's tables.
const (
	TableAudit   = "audit"         // archive: one row per record, plus check rows
	TableSources = "audit_sources" // mutable: one row per source, keyed by its name
)

// Tables are the tables auditd writes. The HTCondorDB should make auditd their only writer
// (HTCONDORDB_TABLE_AUDIT_OWNER, HTCONDORDB_TABLE_AUDIT_SOURCES_OWNER).
func Tables() []string { return []string{TableAudit, TableSources} }

var (
	auditCategorical = []string{audit.AttrStreamID, ingest.AttrSource, audit.AttrHost, audit.AttrSubsys, audit.AttrDaemonName,
		audit.AttrType, audit.AttrOutcome, audit.AttrAuthenticatedAs, audit.AttrUser, audit.AttrSessionRef, audit.AttrPeer}
	auditValue = []string{audit.AttrSeq}
	// IngestTime is what retention measures (Unix seconds); Time (nanoseconds) narrows reads by
	// when the event happened.
	auditZones = []string{ingest.AttrIngestTime, audit.AttrTime}
)

// ArchiveOptions sets the audit archive's retention when auditd creates it. Zero values mean no
// cap. An existing archive keeps its retention; change it on the HTCondorDB.
type ArchiveOptions struct {
	MaxBytes int64
	// MaxAge, in seconds, is measured against IngestTime.
	MaxAge float64
}

func (o ArchiveOptions) config() db.ArchiveConfig {
	cfg := db.ArchiveConfig{CategoricalAttrs: auditCategorical, ValueAttrs: auditValue, ZoneAttrs: auditZones}
	r := collections.Retention{}
	if o.MaxBytes > 0 {
		r.MaxBytes, r.EvictByAttr = o.MaxBytes, ingest.AttrIngestTime
	}
	if o.MaxAge > 0 {
		r.MaxAge, r.MaxAgeAttr = o.MaxAge, ingest.AttrIngestTime
	}
	cfg.Retention = r
	return cfg
}

// Store reads and writes auditd's tables in an HTCondorDB.
type Store struct {
	conn    *Conn
	archive ArchiveOptions
}

// New returns a Store over conn.
func New(conn *Conn, archive ArchiveOptions) *Store {
	return &Store{conn: conn, archive: archive}
}

// EnsureTables creates the audit archive and the audit_sources table if they do not exist.
func (s *Store) EnsureTables(ctx context.Context) error {
	return s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		archives, err := c.ArchiveTables(ctx)
		if err != nil {
			return fmt.Errorf("listing archives: %w", err)
		}
		if !slices.Contains(archives, TableAudit) {
			if err := c.CreateArchiveTable(ctx, TableAudit, s.archive.config()); err != nil {
				return fmt.Errorf("creating archive %s: %w", TableAudit, err)
			}
		}
		tables, err := c.Tables(ctx)
		if err != nil {
			return fmt.Errorf("listing tables: %w", err)
		}
		if !slices.Contains(tables, TableSources) {
			if err := c.CreateTable(ctx, TableSources); err != nil {
				return fmt.Errorf("creating table %s: %w", TableSources, err)
			}
		}
		return nil
	})
}

// Append stores one row in the audit archive. The HTCondorDB makes it durable before it answers.
func (s *Store) Append(ctx context.Context, row *classad.ClassAd) error {
	return s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		return c.ArchiveAppend(ctx, TableAudit, row.MarshalOld())
	})
}

// Tail is what the archive holds of one stream: its highest Seq and the row Types stored at it.
type Tail struct {
	Max   int64
	Types map[string]bool
}

// Tail reads the archive's tail of a stream.
func (s *Store) Tail(ctx context.Context, streamID string) (Tail, error) {
	t := Tail{Types: map[string]bool{}}
	stream := fmt.Sprintf("%s == %s", audit.AttrStreamID, StringLit(streamID))
	err := s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		rows, err := c.ArchiveAggregate(ctx, TableAudit, stream, nil, []dbrpc.AggSpec{{Func: dbrpc.AggMax, Arg: audit.AttrSeq}})
		if err != nil {
			return err
		}
		if len(rows) == 0 || len(rows[0].Values) == 0 {
			return nil
		}
		v, err := strconv.ParseInt(strings.TrimSpace(rows[0].Values[0]), 10, 64)
		if err != nil {
			return nil // no rows: MAX is undefined
		}
		t.Max = v
		ads, err := c.ArchiveQuery(ctx, TableAudit, fmt.Sprintf("%s && %s == %d", stream, audit.AttrSeq, v), 0)
		if err != nil {
			return err
		}
		for _, text := range ads {
			ad, err := ParseAd(text)
			if err != nil {
				return fmt.Errorf("parsing an audit row: %w", err)
			}
			typ, _ := ad.EvaluateAttrString(audit.AttrType)
			t.Types[typ] = true
		}
		return nil
	})
	if err != nil {
		return Tail{}, fmt.Errorf("reading what the archive holds of stream %s: %w", streamID, err)
	}
	return t, nil
}

// LoadSources returns every audit_sources row, by source name.
func (s *Store) LoadSources(ctx context.Context) (map[string]*classad.ClassAd, error) {
	out := map[string]*classad.ClassAd{}
	err := s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		texts, err := c.QueryTable(ctx, TableSources, "true", 0)
		if err != nil {
			return err
		}
		for _, text := range texts {
			ad, err := ParseAd(text)
			if err != nil {
				return fmt.Errorf("parsing an %s row: %w", TableSources, err)
			}
			if name, _ := ad.EvaluateAttrString(ingest.AttrSource); name != "" {
				out[name] = ad
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", TableSources, err)
	}
	return out, nil
}

// WriteSources replaces the rows in rows and marks the sources in absent as absent, in one
// transaction.
func (s *Store) WriteSources(ctx context.Context, rows map[string]*classad.ClassAd, absent []string) error {
	if len(rows) == 0 && len(absent) == 0 {
		return nil
	}
	return s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		tx, err := c.BeginTable(ctx, TableSources)
		if err != nil {
			return err
		}
		names := make([]string, 0, len(rows))
		for name := range rows {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if err := tx.NewClassAd(ctx, name, rows[name].MarshalOld()); err != nil {
				_ = tx.Abort(ctx)
				return err
			}
		}
		for _, name := range absent {
			if err := tx.SetAttribute(ctx, name, AttrState, StringLit(StateAbsent)); err != nil {
				_ = tx.Abort(ctx)
				return err
			}
			if err := tx.SetAttribute(ctx, name, AttrConnected, "false"); err != nil {
				_ = tx.Abort(ctx)
				return err
			}
		}
		return tx.Commit(ctx)
	})
}

// StringLit quotes s as a ClassAd string literal.
func StringLit(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

// ParseAd parses a row as the HTCondorDB returns it: new ClassAd syntax ("[...]"), or the old
// one-attribute-per-line form.
func ParseAd(text string) (*classad.ClassAd, error) {
	if t := strings.TrimSpace(text); strings.HasPrefix(t, "[") {
		return classad.Parse(t)
	}
	return classad.ParseOld(text)
}
