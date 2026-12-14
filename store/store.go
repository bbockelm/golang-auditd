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

	// Summaries (package summary), mutable, one row per period and group.
	TableHourly      = "audit_hourly"
	TablePeerDaily   = "audit_peer_daily"
	TableIdentDaily  = "audit_identity_daily"
	TableCredDaily   = "audit_credential_daily" //nolint:gosec // G101: a table name
	TableSessionIdx  = "audit_session_index"
	TableActorDaily  = "audit_actor_daily"
	TableRollupState = "audit_rollup_state"

	// The collector inventory (package inventory).
	TableInventory        = "inventory"         // mutable: one row per daemon
	TableInventoryChanges = "inventory_changes" // archive: appear, disappear, version and OS changes

	// Snapshot exports (package export), written by htcondor-audit-query, not by auditd. All
	// archives: rows are only ever appended.
	TableExports                 = "audit_exports"                  // one row per export
	TableExportPseudonyms        = "audit_export_pseudonyms"        // one row per pseudonym an export issued
	TableExportReidentifications = "audit_export_reidentifications" // one row per re-identification lookup
)

// Tables are the tables auditd writes. The HTCondorDB should make auditd their only writer, with
// HTCONDORDB_TABLE_<NAME>_OWNER for each.
func Tables() []string {
	return []string{TableAudit, TableSources, TableHourly, TablePeerDaily, TableIdentDaily, TableCredDaily,
		TableSessionIdx, TableActorDaily, TableRollupState, TableInventory, TableInventoryChanges}
}

// ExportTables are the tables the export and reidentify commands write. Make the people who run
// them their only writers, with HTCONDORDB_TABLE_<NAME>_OWNER for each.
func ExportTables() []string {
	return []string{TableExports, TableExportPseudonyms, TableExportReidentifications}
}

// SummaryTables are the summary tables, in the order they are computed.
func SummaryTables() []string {
	return []string{TableHourly, TablePeerDaily, TableIdentDaily, TableCredDaily, TableSessionIdx, TableActorDaily}
}

var (
	auditCategorical = []string{audit.AttrStreamID, ingest.AttrSource, audit.AttrHost, audit.AttrSubsys, audit.AttrDaemonName,
		audit.AttrType, audit.AttrOutcome, audit.AttrAuthenticatedAs, audit.AttrUser, audit.AttrSessionRef, audit.AttrPeer,
		ingest.AttrPeerHost, ingest.AttrIdentity, ingest.AttrCredKey, audit.AttrActor}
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
	cfg := db.ArchiveConfig{CategoricalAttrs: auditCategorical, ValueAttrs: auditValue, ZoneAttrs: auditZones,
		TextIndexes: TextIndexes()}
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

// Do runs fn with the HTCondorDB client, as Conn.Do does.
func (s *Store) Do(ctx context.Context, fn func(context.Context, *dbrpc.Client) error) error {
	return s.conn.Do(ctx, fn)
}

// EnsureTable creates a mutable table if it does not exist.
func (s *Store) EnsureTable(ctx context.Context, names ...string) error {
	return s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		tables, err := c.Tables(ctx)
		if err != nil {
			return fmt.Errorf("listing tables: %w", err)
		}
		for _, name := range names {
			if slices.Contains(tables, name) {
				continue
			}
			if err := c.CreateTable(ctx, name); err != nil {
				return fmt.Errorf("creating table %s: %w", name, err)
			}
		}
		return nil
	})
}

// EnsureArchive creates an archive with cfg if it does not exist. An existing archive keeps its
// configuration.
func (s *Store) EnsureArchive(ctx context.Context, name string, cfg db.ArchiveConfig) error {
	return s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		archives, err := c.ArchiveTables(ctx)
		if err != nil {
			return fmt.Errorf("listing archives: %w", err)
		}
		if slices.Contains(archives, name) {
			return nil
		}
		if err := c.CreateArchiveTable(ctx, name, cfg); err != nil {
			return fmt.Errorf("creating archive %s: %w", name, err)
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

// streamOf is the constraint selecting one source's rows of one stream.
func streamOf(source, streamID string) string {
	return fmt.Sprintf("%s == %s && %s == %s", ingest.AttrSource, StringLit(source), audit.AttrStreamID, StringLit(streamID))
}

// recordsOf selects one source's record rows of one stream (records and their stand-ins, not
// check rows).
func recordsOf(source, streamID string) string {
	return fmt.Sprintf("%s && %s =!= %s && %s =!= %s && %s =!= %s", streamOf(source, streamID),
		audit.AttrType, StringLit(ingest.TypeChainBreak), audit.AttrType, StringLit(ingest.TypeGap),
		audit.AttrType, StringLit(ingest.TypeStreamChanged))
}

// aggMax returns MAX(attr) over the rows constraint selects; ok is false when there are none.
func aggMax(ctx context.Context, c *dbrpc.Client, constraint, attr string) (v int64, ok bool, err error) {
	rows, err := c.ArchiveAggregate(ctx, TableAudit, constraint, nil, []dbrpc.AggSpec{{Func: dbrpc.AggMax, Arg: attr}})
	if err != nil {
		return 0, false, err
	}
	if len(rows) == 0 || len(rows[0].Values) == 0 {
		return 0, false, nil
	}
	v, perr := strconv.ParseInt(strings.TrimSpace(rows[0].Values[0]), 10, 64)
	if perr != nil {
		return 0, false, nil // no rows: MAX is undefined
	}
	return v, true, nil
}

// Tail is what the archive holds of one source's stream: its highest record Seq and that row.
// Check rows do not count.
type Tail struct {
	Max int64
	Row *classad.ClassAd // nil when Max is 0
}

// Tail reads the archive's tail of a source's stream.
func (s *Store) Tail(ctx context.Context, source, streamID string) (Tail, error) {
	var t Tail
	err := s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		v, ok, err := aggMax(ctx, c, recordsOf(source, streamID), audit.AttrSeq)
		if err != nil || !ok {
			return err
		}
		t.Max = v
		ads, err := c.ArchiveQuery(ctx, TableAudit, fmt.Sprintf("%s && %s == %d", recordsOf(source, streamID), audit.AttrSeq, v), 1)
		if err != nil {
			return err
		}
		if len(ads) > 0 {
			if t.Row, err = ParseAd(ads[0]); err != nil {
				return fmt.Errorf("parsing an audit row: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return Tail{}, fmt.Errorf("reading what the archive holds of %s's stream %s: %w", source, streamID, err)
	}
	return t, nil
}

// HasCheck reports whether the archive holds the check row with this key for a source's stream.
func (s *Store) HasCheck(ctx context.Context, source, streamID, key string) (bool, error) {
	var found bool
	err := s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		ads, err := c.ArchiveQuery(ctx, TableAudit, fmt.Sprintf("%s && %s == %s", streamOf(source, streamID),
			ingest.AttrCheckKey, StringLit(key)), 1)
		found = len(ads) > 0
		return err
	})
	return found, err
}

// Reconcile moves a cursor that is behind the archive up to the archive's tail of the source's
// stream: records past the last cursor written are already stored and are not read again, and the
// check rows a replay would recompute are never written twice or in place of others. It reports
// whether the cursor moved. The file in progress at the tail is not hash-checked.
func (s *Store) Reconcile(ctx context.Context, source string, st ingest.State) (ingest.State, bool, error) {
	if st.StreamID == "" {
		return st, false, nil
	}
	tail, err := s.Tail(ctx, source, st.StreamID)
	if err != nil {
		return st, false, err
	}
	if tail.Max <= st.AppliedSeq() || tail.Row == nil {
		return st, false, nil
	}
	var rot int64
	var drops []dbrpc.AggRow
	err = s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		rot, _, err = aggMax(ctx, c, fmt.Sprintf("%s && %s == %s", streamOf(source, st.StreamID),
			audit.AttrType, StringLit(audit.TypeRotated)), audit.AttrRotationSeq)
		if err != nil {
			return err
		}
		// The drop counts of the records skipped, as applying them would have added.
		drops, err = c.ArchiveAggregate(ctx, TableAudit, fmt.Sprintf("%s && %s == %s && %s > %d && %s <= %d",
			recordsOf(source, st.StreamID), audit.AttrType, StringLit(audit.TypeDropped), audit.AttrSeq, st.AppliedSeq(),
			audit.AttrSeq, tail.Max), []string{audit.AttrReason}, []dbrpc.AggSpec{{Func: dbrpc.AggSum, Arg: audit.AttrDroppedTotal}})
		return err
	})
	if err != nil {
		return st, false, fmt.Errorf("reading the rotations of %s's stream %s: %w", source, st.StreamID, err)
	}
	for _, r := range drops {
		if len(r.Group) != 1 || len(r.Values) != 1 {
			continue
		}
		reason, _ := strconv.Unquote(strings.TrimSpace(r.Group[0]))
		n, _ := strconv.ParseInt(strings.TrimSpace(r.Values[0]), 10, 64)
		switch reason {
		case ingest.DropQueueFull:
			st.QueueDropped += n
		case ingest.DropWriteError:
			st.WriteLost += n
		case ingest.DropRateLimited:
			st.RateLimited += n
		}
	}
	st.Records += tail.Max - st.AppliedSeq()
	st.NextSeq = tail.Max + 1
	st.PrevHash, _ = tail.Row.EvaluateAttrString(ingest.AttrLineHash)
	st.RotationSeq, st.ExpectStart = rot, 0
	typ, _ := tail.Row.EvaluateAttrString(audit.AttrType)
	if pos, _ := tail.Row.EvaluateAttrString(audit.AttrPosition); typ == audit.TypeRotated && pos == audit.PositionEnd {
		st.ExpectStart = rot
	}
	st.FileFirstSeq, st.FileHash = 0, nil
	st.HeadSeq = max(st.HeadSeq, tail.Max)
	if t, ok := tail.Row.EvaluateAttrInt(audit.AttrTime); ok {
		st.LastRecordTime = t
	}
	return st, true, nil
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
