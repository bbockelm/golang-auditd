package query

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/store"
)

// ErrNoInventory is what Versions, Coverage and Changes return when the HTCondorDB has no
// inventory tables: htcondor-auditd keeps an inventory only when it has a collector to ask.
var ErrNoInventory = errors.New("no daemon inventory: htcondor-auditd keeps one only with a collector " +
	"to discover daemons from (COLLECTOR_HOST set, AUDITD_INVENTORY_CONSTRAINT not false)")

// noInventory turns the HTCondorDB's refusal to read a missing inventory table into
// ErrNoInventory, and returns any other error unchanged.
func noInventory(err error, table string) error {
	if err != nil && strings.Contains(err.Error(), "no such table: "+table) {
		return ErrNoInventory
	}
	return err
}

func (q *Querier) daemons(ctx context.Context) ([]inventory.Daemon, error) {
	ads, err := q.rows(ctx, store.TableInventory, "true")
	if err != nil {
		return nil, noInventory(err, store.TableInventory)
	}
	out := make([]inventory.Daemon, 0, len(ads))
	for _, ad := range ads {
		var d inventory.Daemon
		if err := classad.Unmarshal(ad.String(), &d); err != nil {
			return nil, fmt.Errorf("reading an %s row: %w", store.TableInventory, err)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// VersionsRequest asks which daemons run what. Filter uses inventory.ParseFilter's syntax
// ("condor<24.0.5", "condor:24.0", "os:el8"); Absent includes daemons no longer in the collector.
type VersionsRequest struct {
	Filter string `json:"filter,omitempty"`
	Absent bool   `json:"absent,omitempty"`
	SortBy
	Page
}

// VersionCount is how many matching daemons run one version of one subsystem.
type VersionCount struct {
	Subsys  string `json:"subsys"`
	Version string `json:"version"`
	Go      bool   `json:"go,omitempty"`
	Daemons int    `json:"daemons"`
}

// VersionsResult is the matching daemons, the counts by version, and the daemons that do not
// publish a version the filter names.
type VersionsResult struct {
	Basis     Basis              `json:"basis"`
	Filter    string             `json:"filter,omitempty"`
	ByVersion []VersionCount     `json:"byVersion"`
	Daemons   []inventory.Daemon `json:"daemons"`
	Unknown   []inventory.Daemon `json:"unknown,omitempty"`
	PageInfo
}

// Versions lists the inventory's daemons that match a filter.
func (q *Querier) Versions(ctx context.Context, req VersionsRequest) (*VersionsResult, error) {
	f, err := inventory.ParseFilter(req.Filter)
	if err != nil {
		return nil, &RequestError{Err: err}
	}
	order, err := daemonSorter.resolve(req.SortBy)
	if err != nil {
		return nil, err
	}
	all, err := q.daemons(ctx)
	if err != nil {
		return nil, err
	}
	res := &VersionsResult{Basis: Basis{Source: SourceTable, Table: store.TableInventory}, Filter: f.String(),
		ByVersion: []VersionCount{}}
	var matched []inventory.Daemon
	counts := map[[3]string]int{}
	for _, d := range all {
		if !d.Present && !req.Absent {
			continue
		}
		m, unknown := f.Match(d)
		if unknown {
			res.Unknown = append(res.Unknown, d)
		}
		if !m {
			continue
		}
		matched = append(matched, d)
		v := d.Version
		if d.Go && d.GolangHTCondorVersion != "" {
			v = "golang-htcondor " + d.GolangHTCondorVersion
		}
		counts[[3]string{d.Subsys, v, fmt.Sprint(d.Go)}]++
	}
	for k, n := range counts {
		res.ByVersion = append(res.ByVersion, VersionCount{Subsys: k[0], Version: k[1], Go: k[2] == "true", Daemons: n})
	}
	sort.Slice(res.ByVersion, func(i, j int) bool {
		a, b := res.ByVersion[i], res.ByVersion[j]
		if a.Subsys != b.Subsys {
			return a.Subsys < b.Subsys
		}
		return inventory.CompareVersions(a.Version, b.Version) > 0
	})
	if matched == nil {
		matched = []inventory.Daemon{}
	}
	daemonSorter.sort(matched, order)
	res.Daemons, res.PageInfo, err = paginate(matched, req.Page, order.tag())
	return res, err
}

// CoverageRow is one daemon whose audit trail auditd does not have.
type CoverageRow struct {
	Daemon inventory.Daemon `json:"daemon"`
	// Reason: "no_stream" (the daemon publishes no AuditStreamId; a C++ daemon serves no
	// AUDIT_READ), "no_source" (it publishes one, and no source is at its address or reads its
	// stream), or "not_live" (the source is not following: State and LastError say why).
	Reason    string `json:"reason"`
	Source    string `json:"source,omitempty"`
	State     string `json:"state,omitempty"`
	LastError string `json:"lastError,omitempty"`
	// MatchedBy is how the source was matched to the daemon: "address" or "stream".
	MatchedBy string `json:"matchedBy,omitempty"`
}

// How Coverage matched a source to a daemon.
const (
	MatchAddress = "address"
	MatchStream  = "stream"
)

// Coverage reasons.
const (
	CoverageNoStream = "no_stream"
	CoverageNoSource = "no_source"
	CoverageNotLive  = "not_live"
)

// CoverageResult is the present daemons auditd does not collect from.
type CoverageResult struct {
	Basis Basis `json:"basis"`
	// Daemons present in the inventory, and how many of them auditd follows.
	Daemons   int           `json:"daemons"`
	Following int           `json:"following"`
	Gaps      []CoverageRow `json:"gaps"`
	// Sources names, by daemon key, the source matched to each present daemon with a stream,
	// whether or not it is following.
	Sources map[string]string `json:"sources"`
}

// Coverage compares the inventory with audit_sources: daemons with no audit stream, and daemons
// with a stream that no live source follows. A source is matched to a daemon by address, else by
// stream: the daemon's AuditStreamId is the stream the source's cursor reads. A static source is
// often listed at an address its daemon's ad does not give (a Kubernetes Service in front of a
// pod), and is matched by stream.
func (q *Querier) Coverage(ctx context.Context) (*CoverageResult, error) {
	all, err := q.daemons(ctx)
	if err != nil {
		return nil, err
	}
	srcs, err := Sources(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	byAddr := map[string]*classad.ClassAd{}
	byStream := map[string]*classad.ClassAd{}
	byName := map[string]*classad.ClassAd{}
	for _, s := range srcs {
		if n, _ := s.EvaluateAttrString(ingest.AttrSource); n != "" {
			byName[n] = s
		}
		if a, _ := s.EvaluateAttrString(store.AttrAddress); a != "" {
			byAddr[hostcheck.Endpoint(a)] = s
		}
		// A duplicate names the stream another source owns; the owner is the match.
		if st, _ := s.EvaluateAttrString(store.AttrState); st == store.StateDuplicate {
			continue
		}
		if id, _ := s.EvaluateAttrString(store.AttrStreamID); id != "" {
			byStream[id] = s
		}
	}
	res := &CoverageResult{Basis: Basis{Source: SourceTable, Table: store.TableInventory}, Gaps: []CoverageRow{},
		Sources: map[string]string{}}
	for _, d := range all {
		if !d.Present {
			continue
		}
		res.Daemons++
		if !d.AuditStream {
			res.Gaps = append(res.Gaps, CoverageRow{Daemon: d, Reason: CoverageNoStream})
			continue
		}
		var src *classad.ClassAd
		matched := MatchAddress
		if d.MyAddress != "" {
			src = byAddr[hostcheck.Endpoint(d.MyAddress)]
		}
		if src == nil && d.AuditStreamID != "" {
			src, matched = byStream[d.AuditStreamID], MatchStream
		}
		// A source at the daemon's address whose stream another source owns: the owner reads
		// the daemon's journal.
		if src != nil {
			if st, _ := src.EvaluateAttrString(store.AttrState); st == store.StateDuplicate {
				of, _ := src.EvaluateAttrString(store.AttrDuplicateOf)
				if owner := byName[of]; owner != nil {
					src, matched = owner, MatchStream
				}
			}
		}
		if src == nil {
			res.Gaps = append(res.Gaps, CoverageRow{Daemon: d, Reason: CoverageNoSource})
			continue
		}
		row := CoverageRow{Daemon: d, Reason: CoverageNotLive, MatchedBy: matched}
		row.Source, _ = src.EvaluateAttrString(ingest.AttrSource)
		res.Sources[d.Key] = row.Source
		row.State, _ = src.EvaluateAttrString(store.AttrState)
		row.LastError, _ = src.EvaluateAttrString(store.AttrLastError)
		if row.State == store.StateFollowing || row.State == store.StateCatchingUp {
			res.Following++
			continue
		}
		res.Gaps = append(res.Gaps, row)
	}
	sort.SliceStable(res.Gaps, func(i, j int) bool { return res.Gaps[i].Reason > res.Gaps[j].Reason })
	return res, nil
}

// ChangesRequest asks for inventory changes, newest first. Kind is appear, disappear, version or
// os; Daemon is a substring of the daemon's key.
type ChangesRequest struct {
	Since  time.Time `json:"since,omitzero"`
	Kind   string    `json:"kind,omitempty"`
	Daemon string    `json:"daemon,omitempty"`
	SortBy
	Page
}

// ChangesResult is a page of changes.
type ChangesResult struct {
	Basis   Basis              `json:"basis"`
	Changes []inventory.Change `json:"changes"`
	PageInfo
}

var changeAttrs = []string{"Time", "Kind", "Key", "Name", "Subsys", "Machine", "Attribute", "Before", "After", "Baseline",
	"ChangeKey"}

// Changes returns inventory_changes rows.
func (q *Querier) Changes(ctx context.Context, req ChangesRequest) (*ChangesResult, error) {
	order, err := timeOrder(req.SortBy)
	if err != nil {
		return nil, err
	}
	parts := []string{"true"}
	if !req.Since.IsZero() {
		parts = append(parts, fmt.Sprintf("Time >= %d", req.Since.Unix()))
	}
	switch req.Kind {
	case "":
	case inventory.KindAppear, inventory.KindDisappear, inventory.KindVersion, inventory.KindOS:
		parts = append(parts, "Kind == "+store.StringLit(req.Kind))
	default:
		return nil, invalid("kind %q: want appear, disappear, version or os", req.Kind)
	}
	if req.Daemon != "" {
		parts = append(parts, fmt.Sprintf(`regexp(%s, Key, "i")`, store.StringLit(regexpQuote(req.Daemon))))
	}
	ads, info, err := topK(ctx, q.DB, store.TableInventoryChanges, strings.Join(parts, " && "), changeAttrs, "Time", order, req.Page)
	if err != nil {
		return nil, noInventory(err, store.TableInventoryChanges)
	}
	res := &ChangesResult{Basis: Basis{Source: SourceTable, Table: store.TableInventoryChanges, From: req.Since},
		Changes: []inventory.Change{}, PageInfo: info}
	for _, ad := range ads {
		var c inventory.Change
		if err := classad.Unmarshal(ad.String(), &c); err != nil {
			return nil, err
		}
		res.Changes = append(res.Changes, c)
	}
	return res, nil
}

// regexpQuote escapes s for a ClassAd regexp, so it matches literally.
func regexpQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\.+*?()|[]{}^$`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
