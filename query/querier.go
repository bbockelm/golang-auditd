package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/dbrpc"

	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// Reader is what a Querier reads with; *dbrpc.Client is one.
type Reader interface {
	DB
	summary.AggDB
	TopK(ctx context.Context, table, constraint string, attrs []string, orderAttr string, desc bool, k int) ([]string, error)
}

// Querier answers audit questions from auditd's tables. Every method takes a typed request and
// returns a JSON-friendly result, so the CLI, an HTTP API and an MCP server share it.
//
// A windowed query reads the summary tables or the raw audit archive, and says which in its
// result's Basis. In Mode "auto" it reads summaries when the window has no start, reaches past
// the raw archive's retention, or is longer than RawWindow; raw records otherwise.
type Querier struct {
	DB Reader
	// RawWindow is the longest window answered from raw records in Mode "auto" (0:
	// DefaultRawWindow).
	RawWindow time.Duration
	// RawMaxAge is the raw archive's age retention (0: unknown or none).
	RawMaxAge time.Duration
	// Now is the clock (time.Now by default).
	Now func() time.Time

	textOnce sync.Once
	textOK   bool
	textMsg  string
}

// DefaultRawWindow is the longest window read from raw records by default.
const DefaultRawWindow = 48 * time.Hour

// Modes of a windowed query.
const (
	ModeAuto    = "auto"
	ModeRaw     = "raw"
	ModeSummary = "summary"
)

// Sources a result can come from.
const (
	SourceRaw     = "raw"
	SourceSummary = "summary"
	SourceTable   = "table"
)

// Window is a windowed query's time range and how to answer it. A zero Since is everything; a
// zero Until is now.
type Window struct {
	Since time.Time `json:"since,omitzero"`
	Until time.Time `json:"until,omitzero"`
	// Mode is "auto" (the default), "raw" or "summary".
	Mode string `json:"mode,omitempty"`
}

// Basis says what a result was read from.
type Basis struct {
	Source string `json:"source"`          // raw, summary or table
	Table  string `json:"table,omitempty"` // the table read
	// From and To are the window answered: for a summary, whole periods.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// Reason is why summaries or raw records were chosen.
	Reason string `json:"reason,omitempty"`
	// CoveredThrough, for a summary, is when the summary had last caught up with every record
	// stored: records stored since may be missing from it.
	CoveredThrough time.Time `json:"coveredThrough,omitzero"`
	// Pending, for a summary, is how many of its periods are waiting to be recomputed.
	Pending int `json:"pending,omitempty"`
}

// Page asks for part of a large result. Limit 0 is DefaultLimit; Cursor is a previous result's
// Next.
type Page struct {
	Limit  int    `json:"limit,omitempty"`
	Cursor string `json:"cursor,omitempty"`
}

// DefaultLimit is a page's size when none is given.
const DefaultLimit = 100

// PageInfo is where a page ends. Next is empty on the last page.
type PageInfo struct {
	Total int    `json:"total,omitempty"`
	Next  string `json:"next,omitempty"`
}

func (q *Querier) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

func (q *Querier) rawWindow() time.Duration {
	if q.RawWindow > 0 {
		return q.RawWindow
	}
	return DefaultRawWindow
}

// plan decides how to answer w from table (a daily summary table).
func (q *Querier) plan(w Window, table string) (Basis, summary.Window, error) {
	now := q.now()
	until := w.Until
	if until.IsZero() || until.After(now) {
		until = now
	}
	b := Basis{Source: SourceRaw, From: w.Since, To: until}
	switch w.Mode {
	case "", ModeAuto:
		switch {
		case w.Since.IsZero():
			b.Source, b.Reason = SourceSummary, "no start: the whole history"
		case q.RawMaxAge > 0 && w.Since.Before(now.Add(-q.RawMaxAge)):
			b.Source, b.Reason = SourceSummary, "the window starts before the raw retention"
		case until.Sub(w.Since) > q.rawWindow():
			b.Source, b.Reason = SourceSummary, fmt.Sprintf("the window is longer than %s", q.rawWindow())
		default:
			b.Reason = fmt.Sprintf("the window is at most %s", q.rawWindow())
		}
	case ModeRaw:
		b.Reason = "asked for raw records"
	case ModeSummary:
		b.Source, b.Reason = SourceSummary, "asked for summaries"
	default:
		return b, summary.Window{}, invalid("mode %q: want auto, raw or summary", w.Mode)
	}
	if b.Source == SourceSummary {
		b.Table = table
		if !b.From.IsZero() {
			b.From = summary.PeriodOf(b.From, summary.DayPeriod)
		}
	} else {
		b.Table = store.TableAudit
	}
	return b, summary.Window{From: b.From, To: b.To}, nil
}

// rows reads a table's rows matching constraint, parsed.
func (q *Querier) rows(ctx context.Context, table, constraint string) ([]*classad.ClassAd, error) {
	texts, err := q.DB.QueryTable(ctx, table, constraint, 0)
	if err != nil {
		return nil, err
	}
	return parseAll(texts)
}

// summaryRows reads the rows of a summary table in b's window, plus constraint, and fills in the
// table's progress.
func summaryRows[T any](ctx context.Context, q *Querier, b *Basis, constraint string) ([]T, error) {
	from := int64(0)
	if !b.From.IsZero() {
		from = b.From.Unix()
	}
	c := summary.PeriodConstraint(from, b.To.Unix())
	if constraint != "" {
		c = "(" + c + ") && (" + constraint + ")"
	}
	ads, err := q.rows(ctx, b.Table, c)
	if err != nil {
		return nil, err
	}
	if state, err := q.rows(ctx, store.TableRollupState, "true"); err == nil {
		if st, ok := summary.ReadState(state, b.Table); ok {
			b.CoveredThrough, b.Pending = st.CoveredThrough, st.Pending
		}
	}
	return summary.Decode[T](ads)
}

// paginate returns the page of items that cursor and limit select. tag is the order the items are
// in (sortOrder.tag): a cursor carries it, and one issued under another order is refused.
func paginate[T any](items []T, p Page, tag string) ([]T, PageInfo, error) {
	limit := p.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	off := 0
	if p.Cursor != "" {
		pos, err := readCursor(p.Cursor, tag)
		if err != nil {
			return nil, PageInfo{}, err
		}
		n, err := strconv.Atoi(pos)
		if err != nil || n < 0 {
			return nil, PageInfo{}, invalid("cursor %q is not one this query returned", p.Cursor)
		}
		off = n
	}
	info := PageInfo{Total: len(items)}
	if off >= len(items) {
		return []T{}, info, nil
	}
	end := min(off+limit, len(items))
	if end < len(items) {
		info.Next = makeCursor(tag, strconv.Itoa(end))
	}
	return items[off:end], info, nil
}

// makeCursor is a cursor at pos in a result ordered as tag says.
func makeCursor(tag, pos string) string { return tag + ":" + pos }

// readCursor returns a cursor's position, refusing one issued under an order other than tag.
func readCursor(cursor, tag string) (string, error) {
	t, pos, ok := strings.Cut(cursor, ":")
	if !ok || pos == "" {
		return "", invalid("cursor %q is not one this query returned", cursor)
	}
	if t != tag {
		return "", invalid("cursor %q was issued for the order %s, not %s: ask again without a cursor", cursor, t, tag)
	}
	return pos, nil
}

// Record is one audit row as JSON-friendly values.
type Record map[string]any

// toRecord converts a ClassAd to a Record.
func toRecord(ad *classad.ClassAd) (Record, error) {
	b, err := ad.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var r Record
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	for k, v := range r {
		if n, ok := v.(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				r[k] = i
			} else if f, err := n.Float64(); err == nil {
				r[k] = f
			}
		}
	}
	return r, nil
}

func toRecords(ads []*classad.ClassAd) ([]Record, error) {
	out := make([]Record, 0, len(ads))
	for _, ad := range ads {
		r, err := toRecord(ad)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// topK reads up to limit rows of an archive ordered by orderAttr as o says (descending: below
// the cursor, a previous page's last orderAttr value; ascending: above it), projected to attrs.
// Rows that tie with the page's last value are all kept on the page, so the next page never skips
// one. A server without TopK is read whole and ordered here.
func topK(ctx context.Context, db Reader, table, constraint string, attrs []string, orderAttr string, o sortOrder[struct{}], p Page) ([]*classad.ClassAd, PageInfo, error) {
	limit := p.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	tag := o.tag()
	beyond := "<"
	if !o.desc {
		beyond = ">"
	}
	c := constraint
	if p.Cursor != "" {
		pos, err := readCursor(p.Cursor, tag)
		if err != nil {
			return nil, PageInfo{}, err
		}
		from, err := strconv.ParseInt(pos, 10, 64)
		if err != nil {
			return nil, PageInfo{}, invalid("cursor %q is not one this query returned", p.Cursor)
		}
		c = fmt.Sprintf("(%s) && %s %s %d", constraint, orderAttr, beyond, from)
	}
	order := func(ads []*classad.ClassAd) {
		sort.SliceStable(ads, func(i, j int) bool {
			a, _ := ads[i].EvaluateAttrInt(orderAttr)
			b, _ := ads[j].EvaluateAttrInt(orderAttr)
			if o.desc {
				return a > b
			}
			return a < b
		})
	}
	texts, err := db.TopK(ctx, table, c, attrs, orderAttr, o.desc, limit+1)
	var ads []*classad.ClassAd
	switch {
	case errors.Is(err, dbrpc.ErrTopKUnsupported):
		texts, err = db.ArchiveQuery(ctx, table, c, 0)
		if err != nil {
			return nil, PageInfo{}, err
		}
		if ads, err = parseAll(texts); err != nil {
			return nil, PageInfo{}, err
		}
		order(ads)
		if len(ads) > limit+1 {
			ads = ads[:limit+1]
		}
	case err != nil:
		return nil, PageInfo{}, err
	default:
		if ads, err = parseAll(texts); err != nil {
			return nil, PageInfo{}, err
		}
		order(ads)
	}
	var info PageInfo
	if len(ads) <= limit {
		return ads, info, nil
	}
	last, _ := ads[limit-1].EvaluateAttrInt(orderAttr)
	if next, _ := ads[limit].EvaluateAttrInt(orderAttr); next == last {
		// Take every row tied with the last one.
		tied, err := db.ArchiveQuery(ctx, table, fmt.Sprintf("(%s) && %s == %d", c, orderAttr, last), 0)
		if err != nil {
			return nil, PageInfo{}, err
		}
		tiedAds, err := parseAll(tied)
		if err != nil {
			return nil, PageInfo{}, err
		}
		page := make([]*classad.ClassAd, 0, limit+len(tiedAds))
		for _, ad := range ads[:limit] {
			if v, _ := ad.EvaluateAttrInt(orderAttr); v != last {
				page = append(page, ad)
			}
		}
		page = append(page, tiedAds...)
		ads = page
	} else {
		ads = ads[:limit]
	}
	info.Next = makeCursor(tag, strconv.FormatInt(last, 10))
	return ads, info, nil
}
