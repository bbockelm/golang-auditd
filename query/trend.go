package query

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

// Trend buckets.
const (
	BucketHour = "hour"
	BucketDay  = "day"
)

// FailedAuthTrendRequest asks for failures over time: failed handshakes, failed authentication
// attempts and refused commands per hour or per day (Bucket, default "hour"). It is read from
// audit_hourly, so Mode "raw" is refused. Protocol counts only the failed handshakes whose opening
// bytes were read as that protocol.
type FailedAuthTrendRequest struct {
	Window
	Bucket   string `json:"bucket,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// TrendPoint is one bucket's failures. Start is the bucket's start; a bucket with no failures is
// present with zero counts. The counts include events the sources' rate limits only counted;
// RateLimited is how many of Total those are.
type TrendPoint struct {
	Start       time.Time `json:"start"`
	Handshake   int64     `json:"handshake"`
	Auth        int64     `json:"auth"`
	Authz       int64     `json:"authz"`
	Total       int64     `json:"total"`
	RateLimited int64     `json:"rateLimited,omitempty"`
}

// FailedAuthTrendResult is the failures per bucket, oldest first.
type FailedAuthTrendResult struct {
	Basis  Basis        `json:"basis"`
	Bucket string       `json:"bucket"`
	Points []TrendPoint `json:"points"`
}

// maxTrendPoints bounds a trend's buckets.
const maxTrendPoints = 24 * 400

// FailedAuthTrend counts failures per hour or day from audit_hourly. A window with no start
// begins at the first failure the table holds.
func (q *Querier) FailedAuthTrend(ctx context.Context, req FailedAuthTrendRequest) (*FailedAuthTrendResult, error) {
	bucket := req.Bucket
	if bucket == "" {
		bucket = BucketHour
	}
	width := summary.HourPeriod
	switch bucket {
	case BucketHour:
	case BucketDay:
		width = summary.DayPeriod
	default:
		return nil, invalid("bucket %q: want hour or day", bucket)
	}
	switch req.Mode {
	case "", ModeAuto, ModeSummary:
	case ModeRaw:
		return nil, invalid("the trend reads the audit_hourly summary only")
	default:
		return nil, invalid("mode %q: want auto, raw or summary", req.Mode)
	}
	until := req.Until
	if now := q.now(); until.IsZero() || until.After(now) {
		until = now
	}
	b := Basis{Source: SourceSummary, Table: store.TableHourly, To: until, Reason: "the trend reads hourly summaries"}
	if !req.Since.IsZero() {
		b.From = summary.PeriodOf(req.Since, width)
	}
	rows, err := summaryRows[summary.HourlyRow](ctx, q, &b, "")
	if err != nil {
		return nil, err
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	byStart := map[int64]*FailedAuthCount{}
	for _, r := range rows {
		kind := failureKind(r.Type, r.Outcome)
		if kind == "" || protocol != "" && r.Opening != protocol {
			continue
		}
		start := summary.PeriodOf(time.Unix(r.Period, 0), width).Unix()
		c := byStart[start]
		if c == nil {
			c = &FailedAuthCount{}
			byStart[start] = c
		}
		c.addEvents(kind, r.Records, r.RateLimited)
	}
	from := b.From
	if from.IsZero() {
		for s := range byStart {
			if t := time.Unix(s, 0).UTC(); from.IsZero() || t.Before(from) {
				from = t
			}
		}
	}
	res := &FailedAuthTrendResult{Basis: b, Bucket: bucket, Points: []TrendPoint{}}
	if from.IsZero() {
		return res, nil
	}
	if n := until.Sub(from) / width; n > maxTrendPoints {
		from = summary.PeriodOf(until.Add(-maxTrendPoints*width), width)
	}
	for t := from; t.Before(until); t = t.Add(width) {
		p := TrendPoint{Start: t}
		if c := byStart[t.Unix()]; c != nil {
			p.Handshake, p.Auth, p.Authz, p.Total, p.RateLimited = c.Handshake, c.Auth, c.Authz, c.Total, c.RateLimited
		}
		res.Points = append(res.Points, p)
	}
	return res, nil
}

// TextIndexesRequest asks for the audit archive's text indexes.
type TextIndexesRequest struct{}

// TextIndexes reads the audit archive's text indexes. It never adds one: that is the package
// function TextIndexes, with add, under an identity that may.
func (q *Querier) TextIndexes(ctx context.Context, _ TextIndexesRequest) (*TextIndexesResult, error) {
	db, ok := q.DB.(store.TextIndexReader)
	if !ok {
		return nil, errors.New("this connection cannot read table diagnostics")
	}
	st, err := store.CheckTextIndexes(ctx, db)
	if err != nil {
		return nil, err
	}
	res := &TextIndexesResult{Basis: Basis{Source: SourceTable, Table: store.TableAudit, Reason: "the archive's diagnostics"},
		Present: st.Present, Missing: st.Missing}
	if res.Present == nil {
		res.Present = [][]string{}
	}
	if res.Missing == nil {
		res.Missing = [][]string{}
	}
	return res, nil
}
