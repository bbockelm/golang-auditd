package store

import (
	"context"

	"github.com/PelicanPlatform/classad/dbrpc"
)

// Reader is the read half of *dbrpc.Client over a Conn: each call runs on the Conn's client, which
// is dialed again after a failure, so a long-running reader outlives a restarted HTCondorDB. It
// offers no write or admin call.
type Reader struct {
	Conn *Conn
}

// ArchiveQuery is dbrpc.Client.ArchiveQuery.
func (r Reader) ArchiveQuery(ctx context.Context, name, constraint string, limit int) ([]string, error) {
	var out []string
	err := r.Conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) (err error) {
		out, err = c.ArchiveQuery(ctx, name, constraint, limit)
		return err
	})
	return out, err
}

// ArchiveAggregate is dbrpc.Client.ArchiveAggregate.
func (r Reader) ArchiveAggregate(ctx context.Context, name, constraint string, groupBy []string, aggs []dbrpc.AggSpec) ([]dbrpc.AggRow, error) {
	var out []dbrpc.AggRow
	err := r.Conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) (err error) {
		out, err = c.ArchiveAggregate(ctx, name, constraint, groupBy, aggs)
		return err
	})
	return out, err
}

// ArchiveAggregateBucketed is dbrpc.Client.ArchiveAggregateBucketed.
func (r Reader) ArchiveAggregateBucketed(ctx context.Context, name, constraint string, groups []dbrpc.GroupCol, aggs []dbrpc.AggSpec) ([]dbrpc.AggRow, error) {
	var out []dbrpc.AggRow
	err := r.Conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) (err error) {
		out, err = c.ArchiveAggregateBucketed(ctx, name, constraint, groups, aggs)
		return err
	})
	return out, err
}

// QueryTable is dbrpc.Client.QueryTable.
func (r Reader) QueryTable(ctx context.Context, table, constraint string, limit int) ([]string, error) {
	var out []string
	err := r.Conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) (err error) {
		out, err = c.QueryTable(ctx, table, constraint, limit)
		return err
	})
	return out, err
}

// TopK is dbrpc.Client.TopK.
func (r Reader) TopK(ctx context.Context, table, constraint string, attrs []string, orderAttr string, desc bool, k int) ([]string, error) {
	var out []string
	err := r.Conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) (err error) {
		out, err = c.TopK(ctx, table, constraint, attrs, orderAttr, desc, k)
		return err
	})
	return out, err
}

// DiagnosticsBasicTable is dbrpc.Client.DiagnosticsBasicTable.
func (r Reader) DiagnosticsBasicTable(ctx context.Context, table string) (*dbrpc.Diagnostics, error) {
	var out *dbrpc.Diagnostics
	err := r.Conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) (err error) {
		out, err = c.DiagnosticsBasicTable(ctx, table)
		return err
	})
	return out, err
}
