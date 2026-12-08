package query

import (
	"context"
	"errors"
	"testing"

	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/store"
)

// TestNoInventory: with no inventory tables -- auditd keeps none without a collector --
// Versions, Coverage and Changes say so instead of passing on the missing table.
func TestNoInventory(t *testing.T) {
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	ctx := context.Background()
	if err := store.New(conn, store.ArchiveOptions{}).EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	c, closeFn, err := srv.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	q := &Querier{DB: c}

	_, err = q.Versions(ctx, VersionsRequest{})
	if !errors.Is(err, ErrNoInventory) {
		t.Errorf("Versions: %v, want ErrNoInventory", err)
	}
	_, err = q.Coverage(ctx)
	if !errors.Is(err, ErrNoInventory) {
		t.Errorf("Coverage: %v, want ErrNoInventory", err)
	}
	_, err = q.Changes(ctx, ChangesRequest{})
	if !errors.Is(err, ErrNoInventory) {
		t.Errorf("Changes: %v, want ErrNoInventory", err)
	}
}
