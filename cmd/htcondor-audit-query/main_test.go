package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
)

func TestDispatch(t *testing.T) {
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	ctx := context.Background()
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	row := classad.New()
	row.InsertAttrString(ingest.AttrSource, "SCHEDD/ap1.example.org")
	row.InsertAttrString(store.AttrState, store.StateCatchingUp)
	store.PutCursor(row, ingest.State{StreamID: "s", NextSeq: 11, HeadSeq: 15, LastRecordTime: now.Add(-time.Minute).UnixNano()})
	row.InsertAttr(store.AttrLagRecords, 4)
	if err := st.WriteSources(ctx, map[string]*classad.ClassAd{"SCHEDD/ap1.example.org": row}, nil); err != nil {
		t.Fatal(err)
	}
	connect := func() (query.DB, func(), error) {
		c, closeFn, err := srv.Dial(ctx)
		return c, closeFn, err
	}

	var out bytes.Buffer
	if err := dispatch(ctx, "sources", nil, connect, &out, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SCHEDD/ap1.example.org") || !strings.Contains(out.String(), "catching_up") ||
		!strings.Contains(out.String(), "1m0s ago") {
		t.Errorf("sources output:\n%s", out.String())
	}

	for _, c := range [][]string{{"failed-auth"}, {"session", "nope"}, {"credential", "nope"}} {
		out.Reset()
		if err := dispatch(ctx, c[0], c[1:], connect, &out, now); err != nil {
			t.Errorf("%v: %v", c, err)
		}
		if !strings.Contains(out.String(), "\n") {
			t.Errorf("%v: no header: %q", c, out.String())
		}
	}

	refused := func(cmd string, args ...string) {
		t.Helper()
		called := false
		never := func() (query.DB, func(), error) { called = true; return nil, nil, nil }
		if err := dispatch(ctx, cmd, args, never, &out, now); err == nil || called {
			t.Errorf("%s %v: err %v, connected %t", cmd, args, err, called)
		}
	}
	refused("bogus")
	refused("session")
	refused("failed-auth", "-by", "host")
	refused("sources", "extra")
}
