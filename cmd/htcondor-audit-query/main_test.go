package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/store"
	"github.com/bbockelm/golang-auditd/summary"
)

//nolint:gocyclo // one fixture, every command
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
	rec := classad.New()
	rec.InsertAttrString(audit.AttrStreamID, "s")
	rec.InsertAttr(audit.AttrSeq, 1)
	rec.InsertAttr(audit.AttrTime, now.Add(-time.Hour).UnixNano())
	rec.InsertAttr(ingest.AttrIngestTime, now.Add(-time.Hour).Unix())
	rec.InsertAttrString(audit.AttrType, "auth.attempt")
	rec.InsertAttrString(audit.AttrOutcome, "failure")
	rec.InsertAttrString(audit.AttrError, "no matching key")
	rec.InsertAttrString(audit.AttrPeer, "192.0.2.1:4000")
	ingest.Derive(rec)
	if err := st.Append(ctx, rec); err != nil {
		t.Fatal(err)
	}
	probe, err := classad.Parse(rec.String())
	if err != nil {
		t.Fatal(err)
	}
	probe.InsertAttr(audit.AttrSeq, 2)
	probe.InsertAttrString(audit.AttrType, "handshake.failed")
	probe.InsertAttrString(ingest.AttrOpening, "1603010200010001")
	ingest.Derive(probe)
	if err := st.Append(ctx, probe); err != nil {
		t.Fatal(err)
	}
	r, err := summary.New(summary.Config{Store: st, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New(inventory.Config{Store: st, Collector: noAds{}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.Once(ctx); err != nil {
		t.Fatal(err)
	}
	connect := func() (dbClient, func(), error) { return srv.Dial(ctx) }
	o := options{now: now}

	var out bytes.Buffer
	if err := dispatch(ctx, "sources", nil, connect, &out, o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SCHEDD/ap1.example.org") || !strings.Contains(out.String(), "catching_up") ||
		!strings.Contains(out.String(), "1m0s ago") {
		t.Errorf("sources output:\n%s", out.String())
	}

	for _, c := range [][]string{{"failed-auth"}, {"failed-auth", "-since", "0"}, {"session", "nope"}, {"credential", "nope"},
		{"search", "matching", "-since", "2h"}, {"peers"}, {"peers", "-asn", "AS64496"}, {"networks"}, {"networks", "-org", "x"}, {"openings"}, {"openings", "-protocol", "tls"}, {"identities"}, {"actors", "-mode", "summary"}, {"resumed-elsewhere"},
		{"versions", "condor<24"}, {"coverage"}, {"changes"}, {"text-indexes"}} {
		out.Reset()
		if err := dispatch(ctx, c[0], c[1:], connect, &out, o); err != nil {
			t.Errorf("%v: %v", c, err)
		}
		if !strings.Contains(out.String(), "\n") {
			t.Errorf("%v: no output: %q", c, out.String())
		}
		// Every command prints JSON with -json.
		out.Reset()
		if err := dispatch(ctx, c[0], append(append([]string(nil), c[1:]...), "-json"), connect, &out, o); err != nil {
			t.Errorf("%v -json: %v", c, err)
		}
		var v any
		if err := json.Unmarshal(out.Bytes(), &v); err != nil {
			t.Errorf("%v -json: %v\n%s", c, err, out.String())
		}
	}
	out.Reset()
	if err := dispatch(ctx, "search", []string{"matching", "-json"}, connect, &out, o); err != nil ||
		!strings.Contains(out.String(), "no matching key") {
		t.Errorf("search: %v\n%s", err, out.String())
	}
	// Ages in days and weeks, as auditd's own settings take them.
	for _, since := range []string{"7d", "2w", "1.5d"} {
		out.Reset()
		if err := dispatch(ctx, "search", []string{"matching", "-since", since, "-json"}, connect, &out, o); err != nil ||
			!strings.Contains(out.String(), "no matching key") {
			t.Errorf("search -since %s: %v\n%s", since, err, out.String())
		}
	}
	out.Reset()
	if err := dispatch(ctx, "failed-auth", []string{"-since", "0"}, connect, &out, o); err != nil ||
		!strings.Contains(out.String(), "from summary") || !strings.Contains(out.String(), "192.0.2.1") {
		t.Errorf("failed-auth over everything: %v\n%s", err, out.String())
	}

	out.Reset()
	if err := dispatch(ctx, "openings", []string{"-since", "0"}, connect, &out, o); err != nil ||
		!strings.Contains(out.String(), "# protocols: tls 1") || !strings.Contains(out.String(), "192.0.2.1") {
		t.Errorf("openings: %v\n%s", err, out.String())
	}

	refused := func(cmd string, args ...string) {
		t.Helper()
		called := false
		never := func() (dbClient, func(), error) { called = true; return nil, nil, nil }
		if err := dispatch(ctx, cmd, args, never, &out, o); err == nil || called {
			t.Errorf("%s %v: err %v, connected %t", cmd, args, err, called)
		}
	}
	refused("bogus")
	refused("session")
	refused("search")
	refused("failed-auth", "-by", "host")
	refused("peers", "-mode", "fast")
	refused("openings", "-protocol", "gopher")
	refused("sources", "extra")
	refused("search", "x", "-since", "7x")
	refused("search", "x", "-since", "-1h")
}

type noAds struct{}

func (noAds) Query(context.Context, string, string, []string) ([]*classad.ClassAd, error) {
	return nil, nil
}
