package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/export"
	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/store"
)

func TestExportCommands(t *testing.T) {
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	ctx := context.Background()
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	for i, peer := range []string{"203.0.113.5:1", "203.0.113.5:2"} {
		rec := classad.New()
		rec.InsertAttrString(ingest.AttrSource, "ospoolccb2")
		rec.InsertAttrString(audit.AttrStreamID, "s")
		rec.InsertAttr(audit.AttrSeq, int64(i+1))
		rec.InsertAttr(audit.AttrTime, now.Add(-time.Hour).UnixNano())
		rec.InsertAttrString(audit.AttrType, "auth.attempt")
		rec.InsertAttrString(audit.AttrOutcome, "failure")
		rec.InsertAttrString(audit.AttrUser, "mallory@example.org")
		rec.InsertAttrString(audit.AttrPeer, peer)
		ingest.Derive(rec)
		if err := st.Append(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	connect := func() (dbClient, func(), error) {
		c, done, err := srv.Dial(ctx)
		return authedClient{dbClient: c, identity: "staff@example.org"}, done, err
	}
	o := options{now: now, osUser: "staff"}
	out := filepath.Join(t.TempDir(), "x")
	pol := filepath.Join("..", "..", "examples", "honeypot-export-policy.yaml")

	var buf bytes.Buffer
	if err := dispatch(ctx, "export", []string{"-recipient", "lab", "-policy", pol, "-out", out, "-json"}, connect, &buf, o); err != nil {
		t.Fatal(err)
	}
	var res export.Result
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil || res.ID == "" || res.Manifest.Counts.Exported != 2 {
		t.Fatalf("export: %v %s", err, buf.String())
	}
	data, _ := os.ReadFile(filepath.Join(out, export.FileRecords)) //nolint:gosec // G304: the test's temporary directory
	var rec map[string]any
	if err := json.Unmarshal(bytes.SplitN(data, []byte("\n"), 2)[0], &rec); err != nil {
		t.Fatal(err)
	}
	p, _ := rec["User"].(string)
	if !export.IsPseudonym(p) {
		t.Fatalf("User %v", rec["User"])
	}

	buf.Reset()
	if err := dispatch(ctx, "reidentify", []string{p, "-export", res.ID, "-reason", "test"}, connect, &buf, o); err != nil ||
		!strings.Contains(buf.String(), "mallory@example.org") {
		t.Errorf("reidentify: %v\n%s", err, buf.String())
	}
	buf.Reset()
	if err := dispatch(ctx, "exports", nil, connect, &buf, o); err != nil || !strings.Contains(buf.String(), res.ID) ||
		!strings.Contains(buf.String(), "staff@example.org (staff)") {
		t.Errorf("exports: %v\n%s", err, buf.String())
	}

	// Bad invocations fail before connecting.
	called := false
	refuse := func() (dbClient, func(), error) { called = true; return nil, nil, os.ErrClosed }
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("version: 1\nselect: {Type: [x]}\n"), 0o600)
	for _, args := range [][]string{
		{"export", "-policy", pol, "-out", out},
		{"export", "-recipient", "lab", "-out", out},
		{"export", "-recipient", "lab", "-policy", pol},
		{"export", "-recipient", "lab", "-policy", bad, "-out", out},
		{"export", "-recipient", "lab", "-policy", pol, "-out", out, "-asn", "/nonexistent"},
		{"reidentify", "user:aaaaaaaaaaaaaaaa"},
		{"reidentify", "-export", "x"},
	} {
		if err := dispatch(ctx, args[0], args[1:], refuse, &buf, o); err == nil || called {
			t.Errorf("%v: err %v, connected %t", args, err, called)
		}
	}
}
