package integration

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htcondor "github.com/htcondor/golang-htcondor"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/export"
	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// TestExportAgainstHTCondorDB runs an export, its dry run and a re-identification against a real
// HTCondorDB, as the identity FS authentication establishes.
//
//nolint:gocyclo // one fixture, every property checked
func TestExportAgainstHTCondorDB(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an HTCondorDB process")
	}
	h := startHTCondorDB(t, htcondordbBinary(t))
	ctx := context.Background()
	conn := store.NewConn(h.dialer(), 10*time.Second)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	if err := st.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	seq := int64(0)
	add := func(source string, ago time.Duration, ad string) {
		t.Helper()
		rec, err := classad.Parse(ad)
		if err != nil {
			t.Fatal(err)
		}
		seq++
		rec.InsertAttrString(ingest.AttrSource, source)
		rec.InsertAttrString(audit.AttrStreamID, "s-"+source)
		rec.InsertAttr(audit.AttrSeq, seq)
		rec.InsertAttr(audit.AttrTime, now.Add(-ago).UnixNano())
		rec.InsertAttr(ingest.AttrIngestTime, now.Add(-ago).Unix())
		ingest.Derive(rec)
		if err := st.Append(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	add("ospoolccb2", time.Hour, `[Type = "handshake.failed"; Reason = "protocol"; Peer = "203.0.113.5:1"; Opening = "1603010200010001"]`)
	add("ospoolccb2", time.Hour, `[Type = "handshake.failed"; Reason = "no_data"; Peer = "10.244.0.1:2"]`)
	add("ospoolccb2", 50*time.Minute, `[Type = "auth.attempt"; Outcome = "failure"; Peer = "192.0.2.10:3"; User = "mallory@example.org"]`)
	add("ospoolccb2", 40*time.Minute, `[Type = "app.ccb.request"; Outcome = "failure"; Peer = "198.51.100.7:4"; Subject = "42"; Details = [Op = "request"; Name = "scan"]]`)
	add("htcondorapi", 900*time.Hour, `[Type = "authz.allowed"; Peer = "192.0.2.10:5"; User = "alice@example.org"; Authenticated = true]`)
	add("htcondorapi", 30*time.Minute, `[Type = "handshake.failed"; Reason = "protocol"; Peer = "198.18.0.99:6"]`)

	addr, err := htcondor.ReadAddressFile(h.addrFile)
	if err != nil {
		t.Fatal(err)
	}
	c, closeFn, identity, err := dbconn.DialIdentity(ctx, h.clientConfig(), addr, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	if !strings.HasSuffix(identity, "@"+trustDomain) {
		t.Errorf("authenticated as %q", identity)
	}
	raw, err := os.ReadFile("../examples/honeypot-export-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := export.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	req := func(dir string, dry bool) export.Request {
		return export.Request{Since: now.Add(-24 * time.Hour), Recipient: "it", Policy: pol, OutDir: dir, DryRun: dry,
			Who: export.Who{Identity: identity, OSUser: "tester"}}
	}

	// The dry run creates no table.
	before, _ := c.ArchiveTables(ctx)
	dry, err := export.Run(ctx, c, req(filepath.Join(t.TempDir(), "dry"), true))
	if err != nil {
		t.Fatal(err)
	}
	after, _ := c.ArchiveTables(ctx)
	slices.Sort(before)
	slices.Sort(after)
	if !slices.Equal(before, after) || dry.Manifest.Counts.Exported != 3 {
		t.Errorf("dry run: archives %v -> %v; %d exported", before, after, dry.Manifest.Counts.Exported)
	}

	dir := filepath.Join(t.TempDir(), "out")
	res, err := export.Run(ctx, c, req(dir, false))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, export.FileRecords)) //nolint:gosec // G304: the test's temporary directory
	text := string(data)
	if res.Manifest.Counts.Exported != 3 || res.Manifest.Counts.Excluded != 1 || res.Manifest.Counts.BySource["ospoolccb2"] != 3 ||
		strings.Contains(text, "198.18.0.99") || strings.Contains(text, "192.0.2.10\"") || !strings.Contains(text, `"203.0.113.5"`) ||
		!strings.Contains(text, `"192.0.2.0/24"`) || !strings.Contains(text, `"Subject":"42"`) || strings.Contains(text, "mallory") {
		t.Errorf("records (%+v):\n%s", res.Manifest.Counts, text)
	}
	var pseudonym string
	for _, m := range res.Mappings {
		if m.Value == "mallory@example.org" {
			pseudonym = m.Pseudonym
		}
	}
	got, err := export.Reidentify(ctx, c, res.ID, []string{pseudonym}, export.Who{Identity: identity}, "integration", time.Now())
	if err != nil || len(got) != 1 || got[0].Value != "mallory@example.org" {
		t.Errorf("reidentify %+v, %v", got, err)
	}
	rows, err := export.ListExports(ctx, c)
	if err != nil || len(rows) != 1 || rows[0].ID != res.ID || rows[0].RunBy != identity {
		t.Errorf("exports %+v, %v", rows, err)
	}
	lookups, err := c.ArchiveQuery(ctx, store.TableExportReidentifications, "true", 0)
	if err != nil || len(lookups) != 1 {
		t.Errorf("lookups %v, %v", lookups, err)
	}
}
