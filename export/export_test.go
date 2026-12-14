package export

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/db"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/store"
)

var fixtureNow = time.Unix(1_800_000_000, 0).UTC()

// Addresses of the fixture.
const (
	scanner    = "203.0.113.5"   // unauthenticated, external: an attacker
	scanner2   = "198.51.100.7"  // sends CCB requests
	laptop     = "192.0.2.10"    // a user's laptop: authenticated at the API server, months ago
	daemonPeer = "192.0.2.44"    // a legitimate daemon that authenticated to the CCB
	kubeNode   = "10.244.0.1"    // Kubernetes tcpSocket probe
	chtcHost   = "128.104.55.20" // a CHTC public address
	apiOnly    = "198.18.0.99"   // reaches only the API server
)

type fixture struct {
	t   *testing.T
	st  *store.Store
	srv *dbtest.Server
	seq int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	if err := st.EnsureTables(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, st: st, srv: srv}
}

// add stores a record of a source at ago before fixtureNow.
func (f *fixture) add(source string, ago time.Duration, ad string) {
	f.t.Helper()
	rec, err := classad.Parse(ad)
	if err != nil {
		f.t.Fatalf("%s: %v", ad, err)
	}
	// Error is a keyword of the ClassAd language; the fixture writes it as Err_.
	if v, ok := rec.EvaluateAttrString("Err_"); ok {
		rec.Delete("Err_")
		rec.InsertAttrString(audit.AttrError, v)
	}
	f.seq++
	rec.InsertAttrString(ingest.AttrSource, source)
	rec.InsertAttrString(audit.AttrStreamID, "stream-"+source)
	rec.InsertAttr(audit.AttrSeq, f.seq)
	rec.InsertAttr(audit.AttrTime, fixtureNow.Add(-ago).UnixNano())
	rec.InsertAttr(ingest.AttrIngestTime, fixtureNow.Add(-ago).Unix())
	rec.InsertAttrString(audit.AttrHost, "ospool-ccb2.example.org")
	rec.InsertAttrString("PrevHash", "secret-chain-hash")
	ingest.Derive(rec)
	if err := f.st.Append(context.Background(), rec); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) db() DB {
	f.t.Helper()
	c, closeFn, err := f.srv.Dial(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(closeFn)
	return c
}

// standard is the mixed archive: the honeypot's records, and an API server's.
func (f *fixture) standard() {
	h := time.Hour
	// The honeypot (ospoolccb2).
	f.add("ospoolccb2", 2*h, `[Type = "handshake.failed"; Outcome = "failure"; Reason = "protocol"; Stage = "command"; Peer = "`+scanner+`:40001"; Opening = "1603010200010001"; Err_ = "bad bytes from the peer"; Mystery = "not in the policy"]`)
	f.add("ospoolccb2", 1*h, `[Type = "handshake.failed"; Outcome = "failure"; Reason = "protocol"; Stage = "command"; Peer = "`+scanner+`:40002"; Opening = "474554202f20"]`)
	f.add("ospoolccb2", 3*h, `[Type = "handshake.failed"; Outcome = "failure"; Reason = "no_data"; Stage = "command"; Peer = "`+kubeNode+`:51234"]`)
	f.add("ospoolccb2", 3*h, `[Type = "authz.allowed"; Outcome = "success"; Peer = "`+chtcHost+`:9618"; User = "auditd@chtc.wisc.edu"; AuthenticatedAs = "auditd@chtc.wisc.edu"; Authenticated = true; CommandName = "AUDIT_READ"]`)
	f.add("ospoolccb2", 90*time.Minute, `[Type = "authz.allowed"; Outcome = "success"; Peer = "`+scanner2+`:4444"; User = "unauthenticated@unmapped"; CommandName = "CCB_REQUEST"]`)
	f.add("ospoolccb2", 80*time.Minute, `[Type = "app.ccb.request"; Outcome = "failure"; Reason = "no_target"; Peer = "`+scanner2+`:4444"; Subject = "12345"; Target = "our-registered-daemon"; Details = [Op = "request"; Name = "evil-scanner-name"; ReturnAddress = "<`+scanner2+`:4445>"; Authenticated = false; Class = "public"; CCBID = "777"]]`)
	f.add("ospoolccb2", 70*time.Minute, `[Type = "app.ccb.request"; Outcome = "success"; Peer = "`+daemonPeer+`:4444"; Actor = "schedd@ospool.example.org"; Subject = "999"; Details = [Op = "request"; Name = "schedd@ospool.example.org"; Authenticated = true; AuthMethod = "IDTOKENS"]]`)
	f.add("ospoolccb2", 60*time.Minute, `[Type = "handshake.failed"; Outcome = "failure"; Reason = "auth_failed"; Peer = "`+laptop+`:5000"]`)
	f.add("ospoolccb2", 50*time.Minute, `[Type = "app.ccb.lockout.start"; Outcome = "enforced"; Reason = "probe"; Peer = "`+scanner+`"; Subject = "`+scanner+`"; Details = [Class = "public"; Duration = 3600; Strike = 1; Reasons = [protocol = 2]]]`)
	f.add("ospoolccb2", 40*time.Minute, `[Type = "auth.attempt"; Outcome = "success"; Peer = "`+daemonPeer+`:4444"; User = "schedd@ospool.example.org"; Authenticated = true; Credential = [Jti = "tok-1"; Issuer = "https://issuer.example.org"; Subject = "schedd"]]`)
	f.add("ospoolccb2", 30*time.Minute, `[Type = "auth.attempt"; Outcome = "success"; Peer = "`+daemonPeer+`:4445"; User = "schedd@ospool.example.org"; Authenticated = true; Credential = [Jti = "tok-1"]]`)
	f.add("ospoolccb2", 48*h, `[Type = "handshake.failed"; Outcome = "failure"; Reason = "io"; Peer = "`+scanner+`:1"]`) // outside the window
	// The API server: real users. Never exported; its authentication still counts.
	f.add("htcondorapi", 2000*h, `[Type = "authz.allowed"; Outcome = "success"; Peer = "`+laptop+`:6000"; User = "alice@chtc.wisc.edu"; Authenticated = true]`)
	f.add("htcondorapi", 2*h, `[Type = "handshake.failed"; Outcome = "failure"; Reason = "protocol"; Stage = "command"; Peer = "`+apiOnly+`:1"; Opening = "deadbeef"]`)
	f.add("htcondorapi", 2*h, `[Type = "app.request.refused"; Outcome = "denied"; Actor = "alice@chtc.wisc.edu"; Peer = "`+apiOnly+`:2"; Err_ = "alice's private error"]`)
}

func run(t *testing.T, d DB, recipient string, dry bool) (*Result, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	res, err := Run(context.Background(), d, Request{Since: fixtureNow.Add(-24 * time.Hour), Recipient: recipient,
		Policy: examplePolicy(t), OutDir: dir, DryRun: dry, Who: Who{Identity: "staff@chtc.wisc.edu", OSUser: "staff"},
		Now: func() time.Time { return fixtureNow }, Chunk: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return res, dir
}

func readOutput(t *testing.T, dir string) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, FileRecords)) //nolint:gosec // G304: the test's temporary directory
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func peers(recs []map[string]any) []string {
	var out []string
	for _, r := range recs {
		if p, ok := r["Peer"].(string); ok {
			out = append(out, p)
		}
	}
	return out
}

//nolint:gocyclo // one fixture, every property of the output
func TestExport(t *testing.T) {
	f := newFixture(t)
	f.standard()
	d := f.db()
	res, dir := run(t, d, "researcher-a", false)
	recs := readOutput(t, dir)
	raw, _ := os.ReadFile(filepath.Join(dir, FileRecords)) //nolint:gosec // G304: the test's temporary directory
	text := string(raw)

	// Selection: only the honeypot's records in the window, oldest first.
	if len(recs) != 9 {
		t.Fatalf("%d records, want 9:\n%s", len(recs), text)
	}
	if res.Manifest.Counts.BySource["ospoolccb2"] != 9 || len(res.Manifest.Counts.BySource) != 1 {
		t.Errorf("exported by source %v", res.Manifest.Counts.BySource)
	}
	for _, leak := range []string{apiOnly, "deadbeef", "alice", "app.request.refused", "secret-chain-hash", "bad bytes",
		"ospool-ccb2.example.org", "our-registered-daemon", "Mystery", "\"public\"", "777", "tok-1", "schedd@ospool"} {
		if strings.Contains(text, leak) {
			t.Errorf("records.jsonl holds %q", leak)
		}
	}
	var last float64
	for _, r := range recs {
		tm, _ := r["Time"].(float64)
		if tm < last {
			t.Error("records are not oldest first")
		}
		last = tm
		for k := range r {
			if !slices.ContainsFunc(res.Manifest.Schema, func(a *AttrStat) bool { return strings.Split(a.Attribute, ".")[0] == k }) {
				t.Errorf("attribute %s is not in the schema", k)
			}
		}
	}

	// The attacker rule.
	ps := peers(recs)
	if !slices.Contains(ps, scanner) || !slices.Contains(ps, scanner2) {
		t.Errorf("attackers not in the clear: %v", ps)
	}
	if !slices.Contains(ps, "192.0.2.0/24") || slices.Contains(ps, laptop) {
		t.Errorf("the laptop, which authenticated at another source, is not truncated: %v", ps)
	}
	if slices.Contains(ps, daemonPeer) {
		t.Errorf("an authenticated daemon is in the clear: %v", ps)
	}
	for _, p := range ps {
		if strings.HasPrefix(p, "10.") || strings.HasPrefix(p, "128.104.") {
			t.Errorf("internal peer %s exported", p)
		}
	}
	if c := res.Manifest.Counts; c.Excluded != 2 || c.Peers[TreatExcluded] != 2 || c.Peers[TreatClear] != 2 || c.Peers[TreatTruncated] != 2 {
		t.Errorf("counts %+v", c)
	}

	// Per-type rules: CCB request fields from an attacker are kept, from anyone else withheld.
	var attackerReq, daemonReq, lockout map[string]any
	for _, r := range recs {
		switch {
		case r["Type"] == "app.ccb.request" && r["Peer"] == scanner2:
			attackerReq = r
		case r["Type"] == "app.ccb.request":
			daemonReq = r
		case r["Type"] == "app.ccb.lockout.start":
			lockout = r
		}
	}
	if attackerReq["Subject"] != "12345" || attackerReq["Details"].(map[string]any)["Name"] != "evil-scanner-name" ||
		attackerReq["Details"].(map[string]any)["ReturnAddress"] != scanner2 {
		t.Errorf("attacker's request %v", attackerReq)
	}
	if _, ok := daemonReq["Subject"]; ok {
		t.Errorf("a non-attacker's requested ccbid was exported: %v", daemonReq)
	}
	if !IsPseudonym(daemonReq["Actor"].(string)) || daemonReq["Details"].(map[string]any)["AuthMethod"] != "IDTOKENS" {
		t.Errorf("daemon's request %v", daemonReq)
	}
	if lockout["Subject"] != scanner || lockout["Details"].(map[string]any)["Duration"] != float64(3600) {
		t.Errorf("lockout %v", lockout)
	}
	if _, ok := lockout["Details"].(map[string]any)["Class"]; ok {
		t.Error("lockout class exported")
	}

	// Pseudonyms: consistent within the export.
	var users, creds []string
	for _, r := range recs {
		if r["Type"] == "auth.attempt" {
			users = append(users, r["User"].(string))
			creds = append(creds, r["CredJti"].(string))
		}
		if r["Type"] == "authz.allowed" && r["User"] != "unauthenticated@unmapped" {
			t.Errorf("keep_values: %v", r["User"])
		}
	}
	if len(users) != 2 || users[0] != users[1] || creds[0] != creds[1] || !strings.HasPrefix(users[0], "user:") ||
		!strings.HasPrefix(creds[0], "credential:") {
		t.Errorf("pseudonyms within one export: users %v creds %v", users, creds)
	}

	// The tables: the mapping, and the export's row.
	rows, err := ListExports(context.Background(), d)
	if err != nil || len(rows) != 1 || rows[0].ID != res.ID || rows[0].Records != 9 || rows[0].RunBy != "staff@chtc.wisc.edu" ||
		rows[0].RunByOSUser != "staff" || rows[0].Excluded != 2 {
		t.Errorf("exports %+v, %v", rows, err)
	}
	texts, _ := d.ArchiveQuery(context.Background(), store.TableExports, "true", 0)
	if len(texts) != 1 {
		t.Fatalf("%d exports rows", len(texts))
	}
	row, _ := store.ParseAd(texts[0])
	enc, _ := row.EvaluateAttrString(AttrPolicy)
	pol, _ := base64.StdEncoding.DecodeString(enc)
	if sum, _ := row.EvaluateAttrString(AttrPolicySHA256); !strings.Contains(string(pol), "Source: [ospoolccb2]") || sum != res.Manifest.PolicySHA256 {
		t.Errorf("the exports row lacks the policy: %.200s", pol)
	}

	// Re-identification round-trips, and is recorded.
	got, err := Reidentify(context.Background(), d, res.ID, []string{users[0], creds[0], "user:aaaaaaaaaaaaaaaa"},
		Who{Identity: "investigator@chtc.wisc.edu"}, "ticket 42", fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Value != "schedd@ospool.example.org" || got[0].Class != "user" || got[1].Value != "tok-1" || got[2].Found {
		t.Errorf("reidentify %+v", got)
	}
	lookups, _ := d.ArchiveQuery(context.Background(), store.TableExportReidentifications, "true", 0)
	if len(lookups) != 3 || !strings.Contains(strings.Join(lookups, ""), "ticket 42") ||
		strings.Contains(strings.Join(lookups, ""), "schedd@ospool") {
		t.Errorf("lookups recorded %v", lookups)
	}
	// A pseudonym of one export is unknown to another.
	if other, err := Reidentify(context.Background(), d, "exp-other", []string{users[0]}, Who{}, "", fixtureNow); err != nil || other[0].Found {
		t.Errorf("another export's lookup %+v, %v", other, err)
	}

	// The manifest and the review.
	var man Manifest
	mb, _ := os.ReadFile(filepath.Join(dir, FileManifest)) //nolint:gosec // G304: the test's temporary directory
	if err := json.Unmarshal(mb, &man); err != nil || man.ExportID != res.ID || man.Recipient != "researcher-a" {
		t.Errorf("manifest %v", err)
	}
	if strings.Contains(string(mb), "ospoolccb2") || strings.Contains(string(mb), "128.104.0.0") {
		t.Error("the manifest names the sources or the internal networks")
	}
	review, _ := os.ReadFile(filepath.Join(dir, FileReview)) //nolint:gosec // G304: the test's temporary directory
	for _, want := range []string{"FREE TEXT IS EXPORTED", "Details.Name", "evil-scanner-name", "ospoolccb2", "app.ccb.request",
		"user  ", "excluded (internal"} {
		if !strings.Contains(string(review), want) {
			t.Errorf("REVIEW.txt lacks %q:\n%s", want, review)
		}
	}
}

func TestExportsDiffer(t *testing.T) {
	f := newFixture(t)
	f.standard()
	d := f.db()
	users := func(dir string) string {
		for _, r := range readOutput(t, dir) {
			if r["Type"] == "auth.attempt" {
				return r["User"].(string)
			}
		}
		t.Fatal("no auth.attempt exported")
		return ""
	}
	a1, d1 := run(t, d, "researcher-a", false)
	a2, d2 := run(t, d, "researcher-a", false)
	_, d3 := run(t, d, "researcher-b", false)
	u1, u2, u3 := users(d1), users(d2), users(d3)
	if u1 == u2 || u1 == u3 || u2 == u3 || a1.ID == a2.ID {
		t.Errorf("pseudonyms repeat across exports: %s %s %s", u1, u2, u3)
	}
	for _, c := range []struct{ id, p string }{{a1.ID, u1}, {a2.ID, u2}} {
		r, err := Reidentify(context.Background(), d, c.id, []string{c.p}, Who{}, "", fixtureNow)
		if err != nil || r[0].Value != "schedd@ospool.example.org" {
			t.Errorf("%s %s: %+v %v", c.id, c.p, r, err)
		}
	}
}

// writeCounter fails the test on any write.
type writeCounter struct {
	DB
	writes int
}

func (w *writeCounter) CreateArchiveTable(context.Context, string, db.ArchiveConfig) error {
	w.writes++
	return errors.New("dry run wrote")
}

func (w *writeCounter) ArchiveAppend(context.Context, string, string) error {
	w.writes++
	return errors.New("dry run wrote")
}

func TestDryRun(t *testing.T) {
	f := newFixture(t)
	f.standard()
	d := f.db()
	before, _ := d.ArchiveTables(context.Background())
	wc := &writeCounter{DB: d}
	res, dir := run(t, wc, "researcher-a", true)
	if wc.writes != 0 {
		t.Errorf("%d writes", wc.writes)
	}
	after, _ := d.ArchiveTables(context.Background())
	if !slices.Equal(before, after) {
		t.Errorf("archives %v became %v", before, after)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != FileReview {
		t.Errorf("dry run wrote %v", ents)
	}
	if res.Manifest.Counts.Exported != 9 || len(res.Files) != 1 {
		t.Errorf("dry run result %+v", res.Manifest.Counts)
	}
	review, _ := os.ReadFile(filepath.Join(dir, FileReview)) //nolint:gosec // G304: the test's temporary directory
	if !strings.Contains(string(review), "DRY RUN") {
		t.Error("the review does not say it was a dry run")
	}
}

// A failure to store the mapping leaves no records file.
func TestStoreFailureWritesNoRecords(t *testing.T) {
	f := newFixture(t)
	f.standard()
	wc := &writeCounter{DB: f.db()}
	dir := filepath.Join(t.TempDir(), "out")
	_, err := Run(context.Background(), wc, Request{Since: fixtureNow.Add(-24 * time.Hour), Recipient: "r", Policy: examplePolicy(t),
		OutDir: dir, Now: func() time.Time { return fixtureNow }})
	if err == nil {
		t.Fatal("the export succeeded without storing its mapping")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Errorf("left behind %v", ents)
	}
}

func TestExportRefusals(t *testing.T) {
	f := newFixture(t)
	d := f.db()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "x"), nil, 0o600)
	req := Request{Recipient: "r", Policy: examplePolicy(t), OutDir: dir, Now: func() time.Time { return fixtureNow }}
	if _, err := Run(context.Background(), d, req); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("non-empty directory: %v", err)
	}
	req.OutDir, req.Recipient = filepath.Join(dir, "new"), " "
	if _, err := Run(context.Background(), d, req); err == nil {
		t.Error("no recipient")
	}
}

func TestEnrichedExport(t *testing.T) {
	f := newFixture(t)
	f.standard()
	v4, v6 := writeASN(t)
	tab, sets, err := LoadASN([]string{v4, v6})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "out")
	res, err := Run(context.Background(), f.db(), Request{Since: fixtureNow.Add(-24 * time.Hour), Recipient: "r", Policy: examplePolicy(t),
		OutDir: dir, ASN: tab, Datasets: sets, Now: func() time.Time { return fixtureNow }})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range readOutput(t, dir) {
		if r["Peer"] == scanner {
			n++
			if r["PeerASN"] != float64(64500) || r["PeerCountry"] != "ZZ" || r["PeerASName"] != "EXAMPLE-NET some words" {
				t.Errorf("enrichment %v", r)
			}
		}
	}
	if n == 0 || len(res.Manifest.Datasets) != 2 || res.Manifest.EnrichmentNote == "" {
		t.Errorf("%d enriched, manifest datasets %+v", n, res.Manifest.Datasets)
	}
}

// A value old-ClassAd text cannot carry round-trips through the mapping table.
func TestMappingRoundTripOddValues(t *testing.T) {
	f := newFixture(t)
	d := f.db()
	odd := "line one\nline \"two\" \\ end"
	res := &Result{ID: "exp-odd", Manifest: &Manifest{Counts: newStats()},
		Mappings: []Mapping{{Class: "user", Value: odd, Pseudonym: "user:aaaaaaaaaaaaaaaa"}, {Class: "user", Value: "plain", Pseudonym: "user:bbbbbbbbbbbbbbbb"}}}
	if err := storeExport(context.Background(), d, res, Request{Recipient: "r", Policy: examplePolicy(t)}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	got, err := Reidentify(context.Background(), d, "exp-odd", []string{"user:aaaaaaaaaaaaaaaa", "user:bbbbbbbbbbbbbbbb"}, Who{}, "why\nnot", fixtureNow)
	if err != nil || got[0].Value != odd || got[1].Value != "plain" {
		t.Errorf("%+v, %v", got, err)
	}
	// Plain values can be searched for by Value; every value by ValueBase64.
	texts, _ := d.ArchiveQuery(context.Background(), store.TableExportPseudonyms, `Value == "plain"`, 0)
	if len(texts) != 1 {
		t.Errorf("%d rows with Value plain", len(texts))
	}
}

// wideDB ignores the selection in the constraints it is sent, as a server that misread one
// would.
type wideDB struct {
	DB
	sel string
}

func (w wideDB) ArchiveQuery(ctx context.Context, name, constraint string, limit int) ([]string, error) {
	return w.DB.ArchiveQuery(ctx, name, strings.Replace(constraint, w.sel, "true", 1), limit)
}

// Records outside the selection never reach the export, whatever the server returns.
func TestSelectionCheckedClientSide(t *testing.T) {
	f := newFixture(t)
	f.standard()
	pol := examplePolicy(t)
	dir := filepath.Join(t.TempDir(), "out")
	res, err := Run(context.Background(), wideDB{DB: f.db(), sel: pol.Selection.Constraint()}, Request{Since: fixtureNow.Add(-24 * time.Hour),
		Recipient: "r", Policy: pol, OutDir: dir, DryRun: true, Now: func() time.Time { return fixtureNow }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Manifest.Counts.BySource) != 1 || res.Manifest.Counts.BySource["ospoolccb2"] != 9 {
		t.Errorf("exported by source %v", res.Manifest.Counts.BySource)
	}
}

// An attribute the policy names only parts of is dropped when it is not an ad.
func TestDefaultDropOfNonAd(t *testing.T) {
	pol, err := ParsePolicy([]byte("version: 1\nselect: {Source: [s]}\nattributes: {Type: keep, Details.Op: keep, Credential.Issuer: keep}\n"))
	if err != nil {
		t.Fatal(err)
	}
	tr := &transformer{pol: pol, cls: NewClassifier(pol.internal, nil), ps: NewPseudonyms(nil), st: newStats()}
	out, ok, err := tr.apply(map[string]any{"Type": "x", "Details": "a string", "Credential": map[string]any{"Issuer": "i", "Jti": "j"},
		"Other": map[string]any{"Op": "y"}})
	if err != nil || !ok {
		t.Fatal(err)
	}
	if _, has := out["Details"]; has {
		t.Errorf("Details kept: %v", out)
	}
	if c, _ := out["Credential"].(map[string]any); len(c) != 1 || c["Issuer"] != "i" || len(out) != 2 {
		t.Errorf("out %v", out)
	}
	if tr.st.DroppedUnnamed["Details"] != 1 || tr.st.DroppedUnnamed["Credential.Jti"] != 1 || tr.st.DroppedUnnamed["Other"] != 1 {
		t.Errorf("dropped %v", tr.st.DroppedUnnamed)
	}
}
