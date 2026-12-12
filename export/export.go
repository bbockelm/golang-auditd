package export

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/db"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// DB is the part of *dbrpc.Client an export uses: reads of the audit archive, and appends to the
// export archives.
type DB interface {
	ArchiveQuery(ctx context.Context, name, constraint string, limit int) ([]string, error)
	ArchiveAggregate(ctx context.Context, name, constraint string, groupBy []string, aggs []dbrpc.AggSpec) ([]dbrpc.AggRow, error)
	ArchiveTables(ctx context.Context) ([]string, error)
	CreateArchiveTable(ctx context.Context, name string, cfg db.ArchiveConfig) error
	ArchiveAppend(ctx context.Context, name, adText string) error
}

// Who is who ran an export or a lookup: the identity the HTCondorDB authenticated, and the
// operating system user.
type Who struct {
	Identity string `json:"identity"`
	OSUser   string `json:"osUser"`
}

// Request is one export.
type Request struct {
	// Since and Until bound the records by Time. A zero Since is the oldest record; a zero Until
	// is now.
	Since, Until time.Time
	Recipient    string
	Policy       *Compiled
	// OutDir receives the files. It must not exist, or be empty.
	OutDir string
	// ASN and Datasets are the enrichment datasets (LoadASN); nil for none.
	ASN      *ASNTable
	Datasets []Dataset
	// DryRun writes REVIEW.txt only, and no table.
	DryRun bool
	Who    Who
	// Chunk is how much of the window one read covers (0: an hour).
	Chunk time.Duration
	// Now and Rand default to time.Now and crypto/rand.
	Now  func() time.Time
	Rand io.Reader
}

// Result is what an export wrote.
type Result struct {
	ID       string    `json:"exportId"`
	Manifest *Manifest `json:"manifest"`
	Files    []string  `json:"files"`
	DryRun   bool      `json:"dryRun,omitempty"`
	// Mappings are the pseudonyms issued (and, unless DryRun, stored).
	Mappings []Mapping `json:"-"`
}

// Manifest is manifest.json.
type Manifest struct {
	ExportID  string    `json:"exportId"`
	Recipient string    `json:"recipient"`
	Created   time.Time `json:"created"`
	Window    struct {
		Since time.Time `json:"since"`
		Until time.Time `json:"until"`
	} `json:"window"`
	PolicySHA256 string         `json:"policySha256"`
	Policy       map[string]any `json:"policy"`
	Datasets     []Dataset      `json:"datasets"`
	// EnrichmentNote says what the enrichment attributes describe.
	EnrichmentNote string      `json:"enrichmentNote,omitempty"`
	Schema         []*AttrStat `json:"schema"`
	Counts         *Stats      `json:"counts"`
	Notes          []string    `json:"notes"`
}

// Files an export writes.
const (
	FileRecords  = "records.jsonl"
	FileManifest = "manifest.json"
	FileReview   = "REVIEW.txt"
)

// DefaultChunk is how much of the window one read covers.
const DefaultChunk = time.Hour

// Run writes one export. Nothing is written to the HTCondorDB for a dry run; otherwise the
// pseudonym mapping and the export's row are stored before the records file is put in place,
// and a failure to store them leaves no records file behind.
func Run(ctx context.Context, d DB, req Request) (*Result, error) {
	if strings.TrimSpace(req.Recipient) == "" {
		return nil, errors.New("export: name the recipient")
	}
	if !textSafe(req.Recipient) || strings.Contains(req.Recipient, `"`) {
		return nil, errors.New("export: the recipient label may not hold quotes, backslashes or control characters")
	}
	if req.Policy == nil {
		return nil, errors.New("export: no policy")
	}
	now := time.Now
	if req.Now != nil {
		now = req.Now
	}
	created := now().UTC()
	if req.Until.IsZero() || req.Until.After(created) {
		req.Until = created
	}
	if !req.Since.IsZero() && !req.Since.Before(req.Until) {
		return nil, fmt.Errorf("export: the window %s to %s is empty", req.Since.Format(time.RFC3339), req.Until.Format(time.RFC3339))
	}
	if err := prepareDir(req.OutDir); err != nil {
		return nil, err
	}
	id, err := newExportID(created, req.Rand)
	if err != nil {
		return nil, err
	}
	authed, err := AuthenticatedAddresses(ctx, d, req.Policy)
	if err != nil {
		return nil, fmt.Errorf("export: finding the addresses that authenticated: %w", err)
	}
	t := &transformer{pol: req.Policy, cls: NewClassifier(req.Policy.internal, authed), asn: req.ASN,
		ps: NewPseudonyms(req.Rand), st: newStats(), nonA: req.Policy.Policy.Addresses.NonAttacker}

	res := &Result{ID: id, DryRun: req.DryRun}
	tmp := filepath.Join(req.OutDir, "."+FileRecords+".partial")
	var w *bufio.Writer
	var f *os.File
	if !req.DryRun {
		if f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil { //nolint:gosec // G304: in the operator's output directory
			return nil, err
		}
		defer func() {
			_ = f.Close()
			_ = os.Remove(tmp)
		}()
		w = bufio.NewWriter(f)
	}
	since, err := windowStart(ctx, d, req.Policy, req.Since)
	if err != nil {
		return nil, err
	}
	if err := readRecords(ctx, d, req.Policy, since, req.Until, chunkOf(req.Chunk), func(rec map[string]any) error {
		out, ok, err := t.apply(rec)
		if err != nil || !ok || w == nil {
			return err
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		_, _ = w.Write(b)
		return w.WriteByte('\n')
	}); err != nil {
		return nil, fmt.Errorf("export: reading records: %w", err)
	}
	t.st.Pseudonyms = t.ps.ByClass()
	res.Mappings = t.ps.Mappings()
	res.Manifest = manifest(id, created, since, req, t.st)

	if !req.DryRun {
		if err := w.Flush(); err != nil {
			return nil, err
		}
		if err := f.Sync(); err != nil {
			return nil, err
		}
		if err := storeExport(ctx, d, res, req, created); err != nil {
			return nil, fmt.Errorf("export: storing the pseudonym mapping (no records file written): %w", err)
		}
		if err := os.Rename(tmp, filepath.Join(req.OutDir, FileRecords)); err != nil {
			return nil, err
		}
		b, err := json.MarshalIndent(res.Manifest, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(req.OutDir, FileManifest), append(b, '\n'), 0o600); err != nil {
			return nil, err
		}
		res.Files = append(res.Files, FileRecords, FileManifest)
	}
	if err := os.WriteFile(filepath.Join(req.OutDir, FileReview), []byte(Review(res, req, t.st)), 0o600); err != nil {
		return nil, err
	}
	res.Files = append(res.Files, FileReview)
	return res, nil
}

// prepareDir creates the output directory, or checks that it is empty.
func prepareDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("export: name the output directory")
	}
	ents, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.MkdirAll(dir, 0o700)
	case err != nil:
		return err
	case len(ents) > 0:
		return fmt.Errorf("export: %s is not empty", dir)
	}
	return nil
}

func newExportID(t time.Time, r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, 6)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("export: drawing an id: %w", err)
	}
	return "exp-" + t.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b), nil
}

func chunkOf(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultChunk
	}
	return d
}

// windowStart is since, or, when it is zero, the Time of the policy's oldest record.
func windowStart(ctx context.Context, d DB, p *Compiled, since time.Time) (time.Time, error) {
	if !since.IsZero() {
		return since, nil
	}
	rows, err := d.ArchiveAggregate(ctx, store.TableAudit, p.Selection.Constraint(), nil,
		[]dbrpc.AggSpec{{Func: dbrpc.AggMin, Arg: audit.AttrTime}})
	if err != nil {
		return time.Time{}, fmt.Errorf("export: finding the oldest record: %w", err)
	}
	if len(rows) == 0 || len(rows[0].Values) == 0 {
		return time.Unix(0, 0).UTC(), nil
	}
	ns, err := strconv.ParseInt(strings.TrimSpace(rows[0].Values[0]), 10, 64)
	if err != nil {
		return time.Unix(0, 0).UTC(), nil // no records: MIN is undefined
	}
	return time.Unix(0, ns).UTC(), nil
}

// readRecords calls fn with each of the policy's records in [since, until), oldest first, a chunk
// of the window at a time.
func readRecords(ctx context.Context, d DB, p *Compiled, since, until time.Time, chunk time.Duration, fn func(map[string]any) error) error {
	base := p.Selection.Constraint()
	for from := since; from.Before(until); from = from.Add(chunk) {
		to := from.Add(chunk)
		if to.After(until) {
			to = until
		}
		c := fmt.Sprintf("%s >= %d && %s < %d && %s", audit.AttrTime, from.UnixNano(), audit.AttrTime, to.UnixNano(), base)
		texts, err := d.ArchiveQuery(ctx, store.TableAudit, c, 0)
		if err != nil {
			return err
		}
		recs := make([]map[string]any, 0, len(texts))
		for _, text := range texts {
			rec, err := decodeRow(text)
			if err != nil {
				return err
			}
			// The constraint selected these; check again, so a server that read it differently
			// cannot widen the export.
			if !p.Selection.Match(rec) {
				continue
			}
			recs = append(recs, rec)
		}
		sort.SliceStable(recs, func(i, j int) bool { return lessRecord(recs[i], recs[j]) })
		for _, rec := range recs {
			if err := fn(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodeRow turns a stored row into JSON values; integers stay int64.
func decodeRow(text string) (map[string]any, error) {
	ad, err := store.ParseAd(text)
	if err != nil {
		return nil, fmt.Errorf("parsing an audit row: %w", err)
	}
	b, err := ad.MarshalJSON()
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return numbers(m).(map[string]any), nil
}

// numbers replaces json.Numbers with int64 or float64.
func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = numbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = numbers(e)
		}
	}
	return v
}

// lessRecord orders records by Time, then by where they came from.
func lessRecord(a, b map[string]any) bool {
	ta, _ := field(a, audit.AttrTime).(int64)
	tb, _ := field(b, audit.AttrTime).(int64)
	if ta != tb {
		return ta < tb
	}
	for _, k := range []string{ingest.AttrSource, audit.AttrStreamID} {
		sa, _ := field(a, k).(string)
		sb, _ := field(b, k).(string)
		if sa != sb {
			return sa < sb
		}
	}
	qa, _ := field(a, audit.AttrSeq).(int64)
	qb, _ := field(b, audit.AttrSeq).(int64)
	return qa < qb
}

// AuthenticatedAddresses are the addresses that established an identity in any record of any
// source, anywhere in the archive -- not only in the records the policy selects: the Peer (and the SessionPeer) of a record with an
// Identity that names someone, and the Peer of an application event with an Actor, unless the
// event says the peer did not authenticate (Details.Authenticated false) or is a CCB lockout
// record (whose Actor is whoever lifted it).
func AuthenticatedAddresses(ctx context.Context, d DB, p *Compiled) (map[netip.Addr]bool, error) {
	nonEmpty := func(a string) string { return fmt.Sprintf("(isString(%[1]s) && %[1]s != \"\")", a) }
	queries := []struct {
		constraint string
		group      []string
	}{
		{nonEmpty(ingest.AttrIdentity), []string{ingest.AttrPeerHost, ingest.AttrIdentity}},
		{nonEmpty(ingest.AttrIdentity), []string{ingest.AttrSessionPeerHost, ingest.AttrIdentity}},
		// Rows stored before auditd derived PeerHost.
		{nonEmpty(ingest.AttrIdentity) + " && " + ingest.AttrPeerHost + " =?= undefined",
			[]string{audit.AttrPeer, ingest.AttrIdentity}},
		{nonEmpty(audit.AttrActor) + " && Details.Authenticated =!= false",
			[]string{ingest.AttrPeerHost, audit.AttrActor, audit.AttrType}},
	}
	out := map[netip.Addr]bool{}
	for _, q := range queries {
		rows, err := d.ArchiveAggregate(ctx, store.TableAudit, q.constraint, q.group, []dbrpc.AggSpec{{Func: dbrpc.AggCount, Arg: "*"}})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r.Group) != len(q.group) {
				return nil, errors.New("unexpected aggregate shape")
			}
			g := make([]string, len(r.Group))
			for i, v := range r.Group {
				g[i] = groupValue(v)
			}
			typ := ""
			if len(g) == 3 {
				typ = g[2]
			}
			if !Authenticated(p, g[1], typ) {
				continue
			}
			if a, ok := ParseAddress(g[0]); ok && a.IsSingleIP() {
				out[a.Addr()] = true
			}
		}
	}
	return out, nil
}

// Authenticated reports whether a record with this identity (its Identity, or an application
// event's Actor) and type established an identity.
func Authenticated(p *Compiled, identity, typ string) bool {
	if strings.TrimSpace(identity) == "" || p.unauthenticated(identity) {
		return false
	}
	return !strings.HasPrefix(typ, "app.ccb.lockout.")
}

// groupValue unquotes an aggregate's group value; undefined and error are "".
func groupValue(v string) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "undefined", "error", "":
		return ""
	}
	if s, err := strconv.Unquote(v); err == nil {
		return s
	}
	return v
}

func manifest(id string, created, since time.Time, req Request, st *Stats) *Manifest {
	m := &Manifest{ExportID: id, Recipient: req.Recipient, Created: created, PolicySHA256: req.Policy.SHA256,
		Policy: req.Policy.Shared(), Datasets: req.Datasets, Schema: st.Attributes(), Counts: st}
	m.Window.Since, m.Window.Until = since.UTC(), req.Until.UTC()
	if m.Datasets == nil {
		m.Datasets = []Dataset{}
	}
	if len(req.Datasets) > 0 {
		m.EnrichmentNote = "ASN, country and AS name were looked up when the export was made, in the datasets listed: " +
			"they describe each address as of the dataset's date, not as of the record's Time."
	}
	m.Notes = []string{
		"Each line of " + FileRecords + " is one record, oldest first, holding only the attributes listed in the schema.",
		"Time is Unix nanoseconds.",
		"Pseudonyms (<class>:<random>) are random, consistent within this export only, and not derived from the values they replace.",
		"An address is in the clear only when it is outside the site's internal networks and never established an " +
			"identity in the archive; every other address is " + nonAttackerText(req.Policy) + ".",
	}
	return m
}

func nonAttackerText(p *Compiled) string {
	if p.Policy.Addresses.NonAttacker == NonAttackerPseudonymize {
		return "pseudonymized (" + ClassAddress + ":)"
	}
	return "truncated to its /24 (IPv4) or /48 (IPv6)"
}
