package asndata

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/golang-ccb/asn"
	"github.com/bbockelm/golang-ccb/asn/asntest"

	"github.com/bbockelm/golang-auditd/ingest"
)

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) Handle(_ context.Context, r slog.Record) error {
	line := r.Message
	r.Attrs(func(a slog.Attr) bool { line += " " + a.Key + "=" + a.Value.String(); return true })
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	return nil
}
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logLines) WithGroup(string) slog.Handler      { return l }

func (l *logLines) with(prefix string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

func peerASNs(e *ingest.ASNEnricher, addr string) string {
	ad := classad.New()
	ad.InsertAttrString("Peer", addr)
	e.Enrich(ad)
	v, _ := ad.EvaluateAttrString(ingest.AttrPeerASNs)
	return v
}

func write(t *testing.T, p string, data []byte, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil { //nolint:gosec // G703: a test's own file
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mod, mod); err != nil {
		t.Fatal(err)
	}
}

const orgData = "# format: aut|org_id\n64500|EX\n# format: org_id|org_name|country\nEX|Example Org|US\n"

func zeroRand(int64) int64 { return 0 }

// TestDownloadThenEnrich: with no data on disk, records are stored without network attributes
// (logged once); the first download, a minute after the start, puts the data in force without a
// restart, named by CAIDA's file names; a restarted auditd loads it at once with no network.
func TestDownloadThenEnrich(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		made := time.Now().Add(-24 * time.Hour)
		caida := asntest.NewCAIDA()
		caida.Publish("v4", 11, "routeviews-rv2-20261209-1200.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v4", 10, 64500)), made)
		caida.Publish("v6", 12, "routeviews-rv6-20261209-1200.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v6", 10, 64500)), made)
		caida.SetOrg(asntest.Gzip(t, orgData), made)
		dir := filepath.Join(t.TempDir(), DirName)
		cfg := Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir,
			URLV4: "http://caida.test/v4", URLV6: "http://caida.test/v6", OrgURL: "http://caida.test/org"}}
		logs := &logLines{}
		e := &ingest.ASNEnricher{}
		s := New(e, Options{Logger: slog.New(logs), Client: &http.Client{Transport: asntest.HandlerTransport{Handler: caida}},
			RandN: zeroRand})
		s.Configure(cfg)
		s.Configure(cfg)
		if e.Data() != nil || peerASNs(e, "10.0.0.1") != "" {
			t.Fatal("data before any download")
		}
		if n := logs.with("no prefix-to-AS data yet"); n != 1 {
			t.Errorf("waiting logged %d times", n)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); s.Run(ctx) }()
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if got := peerASNs(e, "<10.0.0.1:9618>"); got != "64500" {
			t.Fatalf("after the download, PeerASNs %q; logs %q", got, logs.lines)
		}
		st := s.Status()
		if !strings.HasPrefix(st.PrefixData, "routeviews-rv2-20261209-1200.pfx2as.gz@"+made.UTC().Format(time.DateOnly)+"#") ||
			!strings.Contains(st.PrefixData, ",routeviews-rv6-20261209-1200.pfx2as.gz@") {
			t.Errorf("PrefixData %q", st.PrefixData)
		}
		if !strings.HasPrefix(st.OrgData, asntest.LatestOrg+"@") || st.Download == nil {
			t.Errorf("OrgData %q, download %v", st.OrgData, st.Download)
		}
		for _, r := range caida.Requests() {
			if !strings.HasPrefix(r.UserAgent, Product) || !strings.Contains(r.UserAgent, ProductURL) {
				t.Errorf("User-Agent %q", r.UserAgent)
			}
		}
		// A current download that stops loading: the previous one is used, and the downloader
		// checks again soon rather than at its next scheduled time.
		if next := st.Download.Jobs[asn.JobPrefixes].Next; next.Before(time.Now().Add(time.Hour)) {
			t.Fatalf("precondition: next check at %v", next)
		}
		cur := filepath.Join(dir, "pfx2as-v4.gz")
		data, err := os.ReadFile(cur) //nolint:gosec // G304: the test's own download
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "pfx2as-v4.prev.gz"), data, made)
		write(t, cur, []byte("garbage\n"), time.Now())
		s.Configure(cfg)
		// The previous file here is a copy of the same download, so it keeps the download's name.
		if got := peerASNs(e, "10.0.0.1"); got != "64500" || s.Status().PrefixData != st.PrefixData {
			t.Errorf("after damage: %q %q", got, s.Status().PrefixData)
		}
		if next := s.Status().Download.Jobs[asn.JobPrefixes].Next; next.After(time.Now().Add(11 * time.Minute)) {
			t.Errorf("damaged download: next check at %v", next)
		}
		write(t, cur, data, made) // as it was, for the restart below
		cancel()
		<-done

		// A restart: the files on disk load at once, with no network.
		e2 := &ingest.ASNEnricher{}
		s2 := New(e2, Options{Logger: slog.New(&logLines{}), Client: &http.Client{Transport: failTransport{}}})
		s2.Configure(cfg)
		if got := peerASNs(e2, "10.0.0.1"); got != "64500" || s2.Status().PrefixData != st.PrefixData || s2.Status().OrgData != st.OrgData {
			t.Errorf("after a restart: %q %+v", got, s2.Status())
		}
	})
}

// TestNamesFollowDownloadRecord: a download loaded before the downloader recorded it is named by
// its path, and by its own name at the next load, though the file has not changed.
func TestNamesFollowDownloadRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		made := time.Now().Add(-24 * time.Hour)
		caida := asntest.NewCAIDA()
		caida.Publish("v4", 11, "routeviews-rv2-20261209-1200.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v4", 10, 64500)), made)
		caida.Publish("v6", 12, "routeviews-rv6-20261209-1200.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v6", 10, 64500)), made)
		caida.SetOrg(asntest.Gzip(t, orgData), made)
		dir := filepath.Join(t.TempDir(), DirName)
		cfg := Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir,
			URLV4: "http://caida.test/v4", URLV6: "http://caida.test/v6", OrgURL: "http://caida.test/org"}}
		s := New(&ingest.ASNEnricher{}, Options{Logger: slog.New(&logLines{}),
			Client: &http.Client{Transport: asntest.HandlerTransport{Handler: caida}}, RandN: zeroRand})
		s.Configure(cfg)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); s.Run(ctx) }()
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		cancel()
		<-done

		record := filepath.Join(dir, "state.json")
		if err := os.Rename(record, record+".away"); err != nil {
			t.Fatal(err)
		}
		e := &ingest.ASNEnricher{}
		s = New(e, Options{Logger: slog.New(&logLines{})})
		cfg.NoFetch = true
		s.Configure(cfg)
		if d := e.Data(); d == nil || !strings.HasPrefix(d.PrefixData, "pfx2as-v4.gz@") || !strings.HasPrefix(d.OrgData, "as2org.gz@") {
			t.Fatalf("precondition: without the record, data %+v", d)
		}
		if err := os.Rename(record+".away", record); err != nil {
			t.Fatal(err)
		}
		s.Configure(cfg)
		if d := e.Data(); !strings.HasPrefix(d.PrefixData, "routeviews-rv2-20261209-1200.pfx2as.gz@") || !strings.HasPrefix(d.OrgData, asntest.LatestOrg+"@") {
			t.Errorf("with the record, PrefixData %q, OrgData %q", d.PrefixData, d.OrgData)
		}
		before := e.Data()
		s.Configure(cfg)
		if e.Data() != before {
			t.Error("data replaced with nothing changed")
		}
	})
}

type failTransport struct{}

func (failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrServerClosed
}

// TestAdministratorFiles: files of the administrator's load without a download, are named by
// their own names and times, are reloaded when they change, and a file that stops loading keeps
// the data in use.
func TestAdministratorFiles(t *testing.T) {
	dir := t.TempDir()
	v4, org := filepath.Join(dir, "v4.txt"), filepath.Join(dir, "as2org.txt")
	day := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	write(t, v4, []byte("192.0.2.0\t24\t64500\n"), day)
	write(t, org, []byte(orgData), day)
	logs := &logLines{}
	e := &ingest.ASNEnricher{}
	s := New(e, Options{Logger: slog.New(logs)})
	s.Configure(Settings{Files: []string{v4}, OrgFile: org})
	d := e.Data()
	if d == nil || peerASNs(e, "192.0.2.1") != "64500" || !strings.HasPrefix(d.PrefixData, "v4.txt@2026-11-01#") ||
		!strings.HasPrefix(d.OrgData, "as2org.txt@2026-11-01#") {
		t.Fatalf("data %+v", d)
	}
	ad := classad.New()
	ad.InsertAttrString("Peer", "192.0.2.1")
	e.Enrich(ad)
	if o := ingest.Names(ad, ingest.AttrPeerASOrgs); len(o) != 1 || o[0] != "Example Org" {
		t.Errorf("PeerASOrgs %q", o)
	}

	// Changed: reloaded.
	write(t, v4, []byte("192.0.2.0\t24\t64501\n"), day.Add(time.Hour))
	s.Configure(Settings{Files: []string{v4}, OrgFile: org})
	if got := peerASNs(e, "192.0.2.1"); got != "64501" {
		t.Errorf("after a change, %q", got)
	}
	// Broken: kept.
	write(t, v4, []byte("<html>not found</html>\n"), day.Add(2*time.Hour))
	s.Configure(Settings{Files: []string{v4}, OrgFile: org})
	if got := peerASNs(e, "192.0.2.1"); got != "64501" || logs.with("prefix-to-AS data not reloaded; keeping the data in use") != 1 {
		t.Errorf("after a broken file, %q; logs %q", got, logs.lines)
	}
	// Nothing configured: the data goes.
	s.Configure(Settings{})
	if e.Data() != nil {
		t.Error("data kept with nothing configured")
	}
}

// TestSourcesLoadIndependently: a downloaded file that does not load falls back to the previous
// download; an administrator's file that is missing does not keep the downloads out.
func TestSourcesLoadIndependently(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	day := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	write(t, filepath.Join(dir, "pfx2as-v4.gz"), []byte("garbage\n"), day)
	write(t, filepath.Join(dir, "pfx2as-v4.prev.gz"), asntest.Gzip(t, "192.0.2.0\t24\t64500\n"), day)
	logs := &logLines{}
	e := &ingest.ASNEnricher{}
	s := New(e, Options{Logger: slog.New(logs), Client: &http.Client{Transport: failTransport{}}})
	cfg := Settings{Download: asn.Config{Prefixes: true, Dir: dir}, Files: []string{filepath.Join(dir, "missing")}}
	s.Configure(cfg)
	if got := peerASNs(e, "192.0.2.1"); got != "64500" {
		t.Fatalf("PeerASNs %q; logs %q", got, logs.lines)
	}
	if !strings.HasPrefix(e.Data().PrefixData, "pfx2as-v4.prev.gz@2026-11-01#") {
		t.Errorf("PrefixData %q", e.Data().PrefixData)
	}
	if logs.with("prefix-to-AS files did not all load; using the ones that did") != 1 {
		t.Errorf("logs %q", logs.lines)
	}
	if next := s.Status().Download.Jobs[asn.JobPrefixes].Next; next.After(time.Now().Add(11 * time.Minute)) {
		t.Errorf("a damaged download is not fetched again soon: next at %v", next)
	}
}

func TestDefaultDirAndSettings(t *testing.T) {
	if d, err := DefaultDir("/var/lib/condor/spool"); err != nil || d != "/var/lib/condor/spool/"+DirName {
		t.Errorf("DefaultDir %q %v", d, err)
	}
	for _, sp := range []string{"", "spool"} {
		if _, err := DefaultDir(sp); err == nil {
			t.Errorf("DefaultDir(%q) accepted", sp)
		}
	}
	if (Settings{}).Active() || (Settings{}).Describe() != "no ASN data" || !(Settings{OrgFile: "x"}).Active() {
		t.Error("Active/Describe")
	}
	if !strings.Contains(Citation, "routeviews-prefix2as") || !strings.Contains(Citation, "as_organizations") {
		t.Error("Citation names neither dataset")
	}
}

// TestPreviousDownloadNamedAndNoFetch: a current download that does not load falls back to the
// previous one, named by CAIDA's name for it; with NoFetch, what is on disk loads and nothing is
// downloaded.
func TestPreviousDownloadNamedAndNoFetch(t *testing.T) {
	caida := asntest.NewCAIDA()
	srv := httptest.NewServer(caida)
	t.Cleanup(srv.Close)
	dir := filepath.Join(t.TempDir(), DirName)
	dl := asn.Config{Prefixes: true, Dir: dir, URLV4: srv.URL + "/v4", URLV6: srv.URL + "/v6"}
	day := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	caida.Publish("v4", 1, "rv2-a.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v4", 4, 64500)), day)
	caida.Publish("v6", 1, "rv6-a.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v6", 4, 64500)), day)
	d := asn.NewDownloader(dl, asn.Options{Logger: slog.New(&logLines{})})
	if err := d.Sync(context.Background(), asn.SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	caida.Publish("v4", 2, "rv2-b.pfx2as.gz", asntest.Gzip(t, asntest.PrefixData("v4", 4, 64501)), day.Add(24*time.Hour))
	if err := d.Sync(context.Background(), asn.SyncOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "pfx2as-v4.gz"), []byte("garbage\n"), day)
	caida.Requests()

	e := &ingest.ASNEnricher{}
	s := New(e, Options{Logger: slog.New(&logLines{})})
	s.Configure(Settings{Download: dl, NoFetch: true})
	if got := peerASNs(e, "10.0.0.1"); got != "64500" {
		t.Fatalf("PeerASNs %q", got)
	}
	if p := s.Status().PrefixData; !strings.HasPrefix(p, "rv2-a.pfx2as.gz@2026-11-01#") || !strings.Contains(p, ",rv6-a.pfx2as.gz@") {
		t.Errorf("PrefixData %q; want the previous download by CAIDA's name", p)
	}
	if s.Status().Download != nil {
		t.Error("a downloader with NoFetch")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	cancel()
	<-done
	if n := len(caida.Requests()); n != 0 {
		t.Errorf("%d requests with NoFetch", n)
	}
}
