// Package asndata keeps the data auditd's network attributes are looked up in (package ingest,
// ASNEnricher): the RouteViews prefix-to-AS files and CAIDA's AS Organizations file, downloaded
// and kept current by golang-ccb's asn package, or files an administrator supplies. It loads them
// at once from what is on disk, and again whenever a download installs a newer file or the
// settings change. Without data, records are stored without network attributes; nothing waits
// for it.
//
// Only these files are read: no address is looked up in DNS or sent to any service.
package asndata

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bbockelm/golang-ccb/asn"

	"github.com/bbockelm/golang-auditd/ingest"
)

// Settings say where the data comes from.
type Settings struct {
	// Download is what auditd downloads, and where it keeps it.
	Download asn.Config
	// NoFetch loads the files Download keeps, but downloads nothing: for when a setting the
	// downloads need cannot be used.
	NoFetch bool
	// Files are prefix-to-AS files of the administrator's (IPv4, IPv6, or both), loaded with the
	// downloaded ones.
	Files []string
	// OrgFile is an AS Organizations file of the administrator's, used in place of a downloaded
	// one.
	OrgFile string
}

// Active reports whether there is any data to load.
func (s Settings) Active() bool { return s.Download.Active() || len(s.Files) > 0 || s.OrgFile != "" }

func (s Settings) equal(o Settings) bool {
	return s.Download == o.Download && s.NoFetch == o.NoFetch && slices.Equal(s.Files, o.Files) && s.OrgFile == o.OrgFile
}

// Describe says where the data comes from, for a log line.
func (s Settings) Describe() string {
	var parts []string
	switch {
	case s.Download.Active() && s.NoFetch:
		parts = append(parts, "the files already downloaded into "+s.Download.Dir+", not downloading")
	case s.Download.Active():
		parts = append(parts, s.Download.Describe())
	}
	if len(s.Files) > 0 {
		parts = append(parts, "prefix-to-AS files "+strings.Join(s.Files, ","))
	}
	if s.OrgFile != "" {
		parts = append(parts, "AS organizations file "+s.OrgFile)
	}
	if len(parts) == 0 {
		return "no ASN data"
	}
	return strings.Join(parts, "; ")
}

// User-Agent of auditd's downloads.
const (
	Product       = "htcondor-auditd"
	ProductURL    = "https://github.com/bbockelm/golang-auditd"
	ProductModule = "github.com/bbockelm/golang-auditd"
)

// DirName is the directory under SPOOL the downloads are kept in by default.
const DirName = "htcondor-auditd-asn"

// Options are what a Service needs besides its Settings. The zero value is usable.
type Options struct {
	Logger *slog.Logger // nil is slog.Default()
	// Client, Now and RandN are the downloader's (asn.Options); nil means its defaults.
	Client *http.Client
	Now    func() time.Time
	RandN  func(int64) int64
}

// Service loads the data into an enricher, and runs the downloads.
type Service struct {
	enricher *ingest.ASNEnricher
	log      *slog.Logger
	opts     Options
	reload   chan struct{}

	// mu guards everything below, and serializes loads.
	mu       sync.Mutex
	cfg      Settings
	dl       *asn.Downloader
	stopDL   func()
	bg       context.Context // Run's, nil before
	prefixes asn.Loader
	orgs     asn.OrgLoader
	// waitingLogged: that there is no prefix-to-AS data yet has been logged.
	waitingLogged bool
	// prefixTable and orgTable are the tables in the enricher.
	prefixTable *asn.Table
	orgTable    *asn.OrgTable
}

// New returns a Service that sets e's data. It loads nothing until Configure.
func New(e *ingest.ASNEnricher, opts Options) *Service {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Service{enricher: e, log: opts.Logger, opts: opts, reload: make(chan struct{}, 1)}
}

// Configure applies settings: it loads what is on disk, and restarts the downloads if they
// changed. It may be called before or after Run, and again on every reconfigure.
func (s *Service) Configure(cfg Settings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := !cfg.equal(s.cfg)
	if changed && (cfg.Download != s.cfg.Download || cfg.NoFetch != s.cfg.NoFetch) {
		d := cfg.Download
		if cfg.NoFetch {
			d = asn.Config{}
		}
		s.restartDownloadsLocked(d)
	}
	if changed {
		s.log.Info("ASN data: " + cfg.Describe())
		// New sources start afresh: the last load of either kind may be of files no longer
		// named.
		s.prefixes.Reset()
		s.orgs.Reset()
		s.waitingLogged = false
	}
	s.cfg = cfg
	s.loadLocked()
}

func (s *Service) restartDownloadsLocked(d asn.Config) {
	if s.stopDL != nil {
		s.stopDL()
		s.stopDL = nil
	}
	s.dl = nil
	if !d.Active() {
		return
	}
	s.dl = asn.NewDownloader(d, asn.Options{Product: Product, ProductURL: ProductURL, ProductModule: ProductModule,
		Logger: s.log, Client: s.opts.Client, Now: s.opts.Now, RandN: s.opts.RandN, OnInstall: s.notify})
	if s.bg != nil {
		s.stopDL = s.dl.Start(s.bg)
	}
}

// notify asks for a reload; it does not block.
func (s *Service) notify() {
	select {
	case s.reload <- struct{}{}:
	default:
	}
}

// Run runs the downloads, and the reloads that follow them, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	s.bg = ctx
	if s.dl != nil {
		s.stopDL = s.dl.Start(ctx)
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.stopDL != nil {
			s.stopDL()
			s.stopDL = nil
		}
		s.bg = nil
		s.mu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.reload:
			s.mu.Lock()
			s.loadLocked()
			s.mu.Unlock()
		}
	}
}

// Status is what the data in use is, for a status line or a test.
type Status struct {
	PrefixData, OrgData string
	Download            *asn.Status // nil when nothing is downloaded
}

// Status reports the data in use and the downloads.
func (s *Service) Status() Status {
	var st Status
	if d := s.enricher.Data(); d != nil {
		st.PrefixData, st.OrgData = d.PrefixData, d.OrgData
	}
	s.mu.Lock()
	dl := s.dl
	s.mu.Unlock()
	if dl != nil {
		ds := dl.Status()
		st.Download = &ds
	}
	return st
}

// loadLocked loads the files the settings name and puts what loaded in the enricher.
func (s *Service) loadLocked() {
	cfg := s.cfg
	// What the downloader installed names the files that came from it. Its own record is current
	// the moment a file is installed; the state file on disk only once the attempt ends.
	installed := map[string]asn.FileStatus{}
	switch {
	case s.dl != nil:
		installed = s.dl.Status().Files
	case cfg.Download.Active():
		var err error
		if installed, err = asn.Installed(cfg.Download.Dir); err != nil {
			s.log.Warn("ASN download state not read; downloaded files are named by their paths", "error", err)
		}
	}
	prefixes, prefixID := s.loadPrefixesLocked(cfg, installed)
	orgs, orgID := s.loadOrgsLocked(cfg, installed)
	// The names can change with the tables unchanged: a file loaded just after it was installed,
	// before the downloader recorded it, was named by its path.
	var curPrefixID, curOrgID string
	if d := s.enricher.Data(); d != nil {
		curPrefixID, curOrgID = d.PrefixData, d.OrgData
	}
	if prefixes == s.prefixTable && orgs == s.orgTable &&
		(prefixes == nil || prefixID == curPrefixID && orgID == curOrgID) {
		return
	}
	s.prefixTable, s.orgTable = prefixes, orgs
	if prefixes == nil {
		s.enricher.Set(nil)
		return
	}
	s.enricher.Set(&ingest.ASNData{Prefixes: prefixes, PrefixData: prefixID, Orgs: orgs, OrgData: orgID})
}

// loadPrefixesLocked loads the prefix-to-AS files. It tries, in order: the administrator's files
// with the current downloads; with the previous downloads in their place; the downloads alone,
// current then previous; and the administrator's files alone, so that one source that does not
// load does not keep the other out. If none loads, the table loaded before stays.
func (s *Service) loadPrefixesLocked(cfg Settings, installed map[string]asn.FileStatus) (*asn.Table, string) {
	var cur, prev []string
	if cfg.Download.Prefixes {
		cur, prev = asn.PrefixFiles(cfg.Download.Dir)
	}
	admin := cfg.Files
	var candidates [][]string
	add := func(paths []string) {
		if len(paths) > 0 && !slices.ContainsFunc(candidates, func(c []string) bool { return slices.Equal(c, paths) }) {
			candidates = append(candidates, paths)
		}
	}
	add(append(slices.Clone(admin), cur...))
	if prev != nil {
		add(append(slices.Clone(admin), prev...))
	}
	if len(admin) > 0 {
		add(cur)
		add(prev)
		add(admin)
	}
	if len(candidates) == 0 {
		if !s.waitingLogged && cfg.Active() {
			s.waitingLogged = true
			s.log.Warn("no prefix-to-AS data yet; records are stored without network attributes until it is loaded",
				"source", cfg.Describe())
		}
		return nil, ""
	}
	var errs []error
	for i, paths := range candidates {
		t, err := s.prefixes.Load(paths)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if t != s.prefixTable {
			i2 := t.Info()
			s.log.Info("prefix-to-AS data loaded", "files", strings.Join(paths, ","), "prefixes_v4", i2.PrefixesV4,
				"prefixes_v6", i2.PrefixesV6, "skipped_lines", i2.Skipped, "data", s.dataID(t, installed))
		}
		if i > 0 {
			s.log.Warn("prefix-to-AS files did not all load; using the ones that did", "error", errors.Join(errs...),
				"files", strings.Join(paths, ","))
			s.recheck(asn.JobPrefixes, cur, paths)
		}
		return t, s.dataID(t, installed)
	}
	s.recheck(asn.JobPrefixes, cur, nil)
	if s.prefixTable != nil {
		s.log.Error("prefix-to-AS data not reloaded; keeping the data in use", "error", errors.Join(errs...))
	} else {
		s.log.Error("prefix-to-AS data not loaded; records are stored without network attributes",
			"error", errors.Join(errs...))
	}
	return s.prefixTable, s.dataID(s.prefixTable, installed)
}

// loadOrgsLocked loads the AS Organizations file: the administrator's, else the download (or the
// previous download, when the current one does not load).
func (s *Service) loadOrgsLocked(cfg Settings, installed map[string]asn.FileStatus) (*asn.OrgTable, string) {
	var paths []string
	switch {
	case cfg.OrgFile != "":
		paths = []string{cfg.OrgFile}
	case cfg.Download.Orgs:
		cur, prev := asn.OrgFiles(cfg.Download.Dir)
		paths = slices.Concat(cur, prev)
	}
	if len(paths) == 0 {
		return nil, ""
	}
	t, fresh, errs := s.orgs.Load(paths)
	if len(errs) > 0 {
		if cfg.OrgFile == "" {
			s.recheck(asn.JobOrgs, nil, nil)
		}
		if t != nil {
			s.log.Warn("AS organization file did not load; using the previous one", "error", errors.Join(errs...),
				"file", t.Info().File.Path)
		} else {
			s.log.Error("AS organization data not loaded; records are stored without organization names",
				"error", errors.Join(errs...))
		}
	}
	if t == nil {
		return nil, ""
	}
	i := t.Info()
	id := fileID(i.File, installed[asn.DatasetOrg])
	if fresh {
		s.log.Info("AS organization data loaded", "file", i.File.Path, "asns", i.ASNs, "orgs", i.Orgs,
			"skipped_records", i.Skipped, "data", id)
	}
	return t, id
}

// recheck asks the downloader to check job again soon, when a current download is not among the
// files that loaded.
func (s *Service) recheck(job string, cur, loaded []string) {
	if s.dl == nil {
		return
	}
	for _, c := range cur {
		if !slices.Contains(loaded, c) {
			s.dl.Recheck(job)
			return
		}
	}
	if job == asn.JobOrgs {
		s.dl.Recheck(job)
	}
}

// dataID names the files t was read from (ingest.DatasetID), comma separated.
func (s *Service) dataID(t *asn.Table, installed map[string]asn.FileStatus) string {
	if t == nil {
		return ""
	}
	var ids []string
	for _, f := range t.Info().Files {
		ids = append(ids, fileID(f, installed[asn.DatasetV4], installed[asn.DatasetV6]))
	}
	return strings.Join(ids, ",")
}

// fileID names a loaded file: by the name and date its download recorded, when it is one of the
// downloads given or the previous copy of one (by SHA-256); else by its own name and
// modification time.
func fileID(f asn.File, downloads ...asn.FileStatus) string {
	for _, dl := range downloads {
		for _, c := range []*asn.FileStatus{&dl, dl.Previous} {
			if c == nil || c.SHA256 == "" || c.SHA256 != f.SHA256 {
				continue
			}
			made := c.Generated
			if made.IsZero() {
				made = f.ModTime
			}
			return ingest.DatasetID(c.Source, made, f.SHA256)
		}
	}
	return ingest.DatasetID(filepath.Base(f.Path), f.ModTime, f.SHA256)
}

// Citation is the text CAIDA's Acceptable Use Agreement asks a publication that uses the data to
// cite it with, from the datasets' catalog pages; <date range used> is the dates of the files the
// published records name (ASNPrefixData, ASNOrgData). The agreement also asks that such
// publications be reported to CAIDA (CitationReport).
const Citation = "Routeviews Prefix to AS mappings Dataset for IPv4 and IPv6, " +
	"https://www.caida.org/catalog/datasets/routeviews-prefix2as/\n" +
	"The CAIDA UCSD AS to Organization Mapping Dataset, <date range used>, " +
	"https://www.caida.org/data/as_organizations/\n"

// CitationReport is where publications using CAIDA's data are reported.
const CitationReport = "https://www.caida.org/catalog/datasets/publications/report-publication"

// ErrNoDir is a download with no directory to keep the files in.
var ErrNoDir = errors.New("no directory to keep the downloads in")

// DefaultDir is the download directory under spool; ErrNoDir when spool is not an absolute path.
func DefaultDir(spool string) (string, error) {
	if spool == "" || !filepath.IsAbs(spool) {
		return "", fmt.Errorf("SPOOL %q: %w", spool, ErrNoDir)
	}
	return filepath.Join(spool, DirName), nil
}
