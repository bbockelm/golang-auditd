package collect

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htcondor "github.com/htcondor/golang-htcondor"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
)

// Source is one daemon whose audit journal is followed.
type Source struct {
	// Name is the source's key: its audit_sources row. A discovered source is
	// "<Subsys>/<DaemonName>", the name lowercased; a static one is its configured name.
	Name    string
	Address string
	// Host, Subsys and DaemonName are the identity written into every row from this source.
	Host       string
	Subsys     string
	DaemonName string
	// Static marks a source the administrator listed (AUDITD_SOURCES). Its identity is
	// configuration; it skips host validation.
	Static bool
	// TokenFile, for a static source, is the only token offered to it; "" means
	// AUDITD_TOKEN_FILE's.
	TokenFile string
	// StreamID, HeadSeq and OldestSeq are what the collector ad last said (AuditStreamId,
	// AuditSeqHead, AuditSeqOldest); zero for a static source.
	StreamID  string
	HeadSeq   int64
	OldestSeq int64
}

func (s Source) identity() ingest.Identity {
	return ingest.Identity{Source: s.Name, Host: s.Host, Subsys: s.Subsys, DaemonName: s.DaemonName}
}

// sameIdentity reports whether a running source can keep following under what discovery now says.
func (s Source) sameIdentity(o Source) bool {
	return s.Address == o.Address && s.Static == o.Static && s.Host == o.Host && s.Subsys == o.Subsys &&
		s.DaemonName == o.DaemonName
}

// DefaultConstraint selects every daemon that publishes an audit stream.
const DefaultConstraint = "AuditStreamId =!= undefined"

// Rejection is a collector ad that was not followed, and why.
type Rejection struct {
	Name    string
	Address string
	Reason  string // RejectHostMismatch | RejectNoAddress
	Detail  string
}

// Rejection reasons (also the rejected_sources_total label).
const (
	RejectHostMismatch = "host_mismatch" // the ad's address is not on its Machine
	RejectNameMismatch = "name_mismatch" // the ad's Name is not on its Machine
	RejectNoAddress    = "no_address"
	// RejectAmbiguous: two ads give the same source name, or two hosts' ads give one address.
	// Neither is followed.
	RejectAmbiguous = "ambiguous"
)

// Duplicate is a discovered source not followed because a static source has its address.
type Duplicate struct {
	Name string // the source dropped
	Of   string // the static source followed instead
}

// Default bounds on discovery's calls.
const (
	DefaultQueryTimeout  = 60 * time.Second
	DefaultLookupTimeout = 5 * time.Second
)

// CollectorQuerier answers a collector query.
type CollectorQuerier interface {
	Query(ctx context.Context, adType, constraint string, projection []string) ([]*classad.ClassAd, error)
}

// PoolCollector queries the collector at Address with the process's HTCondor security
// configuration.
type PoolCollector struct {
	Address string
}

// Query returns every matching ad, projected. The limit is explicitly unlimited: the client's
// default caps a query at 50 ads, and a source list silently cut at 50 would read the rest as
// absent.
func (p PoolCollector) Query(ctx context.Context, adType, constraint string, projection []string) ([]*classad.ClassAd, error) {
	ads, _, err := htcondor.NewCollector(p.Address).QueryAdsWithOptions(ctx, adType, constraint,
		&htcondor.QueryOptions{Limit: -1, Projection: projection})
	return ads, err
}

// Discovery finds audit sources: daemons whose collector ads match Constraint, plus Static.
type Discovery struct {
	// Collector answers the constraint; nil means static sources only.
	Collector CollectorQuerier
	// Constraint selects daemon ads of any type; it is ANDed with DefaultConstraint.
	Constraint string
	Static     []Source
	// Lookups are the DNS lookups that check a discovered ad's address belongs to its Machine
	// (system resolver by default, forward and reverse).
	Lookups hostcheck.Lookups
	// QueryTimeout bounds the collector query and LookupTimeout each ad's DNS lookups (0: the
	// defaults).
	QueryTimeout  time.Duration
	LookupTimeout time.Duration
}

// Snapshot is one discovery pass. Known is false when the collector could not be asked: absence
// from Sources then says nothing about the pool.
type Snapshot struct {
	Sources    map[string]Source
	Known      bool
	Rejected   []Rejection
	Duplicates []Duplicate
}

var sourceProjection = []string{"Name", "MyType", "Machine", "MyAddress", "AuditStreamId", "AuditSeqHead", "AuditSeqOldest"}

// subsysOf maps a daemon ad's MyType to the subsystem name its journal records.
var subsysOf = map[string]string{
	"scheduler":    "SCHEDD",
	"daemonmaster": "MASTER",
	"collector":    "COLLECTOR",
	"negotiator":   "NEGOTIATOR",
	"machine":      "STARTD",
	"slot":         "STARTD",
	"startdaemon":  "STARTD",
	"htcondordb":   "HTCONDORDB",
	"credd":        "CREDD",
}

// SubsysOf returns the subsystem of a daemon ad's MyType: the known ones mapped, any other
// uppercased.
func SubsysOf(myType string) string {
	if s, ok := subsysOf[strings.ToLower(myType)]; ok {
		return s
	}
	return strings.ToUpper(myType)
}

// Discover runs one pass. It returns an error only when the collector could not be asked;
// static sources are in the snapshot either way.
//
// A discovered ad is followed only when its Name is on its Machine and its address is too (by
// name, or by forward and reverse DNS). Ads are combined before any DNS lookup: the ads of one
// daemon (a startd's slots) share an address and Machine and are followed once, under the lowest
// name; two ads giving one source name from different addresses, or two Machines claiming one
// address, are rejected, all of them. An ad at a static source's address is that source.
// Discovery never compares streams: which source a stream belongs to is settled when a source's
// own AUDIT_READ header names it.
func (d *Discovery) Discover(ctx context.Context) (Snapshot, error) {
	snap, staticAt := d.static()

	var err error
	if d.Collector != nil {
		var ads []*classad.ClassAd
		ads, err = d.query(ctx)
		if err != nil {
			snap.Known = false
		}
		cands := d.candidates(ads, &snap)
		for _, s := range cands {
			if of, dup := staticAt[hostcheck.Endpoint(s.Address)]; dup {
				snap.Duplicates = append(snap.Duplicates, Duplicate{Name: s.Name, Of: of})
				continue
			}
			if _, clash := snap.Sources[s.Name]; clash {
				snap.Rejected = append(snap.Rejected, Rejection{Name: s.Name, Address: s.Address, Reason: RejectAmbiguous,
					Detail: "a static source has this name"})
				continue
			}
			lctx, cancel := context.WithTimeout(ctx, orDefault(d.LookupTimeout, DefaultLookupTimeout))
			why, valid := hostcheck.Validate(lctx, s.Address, s.Host, d.Lookups)
			cancel()
			if !valid {
				snap.Rejected = append(snap.Rejected, Rejection{Name: s.Name, Address: s.Address, Reason: RejectHostMismatch, Detail: why})
				continue
			}
			snap.Sources[s.Name] = s
		}
	}
	sort.Slice(snap.Rejected, func(i, j int) bool {
		if snap.Rejected[i].Name != snap.Rejected[j].Name {
			return snap.Rejected[i].Name < snap.Rejected[j].Name
		}
		return snap.Rejected[i].Address < snap.Rejected[j].Address
	})
	sort.Slice(snap.Duplicates, func(i, j int) bool { return snap.Duplicates[i].Name < snap.Duplicates[j].Name })
	return snap, err
}

// StaticSnapshot returns a snapshot of the static sources alone, with no collector query. Known is false:
// it says nothing about discovered sources.
func (d *Discovery) StaticSnapshot() Snapshot {
	snap, _ := d.static()
	snap.Known = false
	return snap
}

// static lists the static sources, one per address, and the address each is at.
func (d *Discovery) static() (Snapshot, map[string]string) {
	snap := Snapshot{Sources: map[string]Source{}, Known: true}
	static := append([]Source(nil), d.Static...)
	sort.Slice(static, func(i, j int) bool { return static[i].Name < static[j].Name })
	staticAt := map[string]string{}
	for _, s := range static {
		s.Static = true
		ep := hostcheck.Endpoint(s.Address)
		if prev, dup := staticAt[ep]; dup {
			snap.Duplicates = append(snap.Duplicates, Duplicate{Name: s.Name, Of: prev})
			continue
		}
		staticAt[ep] = s.Name
		snap.Sources[s.Name] = s
	}

	return snap, staticAt
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (d *Discovery) query(ctx context.Context) ([]*classad.ClassAd, error) {
	constraint := DefaultConstraint
	if c := strings.TrimSpace(d.Constraint); c != "" && c != DefaultConstraint {
		constraint = "(" + c + ") && " + DefaultConstraint
	}
	qctx, cancel := context.WithTimeout(ctx, orDefault(d.QueryTimeout, DefaultQueryTimeout))
	defer cancel()
	ads, err := d.Collector.Query(qctx, "Any", constraint, sourceProjection)
	if err != nil {
		return ads, fmt.Errorf("querying the collector: %w", err)
	}
	return ads, nil
}

// candidates reads the ads and combines them, with no DNS lookup: one per daemon, sorted by name.
func (d *Discovery) candidates(ads []*classad.ClassAd, snap *Snapshot) []Source {
	byName := map[string][]Source{}
	for _, ad := range ads {
		s, rej, ok := sourceOf(ad)
		if rej != nil {
			snap.Rejected = append(snap.Rejected, *rej)
		}
		if ok {
			byName[s.Name] = append(byName[s.Name], s)
		}
	}
	// One source name, one address.
	byDaemon := map[string][]Source{}
	for name, ss := range byName {
		ep := hostcheck.Endpoint(ss[0].Address)
		same := true
		for _, s := range ss[1:] {
			same = same && hostcheck.Endpoint(s.Address) == ep && strings.EqualFold(s.Host, ss[0].Host)
		}
		if !same {
			for _, s := range ss {
				snap.Rejected = append(snap.Rejected, Rejection{Name: name, Address: s.Address, Reason: RejectAmbiguous,
					Detail: fmt.Sprintf("%d ads give this source name from different addresses", len(ss))})
			}
			continue
		}
		byDaemon[ep] = append(byDaemon[ep], ss[0])
	}
	// One address, one Machine; one source for all its ads.
	var out []Source
	for ep, ss := range byDaemon {
		sort.Slice(ss, func(i, j int) bool { return ss[i].Name < ss[j].Name })
		host := strings.ToLower(ss[0].Host)
		ambiguous := false
		for _, s := range ss[1:] {
			ambiguous = ambiguous || strings.ToLower(s.Host) != host
		}
		if ambiguous {
			for _, s := range ss {
				snap.Rejected = append(snap.Rejected, Rejection{Name: s.Name, Address: s.Address, Reason: RejectAmbiguous,
					Detail: "ads with different Machines give the address " + ep})
			}
			continue
		}
		out = append(out, ss[0])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// sourceOf reads one collector ad. ok is false for an ad that is not followed; rej says why when
// it is a rejection rather than an ad that is not a source at all.
func sourceOf(ad *classad.ClassAd) (s Source, rej *Rejection, ok bool) {
	name, _ := ad.EvaluateAttrString("Name")
	myType, _ := ad.EvaluateAttrString("MyType")
	s.Address, _ = ad.EvaluateAttrString("MyAddress")
	s.StreamID, _ = ad.EvaluateAttrString("AuditStreamId")
	s.HeadSeq, _ = ad.EvaluateAttrInt("AuditSeqHead")
	s.OldestSeq, _ = ad.EvaluateAttrInt("AuditSeqOldest")
	if name == "" || s.StreamID == "" {
		return s, nil, false
	}
	s.DaemonName = name
	s.Subsys = SubsysOf(myType)
	s.Host, _ = ad.EvaluateAttrString("Machine")
	if s.Host == "" {
		s.Host = hostcheck.HostPart(name)
	}
	s.Name = s.Subsys + "/" + strings.ToLower(name)
	if !strings.EqualFold(hostcheck.HostPart(name), s.Host) {
		return s, &Rejection{Name: s.Name, Address: s.Address, Reason: RejectNameMismatch,
			Detail: fmt.Sprintf("the Name %q is not on the Machine %q", name, s.Host)}, false
	}
	if s.Address == "" {
		return s, &Rejection{Name: s.Name, Reason: RejectNoAddress, Detail: "the ad has no MyAddress"}, false
	}
	return s, nil, true
}
