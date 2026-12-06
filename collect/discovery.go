package collect

import (
	"context"
	"fmt"
	"sort"
	"strings"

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
	RejectHostMismatch = "host_mismatch"
	RejectNoAddress    = "no_address"
)

// Duplicate is a source not followed because another source reaches the same daemon.
type Duplicate struct {
	Name string // the source dropped
	Of   string // the source followed instead
	By   string // "address" or "stream"
}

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
	// Resolve looks up a host name for host validation; nil means the system resolver.
	Resolve hostcheck.Resolver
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

// Discover runs one pass. streams gives the stream each static source is known to serve (from its
// cursor), by source name; a discovered ad publishing one of those streams, or reachable at a
// static source's address, is the same daemon and is not followed a second time. Discover returns
// an error only when the collector could not be asked; static sources are in the snapshot either
// way.
func (d *Discovery) Discover(ctx context.Context, streams map[string]string) (Snapshot, error) {
	snap := Snapshot{Sources: map[string]Source{}, Known: true}

	// Static sources first: they win over a discovered ad for the same daemon.
	static := append([]Source(nil), d.Static...)
	sort.Slice(static, func(i, j int) bool { return static[i].Name < static[j].Name })
	byEndpoint := map[string]string{}
	byStream := map[string]string{}
	for _, s := range static {
		s.Static = true
		ep := hostcheck.Endpoint(s.Address)
		if prev, dup := byEndpoint[ep]; dup {
			snap.Duplicates = append(snap.Duplicates, Duplicate{Name: s.Name, Of: prev, By: "address"})
			continue
		}
		byEndpoint[ep] = s.Name
		sid := streams[s.Name]
		if sid == "" {
			sid = s.StreamID
		}
		if sid != "" {
			byStream[sid] = s.Name
		}
		snap.Sources[s.Name] = s
	}

	var err error
	if d.Collector != nil {
		constraint := DefaultConstraint
		if c := strings.TrimSpace(d.Constraint); c != "" && c != DefaultConstraint {
			constraint = "(" + c + ") && " + DefaultConstraint
		}
		ads, qerr := d.Collector.Query(ctx, "Any", constraint, sourceProjection)
		if qerr != nil {
			snap.Known, err = false, fmt.Errorf("querying the collector: %w", qerr)
		}
		// One journal can be published in several ads (a startd's slots): keep one per stream,
		// the lowest name, so the choice is stable.
		discovered := map[string]Source{}
		for _, ad := range ads {
			s, rej, ok := d.sourceOf(ctx, ad)
			if rej != nil {
				snap.Rejected = append(snap.Rejected, *rej)
			}
			if !ok {
				continue
			}
			if prev, dup := discovered[s.StreamID]; !dup || s.Name < prev.Name {
				discovered[s.StreamID] = s
			}
		}
		for _, s := range discovered {
			if of, dup := byStream[s.StreamID]; dup {
				snap.Duplicates = append(snap.Duplicates, Duplicate{Name: s.Name, Of: of, By: "stream"})
				continue
			}
			if of, dup := byEndpoint[hostcheck.Endpoint(s.Address)]; dup {
				snap.Duplicates = append(snap.Duplicates, Duplicate{Name: s.Name, Of: of, By: "address"})
				continue
			}
			if _, clash := snap.Sources[s.Name]; clash {
				// A static source already has this name.
				snap.Duplicates = append(snap.Duplicates, Duplicate{Name: s.Name, Of: s.Name, By: "name"})
				continue
			}
			snap.Sources[s.Name] = s
		}
	}
	sort.Slice(snap.Rejected, func(i, j int) bool { return snap.Rejected[i].Name < snap.Rejected[j].Name })
	sort.Slice(snap.Duplicates, func(i, j int) bool { return snap.Duplicates[i].Name < snap.Duplicates[j].Name })
	return snap, err
}

// sourceOf reads one collector ad. ok is false for an ad that is not followed; rej says why when
// it is a rejection rather than an ad that is not a source at all.
func (d *Discovery) sourceOf(ctx context.Context, ad *classad.ClassAd) (s Source, rej *Rejection, ok bool) {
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
	if s.Address == "" {
		return s, &Rejection{Name: s.Name, Reason: RejectNoAddress, Detail: "the ad has no MyAddress"}, false
	}
	if why, valid := hostcheck.Validate(ctx, s.Address, s.Host, d.Resolve); !valid {
		return s, &Rejection{Name: s.Name, Address: s.Address, Reason: RejectHostMismatch, Detail: why}, false
	}
	return s, nil, true
}
