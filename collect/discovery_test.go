package collect

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/internal/hostcheck"
)

type fakeCollector struct {
	ads        []*classad.ClassAd
	err        error
	adType     string
	constraint string

	mu sync.Mutex
}

func (f *fakeCollector) Query(_ context.Context, adType, constraint string, _ []string) ([]*classad.ClassAd, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adType, f.constraint = adType, constraint
	return f.ads, f.err
}

func daemonAd(name, myType, machine, addr, stream string) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttrString("Name", name)
	ad.InsertAttrString("MyType", myType)
	ad.InsertAttrString("Machine", machine)
	ad.InsertAttrString("MyAddress", addr)
	ad.InsertAttrString("AuditStreamId", stream)
	ad.InsertAttr("AuditSeqHead", 42)
	return ad
}

func noResolve(_ context.Context, host string) ([]string, error) {
	return nil, errors.New("no such host " + host)
}

var noDNS = hostcheck.Lookups{Forward: noResolve, Reverse: noResolve}

// Discovery follows each daemon once, takes the identity from the ad, rejects an address that is
// not the ad's Machine, and keeps static sources whatever the collector says.
func TestDiscovery(t *testing.T) {
	fc := &fakeCollector{ads: []*classad.ClassAd{
		daemonAd("ap1.example.org", "Scheduler", "ap1.example.org", "<ap1.example.org:9618>", "s-ap1"),
		daemonAd("slot2@ep1.example.org", "Machine", "ep1.example.org", "<ep1.example.org:9618>", "s-ep1"),
		daemonAd("slot1@ep1.example.org", "Machine", "ep1.example.org", "<ep1.example.org:9618>", "s-ep1"),
		daemonAd("cm.example.org", "Collector", "cm.example.org", "<10.9.9.9:9618>", "s-cm"),
	}}
	d := &Discovery{Collector: fc, Constraint: `Machine != "x"`, Lookups: noDNS,
		Static: []Source{{Name: "behind-ccb", Address: "<10.0.0.5:9618>", Subsys: "SCHEDD"}}}
	snap, err := d.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fc.adType != "Any" || fc.constraint != `(Machine != "x") && `+DefaultConstraint {
		t.Errorf("query %q %q", fc.adType, fc.constraint)
	}
	ap1, ok := snap.Sources["SCHEDD/ap1.example.org"]
	if !ok || ap1.Host != "ap1.example.org" || ap1.Subsys != "SCHEDD" || ap1.DaemonName != "ap1.example.org" || ap1.HeadSeq != 42 {
		t.Errorf("schedd source %+v", ap1)
	}
	if ep, ok := snap.Sources["STARTD/slot1@ep1.example.org"]; !ok || ep.StreamID != "s-ep1" {
		t.Errorf("startd source %+v (sources %v)", ep, snap.Sources)
	}
	if _, dup := snap.Sources["STARTD/slot2@ep1.example.org"]; dup {
		t.Error("one daemon followed twice")
	}
	if len(snap.Rejected) != 1 || snap.Rejected[0].Reason != RejectHostMismatch {
		t.Errorf("rejected %+v; want the collector whose address is not its Machine", snap.Rejected)
	}
	if s, ok := snap.Sources["behind-ccb"]; !ok || !s.Static {
		t.Errorf("static source %+v", s)
	}

	fc.err = errors.New("collector down")
	snap, err = d.Discover(context.Background())
	if err == nil || snap.Known {
		t.Errorf("a failed query reported Known %t, err %v", snap.Known, err)
	}
	if _, ok := snap.Sources["behind-ccb"]; !ok {
		t.Error("static source lost when the collector failed")
	}
}

// Ads on different hosts never displace each other, whatever AuditStreamId they publish: which
// source a stream belongs to is settled by the sources' own headers.
func TestDiscoveryHostsIndependent(t *testing.T) {
	fc := &fakeCollector{ads: []*classad.ClassAd{
		daemonAd("ap1.example.org", "Scheduler", "ap1.example.org", "<ap1.example.org:9618>", "s-ap1"),
		daemonAd("aaa@other.example.org", "Collector", "other.example.org", "<other.example.org:9618>", "s-ap1"),
	}}
	snap, _ := (&Discovery{Collector: fc, Lookups: noDNS}).Discover(context.Background())
	for _, name := range []string{"SCHEDD/ap1.example.org", "COLLECTOR/aaa@other.example.org"} {
		if _, ok := snap.Sources[name]; !ok {
			t.Errorf("%s not followed; sources %v", name, snap.Sources)
		}
	}
}

// Two ads that give one source name from different addresses are both rejected, every time.
func TestDiscoverySameNameTwoAddresses(t *testing.T) {
	for i := 0; i < 20; i++ {
		fc := &fakeCollector{ads: []*classad.ClassAd{
			daemonAd("slot1@ep1.example.org", "Machine", "ep1.example.org", "<ep1.example.org:9618>", "s-a"),
			daemonAd("slot1@ep1.example.org", "Slot", "ep1.example.org", "<ep1.example.org:9619>", "s-b"),
		}}
		snap, _ := (&Discovery{Collector: fc, Lookups: noDNS}).Discover(context.Background())
		if len(snap.Sources) != 0 || len(snap.Rejected) != 2 || snap.Rejected[0].Reason != RejectAmbiguous {
			t.Fatalf("sources %v, rejected %+v", snap.Sources, snap.Rejected)
		}
	}
}

// An ad's Name must be on its Machine, case-insensitively; two Machines claiming one address are
// both rejected.
func TestDiscoveryNamesAndMachines(t *testing.T) {
	fc := &fakeCollector{ads: []*classad.ClassAd{
		daemonAd("ap1.Example.ORG", "Scheduler", "AP1.example.org", "<ap1.example.org:9618>", "s1"),
		daemonAd("schedd@ap2.example.org", "Scheduler", "ap3.example.org", "<ap3.example.org:9618>", "s2"),
		daemonAd("a@h1.example.org", "Scheduler", "h1.example.org", "<10.0.0.7:9618>", "s3"),
		daemonAd("b@h2.example.org", "Scheduler", "h2.example.org", "<10.0.0.7:9618>", "s4"),
	}}
	both := func(context.Context, string) ([]string, error) { return []string{"10.0.0.7"}, nil }
	snap, _ := (&Discovery{Collector: fc, Lookups: hostcheck.Lookups{Forward: both, SkipReverse: true}}).Discover(context.Background())
	if _, ok := snap.Sources["SCHEDD/ap1.example.org"]; !ok || len(snap.Sources) != 1 {
		t.Errorf("sources %v", snap.Sources)
	}
	reasons := map[string]string{}
	for _, r := range snap.Rejected {
		reasons[r.Name] = r.Reason
	}
	want := map[string]string{
		"SCHEDD/schedd@ap2.example.org": RejectNameMismatch,
		"SCHEDD/a@h1.example.org":       RejectAmbiguous,
		"SCHEDD/b@h2.example.org":       RejectAmbiguous,
	}
	for name, reason := range want {
		if reasons[name] != reason {
			t.Errorf("%s: rejected as %q, want %q (all: %+v)", name, reasons[name], reason, snap.Rejected)
		}
	}
}

// Ads of one daemon are combined before any DNS lookup, and each lookup and the collector query
// are bounded.
func TestDiscoveryCost(t *testing.T) {
	var lookups atomic.Int32
	slow := func(ctx context.Context, _ string) ([]string, error) {
		lookups.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var ads []*classad.ClassAd
	for _, slot := range []string{"slot1", "slot2", "slot3", "slot4"} {
		ads = append(ads, daemonAd(slot+"@ep1.example.org", "Machine", "ep1.example.org", "<10.0.0.1:9618>", "s"))
	}
	d := &Discovery{Collector: &fakeCollector{ads: ads}, Lookups: hostcheck.Lookups{Forward: slow, Reverse: slow},
		LookupTimeout: 50 * time.Millisecond}
	start := time.Now()
	snap, _ := d.Discover(context.Background())
	if n := lookups.Load(); n != 1 {
		t.Errorf("%d lookups for four ads of one daemon", n)
	}
	if len(snap.Rejected) != 1 || time.Since(start) > 5*time.Second {
		t.Errorf("rejected %+v after %v", snap.Rejected, time.Since(start))
	}

	d = &Discovery{Collector: blockingCollector{}, QueryTimeout: 50 * time.Millisecond}
	start = time.Now()
	if _, err := d.Discover(context.Background()); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("a collector that never answers: %v after %v", err, time.Since(start))
	}
}

type blockingCollector struct{}

func (blockingCollector) Query(ctx context.Context, _, _ string, _ []string) ([]*classad.ClassAd, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A discovered ad at a static source's address is that source, followed once.
func TestDiscoveryStaticAddress(t *testing.T) {
	fc := &fakeCollector{ads: []*classad.ClassAd{
		daemonAd("ap9.example.org", "Scheduler", "ap9.example.org",
			"<ap9.example.org:9618?addrs=10.0.0.9-9618&alias=ap9.example.org&sock=schedd_1_2>", "s-ap9"),
		daemonAd("startd@ap9.example.org", "StartDaemon", "ap9.example.org", "<ap9.example.org:9618?sock=startd_1_2>", "s-ap9-startd"),
	}}
	d := &Discovery{Collector: fc, Lookups: noDNS, Static: []Source{
		{Name: "ap9", Address: "<ap9.example.org:9618?sock=schedd_1_2>", Subsys: "SCHEDD"},
		{Name: "ap9-again", Address: "<AP9.example.org:9618?sock=schedd_1_2>", Subsys: "SCHEDD"},
	}}
	snap, err := d.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Sources) != 2 {
		t.Errorf("sources %v; want ap9 and the startd", snap.Sources)
	}
	for _, name := range []string{"ap9", "STARTD/startd@ap9.example.org"} {
		if _, ok := snap.Sources[name]; !ok {
			t.Errorf("%s not followed", name)
		}
	}
	want := []Duplicate{{Name: "SCHEDD/ap9.example.org", Of: "ap9"}, {Name: "ap9-again", Of: "ap9"}}
	if len(snap.Duplicates) != 2 || snap.Duplicates[0] != want[0] || snap.Duplicates[1] != want[1] {
		t.Errorf("duplicates %+v", snap.Duplicates)
	}
}
