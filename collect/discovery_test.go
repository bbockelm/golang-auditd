package collect

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
)

type fakeCollector struct {
	ads        []*classad.ClassAd
	err        error
	adType     string
	constraint string

	mu      sync.Mutex
	queries int
}

func (f *fakeCollector) Query(_ context.Context, adType, constraint string, _ []string) ([]*classad.ClassAd, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adType, f.constraint = adType, constraint
	f.queries++
	return f.ads, f.err
}

func (f *fakeCollector) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries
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

// Discovery follows each stream once, takes the identity from the ad, rejects an address that is
// not the ad's Machine, and keeps static sources whatever the collector says.
func TestDiscovery(t *testing.T) {
	fc := &fakeCollector{ads: []*classad.ClassAd{
		daemonAd("ap1.example.org", "Scheduler", "ap1.example.org", "<ap1.example.org:9618>", "s-ap1"),
		daemonAd("slot2@ep1.example.org", "Machine", "ep1.example.org", "<ep1.example.org:9618>", "s-ep1"),
		daemonAd("slot1@ep1.example.org", "Machine", "ep1.example.org", "<ep1.example.org:9618>", "s-ep1"),
		daemonAd("cm.example.org", "Collector", "cm.example.org", "<10.9.9.9:9618>", "s-cm"),
	}}
	d := &Discovery{Collector: fc, Constraint: `Machine != "x"`, Resolve: noResolve,
		Static: []Source{{Name: "behind-ccb", Address: "<10.0.0.5:9618>", Subsys: "SCHEDD"}}}
	snap, err := d.Discover(context.Background(), nil)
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
		t.Error("one stream followed twice")
	}
	if len(snap.Rejected) != 1 || snap.Rejected[0].Reason != RejectHostMismatch {
		t.Errorf("rejected %+v; want the collector whose address is not its Machine", snap.Rejected)
	}
	if s, ok := snap.Sources["behind-ccb"]; !ok || !s.Static {
		t.Errorf("static source %+v", s)
	}

	fc.err = errors.New("collector down")
	snap, err = d.Discover(context.Background(), nil)
	if err == nil || snap.Known {
		t.Errorf("a failed query reported Known %t, err %v", snap.Known, err)
	}
	if _, ok := snap.Sources["behind-ccb"]; !ok {
		t.Error("static source lost when the collector failed")
	}
}

// A daemon listed statically and also found in the collector is followed once, as the static
// source: matched by its address (whatever other sinful parameters each carries), or by the
// stream the static source is known to serve.
func TestDiscoveryStaticAndDiscoveredOnce(t *testing.T) {
	fc := &fakeCollector{ads: []*classad.ClassAd{
		// Same daemon as static "ap9", by address: the ad's sinful carries more parameters.
		daemonAd("ap9.example.org", "Scheduler", "ap9.example.org",
			"<ap9.example.org:9618?addrs=10.0.0.9-9618&alias=ap9.example.org&sock=schedd_1_2>", "s-ap9"),
		// Same daemon as static "cm", by the stream its cursor names; reached under another address.
		daemonAd("cm.example.org", "Collector", "cm.example.org", "<cm.example.org:9618>", "s-cm"),
		// A different daemon on ap9: another shared-port socket.
		daemonAd("startd@ap9.example.org", "StartDaemon", "ap9.example.org", "<ap9.example.org:9618?sock=startd_1_2>", "s-ap9-startd"),
	}}
	d := &Discovery{Collector: fc, Resolve: noResolve, Static: []Source{
		{Name: "ap9", Address: "<ap9.example.org:9618?sock=schedd_1_2>", Subsys: "SCHEDD"},
		{Name: "cm", Address: "<10.1.1.1:9618>", Subsys: "COLLECTOR"},
		{Name: "ap9-again", Address: "<AP9.example.org:9618?sock=schedd_1_2>", Subsys: "SCHEDD"},
	}}
	snap, err := d.Discover(context.Background(), map[string]string{"cm": "s-cm"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"SCHEDD/ap9.example.org", "COLLECTOR/cm.example.org", "ap9-again"} {
		if _, followed := snap.Sources[name]; followed {
			t.Errorf("%s followed beside the source that reaches the same daemon", name)
		}
	}
	for _, name := range []string{"ap9", "cm", "STARTD/startd@ap9.example.org"} {
		if _, ok := snap.Sources[name]; !ok {
			t.Errorf("%s not followed (sources %v)", name, snap.Sources)
		}
	}
	if len(snap.Sources) != 3 {
		t.Errorf("%d sources, want 3: %v", len(snap.Sources), snap.Sources)
	}
	want := map[string]Duplicate{
		"COLLECTOR/cm.example.org": {Name: "COLLECTOR/cm.example.org", Of: "cm", By: "stream"},
		"SCHEDD/ap9.example.org":   {Name: "SCHEDD/ap9.example.org", Of: "ap9", By: "address"},
		"ap9-again":                {Name: "ap9-again", Of: "ap9", By: "address"},
	}
	if len(snap.Duplicates) != len(want) {
		t.Fatalf("duplicates %+v", snap.Duplicates)
	}
	for _, dup := range snap.Duplicates {
		if want[dup.Name] != dup {
			t.Errorf("duplicate %+v, want %+v", dup, want[dup.Name])
		}
	}

	// Before the static "cm" has a known stream, only its address could match: the discovered ad
	// at another address is followed, and the next pass, with the stream known, drops it.
	snap, err = d.Discover(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Sources["COLLECTOR/cm.example.org"]; !ok {
		t.Error("with no stream known for the static source, the discovered collector should be followed")
	}
}
