package inventory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/store"
)

func TestParseCondorVersion(t *testing.T) {
	cases := []struct {
		in   string
		want CondorVersion
	}{
		{"$CondorVersion: 24.0.5 2024-03-01 BuildID: 718520 PackageID: 24.0.5-1 GitSHA: 1a2b3c $",
			CondorVersion{Version: "24.0.5", Date: "2024-03-01", BuildID: "718520", PackageID: "24.0.5-1", GitSHA: "1a2b3c"}},
		{"$CondorVersion: 25.4.0 BuildID: golang-htcondor-v0.29.7-abc1234 $",
			CondorVersion{Version: "25.4.0", BuildID: "golang-htcondor-v0.29.7-abc1234"}},
		{"$CondorVersion: 8.8.17 Jan 04 2022 BuildID: 556 $", CondorVersion{Version: "8.8.17", Date: "Jan", BuildID: "556"}},
		{"garbage", CondorVersion{}},
		{"", CondorVersion{}},
	}
	for _, c := range cases {
		if got := ParseCondorVersion(c.in); got != c.want {
			t.Errorf("ParseCondorVersion(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
	if !IsGo("golang-htcondor-v0.29.7") || IsGo("718520") {
		t.Error("IsGo")
	}
}

func TestParsePlatform(t *testing.T) {
	cases := map[string]Platform{
		"$CondorPlatform: x86_64_AlmaLinux9 $":  {Arch: "x86_64", OS: "AlmaLinux9"},
		"$CondorPlatform: X86_64-CentOS_7.9 $":  {Arch: "X86_64", OS: "CentOS_7.9"},
		"$CondorPlatform: aarch64_Ubuntu22 $":   {Arch: "aarch64", OS: "Ubuntu22"},
		"$CondorPlatform: amd64_linux $":        {Arch: "amd64", OS: "linux"},
		"$CondorPlatform: ppc64le_AlmaLinux8 $": {Arch: "ppc64le", OS: "AlmaLinux8"},
		"":                                      {},
	}
	for in, want := range cases {
		if got := ParsePlatform(in); got != want {
			t.Errorf("ParsePlatform(%q) = %+v, want %+v", in, got, want)
		}
	}
	for in, want := range map[string][]string{
		"AlmaLinux9": {"almalinux9", "el9"}, "CentOS_7.9": {"centos_7.9", "el7"}, "RedHat8": {"redhat8", "el8"},
		"Ubuntu22": {"ubuntu22"}, "": nil,
	} {
		if got := OSAliases(in); !slices.Equal(got, want) {
			t.Errorf("OSAliases(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"24.0.5", "24.0.5", 0}, {"24.0.5", "24.0.10", -1}, {"24.1.0", "24.0.10", 1}, {"v0.29.7", "0.29.7", 0},
		{"24.0", "24.0.1", -1}, {"9.0.0", "10.0.0", -1}, {"v0.51.1-0.20261206", "v0.51.1", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	for _, c := range []struct {
		v, p string
		want bool
	}{{"24.0.5", "24.0", true}, {"24.0.5", "24", true}, {"24.01.5", "24.0", false}, {"24.0.5", "2", false}, {"24.0", "24.0.5", false}} {
		if got := VersionHasPrefix(c.v, c.p); got != c.want {
			t.Errorf("VersionHasPrefix(%q, %q) = %t", c.v, c.p, got)
		}
	}
}

func TestFilter(t *testing.T) {
	el8 := Daemon{Name: "ap1.example.org", Subsys: "SCHEDD", MyType: "Scheduler", Version: "24.0.5", OS: "AlmaLinux8", Arch: "x86_64"}
	el9 := Daemon{Name: "ep9.example.org", Subsys: "STARTD", MyType: "Machine", Version: "23.10.2", OS: "Rocky9", Arch: "aarch64"}
	goD := Daemon{Name: "htcondordb@cm", Subsys: "HTCONDORDB", Version: "25.4.0", GolangHTCondorVersion: "v0.29.7", OS: "linux", Go: true}
	all := []Daemon{el8, el9, goD}
	cases := []struct {
		filter  string
		want    []string
		unknown []string
	}{
		{"", []string{"ap1.example.org", "ep9.example.org", "htcondordb@cm"}, nil},
		{"condor<24.0.5", []string{"ep9.example.org"}, nil},
		{"condor<=24.0.5", []string{"ap1.example.org", "ep9.example.org"}, nil},
		{"condor:24.0", []string{"ap1.example.org"}, nil},
		{"condor:24", []string{"ap1.example.org"}, nil},
		{"condor!=24.0.5", []string{"ep9.example.org", "htcondordb@cm"}, nil},
		{"os:el8", []string{"ap1.example.org"}, nil},
		{"os:el", []string{"ap1.example.org", "ep9.example.org"}, nil},
		{"os!=el9", []string{"ap1.example.org", "htcondordb@cm"}, nil},
		{"arch=aarch64", []string{"ep9.example.org"}, nil},
		{"go<v0.30", []string{"htcondordb@cm"}, []string{"ap1.example.org", "ep9.example.org"}},
		{"ep9", []string{"ep9.example.org"}, nil},
		{"subsys=schedd condor>=24", []string{"ap1.example.org"}, nil},
	}
	for _, c := range cases {
		f, err := ParseFilter(c.filter)
		if err != nil {
			t.Errorf("%q: %v", c.filter, err)
			continue
		}
		var got, unknown []string
		for _, d := range all {
			m, u := f.Match(d)
			if m {
				got = append(got, d.Name)
			}
			if u {
				unknown = append(unknown, d.Name)
			}
		}
		if !slices.Equal(got, c.want) || !slices.Equal(unknown, c.unknown) {
			t.Errorf("%q: matched %v unknown %v, want %v and %v", c.filter, got, unknown, c.want, c.unknown)
		}
	}
	for _, bad := range []string{"condor<", "<24", "os<el8", "flavor=x", "condor<abc"} {
		if _, err := ParseFilter(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func ad(t *testing.T, text string) *classad.ClassAd {
	t.Helper()
	a, err := classad.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSnapshot(t *testing.T) {
	ads := []*classad.ClassAd{
		ad(t, `[Name = "slot1@ep1.example.org"; MyType = "Machine"; Machine = "ep1.example.org"; MyAddress = "<192.0.2.5:9618>";
			CondorVersion = "$CondorVersion: 24.0.5 2024-03-01 BuildID: 1 $"; CondorPlatform = "$CondorPlatform: x86_64_AlmaLinux9 $";
			OpSysAndVer = "AlmaLinux9"; Arch = "X86_64"]`),
		ad(t, `[Name = "slot2@ep1.example.org"; MyType = "Machine"; Machine = "ep1.example.org"]`),
		ad(t, `[Name = "htcondordb@cm.example.org"; MyType = "HTCondorDB"; CondorVersion = "$CondorVersion: 25.4.0 BuildID: golang-htcondor-v0.29.7 $";
			CondorPlatform = "$CondorPlatform: amd64_linux $"; GoStack = "golang-htcondor v0.29.7"; GolangHTCondorVersion = "v0.29.7";
			AuditStreamId = "s1"; DaemonStartTime = 1800000000]`),
		ad(t, `[MyType = "Scheduler"]`),
	}
	snap := Snapshot(ads)
	if len(snap) != 2 {
		t.Fatalf("snapshot %+v", snap)
	}
	ep := snap["STARTD/ep1.example.org"]
	if ep.Name != "slot1@ep1.example.org" || ep.Version != "24.0.5" || ep.OS != "AlmaLinux9" || ep.Arch != "X86_64" || ep.Go || ep.AuditStream {
		t.Errorf("startd %+v", ep)
	}
	db := snap["HTCONDORDB/htcondordb@cm.example.org"]
	if !db.Go || !db.AuditStream || db.GolangHTCondorVersion != "v0.29.7" || db.Arch != "amd64" || db.OS != "linux" || db.DaemonStartTime != 1800000000 {
		t.Errorf("htcondordb %+v", db)
	}
	if !strings.Contains(DefaultConstraint(), `MyType =?= "DaemonMaster"`) {
		t.Error(DefaultConstraint())
	}
}

func kinds(cs []Change) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Key + ":" + c.Kind + ":" + c.Attribute + ":" + c.Before + ">" + c.After
	}
	return out
}

func TestDiff(t *testing.T) {
	a := Daemon{Key: "SCHEDD/ap1", Name: "ap1", Subsys: "SCHEDD", CondorVersion: "v1", OS: "AlmaLinux8", KernelVersion: "k1"}
	b := Daemon{Key: "STARTD/ep1", Name: "ep1", Subsys: "STARTD", CondorVersion: "v1", OS: "AlmaLinux9"}

	// An empty inventory: every daemon appears, as the baseline.
	first := Diff(nil, map[string]Daemon{a.Key: a, b.Key: b}, 100)
	if got := kinds(first); !slices.Equal(got, []string{"SCHEDD/ap1:appear::>v1", "STARTD/ep1:appear::>v1"}) || !first[0].Baseline {
		t.Errorf("first %v", got)
	}
	inv := Merge(nil, map[string]Daemon{a.Key: a, b.Key: b}, 100)
	if inv[a.Key].FirstSeen != 100 || !inv[a.Key].Present {
		t.Errorf("merged %+v", inv[a.Key])
	}

	// No change: nothing.
	if got := Diff(inv, map[string]Daemon{a.Key: a, b.Key: b}, 200); len(got) != 0 {
		t.Errorf("unchanged: %v", kinds(got))
	}

	// ap1 upgraded and moved to a new OS and kernel; ep1 gone.
	a2 := a
	a2.CondorVersion, a2.OS, a2.KernelVersion = "v2", "AlmaLinux9", "k2"
	got := Diff(inv, map[string]Daemon{a.Key: a2}, 300)
	want := []string{"SCHEDD/ap1:os:KernelVersion:k1>k2", "SCHEDD/ap1:os:OS:AlmaLinux8>AlmaLinux9",
		"SCHEDD/ap1:version:CondorVersion:v1>v2", "STARTD/ep1:disappear::v1>"}
	if !slices.Equal(kinds(got), want) || got[0].Baseline {
		t.Errorf("changes %v, want %v", kinds(got), want)
	}
	inv = Merge(inv, map[string]Daemon{a.Key: a2}, 300)
	if inv[b.Key].Present || inv[b.Key].LastSeen != 100 || inv[a.Key].FirstSeen != 100 || inv[a.Key].LastSeen != 300 {
		t.Errorf("after: %+v %+v", inv[a.Key], inv[b.Key])
	}

	// Still gone: no second disappearance. Back: an appearance, with a new key.
	if got := Diff(inv, map[string]Daemon{a.Key: a2}, 400); len(got) != 0 {
		t.Errorf("still gone: %v", kinds(got))
	}
	back := Diff(inv, map[string]Daemon{a.Key: a2, b.Key: b}, 500)
	if !slices.Equal(kinds(back), []string{"STARTD/ep1:appear::>v1"}) || back[0].ChangeKey == first[1].ChangeKey || back[0].Baseline {
		t.Errorf("back %v", kinds(back))
	}

	// A value first published is not an OS change.
	b2 := b
	b2.KernelVersion = "k9"
	inv = Merge(inv, map[string]Daemon{a.Key: a2, b.Key: b}, 500)
	if got := Diff(inv, map[string]Daemon{a.Key: a2, b.Key: b2}, 600); len(got) != 0 {
		t.Errorf("new attribute: %v", kinds(got))
	}
}

// fakeCollector answers with ads, or fails.
type fakeCollector struct {
	mu   sync.Mutex
	ads  []*classad.ClassAd
	fail bool
}

func (f *fakeCollector) Query(context.Context, string, string, []string) ([]*classad.ClassAd, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("collector down")
	}
	return f.ads, nil
}

func TestService(t *testing.T) {
	srv := dbtest.Start(t)
	conn := store.NewConn(srv.Dial, 0)
	t.Cleanup(conn.Close)
	st := store.New(conn, store.ArchiveOptions{})
	coll := &fakeCollector{ads: []*classad.ClassAd{
		ad(t, `[Name = "ap1.example.org"; MyType = "Scheduler"; Machine = "ap1.example.org"; CondorVersion = "$CondorVersion: 24.0.5 BuildID: 1 $"]`),
		ad(t, `[Name = "cm.example.org"; MyType = "Collector"; Machine = "cm.example.org"; CondorVersion = "$CondorVersion: 24.0.5 BuildID: 1 $"]`),
	}}
	now := time.Unix(1_800_000_000, 0)
	svc, err := New(Config{Store: st, Collector: coll, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	changes := func() []Change {
		t.Helper()
		c, closeFn, err := srv.Dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer closeFn()
		texts, err := c.ArchiveQuery(ctx, store.TableInventoryChanges, "true", 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []Change
		for _, text := range texts {
			a, err := store.ParseAd(text)
			if err != nil {
				t.Fatal(err)
			}
			var ch Change
			if err := classad.Unmarshal(a.String(), &ch); err != nil {
				t.Fatal(err)
			}
			out = append(out, ch)
		}
		return out
	}

	rep, err := svc.Once(ctx)
	if err != nil || rep.Daemons != 2 || len(rep.Changes) != 2 {
		t.Fatalf("first: %+v %v", rep, err)
	}
	now = now.Add(15 * time.Minute)
	if rep, err := svc.Once(ctx); err != nil || len(rep.Changes) != 0 {
		t.Fatalf("second: %+v %v", rep, err)
	}

	// The collector fails: nothing disappears.
	coll.fail = true
	if _, err := svc.Once(ctx); err == nil {
		t.Error("a failed query was not reported")
	}
	coll.fail = false

	// cm upgraded, ap1 gone.
	coll.ads = []*classad.ClassAd{
		ad(t, `[Name = "cm.example.org"; MyType = "Collector"; Machine = "cm.example.org"; CondorVersion = "$CondorVersion: 24.0.6 BuildID: 2 $"]`),
	}
	now = now.Add(15 * time.Minute)
	rep, err = svc.Once(ctx)
	if err != nil || !slices.Equal(kinds(rep.Changes), []string{"COLLECTOR/cm.example.org:version:CondorVersion:" +
		"$CondorVersion: 24.0.5 BuildID: 1 $>$CondorVersion: 24.0.6 BuildID: 2 $", "SCHEDD/ap1.example.org:disappear::$CondorVersion: 24.0.5 BuildID: 1 $>"}) {
		t.Fatalf("third: %v %v", kinds(rep.Changes), err)
	}
	stored := changes()
	if len(stored) != 4 {
		t.Fatalf("stored %v", kinds(stored))
	}

	// The same changes found again (an inventory write lost after the changes were stored) are
	// not stored twice.
	for _, c := range rep.Changes {
		if err := svc.putChange(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if got := changes(); len(got) != 4 {
		t.Errorf("changes stored twice: %v", kinds(got))
	}
}
