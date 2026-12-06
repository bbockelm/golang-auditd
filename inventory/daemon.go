// Package inventory keeps a history of the pool's daemons: a snapshot of every daemon ad in the
// collector, taken on an interval, in the inventory table (one row per daemon), and every
// appearance, disappearance, version change and OS change in the inventory_changes archive.
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/collect"
)

// Daemon is one inventory row: what the collector last said about a daemon, parsed, and when it
// was first and last seen.
type Daemon struct {
	Key       string `classad:"Key" json:"key"` // "<Subsys>/<daemon name>", the name lowercased
	Name      string `classad:"Name" json:"name"`
	MyType    string `classad:"MyType" json:"myType"`
	Subsys    string `classad:"Subsys" json:"subsys"`
	Machine   string `classad:"Machine,omitempty" json:"machine,omitempty"`
	MyAddress string `classad:"MyAddress,omitempty" json:"myAddress,omitempty"`

	CondorVersion  string `classad:"CondorVersion,omitempty" json:"condorVersion,omitempty"`
	CondorPlatform string `classad:"CondorPlatform,omitempty" json:"condorPlatform,omitempty"`
	// Version, BuildID and BuildDate are parsed from CondorVersion. A Go daemon publishes the
	// HTCondor version it is compatible with as Version; its own is GolangHTCondorVersion.
	Version   string `classad:"Version,omitempty" json:"version,omitempty"`
	BuildID   string `classad:"BuildID,omitempty" json:"buildId,omitempty"`
	BuildDate string `classad:"BuildDate,omitempty" json:"buildDate,omitempty"`
	// OS and Arch are OpSysAndVer and Arch when the ad has them, else parsed from CondorPlatform.
	OS            string `classad:"OS,omitempty" json:"os,omitempty"`
	Arch          string `classad:"Arch,omitempty" json:"arch,omitempty"`
	OpSysAndVer   string `classad:"OpSysAndVer,omitempty" json:"opSysAndVer,omitempty"`
	OpSysName     string `classad:"OpSysName,omitempty" json:"opSysName,omitempty"`
	KernelVersion string `classad:"KernelVersion,omitempty" json:"kernelVersion,omitempty"`

	// The Go component versions a golang-htcondor daemon publishes.
	Go                    bool   `classad:"Go" json:"go"`
	GoStack               string `classad:"GoStack,omitempty" json:"goStack,omitempty"`
	GolangHTCondorVersion string `classad:"GolangHTCondorVersion,omitempty" json:"golangHTCondorVersion,omitempty"`
	CedarVersion          string `classad:"CedarVersion,omitempty" json:"cedarVersion,omitempty"`
	ClassAdVersion        string `classad:"ClassAdVersion,omitempty" json:"classAdVersion,omitempty"`
	DaemonModule          string `classad:"DaemonModule,omitempty" json:"daemonModule,omitempty"`

	DaemonStartTime int64  `classad:"DaemonStartTime,omitempty" json:"daemonStartTime,omitempty"`
	AuditStream     bool   `classad:"AuditStream" json:"auditStream"`
	AuditStreamID   string `classad:"AuditStreamId,omitempty" json:"auditStreamId,omitempty"`

	// Present is whether the last collector query returned the daemon. FirstSeen and LastSeen
	// are Unix seconds; UpdateTime is when the row was last written.
	Present    bool  `classad:"Present" json:"present"`
	FirstSeen  int64 `classad:"FirstSeen" json:"firstSeen"`
	LastSeen   int64 `classad:"LastSeen" json:"lastSeen"`
	UpdateTime int64 `classad:"UpdateTime" json:"updateTime"`
}

// Projection is what the inventory reads of each ad.
var Projection = []string{"Name", "MyType", "Machine", "MyAddress", "CondorVersion", "CondorPlatform", "OpSysAndVer",
	"OpSysName", "Arch", "KernelVersion", "GoStack", "CedarVersion", "GolangHTCondorVersion", "ClassAdVersion",
	"DaemonModule", "DaemonStartTime", "AuditStreamId", "SlotID", "DynamicSlot"}

// DaemonTypes are the MyTypes read: one ad per daemon (a startd's first static or partitionable
// slot stands for the startd when it publishes no StartDaemon ad).
var DaemonTypes = []string{"DaemonMaster", "Scheduler", "Collector", "Negotiator", "StartDaemon", "Machine", "Slot",
	"Generic", "HTCondorDB", "CredD", "Defrag"}

// DefaultConstraint selects daemon ads: every type in DaemonTypes, and any ad with an audit
// stream, without dynamic slots or slots past the first.
func DefaultConstraint() string {
	parts := make([]string, 0, len(DaemonTypes)+1)
	for _, t := range DaemonTypes {
		parts = append(parts, fmt.Sprintf("MyType =?= %q", t))
	}
	parts = append(parts, collect.DefaultConstraint)
	return fmt.Sprintf(`(%s) && ((MyType =!= "Machine" && MyType =!= "Slot") || (SlotID =?= 1 && DynamicSlot =!= true))`,
		strings.Join(parts, " || "))
}

var slotPrefix = regexp.MustCompile(`^(?i)slot\d+(_\d+)?@`)

func str(ad *classad.ClassAd, name string) string {
	v, _ := ad.EvaluateAttrString(name)
	return strings.TrimSpace(v)
}

// FromAd reads one collector ad; ok is false for an ad without a Name.
func FromAd(ad *classad.ClassAd) (Daemon, bool) {
	d := Daemon{Name: str(ad, "Name"), MyType: str(ad, "MyType"), Machine: str(ad, "Machine"), MyAddress: str(ad, "MyAddress")}
	if d.Name == "" {
		return d, false
	}
	d.Subsys = collect.SubsysOf(d.MyType)
	daemonName := d.Name
	if d.Subsys == "STARTD" {
		daemonName = slotPrefix.ReplaceAllString(daemonName, "")
	}
	d.Key = d.Subsys + "/" + strings.ToLower(daemonName)
	d.CondorVersion, d.CondorPlatform = str(ad, "CondorVersion"), str(ad, "CondorPlatform")
	cv := ParseCondorVersion(d.CondorVersion)
	d.Version, d.BuildID, d.BuildDate = cv.Version, cv.BuildID, cv.Date
	d.OpSysAndVer, d.OpSysName, d.KernelVersion = str(ad, "OpSysAndVer"), str(ad, "OpSysName"), str(ad, "KernelVersion")
	plat := ParsePlatform(d.CondorPlatform)
	d.OS = firstOf(d.OpSysAndVer, plat.OS)
	d.Arch = firstOf(str(ad, "Arch"), plat.Arch)
	d.GoStack, d.GolangHTCondorVersion = str(ad, "GoStack"), str(ad, "GolangHTCondorVersion")
	d.CedarVersion, d.ClassAdVersion, d.DaemonModule = str(ad, "CedarVersion"), str(ad, "ClassAdVersion"), str(ad, "DaemonModule")
	d.Go = d.GoStack != "" || IsGo(d.BuildID)
	d.DaemonStartTime, _ = ad.EvaluateAttrInt("DaemonStartTime")
	d.AuditStreamID = str(ad, "AuditStreamId")
	d.AuditStream = d.AuditStreamID != ""
	return d, true
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// Snapshot reads a collector query's ads into one Daemon per key. Of several ads with one key (a
// startd's slots and its StartDaemon ad), the StartDaemon ad wins, else the lowest Name.
func Snapshot(ads []*classad.ClassAd) map[string]Daemon {
	out := map[string]Daemon{}
	for _, ad := range ads {
		d, ok := FromAd(ad)
		if !ok {
			continue
		}
		prev, dup := out[d.Key]
		if dup && !better(d, prev) {
			continue
		}
		out[d.Key] = d
	}
	return out
}

func better(a, b Daemon) bool {
	aDaemon, bDaemon := strings.EqualFold(a.MyType, "StartDaemon"), strings.EqualFold(b.MyType, "StartDaemon")
	if aDaemon != bDaemon {
		return aDaemon
	}
	return a.Name < b.Name
}

// Change kinds.
const (
	KindAppear    = "appear"
	KindDisappear = "disappear"
	KindVersion   = "version"
	KindOS        = "os"
)

// Change is one inventory_changes row.
type Change struct {
	Time    int64  `classad:"Time" json:"time"` // Unix seconds
	Kind    string `classad:"Kind" json:"kind"`
	Key     string `classad:"Key" json:"key"`
	Name    string `classad:"Name" json:"name"`
	Subsys  string `classad:"Subsys" json:"subsys"`
	Machine string `classad:"Machine,omitempty" json:"machine,omitempty"`
	// Attribute is what changed (a version or OS change); Before and After its values. An
	// appearance's After and a disappearance's Before are the daemon's CondorVersion.
	Attribute string `classad:"Attribute,omitempty" json:"attribute,omitempty"`
	Before    string `classad:"Before,omitempty" json:"before,omitempty"`
	After     string `classad:"After,omitempty" json:"after,omitempty"`
	// Baseline marks the appearances of the first snapshot taken into an empty inventory.
	Baseline bool `classad:"Baseline,omitempty" json:"baseline,omitempty"`
	// ChangeKey identifies the change: the same change found again (a run repeated after a
	// failure) has the same key, and is stored once.
	ChangeKey string `classad:"ChangeKey" json:"changeKey"`
}

// versionAttrs and osAttrs are compared between snapshots.
var (
	versionAttrs = []struct {
		name string
		get  func(Daemon) string
	}{
		{"CondorVersion", func(d Daemon) string { return d.CondorVersion }},
		{"GolangHTCondorVersion", func(d Daemon) string { return d.GolangHTCondorVersion }},
		{"CedarVersion", func(d Daemon) string { return d.CedarVersion }},
		{"ClassAdVersion", func(d Daemon) string { return d.ClassAdVersion }},
		{"DaemonModule", func(d Daemon) string { return d.DaemonModule }},
	}
	osAttrs = []struct {
		name string
		get  func(Daemon) string
	}{
		{"OS", func(d Daemon) string { return d.OS }},
		{"Arch", func(d Daemon) string { return d.Arch }},
		{"KernelVersion", func(d Daemon) string { return d.KernelVersion }},
	}
)

// Diff compares a snapshot with the inventory and returns the changes, ordered by key. prev is
// the inventory by key; a row with Present false is a daemon already gone. A daemon that comes
// back is an appearance.
func Diff(prev map[string]Daemon, cur map[string]Daemon, now int64) []Change {
	baseline := len(prev) == 0
	var out []Change
	mk := func(kind string, d Daemon, p Daemon, attr, before, after string) Change {
		c := Change{Time: now, Kind: kind, Key: d.Key, Name: d.Name, Subsys: d.Subsys, Machine: d.Machine,
			Attribute: attr, Before: before, After: after}
		c.ChangeKey = changeKey(c, p.UpdateTime)
		return c
	}
	for key, d := range cur {
		p, known := prev[key]
		if !known || !p.Present {
			c := mk(KindAppear, d, p, "", "", d.CondorVersion)
			c.Baseline = baseline
			out = append(out, c)
			continue
		}
		for _, a := range versionAttrs {
			if b, n := a.get(p), a.get(d); b != n {
				out = append(out, mk(KindVersion, d, p, a.name, b, n))
			}
		}
		for _, a := range osAttrs {
			// A value that was never published is not a change when it appears.
			if b, n := a.get(p), a.get(d); b != n && b != "" && n != "" {
				out = append(out, mk(KindOS, d, p, a.name, b, n))
			}
		}
	}
	for key, p := range prev {
		if _, still := cur[key]; !still && p.Present {
			out = append(out, mk(KindDisappear, p, p, "", p.CondorVersion, ""))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Attribute < out[j].Attribute
	})
	return out
}

func changeKey(c Change, prevUpdate int64) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%d", c.Key, c.Kind, c.Attribute, c.Before, c.After, prevUpdate)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// Merge returns the inventory after a snapshot: every daemon in cur, present, keeping its
// FirstSeen; every other row of prev, absent.
func Merge(prev, cur map[string]Daemon, now int64) map[string]Daemon {
	out := map[string]Daemon{}
	for key, d := range cur {
		d.Present, d.LastSeen, d.UpdateTime = true, now, now
		d.FirstSeen = now
		if p, ok := prev[key]; ok && p.FirstSeen > 0 {
			d.FirstSeen = p.FirstSeen
		}
		out[key] = d
	}
	for key, p := range prev {
		if _, ok := cur[key]; ok {
			continue
		}
		if p.Present {
			p.Present, p.UpdateTime = false, now
		}
		out[key] = p
	}
	return out
}
