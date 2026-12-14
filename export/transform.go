package export

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
)

// Treatments of an address value, as the review counts them.
const (
	TreatClear         = "clear"
	TreatTruncated     = "truncated"
	TreatPseudonymized = "pseudonymized"
	TreatExcluded      = "excluded"
)

// AttrStat is one exported attribute: its treatment, and the record types it appeared in.
type AttrStat struct {
	Attribute string   `json:"attribute"`
	Treatment string   `json:"treatment"`
	FreeText  bool     `json:"freeText,omitempty"`
	Types     []string `json:"types"`
	Records   int      `json:"records"`

	types   map[string]bool
	samples []string
}

// Stats are what an export holds, for the manifest and the review.
type Stats struct {
	Read     int            `json:"read"`
	Exported int            `json:"exported"`
	Excluded int            `json:"excludedInternalPeer"`
	ByType   map[string]int `json:"byType"`
	// BySource counts the exported records by source. The manifest leaves it out.
	BySource map[string]int `json:"-"`
	// Addresses counts distinct addresses (and networks) by treatment, across every address
	// attribute; Peers, the distinct values of Peer alone. Excluded are the Peers of records left
	// out as internal.
	Addresses map[string]int `json:"addresses"`
	Peers     map[string]int `json:"peers"`
	// Pseudonyms counts the pseudonyms issued, by class.
	Pseudonyms map[string]int `json:"pseudonyms"`
	// Withheld counts attacker_only values dropped because the record's peer was not an
	// attacker, by attribute.
	Withheld map[string]int `json:"withheldNotAttacker,omitempty"`
	// NotAddresses counts values of truncate attributes that were not addresses, and so were
	// dropped, by attribute.
	NotAddresses map[string]int `json:"notAddresses,omitempty"`
	// DroppedUnnamed counts the attributes left out because the policy does not name them, and
	// DroppedByRule those it drops by name.
	DroppedUnnamed map[string]int `json:"droppedUnnamed"`
	DroppedByRule  map[string]int `json:"droppedByRule"`

	attrs     map[string]*AttrStat
	addrSeen  map[string]map[string]bool // treatment -> canonical value
	peerSeen  map[string]map[string]bool
	excludedP map[string]bool
}

func newStats() *Stats {
	return &Stats{ByType: map[string]int{}, BySource: map[string]int{}, Addresses: map[string]int{}, Peers: map[string]int{}, Pseudonyms: map[string]int{},
		Withheld: map[string]int{}, NotAddresses: map[string]int{}, DroppedUnnamed: map[string]int{}, DroppedByRule: map[string]int{},
		attrs: map[string]*AttrStat{}, addrSeen: map[string]map[string]bool{}, peerSeen: map[string]map[string]bool{},
		excludedP: map[string]bool{}}
}

// Attributes are the exported attributes, by name and treatment.
func (s *Stats) Attributes() []*AttrStat {
	out := make([]*AttrStat, 0, len(s.attrs))
	for _, a := range s.attrs {
		a.Types = a.Types[:0]
		for t := range a.types {
			a.Types = append(a.Types, t)
		}
		sort.Strings(a.Types)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Attribute != out[j].Attribute {
			return out[i].Attribute < out[j].Attribute
		}
		return out[i].Treatment < out[j].Treatment
	})
	return out
}

func (s *Stats) exported(path, treatment, typ string, freeText bool, sample any) {
	k := path + "\x00" + treatment
	a := s.attrs[k]
	if a == nil {
		a = &AttrStat{Attribute: path, Treatment: treatment, FreeText: freeText, types: map[string]bool{}}
		s.attrs[k] = a
	}
	a.Records++
	a.types[typ] = true
	if freeText && len(a.samples) < maxSamples {
		v := fmt.Sprint(sample)
		if b, err := json.Marshal(sample); err == nil {
			v = string(b)
		}
		if !slices.Contains(a.samples, v) {
			a.samples = append(a.samples, v)
		}
	}
}

// maxSamples bounds the free-text values the review shows of each attribute.
const maxSamples = 10

func (s *Stats) address(peer bool, treatment, canonical string) {
	add := func(m map[string]map[string]bool, counts map[string]int) {
		if m[treatment] == nil {
			m[treatment] = map[string]bool{}
		}
		if !m[treatment][canonical] {
			m[treatment][canonical] = true
			counts[treatment]++
		}
	}
	add(s.addrSeen, s.Addresses)
	if peer {
		add(s.peerSeen, s.Peers)
	}
}

// transformer applies a policy to records.
type transformer struct {
	pol  *Compiled
	cls  *Classifier
	asn  *ASNTable
	ps   *Pseudonyms
	st   *Stats
	nonA string
}

// recordCtx is what a rule needs to know of the record it applies to.
type recordCtx struct {
	typ          string
	peerAttacker bool
}

// apply turns one record (as JSON values) into its exported form. ok is false for a record left
// out because its peer is internal.
func (t *transformer) apply(rec map[string]any) (map[string]any, bool, error) {
	t.st.Read++
	typ, _ := field(rec, audit.AttrType).(string)
	rc := recordCtx{typ: typ}
	if peer, ok := field(rec, audit.AttrPeer).(string); ok {
		p, cl := t.cls.ClassifyValue(peer)
		rc.peerAttacker = cl == AddrAttacker
		if cl == AddrInternal && t.pol.Policy.Addresses.ExcludeInternalPeers {
			t.st.Excluded++
			c := AddrString(p)
			if !t.st.excludedP[c] {
				t.st.excludedP[c] = true
				t.st.Peers[TreatExcluded]++
			}
			return nil, false, nil
		}
	}
	out, err := t.walk(t.pol.rulesFor(typ), rec, "", rc)
	if err != nil {
		return nil, false, err
	}
	t.st.Exported++
	t.st.ByType[typ]++
	src, _ := field(rec, ingest.AttrSource).(string)
	t.st.BySource[src]++
	return out, true, nil
}

// field reads a record's attribute case-insensitively.
func field(rec map[string]any, name string) any {
	if v, ok := rec[name]; ok {
		return v
	}
	for k, v := range rec {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// walk applies a rule tree to a (nested) ad.
func (t *transformer) walk(n *node, ad map[string]any, prefix string, rc recordCtx) (map[string]any, error) {
	out := map[string]any{}
	keys := make([]string, 0, len(ad))
	for k := range ad {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := ad[k]
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		child := n.children[strings.ToLower(k)]
		switch {
		case child == nil:
			t.st.DroppedUnnamed[path]++
		case child.rule != nil:
			if err := t.rule(*child.rule, out, k, path, v, rc); err != nil {
				return nil, err
			}
		default:
			sub, ok := v.(map[string]any)
			if !ok {
				t.st.DroppedUnnamed[path]++
				continue
			}
			kept, err := t.walk(child, sub, path, rc)
			if err != nil {
				return nil, err
			}
			if len(kept) > 0 {
				out[k] = kept
			}
		}
	}
	return out, nil
}

// rule applies one rule to one attribute, setting what it exports in out.
func (t *transformer) rule(r Rule, out map[string]any, name, path string, v any, rc recordCtx) error {
	if v == nil {
		return nil
	}
	switch r.Action {
	case ActionDrop:
		t.st.DroppedByRule[path]++
	case ActionKeep:
		if r.AttackerOnly && !rc.peerAttacker {
			t.st.Withheld[path]++
			return nil
		}
		out[name] = v
		t.st.exported(path, keepTreatment(r), rc.typ, r.FreeText, v)
	case ActionPseudonymize:
		pv, err := t.pseudonymize(r, v)
		if err != nil {
			return err
		}
		out[name] = pv
		t.st.exported(path, fmt.Sprintf("pseudonymize (%s)", r.Class), rc.typ, false, nil)
	case ActionTruncate, ActionAddress:
		return t.address(r, out, name, path, v, rc)
	}
	return nil
}

func keepTreatment(r Rule) string {
	switch {
	case r.FreeText && r.AttackerOnly:
		return "keep (free text, attacker peers only)"
	case r.FreeText:
		return "keep (free text)"
	case r.AttackerOnly:
		return "keep (attacker peers only)"
	}
	return "keep"
}

// pseudonymize replaces a value: a string, a list's every element, anything else by its JSON
// text.
func (t *transformer) pseudonymize(r Rule, v any) (any, error) {
	switch x := v.(type) {
	case string:
		if slices.Contains(r.KeepValues, x) {
			return x, nil
		}
		return t.ps.Get(r.Class, x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			pv, err := t.pseudonymize(r, e)
			if err != nil {
				return nil, err
			}
			out[i] = pv
		}
		return out, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return t.ps.Get(r.Class, string(b))
}

// address applies truncate or the address rule to an address attribute.
func (t *transformer) address(r Rule, out map[string]any, name, path string, v any, rc recordCtx) error {
	s, _ := v.(string)
	p, cl := t.cls.ClassifyValue(s)
	isPeer := strings.EqualFold(path, audit.AttrPeer)
	if cl == AddrUnparsed {
		if r.Action == ActionTruncate {
			t.st.NotAddresses[path]++
			return nil
		}
		// A host name (or anything else) has no network to truncate to.
		pv, err := t.ps.Get(ClassHost, strings.ToLower(strings.TrimSpace(fmt.Sprint(v))))
		if err != nil {
			return err
		}
		out[name] = pv
		t.st.address(isPeer, TreatPseudonymized, fmt.Sprint(v))
		t.st.exported(path, t.addressTreatment(r), rc.typ, false, nil)
		return nil
	}
	if r.Enrich {
		if info, ok := t.asn.Lookup(p.Addr()); ok {
			out[name+"ASN"] = int64(info.ASN)
			out[name+"Country"] = info.Country
			out[name+"ASName"] = info.Name
			for _, d := range []string{"ASN", "Country", "ASName"} {
				t.st.exported(path+d, "derived: "+d+" of "+path+"'s full address, from the ip2asn datasets", rc.typ, false, nil)
			}
		}
	}
	canonical := AddrString(p)
	treat := TreatClear
	if r.Action == ActionTruncate || cl != AddrAttacker {
		treat = TreatTruncated
		if r.Action == ActionAddress && t.nonA == NonAttackerPseudonymize {
			treat = TreatPseudonymized
		}
	}
	switch treat {
	case TreatClear:
		out[name] = canonical
	case TreatTruncated:
		out[name] = AddrString(Truncate(p))
	default:
		pv, err := t.ps.Get(ClassAddress, canonical)
		if err != nil {
			return err
		}
		out[name] = pv
	}
	t.st.address(isPeer, treat, canonical)
	t.st.exported(path, t.addressTreatment(r), rc.typ, false, nil)
	return nil
}

func (t *transformer) addressTreatment(r Rule) string {
	if r.Action == ActionTruncate {
		return "truncate (/24, /48)"
	}
	other := "truncated (/24, /48)"
	if t.nonA == NonAttackerPseudonymize {
		other = "pseudonymized (" + ClassAddress + ")"
	}
	return "address: attackers in the clear, others " + other + "; host names pseudonymized (" + ClassHost + ")"
}
