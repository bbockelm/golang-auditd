// Package export writes de-identified snapshots of the audit archive for people outside the site
// that runs auditd, and maps the pseudonyms in them back to the values they stand for.
//
// A policy (YAML, or JSON) says which records an export holds and what happens to each of their
// attributes. An attribute the policy does not name is left out. Pseudonyms are random, not
// derived from the values they replace; each export draws its own, and the mapping is kept in
// the HTCondorDB (store.TableExportPseudonyms) for re-identification.
package export

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/bbockelm/golang-auditd/ingest"
)

// What a policy can do with an attribute.
const (
	// ActionKeep exports the value as it is.
	ActionKeep = "keep"
	// ActionDrop leaves the attribute out. It is what happens to an attribute the policy does not
	// name; naming it with drop documents the choice.
	ActionDrop = "drop"
	// ActionPseudonymize replaces the value with a pseudonym of the rule's class.
	ActionPseudonymize = "pseudonymize"
	// ActionTruncate replaces an address with its network: /24 for IPv4, /48 for IPv6.
	ActionTruncate = "truncate"
	// ActionAddress applies the address rule: an attacker's address is exported in the clear,
	// every other address gets the policy's non-attacker action.
	ActionAddress = "address"
)

// Non-attacker address actions.
const (
	NonAttackerTruncate     = "truncate"
	NonAttackerPseudonymize = "pseudonymize"
)

// Pseudonym classes the address rule uses: an IP address or network that is not an attacker's,
// and a peer named by something other than an IP address.
const (
	ClassAddress = "addr"
	ClassHost    = "host"
)

// PolicyVersion is the policy format this package reads.
const PolicyVersion = 1

// DefaultFreeText are attributes that can hold text a person or a peer wrote. Keeping one needs
// free_text: true in its rule, and the review lists every one kept. Keeping an attribute that
// contains one (Details, for Details.Name) counts as keeping it.
var DefaultFreeText = []string{
	"Error", "Detail", "Subject", "Target",
	"Details.Name", "Details.Error", "Details.Cause", "Details.Contact", "Details.ReturnAddress",
	"Details.ClaimedCCBID", "Details.Route", "Details.PriorHop",
}

// DefaultInternalNetworks are the networks treated as internal unless the policy sets
// default_internal_networks: false: RFC 1918, loopback, link-local, unique local and CGNAT.
var DefaultInternalNetworks = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
	"::1/128", "fe80::/10", "fc00::/7",
}

// DefaultUnauthenticatedIdentities are identities that name no one: a record carrying one did not
// establish an identity. Patterns may end in "*".
var DefaultUnauthenticatedIdentities = []string{"unauthenticated@*", "anonymous@*"}

// Rule is what a policy does with one attribute.
type Rule struct {
	Action string `yaml:"action" json:"action"`
	// Class names a pseudonym's kind ("user", "credential", "host"); pseudonyms are
	// "<class>:<random>". Required for pseudonymize.
	Class string `yaml:"class,omitempty" json:"class,omitempty"`
	// FreeText acknowledges keeping a free-text attribute.
	FreeText bool `yaml:"free_text,omitempty" json:"free_text,omitempty"`
	// AttackerOnly keeps the value only on records whose Peer is an attacker's address, and
	// drops it on every other record.
	AttackerOnly bool `yaml:"attacker_only,omitempty" json:"attacker_only,omitempty"`
	// KeepValues, for pseudonymize, are values exported as they are.
	KeepValues []string `yaml:"keep_values,omitempty" json:"keep_values,omitempty"`
	// Enrich, for address and truncate, adds <Name>ASN, <Name>Country and <Name>ASName from the
	// export's ip2asn datasets, looked up with the full address.
	Enrich bool `yaml:"enrich,omitempty" json:"enrich,omitempty"`
}

// UnmarshalYAML reads a rule written out ({action: pseudonymize, class: user}) or as a word:
// keep, drop, address, truncate, or pseudonymize:<class>.
func (r *Rule) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		action, class, _ := strings.Cut(strings.TrimSpace(n.Value), ":")
		*r = Rule{Action: strings.TrimSpace(action), Class: strings.TrimSpace(class)}
		return nil
	}
	type plain Rule
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*r = Rule(p)
	return nil
}

// AddressPolicy is how peer addresses are treated.
type AddressPolicy struct {
	// NonAttacker is what happens to an address the attacker rule does not keep in the clear:
	// truncate (the default) or pseudonymize.
	NonAttacker string `yaml:"non_attacker,omitempty" json:"non_attacker,omitempty"`
	// InternalNetworks are added to DefaultInternalNetworks (or replace them, with
	// DefaultInternalNetworks false).
	InternalNetworks        []string `yaml:"internal_networks,omitempty" json:"internal_networks,omitempty"`
	DefaultInternalNetworks *bool    `yaml:"default_internal_networks,omitempty" json:"default_internal_networks,omitempty"`
	// ExcludeInternalPeers leaves out every record whose Peer is in an internal network.
	ExcludeInternalPeers bool `yaml:"exclude_internal_peers,omitempty" json:"exclude_internal_peers,omitempty"`
	// UnauthenticatedIdentities are added to DefaultUnauthenticatedIdentities.
	UnauthenticatedIdentities []string `yaml:"unauthenticated_identities,omitempty" json:"unauthenticated_identities,omitempty"`
}

// Policy is an export policy as written.
type Policy struct {
	Version     int    `yaml:"version" json:"version"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// Select is which records the export holds: attribute -> values (exact, or a prefix ending
	// in "*"). Source is required; Type and other attributes narrow it. See Selection.
	Select    map[string][]string `yaml:"select" json:"select"`
	Addresses AddressPolicy       `yaml:"addresses" json:"addresses"`
	// FreeText are attributes to treat as free text besides DefaultFreeText.
	FreeText []string `yaml:"free_text,omitempty" json:"free_text,omitempty"`
	// Attributes are the rules for every record type, by attribute: "Peer", or a path into a
	// nested ad, "Details.Op".
	Attributes map[string]Rule `yaml:"attributes" json:"attributes"`
	// ByType are rules for the record types a pattern selects. Every matching entry applies, the
	// least specific first ("*", then longer prefixes, then the exact type), each over the
	// attribute rules; a rule on a path replaces the rules on paths that contain it or that it
	// contains.
	ByType map[string]map[string]Rule `yaml:"by_type,omitempty" json:"by_type,omitempty"`
}

// Compiled is a validated policy, ready to apply.
type Compiled struct {
	Policy Policy
	// Raw is the policy file's bytes, and SHA256 their hex digest.
	Raw    []byte
	SHA256 string

	Selection Selection

	internal []netip.Prefix
	unauth   []string
	freeText []string // lowercased paths
	global   map[string]Rule
	byType   []typeRules

	cache map[string]*node
}

type typeRules struct {
	pattern string
	rules   map[string]Rule // keys lowercased
}

var classRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ParsePolicy reads and validates a policy. Unknown keys are errors.
func ParsePolicy(raw []byte) (*Compiled, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	sum := sha256.Sum256(raw)
	c := &Compiled{Policy: p, Raw: slices.Clone(raw), SHA256: hex.EncodeToString(sum[:]), cache: map[string]*node{}}
	if err := c.compile(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return c, nil
}

func (c *Compiled) compile() error {
	p := &c.Policy
	if p.Version != PolicyVersion {
		return fmt.Errorf("version %d: want %d", p.Version, PolicyVersion)
	}
	var err error
	if c.Selection, err = newSelection(p.Select); err != nil {
		return err
	}
	switch p.Addresses.NonAttacker {
	case "":
		p.Addresses.NonAttacker = NonAttackerTruncate
	case NonAttackerTruncate, NonAttackerPseudonymize:
	default:
		return fmt.Errorf("addresses.non_attacker %q: want truncate or pseudonymize", p.Addresses.NonAttacker)
	}
	nets := p.Addresses.InternalNetworks
	if p.Addresses.DefaultInternalNetworks == nil || *p.Addresses.DefaultInternalNetworks {
		nets = append(slices.Clone(DefaultInternalNetworks), nets...)
	}
	for _, n := range nets {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(n))
		if err != nil {
			return fmt.Errorf("addresses.internal_networks: %w", err)
		}
		c.internal = append(c.internal, pfx.Masked())
	}
	c.unauth = append(slices.Clone(DefaultUnauthenticatedIdentities), p.Addresses.UnauthenticatedIdentities...)
	for _, f := range append(slices.Clone(DefaultFreeText), p.FreeText...) {
		c.freeText = append(c.freeText, strings.ToLower(f))
	}
	if c.global, err = c.checkRules("attributes", p.Attributes); err != nil {
		return err
	}
	for pattern, rules := range p.ByType {
		if err := checkPattern(pattern); err != nil {
			return fmt.Errorf("by_type: %w", err)
		}
		lr, err := c.checkRules("by_type."+pattern, rules)
		if err != nil {
			return err
		}
		c.byType = append(c.byType, typeRules{pattern: pattern, rules: lr})
	}
	// Least specific first: "*", then prefixes by length, then exact types.
	sort.Slice(c.byType, func(i, j int) bool {
		a, b := c.byType[i].pattern, c.byType[j].pattern
		if sa, sb := specificity(a), specificity(b); sa != sb {
			return sa < sb
		}
		return a < b
	})
	return nil
}

func checkPattern(t string) error {
	if t == "" || strings.ContainsAny(t, " \t") || strings.Contains(strings.TrimSuffix(t, "*"), "*") {
		return fmt.Errorf("type pattern %q: want a type, or a prefix ending in *", t)
	}
	return nil
}

// specificity orders type patterns: a prefix by its length, an exact type above every prefix.
func specificity(pattern string) int {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return len(p)
	}
	return 1 << 20
}

// matchType reports whether a record type matches a pattern.
func matchType(pattern, typ string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(typ, p)
	}
	return pattern == typ
}

// checkRules validates one scope's rules and returns them keyed by lowercased path.
func (c *Compiled) checkRules(scope string, rules map[string]Rule) (map[string]Rule, error) {
	out := make(map[string]Rule, len(rules))
	for path, r := range rules {
		lp := strings.ToLower(strings.TrimSpace(path))
		if lp == "" || slices.Contains(strings.Split(lp, "."), "") {
			return nil, fmt.Errorf("%s: attribute %q: want a name, or a dotted path", scope, path)
		}
		if _, dup := out[lp]; dup {
			return nil, fmt.Errorf("%s: attribute %q is named twice", scope, path)
		}
		if err := c.checkRule(r, lp); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", scope, path, err)
		}
		out[lp] = r
	}
	for p := range out {
		for q := range out {
			if p != q && strings.HasPrefix(q, p+".") {
				return nil, fmt.Errorf("%s: %q and %q overlap: name one of them", scope, p, q)
			}
		}
	}
	return out, nil
}

func (c *Compiled) checkRule(r Rule, path string) error {
	switch r.Action {
	case ActionKeep, ActionDrop, ActionTruncate, ActionAddress:
		if r.Class != "" {
			return fmt.Errorf("class is for pseudonymize, not %s", r.Action)
		}
	case ActionPseudonymize:
		if !classRE.MatchString(r.Class) {
			return fmt.Errorf("pseudonymize needs a class: lowercase letters, digits, _ or -, such as user")
		}
	default:
		return fmt.Errorf("action %q: want keep, drop, pseudonymize, truncate or address", r.Action)
	}
	if r.FreeText && r.Action != ActionKeep {
		return errors.New("free_text is for keep")
	}
	if r.Action == ActionKeep && c.isFreeText(path) && !r.FreeText {
		return errors.New("free text: keeping it needs free_text: true")
	}
	if r.AttackerOnly && r.Action != ActionKeep {
		return errors.New("attacker_only is for keep")
	}
	if len(r.KeepValues) > 0 && r.Action != ActionPseudonymize {
		return errors.New("keep_values is for pseudonymize")
	}
	if r.Enrich && r.Action != ActionAddress && r.Action != ActionTruncate {
		return errors.New("enrich is for address and truncate")
	}
	return nil
}

// isFreeText reports whether a path (lowercased) is free text: listed, or containing a listed
// path.
func (c *Compiled) isFreeText(path string) bool {
	for _, f := range c.freeText {
		if f == path || strings.HasPrefix(f, path+".") {
			return true
		}
	}
	return false
}

// node is the rules for one record type as a tree of paths.
type node struct {
	rule     *Rule
	children map[string]*node // lowercased names
}

// rulesFor is the rule tree for a record type: the attribute rules with every matching by_type
// entry applied over them.
func (c *Compiled) rulesFor(typ string) *node {
	if n, ok := c.cache[typ]; ok {
		return n
	}
	merged := make(map[string]Rule, len(c.global))
	for k, v := range c.global {
		merged[k] = v
	}
	for _, tr := range c.byType {
		if !matchType(tr.pattern, typ) {
			continue
		}
		for p, r := range tr.rules {
			for q := range merged {
				if q == p || strings.HasPrefix(q, p+".") || strings.HasPrefix(p, q+".") {
					delete(merged, q)
				}
			}
			merged[p] = r
		}
	}
	root := &node{children: map[string]*node{}}
	for p, r := range merged {
		n := root
		for _, part := range strings.Split(p, ".") {
			child := n.children[part]
			if child == nil {
				child = &node{children: map[string]*node{}}
				n.children[part] = child
			}
			n = child
		}
		n.rule = &r
	}
	c.cache[typ] = root
	return root
}

// unauthenticated reports whether an identity names no one.
func (c *Compiled) unauthenticated(identity string) bool {
	id := strings.ToLower(strings.TrimSpace(identity))
	for _, p := range c.unauth {
		p = strings.ToLower(p)
		if pre, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(id, pre) {
				return true
			}
		} else if id == p {
			return true
		}
	}
	return false
}

// Shared is the policy as an export's manifest shows it: the rules, and the selection without
// the source names and internal networks, which describe the site rather than the data.
func (c *Compiled) Shared() map[string]any {
	p := c.Policy
	sel := map[string]any{}
	for attr, v := range p.Select {
		if attr == ingest.AttrSource {
			sel[attr] = fmt.Sprintf("%d named (withheld)", len(v))
			continue
		}
		sel[attr] = v
	}
	return map[string]any{
		"version":     p.Version,
		"description": p.Description,
		"select":      sel,
		"addresses": map[string]any{
			"non_attacker":           p.Addresses.NonAttacker,
			"exclude_internal_peers": p.Addresses.ExcludeInternalPeers,
			"internal_networks":      fmt.Sprintf("%d networks (withheld)", len(c.internal)),
		},
		"free_text":  p.FreeText,
		"attributes": p.Attributes,
		"by_type":    p.ByType,
	}
}
