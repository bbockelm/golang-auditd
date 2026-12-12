package export

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// Selection is which records an export holds: for each attribute it names, the values a record's
// attribute must match (exactly, or by prefix for a pattern ending in "*"). A record is selected
// when every attribute matches one of its patterns; a record without the attribute is not.
//
// Source is required, so an export never takes the whole archive by default. Other attributes
// (Type, or a data class auditd may one day add to each record) narrow it further. The same
// predicate is the server-side constraint and the check applied to every row read back.
type Selection struct {
	criteria []criterion
}

type criterion struct {
	attr     string
	patterns []string
}

var attrNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// newSelection validates a policy's select block.
func newSelection(sel map[string][]string) (Selection, error) {
	var s Selection
	hasSource := false
	for attr, patterns := range sel {
		if !attrNameRE.MatchString(attr) {
			return s, fmt.Errorf("select: %q is not an attribute name", attr)
		}
		if len(patterns) == 0 {
			return s, fmt.Errorf("select: %s: name the values to select", attr)
		}
		for _, p := range patterns {
			if err := checkPattern(p); err != nil {
				return s, fmt.Errorf("select: %s: %w", attr, err)
			}
			if attr == ingest.AttrSource && strings.HasSuffix(p, "*") {
				return s, fmt.Errorf("select: %s: name each source, not %q", attr, p)
			}
		}
		if strings.EqualFold(attr, ingest.AttrSource) {
			if attr != ingest.AttrSource {
				return s, fmt.Errorf("select: write %s, not %s", ingest.AttrSource, attr)
			}
			hasSource = true
		}
		s.criteria = append(s.criteria, criterion{attr: attr, patterns: append([]string(nil), patterns...)})
	}
	if !hasSource {
		return s, errors.New("select: name the sources (select: {Source: [...]}): an export never selects every source")
	}
	sort.Slice(s.criteria, func(i, j int) bool { return s.criteria[i].attr < s.criteria[j].attr })
	return s, nil
}

// Constraint is the selection as a ClassAd constraint.
func (s Selection) Constraint() string {
	parts := make([]string, 0, len(s.criteria))
	for _, c := range s.criteria {
		alts := make([]string, 0, len(c.patterns))
		for _, p := range c.patterns {
			pre, glob := strings.CutSuffix(p, "*")
			switch {
			case glob && pre == "":
				alts = append(alts, fmt.Sprintf("isString(%s)", c.attr))
			case glob:
				alts = append(alts, fmt.Sprintf("(isString(%[1]s) && substr(%[1]s, 0, %[2]d) == %[3]s)", c.attr, len(pre), store.StringLit(pre)))
			default:
				alts = append(alts, fmt.Sprintf("%s == %s", c.attr, store.StringLit(p)))
			}
		}
		parts = append(parts, "("+strings.Join(alts, " || ")+")")
	}
	if len(parts) == 0 {
		return "false"
	}
	return strings.Join(parts, " && ")
}

// Match reports whether a record (as JSON values) is selected.
func (s Selection) Match(rec map[string]any) bool {
	if len(s.criteria) == 0 {
		return false
	}
	for _, c := range s.criteria {
		v, ok := field(rec, c.attr).(string)
		if !ok || !matchAny(c.patterns, v) {
			return false
		}
	}
	return true
}

func matchAny(patterns []string, v string) bool {
	for _, p := range patterns {
		if matchType(p, v) {
			return true
		}
	}
	return false
}

// Attrs are the attributes the selection tests.
func (s Selection) Attrs() []string {
	out := make([]string, len(s.criteria))
	for i, c := range s.criteria {
		out[i] = c.attr
	}
	return out
}
