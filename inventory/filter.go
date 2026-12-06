package inventory

import (
	"fmt"
	"strings"
)

// A Filter selects inventory rows. It is a list of terms, all of which must hold:
//
//	condor<24.0.5      a version condition: the field, an operator, a version
//	condor:24.0        ":" is a prefix of components: any 24.0.x
//	os:el8             OS conditions take ":" (prefix), "=" and "!="
//	schedd             anything else matches the name, machine, address, type, OS or a version
//
// Operators are = != < <= > >= and :. Version fields are condor (the CondorVersion number),
// golang-htcondor (alias go), cedar and classad. The other fields are os (OpSysAndVer, else the
// platform's OS; "el<N>" matches any Enterprise Linux N), arch, subsys and type (MyType).
type Filter struct {
	Terms []Term
}

// Term is one condition.
type Term struct {
	Field string // "" for a bare word
	Op    string
	Value string
}

// Fields a term can name, and what each reads.
var (
	versionFields = map[string]func(Daemon) string{
		"condor":          func(d Daemon) string { return d.Version },
		"golang-htcondor": func(d Daemon) string { return d.GolangHTCondorVersion },
		"go":              func(d Daemon) string { return d.GolangHTCondorVersion },
		"cedar":           func(d Daemon) string { return d.CedarVersion },
		"classad":         func(d Daemon) string { return d.ClassAdVersion },
	}
	textFields = map[string]func(Daemon) []string{
		"os":     func(d Daemon) []string { return OSAliases(d.OS) },
		"arch":   func(d Daemon) []string { return []string{strings.ToLower(d.Arch)} },
		"subsys": func(d Daemon) []string { return []string{strings.ToLower(d.Subsys)} },
		"type":   func(d Daemon) []string { return []string{strings.ToLower(d.MyType)} },
	}
)

var operators = []string{"<=", ">=", "!=", "=", "<", ">", ":"}

// ParseFilter parses a filter. An empty one matches everything.
func ParseFilter(s string) (Filter, error) {
	var f Filter
	for _, word := range strings.Fields(s) {
		t, err := parseTerm(word)
		if err != nil {
			return Filter{}, err
		}
		f.Terms = append(f.Terms, t)
	}
	return f, nil
}

func parseTerm(word string) (Term, error) {
	at, op := -1, ""
	for _, o := range operators {
		if i := strings.Index(word, o); i >= 0 && (at < 0 || i < at || (i == at && len(o) > len(op))) {
			at, op = i, o
		}
	}
	if at <= 0 {
		if at == 0 {
			return Term{}, fmt.Errorf("%q: a condition needs a field before %q", word, op)
		}
		return Term{Value: strings.ToLower(word)}, nil
	}
	field, value := strings.ToLower(word[:at]), word[at+len(op):]
	if value == "" {
		return Term{}, fmt.Errorf("%q: no value after %q", word, op)
	}
	if _, ok := versionFields[field]; ok {
		if v := strings.TrimPrefix(strings.ToLower(value), "v"); v == "" || v[0] < '0' || v[0] > '9' {
			return Term{}, fmt.Errorf("%q: %q is not a version", word, value)
		}
		return Term{Field: field, Op: op, Value: value}, nil
	}
	if _, ok := textFields[field]; ok {
		switch op {
		case ":", "=", "!=":
		default:
			return Term{}, fmt.Errorf("%q: %s takes :, = or !=", word, field)
		}
		return Term{Field: field, Op: op, Value: strings.ToLower(value)}, nil
	}
	return Term{}, fmt.Errorf("%q: unknown field %q (want condor, golang-htcondor, cedar, classad, os, arch, subsys or type)",
		word, field)
}

// Match reports whether d satisfies every term. unknown is true when d does not match only
// because a version condition names a version d does not publish (a C++ daemon has no
// golang-htcondor version): such daemons are reported apart.
func (f Filter) Match(d Daemon) (match, unknown bool) {
	missing := false
	for _, t := range f.Terms {
		ok, absent := t.match(d)
		if absent {
			missing = true
			continue
		}
		if !ok {
			return false, false
		}
	}
	return !missing, missing
}

func (t Term) match(d Daemon) (ok, absent bool) {
	if t.Field == "" {
		for _, s := range []string{d.Name, d.Machine, d.MyAddress, d.MyType, d.Subsys, d.OS, d.Arch, d.Version,
			d.GolangHTCondorVersion, d.BuildID} {
			if strings.Contains(strings.ToLower(s), t.Value) {
				return true, false
			}
		}
		return false, false
	}
	if get, ok := versionFields[t.Field]; ok {
		v := get(d)
		if v == "" {
			return false, true
		}
		if t.Op == ":" {
			return VersionHasPrefix(v, t.Value), false
		}
		c := CompareVersions(v, t.Value)
		switch t.Op {
		case "=":
			return c == 0, false
		case "!=":
			return c != 0, false
		case "<":
			return c < 0, false
		case "<=":
			return c <= 0, false
		case ">":
			return c > 0, false
		case ">=":
			return c >= 0, false
		}
		return false, false
	}
	vals := textFields[t.Field](d)
	if len(vals) == 0 || vals[0] == "" {
		return t.Op == "!=", false
	}
	for _, v := range vals {
		switch t.Op {
		case ":":
			if strings.HasPrefix(v, t.Value) {
				return true, false
			}
		case "=", "!=":
			if v == t.Value {
				return t.Op == "=", false
			}
		}
	}
	return t.Op == "!=", false
}

// String renders the filter as it parses.
func (f Filter) String() string {
	parts := make([]string, len(f.Terms))
	for i, t := range f.Terms {
		parts[i] = t.Field + t.Op + t.Value
	}
	return strings.Join(parts, " ")
}
