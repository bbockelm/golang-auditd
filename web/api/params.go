package api

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bbockelm/golang-auditd/query"
)

// Kind is a parameter's type.
type Kind string

// Parameter kinds.
const (
	KindString  Kind = "string"
	KindBool    Kind = "boolean"
	KindInt     Kind = "integer"
	KindTime    Kind = "time"
	KindStrings Kind = "strings"
)

// Param is one request field, named as its JSON tag names it.
type Param struct {
	Name        string
	Kind        Kind
	Required    bool
	Enum        []string
	Description string
	index       []int
}

// paramDocs describes parameters by name; every request field must have an entry (a test checks).
var paramDocs = map[string]string{
	"since": "Start of the window: an RFC 3339 time, or a duration back from now such as 90m, 24h, 7d or 2w. " +
		"Empty or 0 is the whole history.",
	"until":         "End of the window, in the same forms as since. Empty is now.",
	"mode":          "How to answer the window: auto (the default), raw (raw records) or summary (daily summaries).",
	"limit":         fmt.Sprintf("Rows per page (default %d).", query.DefaultLimit),
	"cursor":        "The next value of a previous page, to read the page after it.",
	"by":            "Group by peer host (peer, the default) or by identity (user).",
	"bucket":        "Bucket width: hour (the default) or day.",
	"ref":           "The SessionRef: a keyed hash of the session id, the same on both ends of the session.",
	"id":            "A token's jti, a certificate's SHA-256 fingerprint, or a CredKey (jti:..., cert:..., key:<issuer>#<kid>).",
	"query":         "Words that must all match: word, prefix*, \"a phrase\", -excluded.",
	"field":         "Attributes searched: all (the default), identity, credential or error.",
	"types":         "Record types to keep, for example auth.attempt or authz.denied. Repeat the parameter or separate with commas.",
	"peer":          "Only this peer host.",
	"identity":      "Only this identity.",
	"identityExact": "Match identity exactly, case included, as an identities row names it (by default case is ignored).",
	"establishedBy": "Only identities established this way: authentication (the user, else the identity " +
		"authentication established) or actor (the actor an application named, on a record with no authenticated identity).",
	"actor":      "Only events by this actor.",
	"onBehalfOf": "Only events on behalf of this identity.",
	"filter":     "Inventory filter terms, all of which must hold: condor<24.0.5, condor:24.0, go>=v0.30, os:el8, arch=aarch64, subsys=schedd, or a word.",
	"absent":     "Include daemons no longer in the collector.",
	"kind":       "Only changes of this kind: appear, disappear, version or os.",
	"daemon":     "Only daemons whose name contains this text, ignoring case: an inventory key for changes, an audit source for sessions.",
	"type":       "Only records whose type starts with this: auth., app., session.created (a trailing * is ignored).",
	"outcome":    "Only records with one of these outcomes: success, failure, denied. Repeat the parameter or separate with commas.",
	"host":       "Only records of daemons on this host.",
	"source":     "An audit source, as audit_sources names it: SCHEDD/ap1.example.org, or a static source's name.",
	"subsys":     "Only records of daemons of this subsystem: SCHEDD, STARTD, COLLECTOR, ...",
	"session":    "Only records of this session (its SessionRef).",
	"credential": "Only records of this credential: a token's jti, a certificate's SHA-256 fingerprint, or a CredKey.",
	"text":       "Words that must all match in some string attribute: word, prefix*, \"a phrase\", -excluded.",
	"issuer":     "Only credentials from this issuer.",
	"stream":     "The record's StreamId.",
	"seq":        "The record's Seq.",
	"checkKey":   "A check row's CheckKey, in place of seq.",
	"sort": "The column to sort the whole result by, before it is paged; the first listed is the default order. " +
		"A listing of raw records sorts by time only.",
	"order": "The sort direction: asc or desc. Empty is the column's own default: descending for counts and " +
		"times, ascending for text. A cursor holds only for the sort and order it was returned with.",
	"protocol": "Only failed handshakes whose opening bytes were read as this protocol.",
	"asn": "Only peers whose address this AS number originates (AS64496 or 64496), or, given several separated " +
		"by commas, whose network is exactly those, as auditd recorded it when it stored the record.",
	"asOrg": "Only peers whose network an organization of this name holds part of, as auditd recorded it when it " +
		"stored the record: its whole name for events (case ignored), part of it for networks.",
}

var paramEnums = map[string][]string{
	"mode":          {query.ModeAuto, query.ModeRaw, query.ModeSummary},
	"by":            {"peer", "user"},
	"establishedBy": {query.EstablishedByAuthentication, query.EstablishedByActor},
	"bucket":        {query.BucketHour, query.BucketDay},
	"field":         {query.FieldAll, query.FieldIdentity, query.FieldCredential, query.FieldError},
	"kind":          {"appear", "disappear", "version", "os"},
	"order":         {query.OrderAsc, query.OrderDesc},
	"protocol":      query.Protocols(),
}

// sortable is a request whose listing can be sorted: the columns it sorts by, its default first.
type sortable interface{ SortKeys() []string }

var sortableType = reflect.TypeFor[sortable]()

// maxLookback is the longest duration a time parameter may reach back.
const maxLookback = 100 * 365 * 24 * time.Hour

var timeType = reflect.TypeFor[time.Time]()

// paramsOf lists the fields of a request struct, embedded structs flattened as encoding/json
// flattens them. A sortable request's sort parameter takes its sort keys.
func paramsOf(t reflect.Type, required []string) []Param {
	out := []Param{}
	enums := paramEnums
	if t.Implements(sortableType) {
		enums = maps.Clone(paramEnums)
		enums["sort"] = reflect.Zero(t).Interface().(sortable).SortKeys()
	}
	var walk func(t reflect.Type, prefix []int)
	walk = func(t reflect.Type, prefix []int) {
		for i := range t.NumField() {
			f := t.Field(i)
			idx := append(slices.Clone(prefix), i)
			tag := f.Tag.Get("json")
			name, _, _ := strings.Cut(tag, ",")
			if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
				walk(f.Type, idx)
				continue
			}
			if !f.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			p := Param{Name: name, Required: slices.Contains(required, name), Enum: enums[name],
				Description: paramDocs[name], index: idx}
			switch {
			case f.Type == timeType:
				p.Kind = KindTime
			case f.Type.Kind() == reflect.String:
				p.Kind = KindString
			case f.Type.Kind() == reflect.Bool:
				p.Kind = KindBool
			case f.Type.Kind() == reflect.Int:
				p.Kind = KindInt
			case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.String:
				p.Kind = KindStrings
			default:
				panic(fmt.Sprintf("api: request field %s.%s has a type parameters cannot carry", t.Name(), f.Name))
			}
			out = append(out, p)
		}
	}
	walk(t, nil)
	return out
}

// ParamError is a parameter that cannot be used.
type ParamError struct{ Msg string }

func (e *ParamError) Error() string { return e.Msg }

func paramErr(format string, args ...any) error {
	return &ParamError{Msg: fmt.Sprintf(format, args...)}
}

// decode fills a new request from args, a parameter's values by name. Unknown parameters, a scalar
// given twice, values of the wrong type or outside an enum, and missing required ones are errors.
func (e *Endpoint) decode(args map[string][]string, now time.Time) (reflect.Value, error) {
	if e.request == nil {
		for name := range args {
			return reflect.Value{}, paramErr("%s takes no parameter %q", e.Name, name)
		}
		return reflect.Value{}, nil
	}
	v := reflect.New(e.request).Elem()
	seen := map[string]bool{}
	for name, vals := range args {
		i := slices.IndexFunc(e.Params, func(p Param) bool { return p.Name == name })
		if i < 0 {
			return v, paramErr("%s takes no parameter %q", e.Name, name)
		}
		p := e.Params[i]
		if err := p.set(v.FieldByIndex(p.index), vals, now); err != nil {
			return v, err
		}
		seen[name] = true
	}
	for _, p := range e.Params {
		if p.Required && !seen[p.Name] {
			return v, paramErr("%s needs the parameter %q", e.Name, p.Name)
		}
	}
	return v, nil
}

func (p Param) set(f reflect.Value, vals []string, now time.Time) error {
	if p.Kind == KindStrings {
		var out []string
		for _, v := range vals {
			for _, s := range strings.Split(v, ",") {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		f.Set(reflect.ValueOf(out))
		return nil
	}
	if len(vals) != 1 {
		return paramErr("parameter %q takes one value", p.Name)
	}
	s := strings.TrimSpace(vals[0])
	if p.Required && s == "" {
		return paramErr("parameter %q is empty", p.Name)
	}
	if len(p.Enum) > 0 && s != "" && !slices.Contains(p.Enum, s) {
		return paramErr("parameter %q is %q: want one of %s", p.Name, s, strings.Join(p.Enum, ", "))
	}
	switch p.Kind {
	case KindString:
		f.SetString(s)
	case KindBool:
		if s == "" {
			return nil
		}
		b, err := strconv.ParseBool(s)
		if err != nil {
			return paramErr("parameter %q is %q: want true or false", p.Name, s)
		}
		f.SetBool(b)
	case KindInt:
		if s == "" {
			return nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return paramErr("parameter %q is %q: want a non-negative integer", p.Name, s)
		}
		f.SetInt(int64(n))
	case KindTime:
		t, err := ParseTime(s, now)
		if err != nil {
			return paramErr("parameter %q: %v", p.Name, err)
		}
		f.Set(reflect.ValueOf(t))
	}
	return nil
}

// ParseTime reads a time: RFC 3339, or a duration back from now (90m, 24h, 7d, 2w; plain numbers
// are seconds). Empty and "0" are the zero time.
func ParseTime(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	unit := time.Second
	num := s
	if n := len(s); n > 0 {
		switch s[n-1] {
		case 's':
			num = s[:n-1]
		case 'm':
			unit, num = time.Minute, s[:n-1]
		case 'h':
			unit, num = time.Hour, s[:n-1]
		case 'd':
			unit, num = 24*time.Hour, s[:n-1]
		case 'w':
			unit, num = 7*24*time.Hour, s[:n-1]
		}
	}
	f, err := strconv.ParseFloat(num, 64)
	d := f * float64(unit)
	if err != nil || d < 0 || d > float64(maxLookback) {
		return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time nor a duration such as 24h or 7d", s)
	}
	return now.Add(-time.Duration(d)), nil
}
