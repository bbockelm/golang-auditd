package bridge

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultTimeFormat is dprintf's header time format when DEBUG_TIME_FORMAT is
// unset.
const DefaultTimeFormat = "%m/%d/%y %H:%M:%S"

// Header is the part of a dprintf line before the message:
//
//	12/06/26 10:15:02 (cid:42) Command=QMGMT_WRITE_CMD, peer=<10.0.0.5:9618>
//
// The time is in DEBUG_TIME_FORMAT (or Unix seconds when LOGS_USE_TIMESTAMP
// is set), optionally with ".mmm" or ".uuuuuu" after it (D_SUB_SECOND). It is
// followed by any of (fd:N), (pid:N), (tid:N), (cid:N), (bt:...) and a
// category such as (D_AUDIT) or (D_AUDIT|D_FAILURE). D_AUDIT lines always
// carry (cid:N), the id of the connection the line is about.
type Header struct {
	Time   time.Time
	CID    uint64
	HasCID bool
}

// HeaderParser splits dprintf lines into header and message.
type HeaderParser struct {
	re     *regexp.Regexp
	layout string
	loc    *time.Location
}

// headerTail matches the parenthesized header fields after the time.
const headerTail = `((?:\((?:fd|pid|tid|cid|bt):[^)]*\) |\(D_[A-Za-z0-9_|:]+\) )*)`

var cidRe = regexp.MustCompile(`\(cid:(\d+)\)`)

// NewHeaderParser returns a parser for headers whose time is written with
// the strftime format (DEBUG_TIME_FORMAT), or as Unix seconds when epoch is
// true (LOGS_USE_TIMESTAMP). Times without a zone are read in loc.
func NewHeaderParser(format string, epoch bool, loc *time.Location) *HeaderParser {
	if loc == nil {
		loc = time.Local
	}
	if format == "" {
		format = DefaultTimeFormat
	}
	p := &HeaderParser{loc: loc}
	tsRe := `\d{9,11}`
	if !epoch {
		tsRe, p.layout = strftime(format)
	}
	p.re = regexp.MustCompile(`^(` + tsRe + `)(?:\.(\d{3}|\d{6}))? ` + headerTail)
	return p
}

// Parse returns the header and the message of line. ok is false when the
// line does not start with a header: it continues the previous line's
// message, or is not a dprintf line at all. A header whose time does not
// parse has a zero Time.
func (p *HeaderParser) Parse(line string) (h Header, msg string, ok bool) {
	m := p.re.FindStringSubmatchIndex(line)
	if m == nil {
		return Header{}, "", false
	}
	ts := line[m[2]:m[3]]
	if p.layout == "" {
		if secs, err := strconv.ParseInt(ts, 10, 64); err == nil {
			h.Time = time.Unix(secs, 0)
		}
	} else if t, err := time.ParseInLocation(p.layout, ts, p.loc); err == nil {
		h.Time = t
	}
	if m[4] >= 0 && !h.Time.IsZero() {
		frac := line[m[4]:m[5]]
		n, _ := strconv.Atoi(frac)
		if len(frac) == 3 {
			h.Time = h.Time.Add(time.Duration(n) * time.Millisecond)
		} else {
			h.Time = h.Time.Add(time.Duration(n) * time.Microsecond)
		}
	}
	if c := cidRe.FindStringSubmatch(line[m[6]:m[7]]); c != nil {
		if id, err := strconv.ParseUint(c[1], 10, 64); err == nil {
			h.CID, h.HasCID = id, true
		}
	}
	return h, line[m[1]:], true
}

// strftime converts a strftime format to a regular expression that matches
// what it writes and the equivalent Go time layout. A directive it does not
// know matches any run of non-spaces: the header is still found, but its
// time does not parse.
func strftime(format string) (re, layout string) {
	var r, l strings.Builder
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c != '%' || i+1 == len(format) {
			r.WriteString(regexp.QuoteMeta(string(c)))
			l.WriteByte(c)
			continue
		}
		i++
		switch format[i] {
		case 'Y':
			r.WriteString(`\d{4}`)
			l.WriteString("2006")
		case 'y':
			r.WriteString(`\d{2}`)
			l.WriteString("06")
		case 'm':
			r.WriteString(`\d{2}`)
			l.WriteString("01")
		case 'd':
			r.WriteString(`\d{2}`)
			l.WriteString("02")
		case 'e':
			r.WriteString(`[ \d]\d`)
			l.WriteString("_2")
		case 'H':
			r.WriteString(`\d{2}`)
			l.WriteString("15")
		case 'I':
			r.WriteString(`\d{2}`)
			l.WriteString("03")
		case 'M':
			r.WriteString(`\d{2}`)
			l.WriteString("04")
		case 'S':
			r.WriteString(`\d{2}`)
			l.WriteString("05")
		case 'p':
			r.WriteString(`[AP]M`)
			l.WriteString("PM")
		case 'b', 'h':
			r.WriteString(`[A-Za-z]{3}`)
			l.WriteString("Jan")
		case 'B':
			r.WriteString(`[A-Za-z]+`)
			l.WriteString("January")
		case 'a':
			r.WriteString(`[A-Za-z]{3}`)
			l.WriteString("Mon")
		case 'A':
			r.WriteString(`[A-Za-z]+`)
			l.WriteString("Monday")
		case 'j':
			r.WriteString(`\d{3}`)
			l.WriteString("002")
		case 'Z':
			r.WriteString(`[A-Za-z0-9+-]+`)
			l.WriteString("MST")
		case 'z':
			r.WriteString(`[+-]\d{4}`)
			l.WriteString("-0700")
		case 'T':
			r.WriteString(`\d{2}:\d{2}:\d{2}`)
			l.WriteString("15:04:05")
		case 'D':
			r.WriteString(`\d{2}/\d{2}/\d{2}`)
			l.WriteString("01/02/06")
		case 'F':
			r.WriteString(`\d{4}-\d{2}-\d{2}`)
			l.WriteString("2006-01-02")
		case '%':
			r.WriteString(`%`)
			l.WriteString("%")
		default:
			r.WriteString(`\S+`)
			l.WriteString("?")
		}
	}
	return r.String(), l.String()
}
