package inventory

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// CondorVersion is a parsed "$CondorVersion: ... $" string.
type CondorVersion struct {
	Version   string // "24.0.5"
	Date      string // "2024-03-01", when present
	BuildID   string // "718520", or "golang-htcondor-v0.29.7-abc1234" from a Go daemon
	PackageID string
	GitSHA    string
}

// ParseCondorVersion reads the CondorVersion attribute a daemon publishes:
//
//	$CondorVersion: 24.0.5 2024-03-01 BuildID: 718520 PackageID: 24.0.5-1 GitSHA: 1a2b3c $
//	$CondorVersion: 25.4.0 BuildID: golang-htcondor-v0.29.7-abc1234 $
//
// A string with none of this shape gives the zero value.
func ParseCondorVersion(s string) CondorVersion {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "$CondorVersion:")
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "$"))
	var v CondorVersion
	fields := strings.Fields(s)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		next := func() string {
			if i+1 < len(fields) {
				i++
				return fields[i]
			}
			return ""
		}
		switch {
		case f == "BuildID:":
			v.BuildID = next()
		case f == "PackageID:":
			v.PackageID = next()
		case f == "GitSHA:":
			v.GitSHA = next()
		case v.Version == "" && i == 0 && looksLikeVersion(f):
			v.Version = f
		case v.Date == "" && i == 1 && dateRE.MatchString(f):
			v.Date = f
		}
	}
	return v
}

var dateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$|^[A-Z][a-z]{2}$`)

func looksLikeVersion(s string) bool {
	s = strings.TrimPrefix(s, "v")
	return s != "" && unicode.IsDigit(rune(s[0])) && strings.Contains(s, ".")
}

// IsGo reports whether a BuildID is a golang-htcondor build's.
func IsGo(buildID string) bool { return strings.HasPrefix(buildID, "golang-htcondor") }

// Platform is a parsed "$CondorPlatform: ... $" string.
type Platform struct {
	Arch string // "x86_64", "aarch64", "amd64"
	OS   string // "AlmaLinux9", "CentOS_7.9", "linux"
}

// knownArches are the architecture spellings a platform string starts with, longest first.
var knownArches = []string{"x86_64", "aarch64", "ppc64le", "ppc64", "s390x", "amd64", "arm64", "i686", "i386", "x86", "arm"}

// ParsePlatform reads the CondorPlatform attribute: "$CondorPlatform: x86_64_AlmaLinux9 $" (C++),
// "$CondorPlatform: X86_64-CentOS_7.9 $" (older C++), "$CondorPlatform: amd64_linux $" (Go).
func ParsePlatform(s string) Platform {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "$CondorPlatform:")
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "$"))
	if s == "" {
		return Platform{}
	}
	low := strings.ToLower(s)
	for _, a := range knownArches {
		if strings.HasPrefix(low, a) && len(s) > len(a) && (s[len(a)] == '_' || s[len(a)] == '-') {
			return Platform{Arch: s[:len(a)], OS: s[len(a)+1:]}
		}
	}
	if i := strings.IndexAny(s, "_-"); i > 0 {
		return Platform{Arch: s[:i], OS: s[i+1:]}
	}
	return Platform{OS: s}
}

// rhelFamily are the OS names that are Enterprise Linux ("el<major>").
var rhelFamily = []string{"almalinux", "rocky", "rockylinux", "centos", "centosstream", "redhat", "rhel", "scientificlinux",
	"sl", "oraclelinux", "ol"}

var osNameRE = regexp.MustCompile(`^([a-z]+)[\s_-]*(\d+)`)

// OSAliases are the names an OS string matches in a filter: its lowercase spelling, and "el<N>"
// for an Enterprise Linux one ("AlmaLinux9", "CentOS_7.9" and "RedHat8" are el9, el7, el8).
func OSAliases(osName string) []string {
	low := strings.ToLower(strings.TrimSpace(osName))
	if low == "" {
		return nil
	}
	out := []string{low}
	if m := osNameRE.FindStringSubmatch(low); m != nil {
		for _, f := range rhelFamily {
			if m[1] == f {
				out = append(out, "el"+m[2])
				break
			}
		}
	}
	return out
}

// versionPart is one component of a version: a number, or text.
type versionPart struct {
	num   int64
	text  string
	isNum bool
}

func splitVersion(v string) []versionPart {
	v = strings.TrimPrefix(strings.TrimSpace(strings.ToLower(v)), "v")
	if v == "" {
		return nil
	}
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' })
	out := make([]versionPart, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.ParseInt(p, 10, 64); err == nil {
			out = append(out, versionPart{num: n, isNum: true})
		} else {
			out = append(out, versionPart{text: p})
		}
	}
	return out
}

// CompareVersions compares two version strings component by component: numbers numerically, text
// lexically, a number after text. A version that is a prefix of the other is the smaller one.
// Leading "v" is ignored.
func CompareVersions(a, b string) int {
	pa, pb := splitVersion(a), splitVersion(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, y := pa[i], pb[i]
		switch {
		case x.isNum && y.isNum:
			if x.num != y.num {
				if x.num < y.num {
					return -1
				}
				return 1
			}
		case x.isNum != y.isNum:
			if x.isNum {
				return 1
			}
			return -1
		default:
			if c := strings.Compare(x.text, y.text); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

// VersionHasPrefix reports whether v's components start with prefix's: "24.0.5" has the prefix
// "24.0" and "24", not "24.01" or "2".
func VersionHasPrefix(v, prefix string) bool {
	pv, pp := splitVersion(v), splitVersion(prefix)
	if len(pp) == 0 || len(pp) > len(pv) {
		return false
	}
	for i := range pp {
		if pv[i] != pp[i] {
			return false
		}
	}
	return true
}
