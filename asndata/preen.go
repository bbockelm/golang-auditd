package asndata

import (
	"path/filepath"
	"strings"
)

// PreenExposed reports whether condor_preen would remove the download
// directory dir: it deletes every entry of SPOOL that VALID_SPOOL_FILES (or
// HTCondor's own SYSTEM_VALID_SPOOL_FILES) does not name. get reads the
// configuration. entry is what to add to VALID_SPOOL_FILES. A directory
// outside SPOOL is not preen's business.
func PreenExposed(get func(string) (string, bool), dir string) (entry string, exposed bool) {
	spool, ok := get("SPOOL")
	if !ok || strings.TrimSpace(spool) == "" || dir == "" {
		return "", false
	}
	p := filepath.Clean(dir)
	if filepath.Dir(p) != filepath.Clean(strings.TrimSpace(spool)) {
		return "", false
	}
	var valid []string
	for _, k := range []string{"VALID_SPOOL_FILES", "SYSTEM_VALID_SPOOL_FILES"} {
		v, _ := get(k)
		valid = append(valid, strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})...)
	}
	base := filepath.Base(p)
	return base, !preenKeeps(valid, base)
}

// preenKeeps reports whether condor_preen keeps a SPOOL entry called name:
// whether an entry of valid matches it as HTCondor's contains_withwildcard
// does.
func preenKeeps(valid []string, name string) bool {
	for _, v := range valid {
		if preenMatch(v, name) {
			return true
		}
	}
	return false
}

// preenMatch is HTCondor's matches_withwildcard_impl, case-sensitive and not
// in prefix mode, as condor_preen calls it: '*' is the only wildcard, and
// only the first one and one at the very end count. "*x" matches a name
// ending in x, "x*" one starting with x, "x*y" one starting with x and
// ending with y, "*x*" and "x*y*" one with x (or y after the x) anywhere
// after the start. A second '*' inside the pattern is literal.
func preenMatch(pattern, name string) bool {
	first := strings.IndexByte(pattern, '*')
	if first < 0 {
		return pattern == name
	}
	var start, end string
	prefix := false
	switch {
	case first == 0:
		end = pattern[1:]
	case first == len(pattern)-1:
		start = pattern[:first]
		prefix = true
	default:
		start, end = pattern[:first], pattern[first+1:]
	}
	if strings.HasSuffix(end, "*") {
		end = end[:len(end)-1]
		prefix = true
	}
	consumed := 0
	if start != "" {
		if !strings.HasPrefix(name, start) {
			return false
		}
		consumed = len(start)
	}
	if end == "" {
		return true
	}
	tail := name[consumed:]
	if prefix {
		return strings.Contains(tail, end)
	}
	return strings.HasSuffix(tail, end)
}
