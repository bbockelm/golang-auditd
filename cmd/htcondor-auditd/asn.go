package main

import (
	"strings"
	"time"
	"unicode"

	"github.com/bbockelm/golang-ccb/asn"
	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/asndata"
)

// resolveASN reads the settings of the data network attributes are looked up in. bad names
// settings whose values could not be used; note says what a setting turned off and why.
func resolveASN(cfg *config.Config) (s asndata.Settings, bad []string, note string) { //nolint:gocyclo // one knob after another
	s.Files = strings.FieldsFunc(get(cfg, "AUDITD_ASN_FILES"), func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if len(s.Files) == 0 {
		s.Files = nil
	}
	s.OrgFile = get(cfg, "AUDITD_ASN_ORG_FILE")
	// HTCondor's booleans: true, false, yes, no, t, f, 1, 0, in any case.
	boolean := func(key string, def bool) bool {
		v := get(cfg, key)
		switch strings.ToLower(v) {
		case "":
			return def
		case "true", "yes", "t", "1":
			return true
		case "false", "no", "f", "0":
			return false
		}
		bad = append(bad, key+"="+v)
		return def
	}
	// Files of the administrator's turn the downloads off unless they are asked for. The
	// organizations file follows the prefix-to-AS files unless it is set, or supplied.
	prefixes := boolean("AUDITD_ASN_DOWNLOAD", len(s.Files) == 0)
	orgs := boolean("AUDITD_ASN_ORG_DOWNLOAD", prefixes && s.OrgFile == "")
	if !prefixes && !orgs {
		return s, bad, ""
	}
	d := asn.Config{Prefixes: prefixes, Orgs: orgs}
	d.Dir = get(cfg, "AUDITD_ASN_DIR")
	if d.Dir == "" {
		spool, _ := cfg.Get("SPOOL")
		dir, err := asndata.DefaultDir(strings.TrimSpace(spool))
		if err != nil {
			return s, bad, "ASN data not downloaded: AUDITD_ASN_DIR is unset and " + err.Error()
		}
		d.Dir = dir
	}
	for _, u := range []struct {
		key string
		dst *string
	}{{"AUDITD_ASN_URL_V4", &d.URLV4}, {"AUDITD_ASN_URL_V6", &d.URLV6}, {"AUDITD_ASN_ORG_URL", &d.OrgURL}} {
		v := get(cfg, u.key)
		if v == "" {
			continue
		}
		if asn.CheckURL(v) != nil {
			// A mirror that cannot be used does not become CAIDA's: a site with a mirror may
			// not reach CAIDA, or may not want to. What was downloaded before is still loaded.
			bad = append(bad, u.key+"="+v)
			s.NoFetch = true
			note = "ASN data not downloaded: " + u.key + " is not an http or https URL of a directory; " +
				"the files already in " + d.Dir + " are still loaded"
			continue
		}
		*u.dst = v
	}
	for _, iv := range []struct {
		key string
		dst *time.Duration
	}{{"AUDITD_ASN_INTERVAL", &d.Interval}, {"AUDITD_ASN_ORG_INTERVAL", &d.OrgInterval}} {
		v := get(cfg, iv.key)
		if v == "" {
			continue
		}
		secs, ok := parseSeconds(v)
		if dur := time.Duration(secs * float64(time.Second)); ok && dur >= asn.MinInterval {
			*iv.dst = dur
		} else {
			bad = append(bad, iv.key+"="+v+" (at least 1h)")
		}
	}
	if err := d.Validate(); err != nil {
		return asndata.Settings{Files: s.Files, OrgFile: s.OrgFile}, bad, "ASN data not downloaded: " + err.Error()
	}
	s.Download = d
	return s, bad, note
}
