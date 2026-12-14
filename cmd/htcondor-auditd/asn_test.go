package main

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/asn"

	"github.com/bbockelm/golang-auditd/asndata"
)

func TestASNSettings(t *testing.T) {
	spool := "SPOOL = /var/lib/condor/spool\n"
	dir := "/var/lib/condor/spool/" + asndata.DirName
	for _, c := range []struct {
		name, cfg string
		want      asndata.Settings
		bad       int
		note      string
	}{
		{"default: both, under SPOOL", spool, asndata.Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir}}, 0, ""},
		{"no SPOOL: off, said why", "SPOOL =\n", asndata.Settings{}, 0, "AUDITD_ASN_DIR is unset"},
		{"relative SPOOL", "SPOOL = spool\n", asndata.Settings{}, 0, "AUDITD_ASN_DIR is unset"},
		{"files of one's own: no download", spool + "AUDITD_ASN_FILES = /a/v4.gz, /a/v6.gz\n",
			asndata.Settings{Files: []string{"/a/v4.gz", "/a/v6.gz"}}, 0, ""},
		{"files and the download", spool + "AUDITD_ASN_FILES = /a/v4.gz\nAUDITD_ASN_DOWNLOAD = true\n",
			asndata.Settings{Files: []string{"/a/v4.gz"}, Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir}}, 0, ""},
		{"an organizations file of one's own", spool + "AUDITD_ASN_ORG_FILE = /a/org.gz\n",
			asndata.Settings{OrgFile: "/a/org.gz", Download: asn.Config{Prefixes: true, Dir: dir}}, 0, ""},
		{"off", spool + "AUDITD_ASN_DOWNLOAD = false\n", asndata.Settings{}, 0, ""},
		{"organizations off", spool + "AUDITD_ASN_ORG_DOWNLOAD = no\n",
			asndata.Settings{Download: asn.Config{Prefixes: true, Dir: dir}}, 0, ""},
		{"everything set", "AUDITD_ASN_DIR = /srv/asn\nAUDITD_ASN_URL_V4 = https://m.example/v4\n" +
			"AUDITD_ASN_URL_V6 = http://m.example/v6\nAUDITD_ASN_ORG_URL = https://m.example/org\n" +
			"AUDITD_ASN_INTERVAL = 12h\nAUDITD_ASN_ORG_INTERVAL = 2d\n",
			asndata.Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: "/srv/asn", URLV4: "https://m.example/v4",
				URLV6: "http://m.example/v6", OrgURL: "https://m.example/org", Interval: 12 * time.Hour, OrgInterval: 48 * time.Hour}}, 0, ""},
		{"intervals too short or unreadable: the defaults", spool + "AUDITD_ASN_INTERVAL = 10m\nAUDITD_ASN_ORG_INTERVAL = weekly\n",
			asndata.Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir}}, 2, ""},
		{"not a boolean", spool + "AUDITD_ASN_DOWNLOAD = sometimes\n",
			asndata.Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir}}, 1, ""},
		{"a mirror that cannot be used stops the download, not the loading", spool + "AUDITD_ASN_URL_V4 = ftp://m.example/v4\n",
			asndata.Settings{Download: asn.Config{Prefixes: true, Orgs: true, Dir: dir}, NoFetch: true}, 1, "still loaded"},
		{"HTCondor booleans", spool + "AUDITD_ASN_DOWNLOAD = T\nAUDITD_ASN_ORG_DOWNLOAD = f\n",
			asndata.Settings{Download: asn.Config{Prefixes: true, Dir: dir}}, 0, ""},
		{"HTCondor booleans, other case", spool + "AUDITD_ASN_DOWNLOAD = FALSE\nAUDITD_ASN_ORG_DOWNLOAD = Yes\n",
			asndata.Settings{Download: asn.Config{Orgs: true, Dir: dir}}, 0, ""},
		{"a relative directory", "AUDITD_ASN_DIR = asn\n", asndata.Settings{}, 0, "absolute directory"},
	} {
		got, bad, note := resolveASN(cfgOf(t, c.cfg))
		if !reflect.DeepEqual(got, c.want) || len(bad) != c.bad || (c.note == "") != (note == "") || !strings.Contains(note, c.note) {
			t.Errorf("%s:\n got %+v bad %v note %q\nwant %+v, %d bad, note with %q", c.name, got, bad, note, c.want, c.bad, c.note)
		}
	}
}
