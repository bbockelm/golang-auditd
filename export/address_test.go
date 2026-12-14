package export

import (
	"bytes"
	"compress/gzip"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestParseAddress(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.5":                       "203.0.113.5/32",
		"203.0.113.5:40000":                 "203.0.113.5/32",
		"<203.0.113.5:9618?addrs=x&sock=y>": "203.0.113.5/32",
		"[2001:db8::1]:9618":                "2001:db8::1/128",
		"2001:db8::1":                       "2001:db8::1/128",
		"::ffff:203.0.113.5":                "203.0.113.5/32",
		"[fe80::1%eth0]:22":                 "fe80::1/128",
		"203.0.113.7/24":                    "203.0.113.0/24",
		"2001:db8:1:2::/64":                 "2001:db8:1:2::/64",
	} {
		p, ok := ParseAddress(in)
		if !ok || p.String() != want {
			t.Errorf("ParseAddress(%q) = %v, %t; want %s", in, p, ok, want)
		}
	}
	for _, in := range []string{"", "ospool-ccb2.example.org:9618", "not an address", "<host.example.org:9618>"} {
		if p, ok := ParseAddress(in); ok {
			t.Errorf("ParseAddress(%q) = %v", in, p)
		}
	}
}

func TestTruncate(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.5":     "203.0.113.0/24",
		"2001:db8:a:b::1": "2001:db8:a::/48",
		"198.51.0.0/16":   "198.51.0.0/16",
		"203.0.113.0/28":  "203.0.113.0/24",
	} {
		p, _ := ParseAddress(in)
		if got := AddrString(Truncate(p)); got != want {
			t.Errorf("Truncate(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestClassifier(t *testing.T) {
	p, err := ParsePolicy([]byte("version: 1\nselect: {Source: [s]}\naddresses: {internal_networks: [128.104.0.0/16, \"2607:f388::/32\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	authed := map[netip.Addr]bool{netip.MustParseAddr("192.0.2.10"): true, netip.MustParseAddr("10.0.0.9"): true}
	c := NewClassifier(p.internal, authed)
	for in, want := range map[string]AddrClass{
		"203.0.113.5:1":      AddrAttacker,
		"192.0.2.10:5555":    AddrAuthenticated,
		"192.0.2.0/24":       AddrAuthenticated, // a network holding an authenticated address
		"198.51.100.0/24":    AddrAttacker,
		"10.244.1.7:33000":   AddrInternal, // a Kubernetes node or pod
		"10.0.0.9":           AddrInternal, // internal beats authenticated
		"100.64.1.1":         AddrInternal,
		"172.20.0.1":         AddrInternal,
		"127.0.0.1":          AddrInternal,
		"[::1]:9618":         AddrInternal,
		"[fd00::5]:1":        AddrInternal,
		"[fe80::2]:1":        AddrInternal,
		"169.254.0.3":        AddrInternal,
		"128.104.100.1":      AddrInternal,
		"[2607:f388::1]:1":   AddrInternal,
		"128.0.0.0/8":        AddrInternal, // overlaps 128.104.0.0/16
		"[2001:db8::7]:1":    AddrAttacker,
		"host.example.org:1": AddrUnparsed,
	} {
		if _, got := c.ClassifyValue(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	// Without the defaults, only the policy's networks are internal.
	p, err = ParsePolicy([]byte("version: 1\nselect: {Source: [s]}\naddresses: {default_internal_networks: false, internal_networks: [128.104.0.0/16]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, got := NewClassifier(p.internal, nil).ClassifyValue("10.1.1.1"); got != AddrAttacker {
		t.Errorf("10.1.1.1 without the defaults: %s", got)
	}
}

func TestAuthenticatedIdentity(t *testing.T) {
	p, err := ParsePolicy([]byte("version: 1\nselect: {Source: [s]}\naddresses: {unauthenticated_identities: [\"nobody@*\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		identity, typ string
		want          bool
	}{
		{"alice@chtc.wisc.edu", "", true},
		{"alice@chtc.wisc.edu", "app.ccb.register", true},
		{"unauthenticated@unmapped", "", false},
		{"Unauthenticated@unmapped", "", false},
		{"anonymous@example.org", "", false},
		{"nobody@x", "", false},
		{"", "", false},
		{"daemon", "app.ccb.lockout.lifted", false},
	} {
		if got := Authenticated(p, tc.identity, tc.typ); got != tc.want {
			t.Errorf("Authenticated(%q, %q) = %t", tc.identity, tc.typ, got)
		}
	}
}

const asnV4 = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n" +
	"1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n" +
	"203.0.113.0\t203.0.113.127\t64500\tZZ\tEXAMPLE-NET some words\n"

const asnV6 = "2001:db8::\t2001:db8:0:ffff:ffff:ffff:ffff:ffff\t64501\tAQ\tEXAMPLE-V6\n" +
	"2001:db8:1::\t2001:db8:1::ff\t64502\tFR\tSMALL\n"

func writeASN(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	v4 := filepath.Join(dir, "ip2asn-v4.tsv")
	if err := os.WriteFile(v4, []byte(asnV4), 0o600); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(asnV6))
	_ = w.Close()
	v6 := filepath.Join(dir, "ip2asn-v6.tsv.gz")
	if err := os.WriteFile(v6, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return v4, v6
}

func TestASNLookup(t *testing.T) {
	v4, v6 := writeASN(t)
	tab, sets, err := LoadASN([]string{v4, v6})
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 || sets[0].File != "ip2asn-v4.tsv" || sets[0].Ranges != 3 || sets[1].Ranges != 2 || len(sets[1].SHA256) != 64 {
		t.Errorf("datasets %+v", sets)
	}
	for in, want := range map[string]uint32{
		"0.255.255.255":                       0, // before the first range
		"1.0.0.0":                             13335,
		"1.0.0.255":                           13335,
		"1.0.1.0":                             0, // not routed
		"1.0.3.255":                           0,
		"1.0.4.0":                             0, // between ranges
		"203.0.113.0":                         64500,
		"203.0.113.127":                       64500,
		"203.0.113.128":                       0,
		"::ffff:1.0.0.7":                      13335,
		"2001:db7:ffff::1":                    0,
		"2001:db8::":                          64501,
		"2001:db8:0:ffff:ffff:ffff:ffff:ffff": 64501,
		"2001:db8:0:1::":                      64501,
		"2001:db8:1::":                        64502,
		"2001:db8:1::ff":                      64502,
		"2001:db8:1::100":                     0,
	} {
		info, ok := tab.Lookup(netip.MustParseAddr(in))
		if ok != (want != 0) || info.ASN != want {
			t.Errorf("Lookup(%s) = %+v, %t; want AS %d", in, info, ok, want)
		}
	}
	if info, _ := tab.Lookup(netip.MustParseAddr("203.0.113.9")); info.Country != "ZZ" || info.Name != "EXAMPLE-NET some words" {
		t.Errorf("203.0.113.9: %+v", info)
	}
	if _, _, err := LoadASN([]string{filepath.Join(t.TempDir(), "missing.tsv")}); err == nil {
		t.Error("a missing dataset loaded")
	}
	bad := filepath.Join(t.TempDir(), "bad.tsv")
	_ = os.WriteFile(bad, []byte("1.0.0.9\t1.0.0.0\t1\tUS\tx\n"), 0o600)
	if _, _, err := LoadASN([]string{bad}); err == nil {
		t.Error("a backwards range loaded")
	}
}

func TestPseudonyms(t *testing.T) {
	a, b := NewPseudonyms(nil), NewPseudonyms(nil)
	x1, _ := a.Get("user", "alice")
	x2, _ := a.Get("user", "alice")
	y, _ := a.Get("credential", "alice")
	z, _ := b.Get("user", "alice")
	if x1 != x2 {
		t.Errorf("one export: %s then %s", x1, x2)
	}
	if x1 == y || x1 == z {
		t.Errorf("pseudonyms repeat across classes or exports: %s %s %s", x1, y, z)
	}
	if !IsPseudonym(x1) || x1[:5] != "user:" || IsPseudonym("user:alice") {
		t.Errorf("shape of %s", x1)
	}
	if m := a.Mappings(); len(m) != 2 || a.ByClass()["user"] != 1 {
		t.Errorf("mappings %+v", m)
	}
	// A random source that repeats itself is refused, not looped on.
	rep := NewPseudonyms(bytes.NewReader(bytes.Repeat([]byte{7}, 1000)))
	if _, err := rep.Get("user", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.Get("user", "b"); err == nil {
		t.Error("a repeating random source issued two equal pseudonyms")
	}
}
