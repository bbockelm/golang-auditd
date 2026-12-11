package ingest

import (
	"testing"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"
)

func TestDerive(t *testing.T) {
	str := func(ad *classad.ClassAd, name string) string {
		v, _ := ad.EvaluateAttrString(name)
		return v
	}
	cases := []struct {
		name string
		ad   string
		want map[string]string
	}{
		{"token", `[Peer = "<192.0.2.7:4100?addrs=192.0.2.7-4100>"; SessionPeer = "192.0.2.8:9618"; AuthenticatedAs = "alice@pool";
			Credential = [Jti = "j-1"; Issuer = "https://issuer"; KeyId = "k1"; Subject = "alice"]]`,
			map[string]string{AttrPeerHost: "192.0.2.7", AttrSessionPeerHost: "192.0.2.8", AttrIdentity: "alice@pool", //nolint:gosec // G101: test values
				AttrCredKey: "jti:j-1", AttrCredIssuer: "https://issuer", AttrCredSubject: "alice", AttrCredKeyID: "k1"}},
		{"certificate", `[Peer = "[2001:DB8::1]:5000"; User = "bob@pool"; AuthenticatedAs = "x509";
			Credential = [CertSHA256 = "AB:CD:EF"; CertSubject = "/CN=bob"]]`,
			map[string]string{AttrPeerHost: "2001:db8::1", AttrIdentity: "bob@pool", AttrCredKey: "cert:abcdef",
				AttrCredCertSHA256: "abcdef", AttrCredCertSubject: "/CN=bob", AttrCredJti: ""}},
		{"issuer and key", `[Credential = [Issuer = "iss"; KeyId = "kid"]]`,
			map[string]string{AttrCredKey: "key:iss#kid", AttrPeerHost: "", AttrIdentity: ""}},
		{"no credential", `[Peer = "ap1.example.org"; CredKey = "jti:planted"]`,
			map[string]string{AttrPeerHost: "ap1.example.org", AttrCredKey: ""}},
	}
	for _, c := range cases {
		ad, err := classad.Parse(c.ad)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		Derive(ad)
		for name, want := range c.want {
			if got := str(ad, name); got != want {
				t.Errorf("%s: %s = %q, want %q", c.name, name, got, want)
			}
		}
		if _, err := ad.EvaluateAttr(audit.AttrCredential).ClassAdValue(); err != nil && c.name != "no credential" {
			t.Errorf("%s: the nested Credential was not kept", c.name)
		}
	}
}

// RecordIdentity and IdentityConstraint state one rule: for every record, the one constraint
// that selects it is the rule RecordIdentity applies, and that rule's attribute is the name.
func TestIdentityRule(t *testing.T) {
	cases := []struct {
		ad         string
		name, by   string
		derivedNow bool // run Derive first, as ingest does
	}{
		{`[User = "alice@pool"; AuthenticatedAs = "x509"]`, "alice@pool", EstablishedByAuthentication, true},
		{`[AuthenticatedAs = "bob@pool"]`, "bob@pool", EstablishedByAuthentication, true},
		{`[AuthenticatedAs = "svc@pool"; Actor = "carol"]`, "svc@pool", EstablishedByAuthentication, true},
		{`[Type = "app.api.submit"; Actor = "carol"]`, "carol", EstablishedByActor, true},
		{`[Type = "app.api.submit"; Actor = ""; User = ""]`, "", "", true},
		{`[Type = "app.api.submit"; Actor = 7]`, "", "", true},
		{`[Identity = ""; Actor = "dave"]`, "dave", EstablishedByActor, false},
		{`[Peer = "192.0.2.1:4000"]`, "", "", true},
	}
	for _, c := range cases {
		ad, err := classad.Parse(c.ad)
		if err != nil {
			t.Fatalf("%s: %v", c.ad, err)
		}
		if c.derivedNow {
			Derive(ad)
		}
		name, by := RecordIdentity(func(attr string) string {
			v, _ := ad.EvaluateAttrString(attr)
			return v
		})
		if name != c.name || by != c.by {
			t.Errorf("%s: RecordIdentity = %q, %q; want %q, %q", c.ad, name, by, c.name, c.by)
		}
		var matched []string
		for _, r := range IdentityRules() {
			sel, err := classad.ParseExpr(IdentityConstraint(r))
			if err != nil {
				t.Fatalf("%s: %v", IdentityConstraint(r), err)
			}
			if b, err := ad.EvaluateExprWithTarget(sel, nil).BoolValue(); err == nil && b {
				matched = append(matched, r.EstablishedBy)
				if got, _ := ad.EvaluateAttrString(r.Attr); got != name {
					t.Errorf("%s: rule %s names %q, RecordIdentity %q", c.ad, r.EstablishedBy, got, name)
				}
			}
		}
		want := []string{}
		if c.by != "" {
			want = []string{c.by}
		}
		if len(matched) != len(want) || (len(want) == 1 && matched[0] != want[0]) {
			t.Errorf("%s: constraints select %v, want %v", c.ad, matched, want)
		}
	}
	if _, ok := IdentityRuleFor("claimed"); ok {
		t.Error("an unknown basis has a rule")
	}
}
