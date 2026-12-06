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
