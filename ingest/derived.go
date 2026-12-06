package ingest

import (
	"strings"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/internal/hostcheck"
)

// Attributes auditd derives from a record and stores beside the record's own. They are flat
// strings so that the HTCondorDB can index, group and text-search them; the record's own
// attributes (Peer, User, the nested Credential ad) are kept unchanged.
const (
	AttrPeerHost        = "PeerHost"        // the host of Peer's primary address, lowercased
	AttrSessionPeerHost = "SessionPeerHost" // the host of SessionPeer's primary address, lowercased
	AttrIdentity        = "Identity"        // User, else AuthenticatedAs
	// AttrCredKey identifies a credential: "jti:<Jti>", else "cert:<CertSHA256>" (lowercase hex,
	// no colons), else "key:<Issuer>#<KeyId>".
	AttrCredKey = "CredKey"

	// Copies of the nested Credential ad's attributes.
	AttrCredIssuer      = "CredIssuer"
	AttrCredSubject     = "CredSubject"
	AttrCredKeyID       = "CredKeyId"
	AttrCredJti         = "CredJti"
	AttrCredCertSHA256  = "CredCertSHA256" //nolint:gosec // G101: an attribute name
	AttrCredCertSubject = "CredCertSubject"
	AttrCredCertIssuer  = "CredCertIssuer" //nolint:gosec // G101: an attribute name
)

// CredentialAttrs are the flat credential attributes, in the order Derive writes them.
func CredentialAttrs() []string {
	return []string{AttrCredIssuer, AttrCredSubject, AttrCredKeyID, AttrCredJti, AttrCredCertSHA256,
		AttrCredCertSubject, AttrCredCertIssuer}
}

// NormalizeCertSHA256 is a certificate fingerprint as CredKey and CredCertSHA256 carry it:
// lowercase hex without colons or spaces.
func NormalizeCertSHA256(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

// CredentialKey is the CredKey of a credential with these attributes; "" when there is nothing to
// identify it by.
func CredentialKey(jti, certSHA256, issuer, keyID string) string {
	switch {
	case jti != "":
		return "jti:" + jti
	case certSHA256 != "":
		return "cert:" + NormalizeCertSHA256(certSHA256)
	case issuer != "" || keyID != "":
		return "key:" + issuer + "#" + keyID
	}
	return ""
}

// Derive adds the derived attributes to a record row. A row that carries one already keeps the
// value Derive computes: they are auditd's, not the source's.
func Derive(ad *classad.ClassAd) {
	str := func(name string) string {
		v, _ := ad.EvaluateAttrString(name)
		return v
	}
	set := func(name, v string) {
		if v == "" {
			ad.Delete(name)
		} else {
			ad.InsertAttrString(name, v)
		}
	}
	set(AttrPeerHost, hostOf(str(audit.AttrPeer)))
	set(AttrSessionPeerHost, hostOf(str(audit.AttrSessionPeer)))
	identity := str(audit.AttrUser)
	if identity == "" {
		identity = str(audit.AttrAuthenticatedAs)
	}
	set(AttrIdentity, identity)

	var cred *classad.ClassAd
	if v, err := ad.EvaluateAttr(audit.AttrCredential).ClassAdValue(); err == nil {
		cred = v
	}
	credStr := func(name string) string {
		if cred == nil {
			return ""
		}
		v, _ := cred.EvaluateAttrString(name)
		return v
	}
	jti, cert := credStr(audit.CredJti), NormalizeCertSHA256(credStr(audit.CredCertSHA256))
	issuer, keyID := credStr(audit.CredIssuer), credStr(audit.CredKeyID)
	set(AttrCredIssuer, issuer)
	set(AttrCredSubject, credStr(audit.CredSubject))
	set(AttrCredKeyID, keyID)
	set(AttrCredJti, jti)
	set(AttrCredCertSHA256, cert)
	set(AttrCredCertSubject, credStr(audit.CredCertSubject))
	set(AttrCredCertIssuer, credStr(audit.CredCertIssuer))
	set(AttrCredKey, CredentialKey(jti, cert, issuer, keyID))
}

// hostOf is the host of an address as a record carries it: a sinful string, host:port, or a bare
// host.
func hostOf(addr string) string {
	if strings.TrimSpace(addr) == "" {
		return ""
	}
	return hostcheck.PrimaryHost(addr)
}
