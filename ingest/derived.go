package ingest

import (
	"slices"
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

	// AttrDroppedKinds, on an audit.dropped record with Reason "rate_limited", lists the
	// (Type, Reason) of the events it counts as "<Type>/<Reason>", sorted and comma separated.
	// One kind, the usual case, lets a server-side aggregate sum DroppedTotal by kind.
	AttrDroppedKinds = "DroppedKinds"
)

// DropRateLimited is the Reason of an audit.dropped record counting events the source's rate
// limit kept out of its journal; its Peer is the peer host.
const DropRateLimited = "rate_limited"

// Reasons of the other audit.dropped records: events a full queue dropped, and events lost to a
// failed write. Neither names a peer.
const (
	DropQueueFull  = "queue_full"
	DropWriteError = "write_error"
)

// DropEntry is one entry of an audit.dropped record's Dropped list.
type DropEntry struct {
	Type, Reason, Priority string
	Count                  int64
}

// DropEntries reads an audit.dropped record's Dropped list. Entries without a positive Count are
// left out.
func DropEntries(ad *classad.ClassAd) []DropEntry {
	v := ad.EvaluateAttr(audit.AttrDropped)
	list, err := v.ListValue()
	if err != nil {
		return nil
	}
	var out []DropEntry
	for _, item := range list {
		e, err := item.ClassAdValue()
		if err != nil || e == nil {
			continue
		}
		var d DropEntry
		d.Type, _ = e.EvaluateAttrString(audit.AttrType)
		d.Reason, _ = e.EvaluateAttrString(audit.AttrReason)
		d.Priority, _ = e.EvaluateAttrString(audit.AttrPriority)
		d.Count, _ = e.EvaluateAttrInt(audit.AttrCount)
		if d.Count > 0 {
			out = append(out, d)
		}
	}
	return out
}

// DropKind is a rate-limited entry's kind as AttrDroppedKinds lists it.
func DropKind(typ, reason string) string { return typ + "/" + reason }

// ParseDropKind splits a DropKind.
func ParseDropKind(k string) (typ, reason string) {
	typ, reason, _ = strings.Cut(k, "/")
	return typ, reason
}

// droppedKinds is the AttrDroppedKinds of a rate_limited audit.dropped record.
func droppedKinds(ad *classad.ClassAd) string {
	var kinds []string
	for _, d := range DropEntries(ad) {
		kinds = append(kinds, DropKind(d.Type, d.Reason))
	}
	slices.Sort(kinds)
	return strings.Join(slices.Compact(kinds), ",")
}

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

	// The protocol of a non-CEDAR client's first bytes, so it can be grouped and counted.
	set(AttrOpeningProtocol, OpeningProtocol(str(AttrOpening)))
	kinds := ""
	if str(audit.AttrType) == audit.TypeDropped && str(audit.AttrReason) == DropRateLimited {
		kinds = droppedKinds(ad)
	}
	set(AttrDroppedKinds, kinds)
}

// How the identity a record names was established (EstablishedBy).
const (
	// EstablishedByAuthentication: the record's Identity (User, else AuthenticatedAs), which
	// authentication established.
	EstablishedByAuthentication = "authentication"
	// EstablishedByActor: the record's Actor, which an application named on an event with no
	// authenticated identity.
	EstablishedByActor = "actor"
)

// IdentityRule is one way a record names an identity: the record's Attr, established as
// EstablishedBy.
type IdentityRule struct {
	EstablishedBy string
	Attr          string
}

// identityRules are tried in order; a record names the identity of the first whose attribute it
// carries as a non-empty string.
var identityRules = []IdentityRule{
	{EstablishedByAuthentication, AttrIdentity},
	{EstablishedByActor, audit.AttrActor},
}

// IdentityRules are the ways a record names an identity, in the order they are tried.
func IdentityRules() []IdentityRule { return slices.Clone(identityRules) }

// IdentityRuleFor is the rule establishing identities as establishedBy.
func IdentityRuleFor(establishedBy string) (IdentityRule, bool) {
	for _, r := range identityRules {
		if r.EstablishedBy == establishedBy {
			return r, true
		}
	}
	return IdentityRule{}, false
}

// RecordIdentity is the identity a record names, and how it was established: its Identity when
// it has one, else its Actor. get reads a string attribute ("" when absent or not a string). name
// is "" when the record names none.
func RecordIdentity(get func(attr string) string) (name, establishedBy string) {
	for _, r := range identityRules {
		if v := get(r.Attr); v != "" {
			return v, r.EstablishedBy
		}
	}
	return "", ""
}

// IdentityConstraint is the ClassAd constraint selecting the records whose identity
// RecordIdentity establishes as r.EstablishedBy: those whose r.Attr is a non-empty string and
// whose attributes of the rules before r are not. Such a record names the identity in r.Attr.
func IdentityConstraint(r IdentityRule) string {
	var parts []string
	for _, o := range identityRules {
		if o == r {
			return strings.Join(append(parts, nonEmpty(o.Attr)), " && ")
		}
		parts = append(parts, "!"+nonEmpty(o.Attr))
	}
	return "false"
}

// nonEmpty is true for a record whose attr is a non-empty string.
func nonEmpty(attr string) string { return "(isString(" + attr + ") && " + attr + ` != "")` }

// hostOf is the host of an address as a record carries it: a sinful string, host:port, or a bare
// host.
func hostOf(addr string) string {
	if strings.TrimSpace(addr) == "" {
		return ""
	}
	return hostcheck.PrimaryHost(addr)
}
