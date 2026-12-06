package bridge

import (
	"strings"

	"github.com/PelicanPlatform/classad/classad"
)

// secretWords mark an attribute name whose value may be a credential. The
// match is on the lowercased name.
var secretWords = []string{"token", "password", "passwd", "secret", "claimid", "capability", "privatekey", "credential"}

// IsSecretAttribute reports whether a job attribute's value must not be
// copied into a record: HTCondor's private attributes (claim ids, transfer
// keys, _condor_priv*; see classad.IsPrivateAttribute) and any attribute
// whose name says it holds a token, password, secret or key.
func IsSecretAttribute(name string) bool {
	if classad.IsPrivateAttribute(name) {
		return true
	}
	lower := strings.ToLower(name)
	for _, w := range secretWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// SecretAttributes returns IsSecretAttribute extended with extra names
// (AUDIT_BRIDGE_SECRET_ATTRS), matched without regard to case.
func SecretAttributes(extra []string) func(string) bool {
	if len(extra) == 0 {
		return IsSecretAttribute
	}
	set := map[string]bool{}
	for _, n := range extra {
		set[strings.ToLower(n)] = true
	}
	return func(name string) bool {
		return set[strings.ToLower(name)] || IsSecretAttribute(name)
	}
}
