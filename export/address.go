package export

import (
	"net/netip"
	"strings"

	"github.com/bbockelm/golang-auditd/internal/hostcheck"
)

// AddrClass is what the attacker rule makes of an address.
type AddrClass int

// Address classes.
const (
	// AddrAttacker: an IP address (or network) outside the internal networks that never
	// established an identity in a record of the policy's sources.
	AddrAttacker AddrClass = iota
	// AddrInternal: in, or overlapping, an internal network.
	AddrInternal
	// AddrAuthenticated: outside the internal networks, and established an identity in some
	// record of the policy's sources, at any time the archive holds.
	AddrAuthenticated
	// AddrUnparsed: not an IP address or network (a host name, or something else).
	AddrUnparsed
)

func (c AddrClass) String() string {
	switch c {
	case AddrAttacker:
		return "attacker"
	case AddrInternal:
		return "internal"
	case AddrAuthenticated:
		return "authenticated"
	}
	return "unparsed"
}

// ParseAddress reads an address as a record carries it -- a bare IP address, host:port, a sinful
// string (its primary address), or a network ("192.0.2.0/24", as a lockout's source) -- as a
// network: an address is its full-length prefix. IPv4-mapped IPv6 addresses are unmapped and
// zones dropped. ok is false for anything else.
func ParseAddress(v string) (netip.Prefix, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return netip.Prefix{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Addr()
		if a.Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, false
			}
			return netip.PrefixFrom(a.Unmap(), bits).Masked(), true
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(hostcheck.PrimaryHost(s))
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), true
}

// AddrString renders an address or network: an address as itself, a network in CIDR form.
func AddrString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Truncate is an address's network: /24 for IPv4, /48 for IPv6 (or the network itself, when it
// is wider).
func Truncate(p netip.Prefix) netip.Prefix {
	bits := 48
	if p.Addr().Is4() {
		bits = 24
	}
	if p.Bits() < bits {
		return p.Masked()
	}
	return netip.PrefixFrom(p.Addr(), bits).Masked()
}

// Classifier applies the attacker rule.
type Classifier struct {
	internal []netip.Prefix
	// authenticated are the addresses that established an identity.
	authenticated map[netip.Addr]bool
	cache         map[netip.Prefix]AddrClass
}

// NewClassifier returns a Classifier with these internal networks and authenticated addresses.
func NewClassifier(internal []netip.Prefix, authenticated map[netip.Addr]bool) *Classifier {
	return &Classifier{internal: internal, authenticated: authenticated, cache: map[netip.Prefix]AddrClass{}}
}

// Classify says what the attacker rule makes of a parsed address. An internal address is
// internal whether or not it authenticated.
func (c *Classifier) Classify(p netip.Prefix) AddrClass {
	if cl, ok := c.cache[p]; ok {
		return cl
	}
	cl := c.classify(p)
	c.cache[p] = cl
	return cl
}

func (c *Classifier) classify(p netip.Prefix) AddrClass {
	for _, n := range c.internal {
		if n.Overlaps(p) {
			return AddrInternal
		}
	}
	if p.IsSingleIP() {
		if c.authenticated[p.Addr()] {
			return AddrAuthenticated
		}
		return AddrAttacker
	}
	for a := range c.authenticated {
		if p.Contains(a) {
			return AddrAuthenticated
		}
	}
	return AddrAttacker
}

// ClassifyValue parses and classifies an attribute's value.
func (c *Classifier) ClassifyValue(v string) (netip.Prefix, AddrClass) {
	p, ok := ParseAddress(v)
	if !ok {
		return netip.Prefix{}, AddrUnparsed
	}
	return p, c.Classify(p)
}
