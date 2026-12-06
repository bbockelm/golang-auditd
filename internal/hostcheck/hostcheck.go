// Package hostcheck validates that a daemon's advertised address belongs to the host its collector
// ad names, and compares daemon addresses.
package hostcheck

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
)

// HostPart is HTCondor's get_host_part: what follows the last '@', or the whole name.
func HostPart(name string) string {
	if i := strings.LastIndexByte(name, '@'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// splitSinful returns a sinful string's (or host:port's) primary host:port and its parameters.
func splitSinful(sinful string) (hostport, params string) {
	s := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(sinful), "<"), ">")
	hostport, params, _ = strings.Cut(s, "?")
	return hostport, params
}

// PrimaryHost returns the host of a sinful string's primary address, lowercased:
// "<10.0.0.1:9618?...>" is "10.0.0.1", "<[2001:db8::1]:9618>" is "2001:db8::1".
func PrimaryHost(sinful string) string {
	hostport, _ := splitSinful(sinful)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

// Endpoint names the daemon an address reaches: its primary host:port, lowercased, plus the
// shared-port socket name when there is one. Two addresses with the same Endpoint reach the same
// daemon, whatever other parameters (addrs, alias, CCB) they carry.
func Endpoint(sinful string) string {
	hostport, params := splitSinful(sinful)
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), ""
	}
	key := strings.ToLower(net.JoinHostPort(host, port))
	if params != "" {
		// Sinful parameters are URL-query encoded.
		if q, err := url.ParseQuery(params); err == nil {
			if sock := q.Get("sock"); sock != "" {
				key += "?sock=" + sock
			}
		}
	}
	return key
}

// Resolver looks up a host name's addresses, or an address's names.
type Resolver func(ctx context.Context, host string) ([]string, error)

// Lookups are the DNS lookups Validate makes.
type Lookups struct {
	// Forward resolves a name to addresses; nil means net.DefaultResolver.LookupHost.
	Forward Resolver
	// Reverse resolves an address to names; nil means net.DefaultResolver.LookupAddr.
	Reverse Resolver
	// SkipReverse accepts an address on the forward lookup alone.
	SkipReverse bool
}

// Validate reports whether address belongs to host: the host of address's primary address is
// host by name, or an IP address that host resolves to and (unless SkipReverse) that resolves
// back to host. host may be a daemon name ("slot1@ep.example.org"); its host part is compared,
// case-insensitively. It returns a description of the mismatch when the check fails.
func Validate(ctx context.Context, address, host string, l Lookups) (string, bool) {
	if l.Forward == nil {
		l.Forward = net.DefaultResolver.LookupHost
	}
	if l.Reverse == nil {
		l.Reverse = net.DefaultResolver.LookupAddr
	}
	claimed := strings.ToLower(strings.TrimSuffix(HostPart(host), "."))
	primary := PrimaryHost(address)
	switch {
	case primary == "":
		return fmt.Sprintf("address %q has no host", address), false
	case claimed == "":
		return "no host to check the address against", false
	case primary == claimed:
		return "", true
	}
	ip := net.ParseIP(primary)
	if ip == nil {
		return fmt.Sprintf("the address's primary host %q is not %q", primary, claimed), false
	}
	addrs, err := l.Forward(ctx, claimed)
	if err != nil {
		return fmt.Sprintf("looking up %q: %v", claimed, err), false
	}
	if !slices.ContainsFunc(addrs, func(a string) bool { other := net.ParseIP(a); return other != nil && other.Equal(ip) }) {
		return fmt.Sprintf("%q does not resolve to the address's primary host %s", claimed, primary), false
	}
	if l.SkipReverse {
		return "", true
	}
	names, err := l.Reverse(ctx, primary)
	if err != nil {
		return fmt.Sprintf("reverse lookup of %s: %v", primary, err), false
	}
	if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(strings.TrimSuffix(n, "."), claimed) }) {
		return fmt.Sprintf("%s does not resolve back to %q (it names %v)", primary, claimed, names), false
	}
	return "", true
}
