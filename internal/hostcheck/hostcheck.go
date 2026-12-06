// Package hostcheck validates that a daemon's advertised address belongs to the host its collector
// ad names, and compares daemon addresses.
package hostcheck

import (
	"context"
	"fmt"
	"net"
	"net/url"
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

// Resolver looks up a host name's addresses.
type Resolver func(ctx context.Context, host string) ([]string, error)

// Validate reports whether the host of address's primary address is host, by name, or an address
// resolve returns for host. host may be a daemon name ("slot1@ep.example.org"); its host part is
// compared. A nil resolve means net.DefaultResolver. It returns a description of the mismatch when
// the check fails.
func Validate(ctx context.Context, address, host string, resolve Resolver) (string, bool) {
	if resolve == nil {
		resolve = net.DefaultResolver.LookupHost
	}
	claimed := strings.ToLower(HostPart(host))
	primary := PrimaryHost(address)
	if primary == "" {
		return fmt.Sprintf("address %q has no host", address), false
	}
	if claimed != "" && primary == claimed {
		return "", true
	}
	if ip := net.ParseIP(primary); ip != nil && claimed != "" {
		if addrs, err := resolve(ctx, claimed); err == nil {
			for _, a := range addrs {
				if other := net.ParseIP(a); other != nil && other.Equal(ip) {
					return "", true
				}
			}
		}
	}
	return fmt.Sprintf("the address's primary host %q is not %q or an address it resolves to", primary, claimed), false
}
