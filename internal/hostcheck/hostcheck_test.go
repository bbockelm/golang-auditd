package hostcheck

import (
	"context"
	"errors"
	"testing"
)

func TestPrimaryHost(t *testing.T) {
	for in, want := range map[string]string{
		"<10.0.0.1:9618?sock=schedd>":    "10.0.0.1",
		"<[2001:db8::1]:9618>":           "2001:db8::1",
		"AP1.Example.org:9618":           "ap1.example.org",
		"<ap1.example.org:9618?addrs=x>": "ap1.example.org",
	} {
		if got := PrimaryHost(in); got != want {
			t.Errorf("PrimaryHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEndpoint(t *testing.T) {
	a := Endpoint("<10.0.0.9:9618?addrs=10.0.0.9-9618&alias=ap9.example.org&sock=schedd_1_2>")
	b := Endpoint("<10.0.0.9:9618?sock=schedd_1_2>")
	if a != b || a != "10.0.0.9:9618?sock=schedd_1_2" {
		t.Errorf("endpoints %q and %q", a, b)
	}
	if Endpoint("<10.0.0.9:9618?sock=startd>") == b {
		t.Error("two shared-port sockets compare equal")
	}
	if Endpoint("10.0.0.9:9618") != Endpoint("<10.0.0.9:9618>") {
		t.Error("host:port and sinful forms differ")
	}
}

func TestValidate(t *testing.T) {
	forward := func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "ap1.example.org":
			return []string{"10.0.0.1"}, nil
		case "ap2.example.org":
			return []string{"10.0.0.1", "10.0.0.2"}, nil
		}
		return nil, errors.New("no such host")
	}
	reverse := func(_ context.Context, addr string) ([]string, error) {
		switch addr {
		case "10.0.0.1":
			return []string{"AP1.example.org."}, nil
		case "10.0.0.2":
			return []string{"elsewhere.example.org."}, nil
		}
		return nil, errors.New("no PTR record")
	}
	ctx := context.Background()
	strict := Lookups{Forward: forward, Reverse: reverse}
	forwardOnly := Lookups{Forward: forward, Reverse: reverse, SkipReverse: true}
	cases := []struct {
		addr, host string
		l          Lookups
		ok         bool
	}{
		{"<ap1.example.org:9618>", "ap1.example.org", strict, true},
		{"<AP1.example.org:9618>", "slot1@ap1.Example.org", strict, true},
		{"<10.0.0.1:9618>", "ap1.example.org", strict, true},
		{"<10.0.0.1:9618>", "slot1@ap1.example.org", strict, true},
		{"<10.0.0.2:9618>", "ap1.example.org", strict, false},
		{"<10.0.0.1:9618>", "other.example.org", strict, false},
		{"<:9618>", "ap1.example.org", strict, false},
		{"<other.example.org:9618>", "ap1.example.org", strict, false},
		// ap2 resolves to 10.0.0.2, but 10.0.0.2 names another host.
		{"<10.0.0.2:9618>", "ap2.example.org", strict, false},
		{"<10.0.0.2:9618>", "ap2.example.org", forwardOnly, true},
		// 10.0.0.1 resolves back to ap1, not ap2.
		{"<10.0.0.1:9618>", "ap2.example.org", strict, false},
	}
	for _, c := range cases {
		if why, ok := Validate(ctx, c.addr, c.host, c.l); ok != c.ok {
			t.Errorf("Validate(%q, %q, skip reverse %t) = %t (%s), want %t", c.addr, c.host, c.l.SkipReverse, ok, why, c.ok)
		}
	}
}
