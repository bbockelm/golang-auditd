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
	resolve := func(_ context.Context, host string) ([]string, error) {
		if host == "ap1.example.org" {
			return []string{"10.0.0.1"}, nil
		}
		return nil, errors.New("no such host")
	}
	ctx := context.Background()
	cases := []struct {
		addr, host string
		ok         bool
	}{
		{"<ap1.example.org:9618>", "ap1.example.org", true},
		{"<10.0.0.1:9618>", "ap1.example.org", true},
		{"<10.0.0.1:9618>", "slot1@ap1.example.org", true},
		{"<10.0.0.2:9618>", "ap1.example.org", false},
		{"<10.0.0.1:9618>", "other.example.org", false},
		{"<:9618>", "ap1.example.org", false},
	}
	for _, c := range cases {
		if _, ok := Validate(ctx, c.addr, c.host, resolve); ok != c.ok {
			t.Errorf("Validate(%q, %q) = %t, want %t", c.addr, c.host, ok, c.ok)
		}
	}
}
