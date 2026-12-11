package ingest

import (
	"encoding/hex"
	"slices"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"
)

// first8 is the opening a peer's first bytes make: at most eight of them.
func first8(s string) []byte {
	b := []byte(s)
	return b[:min(len(b), 8)]
}

func TestClassifyOpening(t *testing.T) {
	cases := []struct {
		name  string
		bytes []byte
		want  string
	}{
		{"empty", nil, ""},
		{"TLS 1.2 ClientHello", []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01}, ProtocolTLS},
		{"TLS 1.3 record, short", []byte{0x16, 0x03}, ProtocolTLS},
		{"SSLv2-format ClientHello", []byte{0x80, 0x2e, 0x01, 0x03, 0x01, 0x00, 0x15, 0x00}, ProtocolTLS},
		{"one TLS byte", []byte{0x16}, ProtocolOtherBinary},
		{"HTTP GET", first8("GET / HTTP/1.1\r\n"), ProtocolHTTP},
		{"HTTP POST", first8("POST /sdk HTTP/1.1"), ProtocolHTTP},
		{"HTTP OPTIONS", first8("OPTIONS * HTTP/1.0"), ProtocolHTTP},
		{"HTTP CONNECT", first8("CONNECT example.org:443"), ProtocolHTTP},
		{"HTTP method cut short", first8("HEAD"), ProtocolHTTP},
		{"three letters are not a method", first8("GET"), ProtocolOtherText},
		{"GETX is not a method", first8("GETX /"), ProtocolOtherText},
		{"HTTP/2 preface", first8("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), ProtocolHTTP2},
		{"SSH banner", first8("SSH-2.0-OpenSSH_9.6"), ProtocolSSH},
		{"RDP connection request", []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00}, ProtocolRDP},
		{"TPKT, short", []byte{0x03, 0x00, 0x00, 0x2b}, ProtocolRDP},
		{"TPKT, not X.224 CR", []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0x10}, ProtocolOtherBinary},
		{"SMB1 negotiate", []byte{0x00, 0x00, 0x00, 0x85, 0xff, 'S', 'M', 'B'}, ProtocolSMB},
		{"SMB2 negotiate", []byte{0x00, 0x00, 0x00, 0xb4, 0xfe, 'S', 'M', 'B'}, ProtocolSMB},
		{"CEDAR frame", []byte{0x01, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00}, ProtocolCEDAR},
		{"CEDAR frame, not the last", []byte{0x00, 0x00, 0x00, 0x10, 0x00}, ProtocolCEDAR},
		{"CEDAR frame header cut short", []byte{0x01, 0x00, 0x00}, ProtocolOtherBinary},
		{"frame longer than CEDAR allows", []byte{0x01, 0x00, 0x10, 0x00, 0x01}, ProtocolOtherBinary},
		{"redis RESP", first8("*1\r\n$4\r\nPING\r\n"), ProtocolRedis},
		{"redis inline PING", first8("PING\r\n"), ProtocolRedis},
		{"redis inline info", first8("info\n"), ProtocolRedis},
		{"text", first8("HELLO there"), ProtocolOtherText},
		{"text with a newline", first8("help\r\n"), ProtocolOtherText},
		{"binary", []byte{0x05, 0x01, 0x00}, ProtocolOtherBinary},
		{"bytes past ASCII", []byte{'c', 'a', 'f', 0xc3, 0xa9}, ProtocolOtherBinary},
		{"DEL", []byte{'a', 'b', 0x7f}, ProtocolOtherBinary},
		{"one NUL", []byte{0x00}, ProtocolOtherBinary},
	}
	for _, c := range cases {
		if got := ClassifyOpening(c.bytes); got != c.want {
			t.Errorf("%s (% x): %q, want %q", c.name, c.bytes, got, c.want)
		}
		if got := OpeningProtocol(hex.EncodeToString(c.bytes)); got != c.want {
			t.Errorf("%s as hex: %q, want %q", c.name, got, c.want)
		}
	}
	for _, bad := range []string{"", "zz", "123"} {
		if got := OpeningProtocol(bad); got != "" {
			t.Errorf("OpeningProtocol(%q) = %q, want none", bad, got)
		}
	}
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.want] = true
	}
	for _, p := range Protocols() {
		if !seen[p] {
			t.Errorf("no case gives %s", p)
		}
	}
}

func TestDeriveOpeningAndDrops(t *testing.T) {
	ad, err := classad.Parse(`[Type = "handshake.failed"; Stage = "command"; Reason = "protocol"; Peer = "192.0.2.9:5555";
		Opening = "474554202f20485454"; OpeningProtocol = "planted"]`)
	if err != nil {
		t.Fatal(err)
	}
	Derive(ad)
	if v, _ := ad.EvaluateAttrString(AttrOpeningProtocol); v != ProtocolHTTP {
		t.Errorf("OpeningProtocol %q", v)
	}
	ad, _ = classad.Parse(`[Type = "handshake.failed"; OpeningProtocol = "planted"]`)
	Derive(ad)
	if _, ok := ad.Lookup(AttrOpeningProtocol); ok {
		t.Error("an OpeningProtocol without an Opening was kept")
	}

	dropped := func(reason, entries string) *classad.ClassAd {
		ad, err := classad.Parse(`[Type = "` + audit.TypeDropped + `"; Reason = "` + reason + `"; Peer = "192.0.2.9"; Dropped = {` + entries + `}]`)
		if err != nil {
			t.Fatal(err)
		}
		Derive(ad)
		return ad
	}
	kinds := func(ad *classad.ClassAd) string {
		v, _ := ad.EvaluateAttrString(AttrDroppedKinds)
		return v
	}
	one := dropped(DropRateLimited, `[Type = "handshake.failed"; Reason = "protocol"; Count = 40]`)
	if k := kinds(one); k != "handshake.failed/protocol" {
		t.Errorf("one kind: %q", k)
	}
	if v, _ := one.EvaluateAttrString(AttrPeerHost); v != "192.0.2.9" {
		t.Errorf("PeerHost of a dropped record %q", v)
	}
	two := dropped(DropRateLimited, `[Type = "handshake.failed"; Reason = "protocol"; Count = 4],
		[Type = "auth.attempt"; Reason = "auth_failed"; Count = 2], [Type = "handshake.failed"; Reason = "protocol"; Count = 1]`)
	if k := kinds(two); k != "auth.attempt/auth_failed,handshake.failed/protocol" {
		t.Errorf("two kinds: %q", k)
	}
	if k := kinds(dropped(DropQueueFull, `[Type = "authz.allowed"; Priority = "low"; Count = 9]`)); k != "" {
		t.Errorf("queue_full got kinds %q", k)
	}
	got := DropEntries(two)
	if len(got) != 3 || got[1] != (DropEntry{Type: "auth.attempt", Reason: "auth_failed", Count: 2}) {
		t.Errorf("entries %+v", got)
	}
	if e := DropEntries(dropped(DropRateLimited, `[Type = "x"; Count = 0], 7`)); len(e) != 0 {
		t.Errorf("entries without a count kept: %+v", e)
	}
	if typ, reason := ParseDropKind(DropKind("authz.denied", "level_not_granted")); typ != "authz.denied" || reason != "level_not_granted" {
		t.Errorf("ParseDropKind: %q %q", typ, reason)
	}
	if !slices.Contains(Protocols(), ProtocolCEDAR) {
		t.Error("Protocols lacks cedar")
	}
}
