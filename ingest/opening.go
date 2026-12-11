package ingest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// AttrOpening is the record attribute holding the first bytes (at most eight) a peer sent on a
// connection whose command could not be read: lowercase hex, on handshake.failed records at Stage
// "command" only. TODO: use audit.AttrOpening once golang-htcondor releases it; the journal
// format is the contract.
const AttrOpening = "Opening"

// AttrOpeningProtocol is the protocol auditd reads in a record's Opening (see ClassifyOpening).
const AttrOpeningProtocol = "OpeningProtocol"

// Protocols ClassifyOpening names.
const (
	ProtocolTLS         = "tls"           // a TLS (or SSLv2-compatible) ClientHello
	ProtocolHTTP        = "http"          // an HTTP/1.x request line
	ProtocolHTTP2       = "http2-preface" // the HTTP/2 connection preface, "PRI * HTTP/2.0"
	ProtocolSSH         = "ssh"           // an SSH version banner
	ProtocolRDP         = "rdp"           // a TPKT header (RDP's X.224 connection request)
	ProtocolSMB         = "smb"           // a NetBIOS session header and an SMB1 or SMB2 protocol id
	ProtocolRedis       = "redis"         // a RESP array, or an inline PING or INFO
	ProtocolCEDAR       = "cedar"         // a CEDAR frame header: a peer speaking CEDAR whose command never completed
	ProtocolOtherText   = "other-text"    // printable ASCII that matches none of the above
	ProtocolOtherBinary = "other-binary"  // anything else
)

// Protocols lists every protocol ClassifyOpening returns, in the order it tries them.
func Protocols() []string {
	out := make([]string, 0, len(openingRules)+2)
	for _, r := range openingRules {
		out = append(out, r.protocol)
	}
	return append(out, ProtocolOtherText, ProtocolOtherBinary)
}

// cedarMaxFrame is the largest frame a CEDAR peer sends (cedar's stream.MaxMessageSize).
const cedarMaxFrame = 1 << 20

// openingRules are tried in order; the first that matches names the protocol. Each sees at most
// eight bytes and must not claim a shorter opening it cannot tell apart.
var openingRules = []struct {
	protocol string
	match    func(b []byte) bool
}{
	{ProtocolTLS, func(b []byte) bool {
		// A TLS record: content type handshake (22), major version 3.
		if len(b) >= 2 && b[0] == 0x16 && b[1] == 0x03 {
			return true
		}
		// An SSLv2-format ClientHello: a two-byte length with the high bit set, message type 1,
		// and a version of SSL 2 or 3.
		return len(b) >= 4 && b[0]&0x80 != 0 && b[2] == 0x01 && (b[3] == 0x00 || b[3] == 0x02 || b[3] == 0x03)
	}},
	// Before http: "PRI " is not a method that rule knows, but keep the preface ahead of any.
	{ProtocolHTTP2, prefixOf("PRI * HTTP/2.0")},
	{ProtocolHTTP, func(b []byte) bool {
		for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "CONNECT ", "PATCH ", "TRACE "} {
			if prefixOf(m)(b) {
				return true
			}
		}
		return false
	}},
	{ProtocolSSH, prefixOf("SSH-")},
	{ProtocolRDP, func(b []byte) bool {
		// TPKT version 3, reserved 0; with six bytes, an X.224 connection request (0xE0).
		if len(b) < 4 || b[0] != 0x03 || b[1] != 0x00 {
			return false
		}
		return len(b) < 6 || b[5]&0xF0 == 0xE0
	}},
	// Before cedar: a NetBIOS session header (type 0) can pass for a CEDAR frame header.
	{ProtocolSMB, func(b []byte) bool {
		return len(b) >= 8 && b[0] == 0x00 && (b[4] == 0xFF || b[4] == 0xFE) && string(b[5:8]) == "SMB"
	}},
	{ProtocolCEDAR, func(b []byte) bool {
		// [end flag 0 or 1][4-byte big-endian length, at most cedarMaxFrame], as cedar's server
		// tells a CEDAR frame from anything else.
		if len(b) < 5 || b[0] > 1 {
			return false
		}
		return binary.BigEndian.Uint32(b[1:5]) <= cedarMaxFrame
	}},
	{ProtocolRedis, func(b []byte) bool {
		// A RESP array of bulk strings: "*<n>\r\n", or an inline command.
		if len(b) >= 4 && b[0] == '*' && b[1] >= '1' && b[1] <= '9' && bytes.Contains(b[2:], []byte("\r\n")) {
			return true
		}
		up := strings.ToUpper(string(b))
		return strings.HasPrefix(up, "PING\r") || strings.HasPrefix(up, "PING\n") || strings.HasPrefix(up, "INFO\r") ||
			strings.HasPrefix(up, "INFO\n") || up == "PING" || up == "INFO"
	}},
}

// prefixOf matches an opening that starts with p, or, when the opening is shorter than p, is all
// of p that it has (at least four bytes of it).
func prefixOf(p string) func([]byte) bool {
	return func(b []byte) bool {
		n := min(len(b), len(p))
		return n >= min(4, len(p)) && string(b[:n]) == p[:n]
	}
}

// ClassifyOpening names the protocol a peer's first bytes belong to, from a short table of
// well-known openings (see Protocols): "" for no bytes.
func ClassifyOpening(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	for _, r := range openingRules {
		if r.match(b) {
			return r.protocol
		}
	}
	for _, c := range b {
		if (c < 0x20 || c > 0x7e) && c != '\r' && c != '\n' && c != '\t' {
			return ProtocolOtherBinary
		}
	}
	return ProtocolOtherText
}

// OpeningProtocol classifies an Opening attribute's value (hex); "" when it is empty or not hex.
func OpeningProtocol(openingHex string) string {
	b, err := hex.DecodeString(strings.TrimSpace(openingHex))
	if err != nil {
		return ""
	}
	return ClassifyOpening(b)
}
