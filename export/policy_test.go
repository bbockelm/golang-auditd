package export

import (
	"os"
	"strings"
	"testing"
)

func examplePolicy(t *testing.T) *Compiled {
	t.Helper()
	raw, err := os.ReadFile("../examples/honeypot-export-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		t.Fatalf("the shipped example policy: %v", err)
	}
	return p
}

func TestExamplePolicy(t *testing.T) {
	p := examplePolicy(t)
	if got := p.Policy.Select["Source"]; len(got) != 1 || got[0] != "ospoolccb2" {
		t.Errorf("example selects sources %v", got)
	}
	if !p.Policy.Addresses.ExcludeInternalPeers || p.Policy.Addresses.NonAttacker != NonAttackerTruncate {
		t.Errorf("example addresses %+v", p.Policy.Addresses)
	}
	for _, n := range []string{"128.104.0.0/16", "128.105.0.0/16", "144.92.0.0/16", "2607:f388::/32", "10.0.0.0/8"} {
		pfx, _ := ParseAddress(n)
		if NewClassifier(p.internal, nil).Classify(pfx) != AddrInternal {
			t.Errorf("%s is not internal in the example", n)
		}
	}
	// The CCB request's attacker-supplied fields are kept for attackers only.
	req := p.rulesFor("app.ccb.request")
	if r := req.children["subject"].rule; r == nil || r.Action != ActionKeep || !r.AttackerOnly || !r.FreeText {
		t.Errorf("app.ccb.request Subject rule %+v", r)
	}
	// app.ccb.lockout.start takes app.ccb.* and app.ccb.lockout.*: Subject is an address there.
	lo := p.rulesFor("app.ccb.lockout.start")
	if r := lo.children["subject"].rule; r == nil || r.Action != ActionAddress {
		t.Errorf("lockout Subject rule %+v", r)
	}
	if lo.children["details"].children["op"] == nil || lo.children["details"].children["duration"] == nil {
		t.Error("lockout records lost the app.ccb.* or app.ccb.lockout.* Details rules")
	}
	if r := p.rulesFor("handshake.failed").children["error"].rule; r == nil || r.Action != ActionDrop {
		t.Errorf("Error rule %+v", r)
	}
}

func TestParsePolicyErrors(t *testing.T) {
	base := "version: 1\nselect: {Source: [s]}\n"
	for name, tc := range map[string]struct{ text, want string }{
		"no select":        {"version: 1\nattributes: {Time: keep}\n", "name the sources"},
		"empty select":     {"version: 1\nselect: {}\n", "name the sources"},
		"type only":        {"version: 1\nselect: {Type: [handshake.failed]}\n", "name the sources"},
		"no sources":       {"version: 1\nselect: {Source: []}\n", "name the values"},
		"source glob":      {"version: 1\nselect: {Source: [\"*\"]}\n", "name each source"},
		"source case":      {"version: 1\nselect: {source: [s]}\n", "write Source"},
		"bad attr":         {"version: 1\nselect: {Source: [s], \"a b\": [x]}\n", "not an attribute name"},
		"version":          {"version: 2\nselect: {Source: [s]}\n", "version 2"},
		"unknown key":      {base + "sources: [s]\n", "not found"},
		"bad action":       {base + "attributes: {Time: hide}\n", "action \"hide\""},
		"no class":         {base + "attributes: {User: pseudonymize}\n", "needs a class"},
		"bad class":        {base + "attributes: {User: \"pseudonymize:User X\"}\n", "needs a class"},
		"free text":        {base + "attributes: {Error: keep}\n", "free_text: true"},
		"free text nested": {base + "attributes: {Details: keep}\n", "free_text: true"},
		"overlap":          {base + "attributes: {Details.Op: keep, Details: drop}\n", "overlap"},
		"dup case":         {base + "attributes: {Time: keep, time: keep}\n", "named twice"},
		"attacker only":    {base + "attributes: {User: {action: pseudonymize, class: user, attacker_only: true}}\n", "attacker_only"},
		"enrich":           {base + "attributes: {Peer: {action: keep, enrich: true}}\n", "enrich"},
		"type pattern":     {base + "by_type: {\"a*b\": {Time: keep}}\n", "type pattern"},
		"non attacker":     {base + "addresses: {non_attacker: keep}\n", "non_attacker"},
		"network":          {base + "addresses: {internal_networks: [nonsense]}\n", "internal_networks"},
	} {
		_, err := ParsePolicy([]byte(tc.text))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want one mentioning %q", name, err, tc.want)
		}
	}
}

func TestRulesForSpecificity(t *testing.T) {
	p, err := ParsePolicy([]byte(`version: 1
select: {Source: [s]}
attributes:
  Subject: drop
  Details.Op: keep
by_type:
  "*": {Reason: keep}
  "app.*": {Subject: pseudonymize:thing}
  "app.ccb.*": {Subject: {action: keep, free_text: true}}
  "app.ccb.x": {Details: drop}
`))
	if err != nil {
		t.Fatal(err)
	}
	r := p.rulesFor("app.ccb.x")
	if s := r.children["subject"].rule; s.Action != ActionKeep {
		t.Errorf("Subject: %+v, want the longest prefix's keep", s)
	}
	if d := r.children["details"]; d.rule == nil || d.rule.Action != ActionDrop || len(d.children) != 0 {
		t.Errorf("Details: %+v, want the exact type's drop to replace Details.Op", d)
	}
	if r.children["reason"] == nil {
		t.Error("the * rules were not applied")
	}
	if s := p.rulesFor("app.other").children["subject"].rule; s.Action != ActionPseudonymize {
		t.Errorf("app.other Subject %+v", s)
	}
	if s := p.rulesFor("handshake.failed").children["subject"].rule; s.Action != ActionDrop {
		t.Errorf("handshake.failed Subject %+v", s)
	}
}

func TestSelection(t *testing.T) {
	p, err := ParsePolicy([]byte("version: 1\nselect: {Source: [a, b], Type: [handshake.failed, \"app.ccb.*\"], DataClass: [honeypot]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := p.Selection
	for _, tc := range []struct {
		rec  map[string]any
		want bool
	}{
		{map[string]any{"Source": "a", "Type": "handshake.failed", "DataClass": "honeypot"}, true},
		{map[string]any{"source": "b", "type": "app.ccb.request", "dataclass": "honeypot"}, true},
		{map[string]any{"Source": "c", "Type": "handshake.failed", "DataClass": "honeypot"}, false},
		{map[string]any{"Source": "a", "Type": "app.ccbx", "DataClass": "honeypot"}, false},
		{map[string]any{"Source": "a", "Type": "handshake.failed"}, false},
		{map[string]any{"Source": "a", "Type": "handshake.failed", "DataClass": "user"}, false},
		{map[string]any{"Type": "handshake.failed", "DataClass": "honeypot"}, false},
	} {
		if got := s.Match(tc.rec); got != tc.want {
			t.Errorf("Match(%v) = %t", tc.rec, got)
		}
	}
	c := s.Constraint()
	for _, want := range []string{`Source == "a"`, `substr(Type, 0, 8) == "app.ccb."`, `DataClass == "honeypot"`} {
		if !strings.Contains(c, want) {
			t.Errorf("constraint %s lacks %s", c, want)
		}
	}
	if (Selection{}).Match(map[string]any{"Source": "a"}) || (Selection{}).Constraint() != "false" {
		t.Error("an empty selection selects something")
	}
}
