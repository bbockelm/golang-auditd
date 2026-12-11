package summary

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

const (
	tlsOpening  = "1603010200010001"
	httpOpening = "474554202f204854"
)

// probes is a day of failed handshakes from a client that does not speak CEDAR, and the
// audit.dropped records counting what the source's rate limit kept out of its journal.
func probes() []ev {
	h := time.Hour
	failed := func(at time.Time, opening string) ev {
		return ev{at: at, attrs: map[string]string{audit.AttrType: "handshake.failed", audit.AttrOutcome: "failure",
			audit.AttrReason: "protocol", audit.AttrStage: "command", audit.AttrPeer: "203.0.113.5:40000", ingest.AttrOpening: opening}}
	}
	// As the journal writes it: DroppedTotal is the entries' sum.
	dropped := func(at time.Time, peer, entries string, total int, strip ...string) ev {
		return ev{at: at, attrs: map[string]string{audit.AttrType: audit.TypeDropped, audit.AttrOutcome: "",
			audit.AttrReason: ingest.DropRateLimited, audit.AttrPeer: peer},
			extra: fmt.Sprintf(`[Dropped = {%s}; DroppedTotal = %d]`, entries, total), strip: strip}
	}
	return []ev{
		failed(at(1*h), tlsOpening),
		failed(at(1*h+time.Second), tlsOpening),
		failed(at(1*h+2*time.Second), tlsOpening),
		failed(at(1*h+3*time.Second), httpOpening),
		// One kind: summed by the server.
		dropped(at(1*h+10*time.Second), "203.0.113.5", `[Type = "handshake.failed"; Reason = "protocol"; Count = 100]`, 100),
		// Two kinds: read and split.
		dropped(at(2*h), "203.0.113.5", `[Type = "handshake.failed"; Reason = "protocol"; Count = 5],
			[Type = "authz.denied"; Reason = "level_not_granted"; Count = 7]`, 12),
		// Stored before DroppedKinds was derived: read and split.
		dropped(at(3*h), "198.51.100.7", `[Type = "auth.attempt"; Reason = "auth_failed"; Count = 3]`, 3, ingest.AttrDroppedKinds),
		// Peers past the source's limit share one name.
		dropped(at(3*h+time.Minute), "*", `[Type = "handshake.failed"; Reason = "no_data"; Count = 2]`, 2),
		// Queue overflow names no peer, and is not a peer's failure.
		{at: at(4 * h), attrs: map[string]string{audit.AttrType: audit.TypeDropped, audit.AttrReason: ingest.DropQueueFull},
			extra: `[Dropped = {[Type = "authz.allowed"; Priority = "low"; Count = 9]}; DroppedTotal = 9]`},
	}
}

//nolint:gocyclo // one fixture, many checks
func TestRateLimitedAndOpenings(t *testing.T) {
	f := newFixture(t)
	f.add(probes()...)
	f.clock = at(30 * time.Hour)
	r := f.rollup(Config{})
	f.once(r)

	hourly := rowsOf[HourlyRow](f, store.TableHourly)
	find := func(period time.Duration, typ, reason, opening string) HourlyRow {
		for _, h := range hourly {
			if h.Period == at(period).Unix() && h.Type == typ && h.Reason == reason && h.Opening == opening {
				return h
			}
		}
		t.Errorf("no hourly row %v %s %s %q in %+v", period, typ, reason, opening, hourly)
		return HourlyRow{}
	}
	if h := find(time.Hour, "handshake.failed", "protocol", ingest.ProtocolTLS); h.Records != 3 || h.Events != 3 || h.RateLimited != 0 {
		t.Errorf("tls row %+v", h)
	}
	if h := find(time.Hour, "handshake.failed", "protocol", ingest.ProtocolHTTP); h.Records != 1 || h.Events != 1 {
		t.Errorf("http row %+v", h)
	}
	if h := find(time.Hour, "handshake.failed", "protocol", ""); h.Records != 0 || h.Events != 100 || h.RateLimited != 100 ||
		h.Outcome != OutcomeFailure || h.Host != "ap1" || h.Subsys != "SCHEDD" {
		t.Errorf("rate-limited row %+v", h)
	}
	if h := find(2*time.Hour, "authz.denied", "level_not_granted", ""); h.RateLimited != 7 || h.Outcome != OutcomeDenied {
		t.Errorf("rate-limited denials %+v", h)
	}
	if h := find(3*time.Hour, "auth.attempt", "auth_failed", ""); h.RateLimited != 3 {
		t.Errorf("rate-limited row without DroppedKinds %+v", h)
	}
	for _, h := range hourly {
		if h.Type == "authz.allowed" {
			t.Errorf("queue overflow folded into %+v", h)
		}
	}

	peers := map[string]PeerRow{}
	for _, p := range MergePeers(rowsOf[PeerRow](f, store.TablePeerDaily)) {
		peers[p.PeerHost] = p
	}
	p := peers["203.0.113.5"]
	if p.Records != 4 || p.Failures != 4+105 || p.Denials != 7 || p.RateLimited != 112 ||
		p.First != at(time.Hour).UnixNano() || p.Last != at(2*time.Hour).UnixNano() {
		t.Errorf("peer totals %+v", p)
	}
	want := []Count{
		{Type: "handshake.failed", Outcome: OutcomeFailure, Reason: "protocol", Records: 4, RateLimited: 105},
		{Type: "authz.denied", Outcome: OutcomeDenied, Reason: "level_not_granted", RateLimited: 7},
	}
	if !slices.Equal(p.Counts, want) {
		t.Errorf("peer counts %+v, want %+v", p.Counts, want)
	}
	if !slices.Equal(p.Openings, []OpeningCount{{ingest.ProtocolTLS, 3}, {ingest.ProtocolHTTP, 1}}) {
		t.Errorf("peer openings %+v", p.Openings)
	}
	if o := peers["198.51.100.7"]; o.Records != 0 || o.Failures != 3 || o.RateLimited != 3 || o.First != at(3*time.Hour).UnixNano() {
		t.Errorf("peer seen only in a dropped record %+v", o)
	}
	if o := peers["*"]; o.RateLimited != 2 || o.Failures != 2 {
		t.Errorf("other peers %+v", o)
	}

	// Two days merged: the counts add, the openings too.
	merged := MergePeers([]PeerRow{p, p})
	if m := merged[0]; m.RateLimited != 224 || m.Counts[0].RateLimited != 210 || m.Openings[0].Records != 6 {
		t.Errorf("merged %+v", m)
	}
	if mh := MergeHourly([]HourlyRow{find(time.Hour, "handshake.failed", "protocol", ""), find(time.Hour, "handshake.failed", "protocol", "")}); mh[0].RateLimited != 200 {
		t.Errorf("merged hourly %+v", mh)
	}

	// The whole window from raw records gives the same per-kind totals.
	limited, err := RateLimited(context.Background(), f.c, Window{From: day0, To: day0.Add(DayPeriod)}.Constraint(), nil)
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string]int64{}
	for _, l := range limited {
		byKind[ingest.DropKind(l.Type, l.Reason)] += l.Count
	}
	if len(byKind) != 4 || byKind["handshake.failed/protocol"] != 105 || byKind["authz.denied/level_not_granted"] != 7 ||
		byKind["auth.attempt/auth_failed"] != 3 || byKind["handshake.failed/no_data"] != 2 {
		t.Errorf("RateLimited %+v", byKind)
	}

	// Recomputing gives the same rows: nothing is counted twice.
	before := tableTexts(f)
	if _, err := f.c.DeleteWhereTable(context.Background(), store.TableRollupState, "true"); err != nil {
		t.Fatal(err)
	}
	f.once(f.rollup(Config{}))
	if after := tableTexts(f); !slices.Equal(before[store.TablePeerDaily], after[store.TablePeerDaily]) ||
		!slices.Equal(before[store.TableHourly], after[store.TableHourly]) {
		t.Errorf("recomputing changed the rows")
	}
}
