package query

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/bbockelm/golang-auditd/summary"
)

func TestOpeningsSorter(t *testing.T) {
	rows := func() []PeerOpenings {
		return []PeerOpenings{
			{PeerHost: "b", Total: 5, RateLimited: 1, First: 30, Last: 300,
				Openings: []summary.OpeningCount{{Protocol: "tls", Records: 5}}},
			{PeerHost: "a", Total: 9, RateLimited: 7, First: 20, Last: 100,
				Openings: []summary.OpeningCount{{Protocol: "http", Records: 9}}},
			{PeerHost: "c", Total: 5, First: 10, Last: 200,
				Openings: []summary.OpeningCount{{Protocol: "ssh", Records: 5}}},
		}
	}
	hosts := func(rs []PeerOpenings) []string {
		out := make([]string, len(rs))
		for i, r := range rs {
			out[i] = r.PeerHost
		}
		return out
	}
	for _, c := range []struct {
		by   SortBy
		want []string
		tag  string
	}{
		{SortBy{}, []string{"a", "b", "c"}, "total.desc"}, // most openings first, ties by host
		{SortBy{Sort: "total", Order: OrderAsc}, []string{"b", "c", "a"}, "total.asc"},
		{SortBy{Sort: "peerHost"}, []string{"a", "b", "c"}, "peerHost.asc"},
		{SortBy{Sort: "peerHost", Order: OrderDesc}, []string{"c", "b", "a"}, "peerHost.desc"},
		{SortBy{Sort: "protocols"}, []string{"a", "c", "b"}, "protocols.asc"},
		{SortBy{Sort: "rateLimited"}, []string{"a", "b", "c"}, "rateLimited.desc"},
		{SortBy{Sort: "first"}, []string{"b", "a", "c"}, "first.desc"},
		{SortBy{Sort: "last", Order: OrderAsc}, []string{"a", "c", "b"}, "last.asc"},
	} {
		rs := rows()
		tag, err := sortRows(openingsSorter, rs, c.by)
		if err != nil {
			t.Fatalf("%+v: %v", c.by, err)
		}
		if got := hosts(rs); !slices.Equal(got, c.want) || tag != c.tag {
			t.Errorf("%+v: got %v %q, want %v %q", c.by, got, tag, c.want, c.tag)
		}
	}
	if _, err := sortRows(openingsSorter, rows(), SortBy{Sort: "bogus"}); err == nil {
		t.Error("an unknown sort key was accepted")
	}
	if keys := (OpeningsRequest{}).SortKeys(); len(keys) == 0 || keys[0] != "total" {
		t.Errorf("SortKeys %v: want total first", keys)
	}
}

func TestOpeningsRejectsUnknownSort(t *testing.T) {
	f := newQFix(t)
	f.probes(qday)
	now := qday.Add(30 * time.Hour)
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	for _, mode := range []string{ModeRaw, ModeSummary} {
		_, err := q.Openings(context.Background(), OpeningsRequest{Window: Window{Since: qday, Mode: mode}, SortBy: SortBy{Sort: "bogus"}})
		if err == nil {
			t.Errorf("%s: an unknown sort key was accepted", mode)
		}
	}
}
