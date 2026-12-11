package query

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/inventory"
	"github.com/bbockelm/golang-auditd/summary"
)

func names(n ...string) summary.Names { return summary.Names{List: n} }

// sessionRows has a distinct value in every column for a, b and c, nothing in d, and e tied with
// a everywhere but its SessionRef.
func sessionRows() []summary.SessionRow {
	a := summary.SessionRow{SessionRef: "sr-a", Identity: "alice", CreatingPeer: "h2", Peers: names("p2"),
		Daemons: names("d1"), ElsewherePeers: names("e3"), Resumptions: 5, Ended: true, EndedReason: "expired",
		Totals: summary.Totals{Records: 10, Failures: 1, Denials: 3, First: 300, Last: 3000}}
	b := summary.SessionRow{SessionRef: "sr-b", Identity: "Bob", CreatingPeer: "h10", Peers: names("p1", "p9"),
		Daemons: names("d3"), ElsewherePeers: names("e1"), Resumptions: 50, Ended: true,
		Totals: summary.Totals{Records: 9, Failures: 2, Denials: 1, First: 100, Last: 1000}}
	c := summary.SessionRow{SessionRef: "sr-c", Identity: "carol", CreatingPeer: "h3", Peers: names("p3"),
		Daemons: names("d2"), ElsewherePeers: names("e2"), Resumptions: 7, Ended: true, EndedReason: "closed",
		Totals: summary.Totals{Records: 100, Failures: 3, Denials: 2, First: 200, Last: 2000}}
	d := summary.SessionRow{SessionRef: "sr-d"}
	e := a
	e.SessionRef = "sr-0"
	return []summary.SessionRow{c, d, a, b, e}
}

func refsOf(rows []summary.SessionRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.SessionRef
	}
	return out
}

// Every column of the session listing, both ways: empties last, ties by SessionRef ascending.
func TestSessionSortKeys(t *testing.T) {
	for _, c := range []struct {
		key       string
		asc, desc string
	}{
		{"last", "b c 0 a d", "0 a c b d"},
		{"first", "b c 0 a d", "0 a c b d"},
		{"sessionRef", "0 a b c d", "d c b a 0"},
		{"identity", "0 a b c d", "c b 0 a d"}, // ignoring case: alice, Bob, carol
		{"creatingPeer", "b 0 a c d", "c 0 a b d"},
		{"peers", "b 0 a c d", "c 0 a b d"},
		{"daemons", "0 a c b d", "b c 0 a d"},
		{"elsewherePeers", "b c 0 a d", "0 a c b d"},
		{"resumptions", "d 0 a c b", "b c 0 a d"}, // a count of 0 is a value
		{"ended", "c 0 a b d", "b 0 a c d"},       // closed, expired, yes; d is still open
		{"records", "d b 0 a c", "c 0 a b d"},
		{"failures", "d 0 a b c", "c b 0 a d"},
		{"denials", "d b c 0 a", "0 a c b d"},
	} {
		for order, want := range map[string]string{OrderAsc: c.asc, OrderDesc: c.desc} {
			rows := sessionRows()
			tag, err := sortRows(sessionSorter, rows, SortBy{Sort: c.key, Order: order})
			if err != nil {
				t.Fatalf("%s %s: %v", c.key, order, err)
			}
			if got := strings.ReplaceAll(strings.Join(refsOf(rows), " "), "sr-", ""); got != want {
				t.Errorf("%s %s: %s, want %s", c.key, order, got, want)
			}
			if tag != c.key+"."+order {
				t.Errorf("%s %s: tag %q", c.key, order, tag)
			}
		}
	}
	if got := len(sessionSorter.Keys()); got != 13 {
		t.Errorf("%d session sort keys, the test covers 13", got)
	}
}

// The default is the listing's old order, and an empty order is the column's own default.
func TestSortDefaults(t *testing.T) {
	rows := sessionRows()
	tag, err := sortRows(sessionSorter, rows, SortBy{})
	if err != nil || tag != "last.desc" || !reflect.DeepEqual(refsOf(rows), []string{"sr-0", "sr-a", "sr-c", "sr-b", "sr-d"}) {
		t.Errorf("default: %q %v %v", tag, refsOf(rows), err)
	}
	for key, want := range map[string]string{"identity": "identity.asc", "records": "records.desc", "first": "first.desc"} {
		if tag, err := sortRows(sessionSorter, sessionRows(), SortBy{Sort: key}); err != nil || tag != want {
			t.Errorf("%s: %q %v, want %s", key, tag, err, want)
		}
	}
	for name, keys := range map[string][]string{
		"failed auth": failedAuthSorter.Keys(), "peers": peerSorter.Keys(), "identities": identitySorter.Keys(),
		"actors": actorSorter.Keys(), "sessions": sessionSorter.Keys(), "credentials": credentialSorter.Keys(),
		"daemons": daemonSorter.Keys(), "records": timeSorter.Keys(),
	} {
		def := map[string]string{"failed auth": "total", "peers": "trouble", "identities": "trouble", "actors": "last",
			"sessions": "last", "credentials": "last", "daemons": "key", "records": "time"}[name]
		if keys[0] != def {
			t.Errorf("%s: default %s, want %s", name, keys[0], def)
		}
		if len(slices.Compact(slices.Sorted(slices.Values(keys)))) != len(keys) {
			t.Errorf("%s: a key twice in %v", name, keys)
		}
	}
}

// Every key of every listing sorts both ways with empties last and ties ascending.
func TestEverySortKey(t *testing.T) {
	check := func(name string, keys []string, sortBy func(SortBy) (string, error)) {
		t.Helper()
		for _, k := range keys {
			for _, o := range []string{OrderAsc, OrderDesc} {
				if tag, err := sortBy(SortBy{Sort: k, Order: o}); err != nil || tag != k+"."+o {
					t.Errorf("%s %s %s: %q %v", name, k, o, tag, err)
				}
			}
		}
		if _, err := sortBy(SortBy{Sort: "nope"}); !IsRequestError(err) || !strings.Contains(err.Error(), keys[0]) {
			t.Errorf("%s: unknown key: %v", name, err)
		}
		if _, err := sortBy(SortBy{Order: "up"}); !IsRequestError(err) {
			t.Errorf("%s: unknown order: %v", name, err)
		}
	}
	check("peers", peerSorter.Keys(), func(s SortBy) (string, error) {
		rows := []summary.PeerRow{{PeerHost: "b"}, {PeerHost: "a", Totals: summary.Totals{Records: 1}}}
		tag, err := sortRows(peerSorter, rows, s)
		return tag, orderedBy(peerSorter, rows, s, err)
	})
	check("identities", identitySorter.Keys(), func(s SortBy) (string, error) {
		rows := []summary.IdentityRow{{Identity: "b", Peers: names("x")}, {Identity: ""}, {Identity: "a", Totals: summary.Totals{Last: 5}}}
		tag, err := sortRows(identitySorter, rows, s)
		return tag, orderedBy(identitySorter, rows, s, err)
	})
	check("actors", actorSorter.Keys(), func(s SortBy) (string, error) {
		rows := []summary.ActorRow{{Actor: "b", Type: "t"}, {Actor: "a", OnBehalfOf: "x", Targets: names("1")}, {}}
		tag, err := sortRows(actorSorter, rows, s)
		return tag, orderedBy(actorSorter, rows, s, err)
	})
	check("credentials", credentialSorter.Keys(), func(s SortBy) (string, error) {
		rows := []summary.CredentialRow{{CredKey: "jti:b", CertSubject: "/CN=b"}, {CredKey: "jti:a", Subject: "a",
			Totals: summary.Totals{Denials: 2}}, {CredKey: "cert:c", Issuer: "i", Users: names("u")}}
		tag, err := sortRows(credentialSorter, rows, s)
		return tag, orderedBy(credentialSorter, rows, s, err)
	})
	check("failed auth", failedAuthSorter.Keys(), func(s SortBy) (string, error) {
		rows := []FailedAuthCount{{Key: "b", Auth: 2, Total: 2}, {Key: "", Handshake: 1, Total: 1}, {Key: "a", Total: 2, Authz: 2}}
		tag, err := sortRows(failedAuthSorter, rows, s)
		return tag, orderedBy(failedAuthSorter, rows, s, err)
	})
	check("daemons", daemonSorter.Keys(), func(s SortBy) (string, error) {
		rows := []inventory.Daemon{{Key: "b", Version: "24.0.10"}, {Key: "a", Version: "24.0.9", AuditStream: true}, {Key: "c"}}
		tag, err := sortRows(daemonSorter, rows, s)
		return tag, orderedBy(daemonSorter, rows, s, err)
	})
	check("records", timeSorter.Keys(), func(s SortBy) (string, error) {
		o, err := timeOrder(s)
		return o.tag(), err
	})
}

// orderedBy checks that rows are in the order s asks for.
func orderedBy[T any](st sorter[T], rows []T, s SortBy, err error) error {
	if err != nil {
		return err
	}
	o, _ := st.resolve(s)
	for i := 1; i < len(rows); i++ {
		a, b := rows[i-1], rows[i]
		ea := o.key.empty != nil && o.key.empty(a)
		eb := o.key.empty != nil && o.key.empty(b)
		if ea && !eb {
			return errors.New("an empty value before a value")
		}
		if ea != eb {
			continue
		}
		c := o.key.cmp(a, b)
		if o.desc {
			c = -c
		}
		if c > 0 || (c == 0 && st.tie(a, b) > 0) {
			return errors.New("out of order")
		}
	}
	return nil
}

// The columns that are not one field: a subject from either kind of credential, failures and
// denials together, and versions compared as versions.
func TestSortDerivedColumns(t *testing.T) {
	creds := []summary.CredentialRow{
		{CredKey: "k1", Subject: "zed", Totals: summary.Totals{Failures: 1, Denials: 1}},
		{CredKey: "k2", CertSubject: "/CN=amy", Totals: summary.Totals{Failures: 3}},
		{CredKey: "k3", Totals: summary.Totals{Denials: 1}},
	}
	keys := func() []string {
		var out []string
		for _, c := range creds {
			out = append(out, c.CredKey)
		}
		return out
	}
	if _, err := sortRows(credentialSorter, creds, SortBy{Sort: "subject"}); err != nil || !reflect.DeepEqual(keys(), []string{"k2", "k1", "k3"}) {
		t.Errorf("subject: %v %v", keys(), err)
	}
	if _, err := sortRows(credentialSorter, creds, SortBy{Sort: "failures"}); err != nil || !reflect.DeepEqual(keys(), []string{"k2", "k1", "k3"}) {
		t.Errorf("failures: %v %v", keys(), err)
	}
	ds := []inventory.Daemon{{Key: "a", Version: "24.0.9"}, {Key: "b"}, {Key: "c", Version: "24.0.10"}, {Key: "d", Version: "23.10.1"}}
	if _, err := sortRows(daemonSorter, ds, SortBy{Sort: "version", Order: OrderDesc}); err != nil ||
		ds[0].Key != "c" || ds[1].Key != "a" || ds[2].Key != "d" || ds[3].Key != "b" {
		t.Errorf("version desc: %+v %v", ds, err)
	}
	ids := []summary.IdentityRow{
		{Identity: "few", Totals: summary.Totals{Records: 100, Failures: 1}},
		{Identity: "many", Totals: summary.Totals{Records: 2, Denials: 2}},
		{Identity: "busy", Totals: summary.Totals{Records: 200, Failures: 1}},
	}
	if _, err := sortRows(identitySorter, ids, SortBy{}); err != nil || ids[0].Identity != "many" || ids[1].Identity != "busy" || ids[2].Identity != "few" {
		t.Errorf("trouble: %+v %v", ids, err)
	}
}

// A listing sorted through the Querier: the whole result, cursors bound to their order.
func TestSortedListings(t *testing.T) {
	f := newQFix(t)
	f.explore()
	now := qday.Add(10 * 24 * time.Hour)
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}
	ctx := context.Background()
	for _, mode := range []string{ModeRaw, ModeSummary} {
		w := Window{Since: qday, Mode: mode}
		res, err := q.Sessions(ctx, SessionsRequest{Window: w, SortBy: SortBy{Sort: "sessionRef"}, Page: Page{Limit: 1}})
		if err != nil || refsOf(res.Sessions)[0] != "sr-1" || res.Next != "sessionRef.asc:1" || res.Total != 2 {
			t.Fatalf("%s: first page by sessionRef: %+v %v", mode, res, err)
		}
		next, err := q.Sessions(ctx, SessionsRequest{Window: w, SortBy: SortBy{Sort: "sessionRef", Order: OrderAsc},
			Page: Page{Limit: 1, Cursor: res.Next}})
		if err != nil || refsOf(next.Sessions)[0] != "sr-9" || next.Next != "" {
			t.Errorf("%s: second page by sessionRef: %+v %v", mode, next, err)
		}
		for _, other := range []SortBy{{}, {Sort: "sessionRef", Order: OrderDesc}, {Sort: "records"}} {
			_, err := q.Sessions(ctx, SessionsRequest{Window: w, SortBy: other, Page: Page{Limit: 1, Cursor: res.Next}})
			if !IsRequestError(err) || !strings.Contains(err.Error(), "sessionRef.asc") {
				t.Errorf("%s: a sessionRef cursor under %+v: %v", mode, other, err)
			}
		}
		if _, err := q.Sessions(ctx, SessionsRequest{Window: w, Page: Page{Cursor: "1"}}); !IsRequestError(err) {
			t.Errorf("%s: a cursor with no order: %v", mode, err)
		}
		if _, err := q.Sessions(ctx, SessionsRequest{Window: w, SortBy: SortBy{Sort: "colour"}}); !IsRequestError(err) ||
			!strings.Contains(err.Error(), `sort "colour"`) {
			t.Errorf("%s: unknown key: %v", mode, err)
		}
		desc, err := q.Sessions(ctx, SessionsRequest{Window: w, SortBy: SortBy{Sort: "sessionRef", Order: OrderDesc}})
		if err != nil || !reflect.DeepEqual(refsOf(desc.Sessions), []string{"sr-9", "sr-1"}) {
			t.Errorf("%s: by sessionRef descending: %+v %v", mode, desc, err)
		}
	}

	creds, err := q.Credentials(ctx, CredentialsRequest{Window: Window{Since: qday}, SortBy: SortBy{Sort: "credKey", Order: OrderDesc}})
	if err != nil || len(creds.Credentials) != 2 || creds.Credentials[0].CredKey != "jti:tok-1" {
		t.Errorf("credentials by credKey descending: %+v %v", creds, err)
	}
	// api is the actor an application named.
	for order, want := range map[string][]string{OrderAsc: {"alice@pool", "api", "bob@pool", "carol@pool"},
		OrderDesc: {"carol@pool", "bob@pool", "api", "alice@pool"}} {
		ids, err := q.Identities(ctx, IdentitiesRequest{Window: Window{Since: qday}, SortBy: SortBy{Sort: "identity", Order: order}})
		var got []string
		for _, r := range ids.Rows {
			got = append(got, r.Identity)
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("identities by name %s: %v %v", order, got, err)
		}
	}
	fa, err := q.FailedAuth(ctx, FailedAuthRequest{Window: Window{Since: qday}, SortBy: SortBy{Sort: "authz"}})
	if err != nil || len(fa.Rows) == 0 || fa.Rows[0].Authz != 10 {
		t.Errorf("failed auth by refused: %+v %v", fa, err)
	}
	if _, err := q.Actors(ctx, ActorsRequest{SortBy: SortBy{Order: "sideways"}}); !IsRequestError(err) {
		t.Errorf("actors, bad order: %v", err)
	}
	if _, err := q.ResumedElsewhere(ctx, ResumedElsewhereRequest{SortBy: SortBy{Sort: "trouble"}}); !IsRequestError(err) {
		t.Errorf("resumed, unknown key: %v", err)
	}
	if _, err := q.Peers(ctx, PeersRequest{SortBy: SortBy{Sort: "last"}}); err != nil {
		t.Errorf("peers by last: %v", err)
	}
}

// topKless is a server without TopK: auditd reads the matches and orders them itself.
type topKless struct{ *dbrpc.Client }

func (topKless) TopK(context.Context, string, string, []string, string, bool, int) ([]string, error) {
	return nil, dbrpc.ErrTopKUnsupported
}

// Raw records page oldest first as well as newest first, with a server's TopK or without.
func TestEventsByTime(t *testing.T) {
	f := newQFix(t)
	f.explore()
	now := qday.Add(10 * 24 * time.Hour)
	ctx := context.Background()
	for name, db := range map[string]Reader{"topk": f.c, "no topk": topKless{f.c}} {
		q := &Querier{DB: db, Now: func() time.Time { return now }}
		for _, order := range []string{OrderAsc, OrderDesc} {
			var times []int64
			cursor := ""
			for pages := 0; ; pages++ {
				res, err := q.Events(ctx, EventsRequest{SortBy: SortBy{Sort: "time", Order: order}, Page: Page{Limit: 4, Cursor: cursor}})
				if err != nil || pages > 10 {
					t.Fatalf("%s %s page %d: %v", name, order, pages, err)
				}
				for _, r := range res.Records {
					times = append(times, r[audit.AttrTime].(int64))
				}
				if cursor = res.Next; cursor == "" {
					break
				}
				if !strings.HasPrefix(cursor, "time."+order+":") {
					t.Errorf("%s %s: cursor %q", name, order, cursor)
				}
			}
			sorted := slices.IsSorted(times)
			if order == OrderDesc {
				sorted = slices.IsSortedFunc(times, func(a, b int64) int { return int(b - a) })
			}
			if len(times) != 28 || !sorted {
				t.Errorf("%s %s: %d records, in order %v: %v", name, order, len(times), sorted, times)
			}
		}
		first, err := q.Events(ctx, EventsRequest{Page: Page{Limit: 4}})
		if err != nil || first.Next == "" {
			t.Fatalf("%s: %+v %v", name, first, err)
		}
		if _, err := q.Events(ctx, EventsRequest{SortBy: SortBy{Order: OrderAsc}, Page: Page{Limit: 4, Cursor: first.Next}}); !IsRequestError(err) {
			t.Errorf("%s: a newest-first cursor read oldest first: %v", name, err)
		}
		if _, err := q.Events(ctx, EventsRequest{SortBy: SortBy{Sort: "type"}}); !IsRequestError(err) {
			t.Errorf("%s: events by type: %v", name, err)
		}
	}
}
