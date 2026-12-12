package query

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/summary"
)

// actors adds application events: some name only an actor, one names a name authentication also
// established, one a service that authenticated, and one no identity at all.
func (f *qfix) actors() {
	at := func(d, h int) time.Time { return qday.Add(time.Duration(d)*24*time.Hour + time.Duration(h)*time.Hour) }
	f.add(at(1, 4), map[string]string{audit.AttrType: "app.api.submit", audit.AttrActor: "damorales4", audit.AttrTarget: "12.0"})
	f.add(at(3, 4), map[string]string{audit.AttrType: "app.api.submit", audit.AttrActor: "damorales4", audit.AttrOutcome: "failure",
		audit.AttrPeer: "198.51.100.7:443"})
	f.add(at(2, 5), map[string]string{audit.AttrType: "app.api.hold", audit.AttrActor: "bob@pool", audit.AttrOutcome: "denied"})
	f.add(at(4, 5), map[string]string{audit.AttrType: "app.api.hold", audit.AttrActor: "elinck@example.org",
		audit.AttrAuthenticatedAs: "api-svc@pool"})
	f.add(at(5, 5), map[string]string{audit.AttrType: "app.api.list", audit.AttrActor: ""})
	// Only an application named this refused command's identity: failed-auth by user, which
	// counts identities authentication established, has it under no identity.
	f.add(at(6, 5), map[string]string{audit.AttrType: KindAuthz, audit.AttrOutcome: "denied", audit.AttrActor: "mallory"})
	// Names that differ only in case are rows of their own, both ways.
	f.add(at(7, 1), map[string]string{audit.AttrType: "app.api.submit", audit.AttrActor: "Carol"})
	f.add(at(7, 2), map[string]string{audit.AttrType: "app.api.submit", audit.AttrActor: "carol"})
	f.add(at(7, 3), map[string]string{audit.AttrType: "app.api.submit", audit.AttrActor: "carol"})
	f.add(at(7, 4), map[string]string{audit.AttrType: KindAuth, audit.AttrUser: "Dave@pool"})
	f.add(at(7, 5), map[string]string{audit.AttrType: KindAuth, audit.AttrUser: "dave@pool"})
	f.add(at(7, 6), map[string]string{audit.AttrType: KindAuth, audit.AttrUser: "dave@pool"})
}

func identityRows(t *testing.T, q *Querier, req IdentitiesRequest) map[string]summary.IdentityRow {
	t.Helper()
	res, err := q.Identities(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]summary.IdentityRow{}
	for _, r := range res.Rows {
		k := r.Identity + "|" + r.EstablishedBy
		if _, dup := out[k]; dup {
			t.Errorf("two rows for %s", k)
		}
		out[k] = r
	}
	return out
}

// Identities counts identities applications named (Actor) beside those authentication
// established, keyed by name and EstablishedBy, the same from raw records and summaries; the
// events behind each row are the row's records; and the rows of identities authentication
// established are what they were without the application events.
//
//nolint:gocyclo // one fixture, many checks
func TestIdentitiesIncludeActors(t *testing.T) {
	now := qday.Add(10 * 24 * time.Hour)
	ctx := context.Background()
	w := func(mode string) Window { return Window{Since: qday, Mode: mode} }

	base := newQFix(t)
	base.history()
	base.rollup(now)
	before := identityRows(t, &Querier{DB: base.c, Now: func() time.Time { return now }}, IdentitiesRequest{Window: w(ModeRaw)})

	f := newQFix(t)
	f.history()
	f.actors()
	f.rollup(now)
	q := &Querier{DB: f.c, Now: func() time.Time { return now }}

	raw, err := q.Identities(ctx, IdentitiesRequest{Window: w(ModeRaw)})
	if err != nil {
		t.Fatal(err)
	}
	sum, err := q.Identities(ctx, IdentitiesRequest{Window: w(ModeSummary)})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(raw.Rows, sum.Rows) {
		t.Errorf("raw %+v\nsummary %+v", raw.Rows, sum.Rows)
	}

	for _, mode := range []string{ModeRaw, ModeSummary} {
		rows := identityRows(t, q, IdentitiesRequest{Window: w(mode)})
		want := []string{"alice@pool|authentication", "bob@pool|authentication", "carol@pool|authentication",
			"api-svc@pool|authentication", "damorales4|actor", "bob@pool|actor", "mallory|actor", "Carol|actor", "carol|actor",
			"Dave@pool|authentication", "dave@pool|authentication"}
		if len(rows) != len(want) {
			t.Errorf("%s: %d rows, want %d: %v", mode, len(rows), len(want), rows)
		}
		for _, k := range want {
			if _, ok := rows[k]; !ok {
				t.Errorf("%s: no row %s", mode, k)
			}
		}
		if r := rows["damorales4|actor"]; r.Records != 2 || r.Failures != 1 || r.Denials != 0 ||
			!reflect.DeepEqual(r.Peers.List, []string{"198.51.100.7"}) || !reflect.DeepEqual(r.Daemons.List, []string{"SCHEDD/ap1"}) {
			t.Errorf("%s: damorales4 %+v", mode, r)
		}
		if r := rows["bob@pool|actor"]; r.Records != 1 || r.Denials != 1 {
			t.Errorf("%s: bob@pool as an actor %+v", mode, r)
		}
		if r := rows["api-svc@pool|authentication"]; r.Records != 1 {
			t.Errorf("%s: a service that authenticated and named an actor %+v", mode, r)
		}
		if _, ok := rows["elinck@example.org|actor"]; ok {
			t.Errorf("%s: an actor on a record with an authenticated identity has a row", mode)
		}
		// The identities authentication established count what they did before.
		for k, r := range before {
			if got := rows[k]; !reflect.DeepEqual(got, r) {
				t.Errorf("%s: %s changed:\n got %+v\nwant %+v", mode, k, got, r)
			}
		}

		// Narrowed to one name, then to one way.
		bob := identityRows(t, q, IdentitiesRequest{Window: w(mode), Identity: " BOB@pool "})
		if len(bob) != 2 {
			t.Errorf("%s: bob@pool: %v", mode, bob)
		}
		only := identityRows(t, q, IdentitiesRequest{Window: w(mode), Identity: "bob@pool", EstablishedBy: EstablishedByActor})
		if _, ok := only["bob@pool|actor"]; len(only) != 1 || !ok {
			t.Errorf("%s: bob@pool as an actor: %v", mode, only)
		}
	}
	if _, err := q.Identities(ctx, IdentitiesRequest{EstablishedBy: "claimed"}); !IsRequestError(err) {
		t.Errorf("an unknown establishedBy: %v", err)
	}

	// The records behind each row are its records, and no other row's: the name matched exactly.
	for _, r := range raw.Rows {
		ev, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, Identity: r.Identity, IdentityExact: true,
			EstablishedBy: r.EstablishedBy, Page: Page{Limit: MaxRecordLimit}})
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(ev.Records)) != r.Records {
			t.Errorf("events of %s (%s): %d, the row has %d", r.Identity, r.EstablishedBy, len(ev.Records), r.Records)
		}
	}
	// Without establishedBy, identity keeps the records naming the name either way.
	if ev, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, Identity: "bob@pool", Page: Page{Limit: MaxRecordLimit}}); err != nil ||
		len(ev.Records) != 11 {
		t.Errorf("events naming bob@pool: %d %v", len(ev.Records), err)
	}
	if ev, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, EstablishedBy: EstablishedByActor,
		Page: Page{Limit: MaxRecordLimit}}); err != nil || len(ev.Records) != 7 {
		t.Errorf("events whose identity an application named: %d %v", len(ev.Records), err)
	}
	// A typed name ignores case.
	if ev, err := q.Events(ctx, EventsRequest{Window: Window{Since: qday}, Identity: "CAROL", Page: Page{Limit: MaxRecordLimit}}); err != nil ||
		len(ev.Records) != 3 {
		t.Errorf("events naming CAROL, ignoring case: %d %v", len(ev.Records), err)
	}
	if _, err := q.Events(ctx, EventsRequest{EstablishedBy: "claimed"}); !IsRequestError(err) {
		t.Errorf("events, an unknown establishedBy: %v", err)
	}

	// Failed authentication by user counts identities authentication established, from either
	// source.
	rawFA, err := q.FailedAuth(ctx, FailedAuthRequest{Window: w(ModeRaw), By: "user"})
	if err != nil {
		t.Fatal(err)
	}
	sumFA, err := q.FailedAuth(ctx, FailedAuthRequest{Window: w(ModeSummary), By: "user"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rawFA.Rows, sumFA.Rows) {
		t.Errorf("failed auth by user: raw %+v\nsummary %+v", rawFA.Rows, sumFA.Rows)
	}
	for _, r := range sumFA.Rows {
		if r.Key == "mallory" {
			t.Errorf("failed auth by user counts an identity only an application named: %+v", r)
		}
	}
}
