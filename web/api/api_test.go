package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bbockelm/golang-auditd/query"
)

var now = time.Date(2027, 5, 10, 12, 0, 0, 0, time.UTC)

// fakeQuerier records each request and answers with a result carrying a recognizable basis, or
// with err.
type fakeQuerier struct {
	mu   sync.Mutex
	last any
	err  error
	// block, when set, holds every call until its context ends, after a send on entered.
	block   bool
	entered chan struct{}
	// release, when set, ends every blocked call with success.
	release chan struct{}
	inside  int
	most    int
}

func (f *fakeQuerier) maxInside() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.most
}

func (f *fakeQuerier) answer(ctx context.Context, req any) (query.Basis, error) {
	f.mu.Lock()
	f.last = req
	err, block := f.err, f.block
	f.inside++
	f.most = max(f.most, f.inside)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inside--
		f.mu.Unlock()
	}()
	if block {
		select {
		case f.entered <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return query.Basis{}, ctx.Err()
		case <-f.release:
		}
	}
	return query.Basis{Source: query.SourceSummary, Table: "fake", Reason: "a fake"}, err
}

func ans[R any](ctx context.Context, f *fakeQuerier, req any, mk func(query.Basis) *R) (*R, error) {
	b, err := f.answer(ctx, req)
	if err != nil {
		return nil, err
	}
	return mk(b), nil
}

func (f *fakeQuerier) FailedAuth(ctx context.Context, r query.FailedAuthRequest) (*query.FailedAuthResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.FailedAuthResult {
		return &query.FailedAuthResult{Basis: b, By: "peer", Rows: []query.FailedAuthCount{{Key: "h", Total: 3}}}
	})
}
func (f *fakeQuerier) FailedAuthTrend(ctx context.Context, r query.FailedAuthTrendRequest) (*query.FailedAuthTrendResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.FailedAuthTrendResult { return &query.FailedAuthTrendResult{Basis: b} })
}
func (f *fakeQuerier) Session(ctx context.Context, r query.SessionRequest) (*query.SessionResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.SessionResult { return &query.SessionResult{Basis: b} })
}
func (f *fakeQuerier) Sessions(ctx context.Context, r query.SessionsRequest) (*query.SessionsResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.SessionsResult { return &query.SessionsResult{Basis: b} })
}
func (f *fakeQuerier) Credential(ctx context.Context, r query.CredentialRequest) (*query.CredentialResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.CredentialResult { return &query.CredentialResult{Basis: b} })
}
func (f *fakeQuerier) Credentials(ctx context.Context, r query.CredentialsRequest) (*query.CredentialsResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.CredentialsResult { return &query.CredentialsResult{Basis: b} })
}
func (f *fakeQuerier) Events(ctx context.Context, r query.EventsRequest) (*query.EventsResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.EventsResult { return &query.EventsResult{Basis: b} })
}
func (f *fakeQuerier) Record(ctx context.Context, r query.RecordRequest) (*query.RecordResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.RecordResult { return &query.RecordResult{Basis: b} })
}
func (f *fakeQuerier) Sources(ctx context.Context) (*query.SourcesResult, error) {
	return ans(ctx, f, nil, func(b query.Basis) *query.SourcesResult { return &query.SourcesResult{Basis: b} })
}
func (f *fakeQuerier) Search(ctx context.Context, r query.SearchRequest) (*query.SearchResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.SearchResult { return &query.SearchResult{Basis: b, Supported: true} })
}
func (f *fakeQuerier) Openings(ctx context.Context, r query.OpeningsRequest) (*query.OpeningsResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.OpeningsResult { return &query.OpeningsResult{Basis: b} })
}
func (f *fakeQuerier) Peers(ctx context.Context, r query.PeersRequest) (*query.PeersResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.PeersResult { return &query.PeersResult{Basis: b} })
}
func (f *fakeQuerier) Networks(ctx context.Context, r query.NetworksRequest) (*query.NetworksResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.NetworksResult { return &query.NetworksResult{Basis: b} })
}
func (f *fakeQuerier) Identities(ctx context.Context, r query.IdentitiesRequest) (*query.IdentitiesResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.IdentitiesResult { return &query.IdentitiesResult{Basis: b} })
}
func (f *fakeQuerier) Actors(ctx context.Context, r query.ActorsRequest) (*query.ActorsResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.ActorsResult { return &query.ActorsResult{Basis: b} })
}
func (f *fakeQuerier) ResumedElsewhere(ctx context.Context, r query.ResumedElsewhereRequest) (*query.ResumedElsewhereResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.ResumedElsewhereResult { return &query.ResumedElsewhereResult{Basis: b} })
}
func (f *fakeQuerier) Versions(ctx context.Context, r query.VersionsRequest) (*query.VersionsResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.VersionsResult { return &query.VersionsResult{Basis: b} })
}
func (f *fakeQuerier) Coverage(ctx context.Context) (*query.CoverageResult, error) {
	return ans(ctx, f, nil, func(b query.Basis) *query.CoverageResult { return &query.CoverageResult{Basis: b} })
}
func (f *fakeQuerier) Changes(ctx context.Context, r query.ChangesRequest) (*query.ChangesResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.ChangesResult { return &query.ChangesResult{Basis: b} })
}
func (f *fakeQuerier) TextIndexes(ctx context.Context, r query.TextIndexesRequest) (*query.TextIndexesResult, error) {
	return ans(ctx, f, r, func(b query.Basis) *query.TextIndexesResult { return &query.TextIndexesResult{Basis: b} })
}

func newAPI(t *testing.T, f *fakeQuerier, o RunnerOptions) (*httptest.Server, *[]Call) {
	t.Helper()
	var mu sync.Mutex
	calls := &[]Call{}
	o.Now = func() time.Time { return now }
	o.Observe = func(_ context.Context, c Call) {
		mu.Lock()
		*calls = append(*calls, c)
		mu.Unlock()
	}
	srv := httptest.NewServer(Handler(NewRunner(f, o)))
	t.Cleanup(srv.Close)
	return srv, calls
}

func get(t *testing.T, srv *httptest.Server, path string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("%s: not JSON: %s", path, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s: Cache-Control %q", path, cc)
	}
	return resp.StatusCode, m
}

// TestEndpoints calls every endpoint and checks the request the Querier saw and the basis in the
// answer.
func TestEndpoints(t *testing.T) {
	f := &fakeQuerier{}
	srv, calls := newAPI(t, f, RunnerOptions{})
	day := 24 * time.Hour
	cases := []struct {
		path string
		want any
	}{
		{"failed-auth?since=24h&by=user&limit=5&cursor=10&mode=raw", query.FailedAuthRequest{
			Window: query.Window{Since: now.Add(-day), Mode: "raw"}, By: "user", Page: query.Page{Limit: 5, Cursor: "10"}}},
		{"failed-auth-trend?since=2027-05-01T00:00:00Z&until=1d&bucket=day&protocol=tls", query.FailedAuthTrendRequest{
			Window: query.Window{Since: time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC), Until: now.Add(-day)}, Bucket: "day", Protocol: "tls"}},
		{"session?ref=sr-1", query.SessionRequest{Ref: "sr-1"}},
		{"sessions?since=24h&identity=alice@pool&peer=ap1&daemon=schedd&limit=20&sort=records&order=asc", query.SessionsRequest{
			Window: query.Window{Since: now.Add(-day)}, Identity: "alice@pool", Peer: "ap1", Daemon: "schedd",
			SortBy: query.SortBy{Sort: "records", Order: "asc"}, Page: query.Page{Limit: 20}}},
		{"credential?id=jti:abc&since=7d", query.CredentialRequest{Window: query.Window{Since: now.Add(-7 * day)}, ID: "jti:abc"}},
		{"credentials?since=7d&identity=alice@pool&issuer=https://issuer.example", query.CredentialsRequest{
			Window: query.Window{Since: now.Add(-7 * day)}, Identity: "alice@pool", Issuer: "https://issuer.example"}},
		{"sources", nil},
		{"search?query=alice+-bob&field=identity&types=auth.attempt,authz.denied&types=app.x", query.SearchRequest{
			Query: "alice -bob", Field: "identity", Types: []string{"auth.attempt", "authz.denied", "app.x"}}},
		{"events?since=1h&type=auth.&outcome=failure,denied&host=ap1&source=SCHEDD/ap1&subsys=SCHEDD&identity=alice&peer=ep1" +
			"&actor=api&onBehalfOf=bob&session=sr-1&credential=jti:abc&text=token&protocol=ssh&limit=50&cursor=123", query.EventsRequest{
			Window: query.Window{Since: now.Add(-time.Hour)}, Type: "auth.", Outcome: []string{"failure", "denied"}, Host: "ap1",
			Source: "SCHEDD/ap1", Subsys: "SCHEDD", Identity: "alice", Peer: "ep1", Actor: "api", OnBehalfOf: "bob",
			Session: "sr-1", Credential: "jti:abc", Text: "token", Protocol: "ssh", Page: query.Page{Limit: 50, Cursor: "123"}}},
		{"events?since=1h&asn=AS64496&asOrg=Example+Org", query.EventsRequest{Window: query.Window{Since: now.Add(-time.Hour)},
			ASN: "AS64496", ASOrg: "Example Org"}},
		{"record?source=SCHEDD/ap1&stream=s1&seq=42", query.RecordRequest{Source: "SCHEDD/ap1", Stream: "s1", Seq: 42}},
		{"peers?peer=ap1.example.org&since=0&asn=64496", query.PeersRequest{Peer: "ap1.example.org", ASN: "64496"}},
		{"networks?since=7d&asn=64496&asOrg=example&sort=peers", query.NetworksRequest{Window: query.Window{Since: now.Add(-7 * day)},
			ASN: "64496", ASOrg: "example", SortBy: query.SortBy{Sort: "peers"}}},
		{"openings?since=7d&protocol=http2-preface&peer=203.0.113.5&mode=summary", query.OpeningsRequest{
			Window: query.Window{Since: now.Add(-7 * day), Mode: "summary"}, Protocol: "http2-preface", Peer: "203.0.113.5"}},
		{"identities?identity=alice@pool", query.IdentitiesRequest{Identity: "alice@pool"}},
		{"actors?actor=api&onBehalfOf=alice", query.ActorsRequest{Actor: "api", OnBehalfOf: "alice"}},
		{"resumed-elsewhere?since=2w", query.ResumedElsewhereRequest{Window: query.Window{Since: now.Add(-14 * day)}}},
		{"versions?filter=condor%3C24.0.5+os:el8&absent=true", query.VersionsRequest{Filter: "condor<24.0.5 os:el8", Absent: true}},
		{"coverage", nil},
		{"changes?kind=version&daemon=ap1&since=90m", query.ChangesRequest{Since: now.Add(-90 * time.Minute), Kind: "version", Daemon: "ap1"}},
		{"text-indexes", query.TextIndexesRequest{}},
	}
	if len(cases) != len(Endpoints)+1 { // events twice
		t.Fatalf("%d cases for %d endpoints", len(cases), len(Endpoints))
	}
	for _, c := range cases {
		status, body := get(t, srv, Prefix+c.path)
		if status != http.StatusOK {
			t.Errorf("%s: %d %v", c.path, status, body)
			continue
		}
		basis, _ := body["basis"].(map[string]any)
		if basis["source"] != "summary" || basis["table"] != "fake" {
			t.Errorf("%s: basis %v", c.path, body["basis"])
		}
		f.mu.Lock()
		last := f.last
		f.mu.Unlock()
		if !reflect.DeepEqual(last, c.want) {
			t.Errorf("%s: request\n got %#v\nwant %#v", c.path, last, c.want)
		}
	}
	if len(*calls) != len(cases) || (*calls)[0].Via != "api" || (*calls)[0].Endpoint != "failed-auth" || (*calls)[0].Args["by"][0] != "user" {
		t.Errorf("observed calls %+v", *calls)
	}
}

func TestErrors(t *testing.T) {
	f := &fakeQuerier{}
	srv, calls := newAPI(t, f, RunnerOptions{})
	for path, want := range map[string]int{
		"failed-auth?color=red":          http.StatusBadRequest, // unknown parameter
		"failed-auth?by=host":            http.StatusBadRequest, // outside the enum
		"openings?protocol=gopher":       http.StatusBadRequest,
		"failed-auth?by=peer&by=user":    http.StatusBadRequest, // twice
		"failed-auth?limit=-1":           http.StatusBadRequest,
		"failed-auth?since=yesterday":    http.StatusBadRequest,
		"failed-auth?since=999999999w":   http.StatusBadRequest,
		"versions?absent=maybe":          http.StatusBadRequest,
		"session":                        http.StatusBadRequest, // ref is required
		"session?ref=":                   http.StatusBadRequest,
		"search?field=all":               http.StatusBadRequest, // query is required
		"record?source=SCHEDD/ap1":       http.StatusBadRequest, // stream is required
		"record?source=a&stream=s&seq=x": http.StatusBadRequest,
		"sources?since=1h":               http.StatusBadRequest, // takes nothing
		"no-such-endpoint":               http.StatusNotFound,
		"failed-auth?mode=raw&since=1h":  http.StatusOK,
		"sessions?sort=colour":           http.StatusBadRequest, // not a column
		"sessions?sort=records&order=up": http.StatusBadRequest,
		"events?sort=type":               http.StatusBadRequest, // records sort by time only
		"versions?sort=version":          http.StatusOK,
	} {
		if status, body := get(t, srv, Prefix+path); status != want {
			t.Errorf("%s: %d %v, want %d", path, status, body, want)
		}
	}
	// The Querier's own refusals are 400; anything else it returns is the HTCondorDB's failure.
	f.err = &query.RequestError{Err: errors.New("cursor is not one this query returned")}
	if status, body := get(t, srv, Prefix+"peers"); status != http.StatusBadRequest || !strings.Contains(body["error"].(string), "cursor") {
		t.Errorf("request error: %d %v", status, body)
	}
	f.err = errors.New("connection reset by peer")
	if status, _ := get(t, srv, Prefix+"peers"); status != http.StatusBadGateway {
		t.Errorf("HTCondorDB error: %d", status)
	}
	last := (*calls)[len(*calls)-1]
	if last.Status != http.StatusBadGateway || last.Err == nil {
		t.Errorf("observed %+v", last)
	}
}

func TestDeadlineAndBusy(t *testing.T) {
	f := &fakeQuerier{block: true, entered: make(chan struct{}, 1)}
	srv, _ := newAPI(t, f, RunnerOptions{Timeout: 300 * time.Millisecond, MaxConcurrent: 1})
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	wg.Go(func() { statuses[0], _ = get(t, srv, Prefix+"peers") })
	<-f.entered // the first call holds the only slot until its deadline
	wg.Go(func() { statuses[1], _ = get(t, srv, Prefix+"peers") })
	wg.Wait()
	// The first call runs out of time. The second waits for the slot; it either never gets it
	// (busy) or gets it as the first lets go, just before its own deadline, and runs out of time.
	if statuses[0] != http.StatusGatewayTimeout ||
		(statuses[1] != http.StatusServiceUnavailable && statuses[1] != http.StatusGatewayTimeout) {
		t.Errorf("statuses %v", statuses)
	}
	if f.maxInside() > 1 {
		t.Errorf("%d calls ran at once with one slot", f.maxInside())
	}
}

func TestBusy(t *testing.T) {
	f := &fakeQuerier{block: true, entered: make(chan struct{}, 1), release: make(chan struct{})}
	r := NewRunner(f, RunnerOptions{Timeout: 10 * time.Second, MaxConcurrent: 1})
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(context.Background(), &Endpoints[0], nil, "api")
		done <- err
	}()
	<-f.entered
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := r.Run(ctx, &Endpoints[0], nil, "api"); !errors.Is(err, ErrBusy) || StatusOf(err) != http.StatusServiceUnavailable {
		t.Errorf("a call with no free slot: %v", err)
	}
	close(f.release)
	if err := <-done; err != nil {
		t.Errorf("the released call: %v", err)
	}
}

func TestParseTime(t *testing.T) {
	for in, want := range map[string]time.Time{
		"":                     {},
		"0":                    {},
		"3600":                 now.Add(-time.Hour),
		"90m":                  now.Add(-90 * time.Minute),
		"1.5h":                 now.Add(-90 * time.Minute),
		"2d":                   now.Add(-48 * time.Hour),
		"2026-12-01T10:00:00Z": time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
	} {
		got, err := ParseTime(in, now)
		if err != nil || !got.Equal(want) {
			t.Errorf("ParseTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"soon", "-1h", "1y", "2026-12-01"} {
		if _, err := ParseTime(bad, now); err == nil {
			t.Errorf("ParseTime(%q): want an error", bad)
		}
	}
}

func TestEveryParamDocumented(t *testing.T) {
	names := map[string]bool{}
	for _, e := range Endpoints {
		if e.Description == "" || e.Title == "" || e.Tool == "" {
			t.Errorf("%s is not described", e.Name)
		}
		if names[e.Tool] {
			t.Errorf("tool %s twice", e.Tool)
		}
		names[e.Tool] = true
		for _, p := range e.Params {
			if p.Description == "" {
				t.Errorf("%s: parameter %s has no description", e.Name, p.Name)
			}
		}
	}
}

func TestOpenAPI(t *testing.T) {
	srv, _ := newAPI(t, &fakeQuerier{}, RunnerOptions{})
	status, doc := get(t, srv, Prefix+"openapi.json")
	if status != http.StatusOK || doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi: %d %v", status, doc["openapi"])
	}
	paths, _ := doc["paths"].(map[string]any)
	for _, e := range Endpoints {
		op, _ := paths[Prefix+e.Name].(map[string]any)["get"].(map[string]any)
		if op == nil {
			t.Errorf("%s is not in the document", e.Name)
			continue
		}
		schema := op["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		if _, ok := props["basis"]; !ok {
			t.Errorf("%s: the result schema has no basis: %v", e.Name, schema)
		}
	}
}

func TestStatusOfNoInventory(t *testing.T) {
	if got := StatusOf(fmt.Errorf("versions: %w", query.ErrNoInventory)); got != http.StatusNotFound {
		t.Errorf("StatusOf(ErrNoInventory) = %d, want 404", got)
	}
}

// A sortable listing's sort parameter takes its own columns, in the API, the OpenAPI document and
// the MCP tools alike.
func TestSortParams(t *testing.T) {
	sortable := 0
	for i := range Endpoints {
		e := &Endpoints[i]
		var sortP, orderP *Param
		for j := range e.Params {
			switch e.Params[j].Name {
			case "sort":
				sortP = &e.Params[j]
			case "order":
				orderP = &e.Params[j]
			}
		}
		if (sortP == nil) != (orderP == nil) {
			t.Errorf("%s: sort and order come together", e.Name)
		}
		if sortP == nil {
			continue
		}
		sortable++
		keys := reflect.Zero(e.request).Interface().(interface{ SortKeys() []string }).SortKeys()
		if !reflect.DeepEqual(sortP.Enum, keys) || len(keys) == 0 {
			t.Errorf("%s: sort enum %v, want %v", e.Name, sortP.Enum, keys)
		}
		if !reflect.DeepEqual(orderP.Enum, []string{"asc", "desc"}) {
			t.Errorf("%s: order enum %v", e.Name, orderP.Enum)
		}
		in := InputSchema(e).Properties["sort"]
		if in == nil || len(in.Enum) != len(keys) || in.Enum[0] != keys[0] {
			t.Errorf("%s: the tool's sort argument %+v", e.Name, in)
		}
	}
	if sortable != 13 {
		t.Errorf("%d sortable endpoints, want 13", sortable)
	}
	if e, _ := Lookup("sessions"); !slices.Equal(paramNamed(e, "sort").Enum[:2], []string{"last", "sessionRef"}) {
		t.Errorf("sessions sort keys %v", paramNamed(e, "sort").Enum)
	}

	// An MCP tool call carries them to the Querier.
	f := &fakeQuerier{}
	r := NewRunner(f, RunnerOptions{Now: func() time.Time { return now }})
	e, _ := Lookup("credentials")
	args, err := toolArgs(json.RawMessage(`{"sort": "failures", "order": "desc"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(t.Context(), e, args, "mcp"); err != nil {
		t.Fatal(err)
	}
	if got := f.last.(query.CredentialsRequest).SortBy; got != (query.SortBy{Sort: "failures", Order: "desc"}) {
		t.Errorf("the tool's sort reached the Querier as %+v", got)
	}

	srv, _ := newAPI(t, &fakeQuerier{}, RunnerOptions{})
	_, doc := get(t, srv, Prefix+"openapi.json")
	op := doc["paths"].(map[string]any)[Prefix+"actors"].(map[string]any)["get"].(map[string]any)
	found := false
	for _, p := range op["parameters"].([]any) {
		pm := p.(map[string]any)
		if pm["name"] == "sort" {
			found = true
			enum, _ := pm["schema"].(map[string]any)["enum"].([]any)
			if len(enum) == 0 || enum[0] != "last" || pm["description"] == "" {
				t.Errorf("actors sort in the OpenAPI document: %v", pm)
			}
		}
	}
	if !found {
		t.Error("actors has no sort parameter in the OpenAPI document")
	}
}

func paramNamed(e *Endpoint, name string) Param {
	for _, p := range e.Params {
		if p.Name == name {
			return p
		}
	}
	return Param{}
}
