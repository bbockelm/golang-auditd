package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/golang-htcondor/audit"
)

// run feeds lines (without headers' newlines) to a fresh processor and
// returns every event, flushing at the end.
func run(t *testing.T, lines ...string) []Event {
	t.Helper()
	p := NewProcessor(NewHeaderParser("", false, time.UTC), nil, func() time.Time { return time.Unix(1, 0) })
	return feed(p, lines...)
}

func feed(p *Processor, lines ...string) []Event {
	var evs []Event
	var off int64
	for _, l := range lines {
		end := off + int64(len(l)) + 1
		evs = append(evs, p.Line(Line{Offset: off, End: end, Text: l})...)
		off = end
	}
	return append(evs, p.Flush()...)
}

// hdr writes a dprintf header as the schedd's audit log has it.
func hdr(cid int, msg string) string {
	return fmt.Sprintf("12/06/26 10:15:%02d (cid:%d) %s", cid%60, cid, msg)
}

// want describes an expected event loosely: the fields named are checked.
type want struct {
	typ     string
	outcome string
	reason  string
	actor   string
	peer    string
	subject string
	user    string
	method  string
	command int
	levels  []string
	details map[string]any
	absent  []string // Details that must not be present
	err     string
}

func check(t *testing.T, got []Event, wants []want) {
	t.Helper()
	if len(got) != len(wants) {
		for _, g := range got {
			t.Logf("got %s %+v %+v", g.Type(), g.Cedar, g.App)
		}
		t.Fatalf("got %d events, want %d", len(got), len(wants))
	}
	for i, w := range wants {
		g := got[i]
		if g.Type() != w.typ {
			t.Errorf("[%d] type %q, want %q", i, g.Type(), w.typ)
			continue
		}
		if c := g.Cedar; c != nil {
			eq(t, i, "Outcome", string(c.Outcome), w.outcome)
			eq(t, i, "Reason", string(c.Reason), w.reason)
			eq(t, i, "Peer", c.Peer, w.peer)
			eq(t, i, "User", c.User, w.user)
			eq(t, i, "AuthMethod", c.AuthMethod, w.method)
			if c.Command != w.command {
				t.Errorf("[%d] Command %d, want %d", i, c.Command, w.command)
			}
			if !reflect.DeepEqual(c.Levels, w.levels) {
				t.Errorf("[%d] Levels %v, want %v", i, c.Levels, w.levels)
			}
			continue
		}
		a := g.App
		eq(t, i, "Outcome", a.Outcome, w.outcome)
		eq(t, i, "Reason", a.Reason, w.reason)
		eq(t, i, "Actor", a.Actor, w.actor)
		eq(t, i, "Peer", a.Peer, w.peer)
		eq(t, i, "Subject", a.Subject, w.subject)
		eq(t, i, "Error", a.Error, w.err)
		if a.Details[DetailBridge] != true {
			t.Errorf("[%d] Details.Bridge = %v, want true", i, a.Details[DetailBridge])
		}
		for k, v := range w.details {
			if !reflect.DeepEqual(a.Details[k], v) {
				t.Errorf("[%d] Details.%s = %#v, want %#v", i, k, a.Details[k], v)
			}
		}
		for _, k := range w.absent {
			if v, ok := a.Details[k]; ok {
				t.Errorf("[%d] Details.%s = %#v, want it absent", i, k, v)
			}
		}
	}
}

// merge returns base with the key-value pairs kv added.
func merge(base map[string]any, kv ...any) map[string]any {
	m := map[string]any{}
	for k, v := range base {
		m[k] = v
	}
	for len(kv) >= 2 {
		m[kv[0].(string)] = kv[1]
		kv = kv[2:]
	}
	return m
}

func eq(t *testing.T, i int, name, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("[%d] %s %q, want %q", i, name, got, want)
	}
}

const (
	sinful = "<10.0.0.5:9618?addrs=10.0.0.5-9618&alias=submit.example.org>"
	peer   = "10.0.0.5:9618"
)

// connect is the connection preamble AuditLogNewConnection writes for an
// authorized command (schedd.cpp).
func connect(cid int, cmd, user string) []string {
	return []string{
		hdr(cid, "Command="+cmd+", peer="+sinful),
		hdr(cid, "AuthMethod=IDTOKENS, AuthId=alice@example.org, CondorId="+user),
	}
}

func TestProcessorConnections(t *testing.T) {
	qmgmt := commands.QMGMT_WRITE_CMD
	cases := []struct {
		name  string
		lines []string
		want  []want
	}{
		{
			name:  "allowed",
			lines: connect(7, "QMGMT_WRITE_CMD", "alice@example.org"),
			want: []want{{typ: "authz.allowed", outcome: "success", peer: peer, user: "alice@example.org",
				method: "IDTOKENS", command: qmgmt, levels: []string{"WRITE"}}},
		},
		{
			name: "denied",
			lines: append(connect(8, "ACT_ON_JOBS", "bob@example.org"),
				hdr(8, "Authorization Denied")),
			want: []want{{typ: "authz.denied", outcome: "denied", reason: "level_not_granted", peer: peer,
				user: "bob@example.org", method: "IDTOKENS", command: commands.ACT_ON_JOBS, levels: []string{"WRITE"}}},
		},
		{
			name: "authentication failed",
			lines: []string{
				hdr(9, "Command=QMGMT_WRITE_CMD, peer="+sinful),
				hdr(9, "Authentication Failed, MethodsTried=FS,IDTOKENS"),
			},
			want: []want{{typ: "auth.attempt", outcome: "failure", reason: "auth_failed", peer: peer,
				method: "FS,IDTOKENS", command: qmgmt, levels: []string{"WRITE"}}},
		},
		{
			name: "null fields",
			lines: []string{
				hdr(10, "Command=DC_GET_SESSION_TOKEN, peer=(null)"),
				hdr(10, "AuthMethod=(null), AuthId=(null), CondorId=unauthenticated@unmapped"),
				hdr(10, "Authorization Denied"),
			},
			want: []want{{typ: "authz.denied", outcome: "denied", reason: "level_not_granted",
				user: "unauthenticated@unmapped", command: commands.DC_GET_SESSION_TOKEN, levels: []string{"DAEMON"}}},
		},
		{
			name: "interleaved connections",
			lines: []string{
				hdr(11, "Command=QMGMT_WRITE_CMD, peer="+sinful),
				hdr(11, "AuthMethod=FS, AuthId=carol, CondorId=carol@example.org"),
				hdr(12, "Command=ACT_ON_JOBS, peer="+sinful),
				hdr(12, "AuthMethod=FS, AuthId=dave, CondorId=dave@example.org"),
				hdr(12, "Authorization Denied"),
			},
			want: []want{
				{typ: "authz.allowed", outcome: "success", peer: peer, user: "carol@example.org", method: "FS", command: qmgmt, levels: []string{"WRITE"}},
				{typ: "authz.denied", outcome: "denied", reason: "level_not_granted", peer: peer, user: "dave@example.org", method: "FS", command: commands.ACT_ON_JOBS, levels: []string{"WRITE"}},
			},
		},
		{
			name: "orphan denial",
			lines: []string{
				hdr(13, "Authorization Denied"),
			},
			want: []want{{typ: "authz.denied", outcome: "denied", reason: "level_not_granted"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { check(t, run(t, tc.lines...), tc.want) })
	}
}

func TestProcessorQueueChanges(t *testing.T) {
	alice := "alice@example.org"
	base := map[string]any{DetailConnectionID: int64(7), "Command": "QMGMT_WRITE_CMD"}
	with := func(kv ...any) map[string]any { return merge(base, kv...) }
	allowed := want{typ: "authz.allowed", outcome: "success", peer: peer, user: alice, method: "IDTOKENS",
		command: commands.QMGMT_WRITE_CMD, levels: []string{"WRITE"}}
	cases := []struct {
		name  string
		lines []string
		want  []want
	}{
		{
			name:  "new cluster and proc",
			lines: []string{hdr(7, "Submitting new job 123.0"), hdr(7, "Submitting new job 123.0"), hdr(7, "Submitting new job 123.1")},
			want: []want{
				{typ: TypeNewJob, outcome: "success", actor: alice, peer: peer, subject: "123.0", details: base},
				{typ: TypeNewJob, outcome: "success", actor: alice, peer: peer, subject: "123.0", details: base},
				{typ: TypeNewJob, outcome: "success", actor: alice, peer: peer, subject: "123.1", details: base},
			},
		},
		{
			name:  "set attribute",
			lines: []string{hdr(7, `Set Attribute for job 123.4, JobPrio = 10`)},
			want: []want{{typ: TypeSetAttribute, outcome: "success", actor: alice, peer: peer, subject: "123.4",
				details: with("Attribute", "JobPrio", "Value", "10")}},
		},
		{
			name:  "set attribute string with separators",
			lines: []string{hdr(7, `Set Attribute for job 123.4, Args = "a, B = c"`)},
			want: []want{{typ: TypeSetAttribute, outcome: "success", actor: alice, peer: peer, subject: "123.4",
				details: with("Attribute", "Args", "Value", `"a, B = c"`)}},
		},
		{
			name: "set secret attribute",
			lines: []string{
				hdr(7, `Set Attribute for job 123.4, ClaimId = "<10.0.0.9:9618>#1700000000#1#..."`),
				hdr(7, `Set Attribute for job 123.4, MyScitokenToken = "eyJhbGciOi.abc.def"`),
				hdr(7, `Set Attribute for job 123.4, _condor_priv_Key = "k"`),
			},
			want: []want{
				{typ: TypeSetAttribute, outcome: "success", actor: alice, peer: peer, subject: "123.4",
					details: with("Attribute", "ClaimId", "ValueWithheld", true), absent: []string{"Value"}},
				{typ: TypeSetAttribute, outcome: "success", actor: alice, peer: peer, subject: "123.4",
					details: with("Attribute", "MyScitokenToken", "ValueWithheld", true), absent: []string{"Value"}},
				{typ: TypeSetAttribute, outcome: "success", actor: alice, peer: peer, subject: "123.4",
					details: with("Attribute", "_condor_priv_Key", "ValueWithheld", true), absent: []string{"Value"}},
			},
		},
		{
			name:  "set attribute by constraint",
			lines: []string{hdr(7, `Set Attribute By Constraint Owner == "alice" && JobStatus == 5, JobPrio = 5`)},
			want: []want{{typ: TypeSetAttributeByConstraint, outcome: "success", actor: alice, peer: peer,
				details: with("Constraint", `Owner == "alice" && JobStatus == 5`, "Attribute", "JobPrio", "Value", "5")}},
		},
		{
			name:  "set timer attribute",
			lines: []string{hdr(7, `Set Timer Attribute for job 123.4, attr_name = RemoteWallClockTime, duration = 60`)},
			want: []want{{typ: TypeSetTimerAttribute, actor: alice, peer: peer, subject: "123.4",
				details: with("Attribute", "RemoteWallClockTime", "Duration", int64(60))}},
		},
		{
			name:  "multi-line value",
			lines: []string{hdr(7, `Set Attribute for job 123.4, Notes = "first`), `second line"`, hdr(7, "Submitting new job 124.0")},
			want: []want{
				{typ: TypeSetAttribute, outcome: "success", actor: alice, peer: peer, subject: "123.4",
					details: with("Attribute", "Notes", "Value", "\"first\nsecond line\"")},
				{typ: TypeNewJob, outcome: "success", actor: alice, peer: peer, subject: "124.0", details: base},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(connect(7, "QMGMT_WRITE_CMD", alice), tc.lines...)
			check(t, run(t, lines...), append([]want{allowed}, tc.want...))
		})
	}
}

func TestProcessorJobActions(t *testing.T) {
	bob := "bob@example.org"
	base := map[string]any{"Command": "ACT_ON_JOBS"}
	with := func(kv ...any) map[string]any { return merge(base, kv...) }
	cases := []struct {
		name  string
		lines []string
		want  []want
	}{
		{
			name:  "remove jobs",
			lines: []string{hdr(20, "Remove jobs 5.0,5.1"), hdr(20, "Finished Remove jobs 5.0,5.1")},
			want: []want{
				{typ: TypeRemoveJobs, actor: bob, peer: peer, details: with("Action", "Remove", "Stage", StageRequested, "Jobs", []string{"5.0", "5.1"})},
				{typ: TypeRemoveJobs, outcome: "success", actor: bob, peer: peer, details: with("Action", "Remove", "Stage", StageFinished, "Jobs", []string{"5.0", "5.1"})},
			},
		},
		{
			name:  "force remove one job",
			lines: []string{hdr(20, "Remove-Force jobs 5.0")},
			want: []want{{typ: TypeRemoveJobs, actor: bob, peer: peer, subject: "5.0",
				details: with("Action", "Remove-Force", "Force", true, "Stage", StageRequested, "Jobs", []string{"5.0"})}},
		},
		{
			name:  "hold by constraint",
			lines: []string{hdr(20, `Hold by constraint Owner == "bob"`), hdr(20, `Finished Hold by constraint Owner == "bob"`)},
			want: []want{
				{typ: TypeHoldJobs, actor: bob, peer: peer, details: with("Action", "Hold", "Stage", StageRequested, "Constraint", `Owner == "bob"`)},
				{typ: TypeHoldJobs, outcome: "success", actor: bob, peer: peer, details: with("Action", "Hold", "Stage", StageFinished, "Constraint", `Owner == "bob"`)},
			},
		},
		{
			name: "every action word",
			lines: []string{hdr(20, "Release jobs 1.0"), hdr(20, "Vacate jobs 1.0"), hdr(20, "Vacate-Fast jobs 1.0"),
				hdr(20, "Suspend jobs 1.0"), hdr(20, "Continue jobs 1.0"), hdr(20, "ClearDirtyAttrs jobs 1.0"),
				hdr(20, "TransferAndRemove jobs 1.0")},
			want: []want{
				{typ: TypeReleaseJobs, actor: bob, peer: peer, subject: "1.0"},
				{typ: TypeVacateJobs, actor: bob, peer: peer, subject: "1.0"},
				{typ: TypeVacateJobs, actor: bob, peer: peer, subject: "1.0", details: map[string]any{"Fast": true}},
				{typ: TypeSuspendJobs, actor: bob, peer: peer, subject: "1.0"},
				{typ: TypeContinueJobs, actor: bob, peer: peer, subject: "1.0"},
				{typ: TypeClearDirtyAttrs, actor: bob, peer: peer, subject: "1.0"},
				{typ: TypeTransferAndRemoveJobs, actor: bob, peer: peer, subject: "1.0"},
			},
		},
		{
			name:  "abort",
			lines: []string{hdr(20, "actOnJobs: didn't do any work, aborting")},
			want: []want{{typ: TypeRequestFailed, outcome: "failure", actor: bob, peer: peer,
				err: "actOnJobs: didn't do any work, aborting", details: base}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(connect(20, "ACT_ON_JOBS", bob), tc.lines...)
			allowed := want{typ: "authz.allowed", outcome: "success", peer: peer, user: bob, method: "IDTOKENS",
				command: commands.ACT_ON_JOBS, levels: []string{"WRITE"}}
			check(t, run(t, lines...), append([]want{allowed}, tc.want...))
		})
	}
}

func TestProcessorTransfersAndCredentials(t *testing.T) {
	carol := "carol@example.org"
	cases := []struct {
		name  string
		cmd   string
		lines []string
		want  []want
	}{
		{
			name: "spool",
			cmd:  "SPOOL_JOB_FILES",
			lines: []string{
				hdr(30, "Transferring files for jobs 9.0, 9.1"),
				hdr(30, "spoolJobFiles(): started worker process"),
				hdr(30, "Transfer completed"),
			},
			want: []want{
				{typ: TypeTransferFiles, actor: carol, peer: peer, details: map[string]any{"Stage": StageRequested, "Jobs": []string{"9.0", "9.1"}, "Command": "SPOOL_JOB_FILES"}},
				{typ: TypeTransferFiles, actor: carol, peer: peer, details: map[string]any{"Stage": StageStarted}},
				{typ: TypeTransferFiles, outcome: "success", actor: carol, peer: peer, details: map[string]any{"Stage": StageFinished}},
			},
		},
		{
			name:  "transfer error",
			cmd:   "TRANSFER_DATA",
			lines: []string{hdr(30, "Error received from client")},
			want:  []want{{typ: TypeTransferFiles, outcome: "failure", actor: carol, peer: peer, err: "Error received from client"}},
		},
		{
			name:  "spool refused",
			cmd:   "SPOOL_JOB_FILES",
			lines: []string{hdr(30, "spoolJobFiles(): failed to read job id")},
			want: []want{{typ: TypeRequestFailed, outcome: "failure", actor: carol, peer: peer,
				err: "spoolJobFiles(): failed to read job id", details: map[string]any{"Command": "SPOOL_JOB_FILES"}}},
		},
		{
			name: "proxy",
			cmd:  "UPDATE_GSI_CRED",
			lines: []string{
				hdr(30, "updateGSICred(487): read job id 9.0"),
				hdr(30, "Received proxy for job 9.0"),
				hdr(30, "proxy path: /var/lib/condor/spool/9/0/cluster9.proc0.subproc0/x509up"),
				hdr(30, "proxy expiration: 1798000000"),
				hdr(30, "proxy identity: /DC=org/CN=Carol"),
				hdr(30, "proxy subject: /DC=org/CN=Carol/CN=proxy"),
				hdr(30, "proxy vo name: cms"),
				hdr(30, "proxy first fqan: /cms/Role=NULL"),
				hdr(30, "proxy full fqan: /cms/Role=NULL,/cms/uscms"),
				hdr(30, "Refresh GSI cred for job 9.0 succeeded"),
			},
			want: []want{
				{typ: TypeProxyRefreshed, actor: carol, peer: peer, subject: "9.0", details: map[string]any{"Stage": StageRequested, "Command": "UPDATE_GSI_CRED"}},
				{typ: TypeProxyReceived, outcome: "success", actor: carol, peer: peer, subject: "9.0", details: map[string]any{
					"Path": "/var/lib/condor/spool/9/0/cluster9.proc0.subproc0/x509up", "Expires": int64(1798000000),
					"Identity": "/DC=org/CN=Carol", "CertSubject": "/DC=org/CN=Carol/CN=proxy", "VOName": "cms",
					"FirstFQAN": "/cms/Role=NULL", "FQAN": "/cms/Role=NULL,/cms/uscms"}},
				{typ: TypeProxyRefreshed, outcome: "success", actor: carol, peer: peer, subject: "9.0"},
			},
		},
		{
			name:  "unreadable proxy",
			cmd:   "UPDATE_GSI_CRED",
			lines: []string{hdr(30, "Received proxy for job 9.1"), hdr(30, "proxy path: /tmp/x"), hdr(30, "Failed to read job proxy: bad PEM")},
			want: []want{{typ: TypeProxyReceived, outcome: "failure", actor: carol, peer: peer, subject: "9.1", err: "bad PEM",
				details: map[string]any{"Path": "/tmp/x"}}},
		},
		{
			name:  "job connect info",
			cmd:   "GET_JOB_CONNECT_INFO",
			lines: []string{hdr(30, "GET_JOB_CONNECT_INFO for job 9.0"), hdr(30, "GET_JOB_CONNECT_INFO failed: Job 9.0 is not running")},
			want: []want{
				{typ: TypeJobConnectInfo, actor: carol, peer: peer, subject: "9.0", details: map[string]any{"Stage": StageRequested}},
				{typ: TypeJobConnectInfo, outcome: "failure", actor: carol, peer: peer, err: "GET_JOB_CONNECT_INFO failed: Job 9.0 is not running"},
			},
		},
		{
			name:  "collector token",
			cmd:   "COLLECTOR_TOKEN_REQUEST",
			lines: []string{hdr(30, "Collector <10.0.0.1:9618> token request for ID condor@example.org, bounding set (none), and lifetime 3600 issued.")},
			want: []want{{typ: TypeTokenIssued, outcome: "success", actor: carol, peer: peer,
				details: map[string]any{"Kind": "collector_token", "Collector": "<10.0.0.1:9618>", "Identity": "condor@example.org", "Lifetime": int64(3600)},
				absent:  []string{"BoundingSet"}}},
		},
		{
			name:  "token issued",
			cmd:   "DC_GET_SESSION_TOKEN",
			lines: []string{hdr(30, `Token Issued: {"exp":1798000000,"iat":1797000000,"iss":"ap.example.org","jti":"abc123","scope":"condor:/READ condor:/WRITE","sub":"carol@example.org"}`)},
			want: []want{{typ: TypeTokenIssued, outcome: "success", actor: carol, peer: peer, subject: "abc123",
				details: map[string]any{"Kind": "idtoken", "Jti": "abc123", "Issuer": "ap.example.org", "TokenSubject": "carol@example.org",
					"Scopes": []string{"condor:/READ", "condor:/WRITE"}, "Expires": int64(1798000000), "IssuedAt": int64(1797000000)}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(connect(30, tc.cmd, carol), tc.lines...)
			ac := auditedCommands[tc.cmd]
			allowed := want{typ: "authz.allowed", outcome: "success", peer: peer, user: carol, method: "IDTOKENS",
				command: ac.code, levels: []string{ac.level}}
			check(t, run(t, lines...), append([]want{allowed}, tc.want...))
		})
	}
}

func TestProcessorTokenPresented(t *testing.T) {
	evs := run(t, hdr(40, `Remote entity presented valid token with payload {"iss":"ap.example.org","jti":"j1","scope":"condor:/WRITE","sub":"dave@example.org","exp":1798000000}.`))
	if len(evs) != 1 || evs[0].Cedar == nil {
		t.Fatalf("got %+v, want one cedar event", evs)
	}
	e := evs[0].Cedar
	if e.Type != cedaraudit.AuthAttempt || e.Outcome != cedaraudit.Success || e.AuthMethod != "IDTOKENS" || !e.Authenticated {
		t.Errorf("event %+v, want a successful IDTOKENS auth.attempt", e)
	}
	c := e.Credential
	if c == nil || c.Issuer != "ap.example.org" || c.Subject != "dave@example.org" || c.ID != "j1" ||
		!reflect.DeepEqual(c.Scopes, []string{"condor:/WRITE"}) || c.Expires.Unix() != 1798000000 {
		t.Errorf("credential %+v", c)
	}
}

func TestProcessorUnparsed(t *testing.T) {
	// The second line has no header, so it continues the first message:
	// one record for both, with their hash and length and not their text.
	first, second := hdr(50, "Something the bridge has never seen: s3cr3t"), "and more s3cr3t"
	evs := run(t, first, second)
	msg := "Something the bridge has never seen: s3cr3t\n" + second
	sum := sha256.Sum256([]byte(msg))
	check(t, evs, []want{{typ: TypeUnparsed, details: map[string]any{
		"SHA256": hex.EncodeToString(sum[:]), DetailConnectionID: int64(50),
		"Bytes": int64(len(first) + 1 + len(second) + 1), "Offset": int64(0)}}})
	for k, v := range evs[0].App.Details {
		if s, ok := v.(string); ok && strings.Contains(s, "s3cr3t") {
			t.Errorf("Details.%s carries the line's text: %q", k, s)
		}
	}
}

func TestProcessorUnparsedAlone(t *testing.T) {
	evs := run(t, "no header at the start of the file", hdr(51, "Submitting new job 1.0"))
	if len(evs) != 2 || evs[0].Type() != TypeUnparsed || evs[0].App.Details["NoHeader"] != true {
		t.Fatalf("got %+v", evs)
	}
	if evs[1].App.Details["ConnectionUnknown"] != true {
		t.Errorf("a line with no connection context: %+v", evs[1].App.Details)
	}
}

func TestProcessorHeldStartAndRestore(t *testing.T) {
	p := NewProcessor(NewHeaderParser("", false, time.UTC), nil, nil)
	lines := connect(60, "QMGMT_WRITE_CMD", "erin@example.org")
	var off int64
	var got []Event
	for _, l := range lines {
		end := off + int64(len(l)) + 1
		got = append(got, p.Line(Line{Offset: off, End: end, Text: l})...)
		off = end
	}
	if len(got) != 0 {
		t.Fatalf("events before the connection is complete: %+v", got)
	}
	if s, ok := p.HeldStart(); !ok || s != 0 {
		t.Fatalf("HeldStart = %d, %v; want 0, true", s, ok)
	}
	// What a restart does: restore the table, read again from HeldStart.
	q := NewProcessor(NewHeaderParser("", false, time.UTC), nil, nil)
	q.Restore(p.Conns(), p.LastCommandID())
	evs := feed(q, append(lines, hdr(60, "Submitting new job 2.0"))...)
	if len(evs) != 2 || evs[1].App.Actor != "erin@example.org" {
		t.Fatalf("after restore: %+v", evs)
	}
}

func TestProcessorScheddRestartDropsConnections(t *testing.T) {
	p := NewProcessor(NewHeaderParser("", false, time.UTC), nil, nil)
	feed(p, connect(5000, "QMGMT_WRITE_CMD", "old@example.org")...)
	evs := feed(p, hdr(3, "Command=QMGMT_WRITE_CMD, peer="+sinful), hdr(5000, "Set Attribute for job 1.0, JobPrio = 1"))
	last := evs[len(evs)-1].App
	if last.Actor != "" {
		t.Errorf("Actor %q from before the schedd restarted", last.Actor)
	}
}

func TestHeaderFormats(t *testing.T) {
	loc := time.FixedZone("X", -6*3600)
	cases := []struct {
		name   string
		format string
		epoch  bool
		line   string
		time   time.Time
		cid    uint64
		msg    string
	}{
		{"default", "", false, "12/06/26 10:15:02 (cid:42) Command=X, peer=Y", time.Date(2026, 12, 6, 10, 15, 2, 0, loc), 42, "Command=X, peer=Y"},
		{"sub-second", "", false, "12/06/26 10:15:02.123 (cid:42) m", time.Date(2026, 12, 6, 10, 15, 2, 123e6, loc), 42, "m"},
		{"pid tid category", "", false, "12/06/26 10:15:02 (pid:100) (tid:3) (cid:7) (D_AUDIT|D_FAILURE) m", time.Date(2026, 12, 6, 10, 15, 2, 0, loc), 7, "m"},
		{"epoch", "", true, "1796560502 (cid:9) m", time.Unix(1796560502, 0), 9, "m"},
		{"iso", "%Y-%m-%dT%H:%M:%S", false, "2026-12-06T10:15:02 (cid:1) m", time.Date(2026, 12, 6, 10, 15, 2, 0, loc), 1, "m"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, msg, ok := NewHeaderParser(tc.format, tc.epoch, loc).Parse(tc.line)
			if !ok || !h.Time.Equal(tc.time) || h.CID != tc.cid || !h.HasCID || msg != tc.msg {
				t.Errorf("Parse = %+v %q %v; want time %v cid %d msg %q", h, msg, ok, tc.time, tc.cid, tc.msg)
			}
		})
	}
	if _, _, ok := NewHeaderParser("", false, loc).Parse(`second line"`); ok {
		t.Error("a continuation line parsed as a header")
	}
}

func TestCommandNames(t *testing.T) {
	// The codes are HTCondor's (condor_commands.h).
	for name, want := range map[string]int{"QMGMT_WRITE_CMD": 1112, "ACT_ON_JOBS": 478, "DC_GET_SESSION_TOKEN": 60046} {
		if got := auditedCommands[name].code; got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
}

func TestSecretAttributes(t *testing.T) {
	for _, n := range []string{"ClaimId", "claimids", "TransferKey", "Capability", "_condor_privFoo", "ScitokensFile_Token", "MyPassword", "AppSecret"} {
		if !IsSecretAttribute(n) {
			t.Errorf("%s is not secret", n)
		}
	}
	for _, n := range []string{"JobPrio", "Owner", "Cmd", "RequestMemory"} {
		if IsSecretAttribute(n) {
			t.Errorf("%s is secret", n)
		}
	}
	f := SecretAttributes([]string{"SiteKeyMaterial"})
	if !f("sitekeymaterial") || !f("ClaimId") || f("JobPrio") {
		t.Error("SecretAttributes")
	}
}

// Compile-time check that the events the bridge writes are recordable.
var _ = func(j *audit.Journal, e Event) {
	if e.Cedar != nil {
		j.Record(nil, *e.Cedar) //nolint:staticcheck // compile-time only
	}
}
