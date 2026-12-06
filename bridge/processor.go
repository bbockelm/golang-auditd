package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/golang-htcondor/audit"
)

// Processor turns source lines into events. It holds the last message until
// the next header line shows it has no continuation lines, and holds a
// connection's or a proxy's lines until the line after them, since the
// schedd writes those with several dprintf calls. Everything it holds starts
// at HeldStart; reading the file again from there, with the connection table
// Conns returns, gives the same events.
type Processor struct {
	hp      *HeaderParser
	secret  func(string) bool
	now     func() time.Time
	conns   map[uint64]*Conn
	order   []uint64 // conns, oldest first
	lastCmd uint64   // the cid of the newest Command= line
	held    *entry
	pend    *pending
	out     []Event
}

// NewProcessor returns a processor. secret reports whether a job attribute's
// value must not be copied; nil means IsSecretAttribute. now stamps lines
// whose header time does not parse; nil means time.Now.
func NewProcessor(hp *HeaderParser, secret func(string) bool, now func() time.Time) *Processor {
	if secret == nil {
		secret = IsSecretAttribute
	}
	if now == nil {
		now = time.Now
	}
	return &Processor{hp: hp, secret: secret, now: now, conns: map[uint64]*Conn{}}
}

// Conns returns the connection table, oldest first.
func (p *Processor) Conns() []Conn {
	out := make([]Conn, 0, len(p.order))
	for _, id := range p.order {
		out = append(out, *p.conns[id])
	}
	return out
}

// Restore replaces the connection table and drops anything held.
func (p *Processor) Restore(conns []Conn, lastCmd uint64) {
	p.conns, p.order, p.held, p.pend, p.out = map[uint64]*Conn{}, nil, nil, nil, nil
	for _, c := range conns {
		p.remember(c)
	}
	p.lastCmd = lastCmd
}

// LastCommandID is the cid of the newest Command= line.
func (p *Processor) LastCommandID() uint64 { return p.lastCmd }

// HeldStart returns where the oldest line the processor holds starts.
func (p *Processor) HeldStart() (int64, bool) {
	switch {
	case p.pend != nil:
		return p.pend.start, true
	case p.held != nil:
		return p.held.start, true
	}
	return 0, false
}

// Holding reports whether the processor holds any line.
func (p *Processor) Holding() bool { return p.pend != nil || p.held != nil }

// Line takes the next line of the file and returns the events it completes.
func (p *Processor) Line(l Line) []Event {
	p.out = p.out[:0]
	hdr, msg, ok := p.hp.Parse(l.Text)
	n := int(l.End - l.Offset)
	switch {
	case !ok && p.held != nil:
		p.held.msg += "\n" + l.Text
		p.held.bytes += n
	case !ok:
		// A continuation with nothing to continue: the file starts
		// mid-message, or the line is not dprintf output.
		p.entry(&entry{start: l.Offset, msg: l.Text, bytes: n})
	default:
		if p.held != nil {
			e := p.held
			p.held = nil
			p.entry(e)
		}
		p.held = &entry{start: l.Offset, hdr: hdr, hasHdr: true, msg: msg, bytes: n}
	}
	return slices.Clone(p.out)
}

// Flush completes everything held, because the file ended or nothing more
// arrived, and returns the events.
func (p *Processor) Flush() []Event {
	p.out = p.out[:0]
	if p.held != nil {
		e := p.held
		p.held = nil
		p.entry(e)
	}
	p.finish()
	return slices.Clone(p.out)
}

func (p *Processor) emit(e Event) { p.out = append(p.out, e) }

func (p *Processor) entry(e *entry) {
	if !e.hasHdr {
		p.finish()
		p.unparsed(e)
		return
	}
	if e.hdr.Time.IsZero() {
		e.hdr.Time = p.now()
	}
	if p.pend != nil && p.continues(e) {
		return
	}
	p.finish()
	p.message(e)
}

// continues folds e into the pending entry when it is that entry's next
// line, and reports whether it did.
func (p *Processor) continues(e *entry) bool {
	pd := p.pend
	if !e.hdr.HasCID || !pd.hdr.HasCID || e.hdr.CID != pd.hdr.CID {
		return false
	}
	switch pd.kind {
	case pendConn:
		if !pd.authd {
			if m := reAuthMethod.FindStringSubmatch(e.msg); m != nil {
				pd.authd = true
				pd.conn.Method, pd.conn.AuthID, pd.conn.User = null(m[1]), null(m[2]), null(m[3])
				return true
			}
			if m := reAuthFailed.FindStringSubmatch(e.msg); m != nil {
				p.pend = nil
				p.authFailed(pd, null(m[1]))
				return true
			}
			return false
		}
		if e.msg == "Authorization Denied" {
			p.pend = nil
			p.connDone(pd, true)
			return true
		}
	case pendProxy:
		return foldProxy(pd, e.msg)
	}
	return false
}

// foldProxy adds a "proxy ...:" or "Failed to read job proxy" line to a
// proxy entry, and reports whether msg was one.
func foldProxy(pd *pending, msg string) bool {
	if m := reProxyDetail.FindStringSubmatch(msg); m != nil {
		name := proxyDetails[m[1]]
		if name == "Expires" {
			if n, err := strconv.ParseInt(m[2], 10, 64); err == nil {
				pd.proxy[name] = n
				return true
			}
		}
		pd.proxy[name] = m[2]
		return true
	}
	if rest, ok := strings.CutPrefix(msg, "Failed to read job proxy: "); ok {
		pd.fail = rest
		return true
	}
	return false
}

// finish completes the pending entry.
func (p *Processor) finish() {
	pd := p.pend
	if pd == nil {
		return
	}
	p.pend = nil
	switch pd.kind {
	case pendConn:
		if !pd.authd {
			// A Command= line alone. The schedd writes the AuthMethod line
			// right after it, so the log was cut; keep what it said.
			p.remember(pd.conn)
			return
		}
		p.connDone(pd, false)
	case pendProxy:
		ev := p.actorEvent(pd.hdr, TypeProxyReceived, pd.job)
		for k, v := range pd.proxy {
			ev.Details[k] = v
		}
		ev.Outcome = audit.OutcomeSuccess
		if pd.fail != "" {
			ev.Outcome, ev.Error = audit.OutcomeFailure, pd.fail
		}
		p.emit(Event{App: ev})
	}
}

// message handles a complete message that no pending entry claimed.
func (p *Processor) message(e *entry) {
	msg, h := e.msg, e.hdr
	if m := reCommand.FindStringSubmatch(msg); m != nil {
		p.newConnection(h, e.start, null(m[1]), peerOf(m[2]))
		return
	}
	if m := reProxy.FindStringSubmatch(msg); m != nil {
		p.pend = &pending{kind: pendProxy, start: e.start, hdr: h, job: m[1], proxy: map[string]any{}}
		return
	}
	if p.queueChange(e) || p.requestLine(e) || p.tokenLine(e) {
		return
	}
	// A line that belongs to a multi-line entry whose first line is
	// missing: keep the connection's context and what the line says.
	switch {
	case msg == "Authorization Denied":
		c := p.conn(h)
		p.connDone(&pending{kind: pendConn, hdr: h, conn: c, authd: true}, true)
		return
	case reAuthMethod.MatchString(msg):
		m := reAuthMethod.FindStringSubmatch(msg)
		c := p.conn(h)
		c.Method, c.AuthID, c.User = null(m[1]), null(m[2]), null(m[3])
		p.connDone(&pending{kind: pendConn, hdr: h, conn: c, authd: true}, false)
		return
	case reAuthFailed.MatchString(msg):
		m := reAuthFailed.FindStringSubmatch(msg)
		p.authFailed(&pending{kind: pendConn, hdr: h, conn: p.conn(h)}, null(m[1]))
		return
	case reProxyDetail.MatchString(msg) || strings.HasPrefix(msg, "Failed to read job proxy: "):
		p.pend = &pending{kind: pendProxy, start: e.start, hdr: h, proxy: map[string]any{}}
		foldProxy(p.pend, msg)
		return
	}
	p.unparsed(e)
}

// newConnection starts a connection's entry. A cid far below the newest one
// means the schedd restarted and numbers its connections from 1 again, so
// the connections remembered from before are forgotten.
func (p *Processor) newConnection(h Header, start int64, cmd, peer string) {
	if h.HasCID {
		if p.lastCmd > 0 && h.CID+cidRestartMargin < p.lastCmd {
			p.conns, p.order = map[uint64]*Conn{}, nil
		}
		p.lastCmd = h.CID
	}
	p.pend = &pending{kind: pendConn, start: start, hdr: h, conn: Conn{CID: h.CID, Command: cmd, Peer: peer}}
}

// cidRestartMargin is how far a new connection's cid may fall below the
// newest before the bridge reads it as a schedd restart. Connections finish
// authenticating out of order, so their Command= lines are not strictly in
// cid order.
const cidRestartMargin = 1000

func (p *Processor) remember(c Conn) {
	if _, ok := p.conns[c.CID]; ok {
		for i, id := range p.order {
			if id == c.CID {
				p.order = append(p.order[:i], p.order[i+1:]...)
				break
			}
		}
	}
	cc := c
	p.conns[c.CID] = &cc
	p.order = append(p.order, c.CID)
	for len(p.order) > maxConns {
		delete(p.conns, p.order[0])
		p.order = p.order[1:]
	}
}

// conn returns what is known of the connection a line is about.
func (p *Processor) conn(h Header) Conn {
	if h.HasCID {
		if c, ok := p.conns[h.CID]; ok {
			return *c
		}
	}
	return Conn{CID: h.CID}
}

// connDone writes an authorization decision and remembers the connection.
func (p *Processor) connDone(pd *pending, denied bool) {
	c := pd.conn
	if pd.hdr.HasCID {
		p.remember(c)
	}
	ev := p.cedar(pd.hdr, c)
	ev.Type, ev.Outcome = cedaraudit.AuthzAllowed, cedaraudit.Success
	if denied {
		ev.Type, ev.Outcome, ev.Reason = cedaraudit.AuthzDenied, cedaraudit.Denied, cedaraudit.ReasonLevelNotGranted
	}
	ev.Stage = cedaraudit.StageCommand
	ev.AuthMethod = c.Method
	ev.AuthenticatedAs = c.AuthID
	ev.User = c.User
	ev.Authenticated = c.AuthID != ""
	p.emit(Event{Cedar: ev})
}

// authFailed writes a failed authentication.
func (p *Processor) authFailed(pd *pending, methods string) {
	ev := p.cedar(pd.hdr, pd.conn)
	ev.Type, ev.Outcome, ev.Reason = cedaraudit.AuthAttempt, cedaraudit.Failure, cedaraudit.ReasonAuthFailed
	ev.Stage = cedaraudit.StageAuthenticate
	ev.AuthMethod = methods
	p.emit(Event{Cedar: ev})
}

func (p *Processor) cedar(h Header, c Conn) *cedaraudit.Event {
	ev := &cedaraudit.Event{Time: h.Time, Direction: cedaraudit.Inbound, Peer: c.Peer}
	if c.Command != "" {
		level := LevelUnknown
		if ac, ok := auditedCommands[c.Command]; ok {
			ev.Command, level = ac.code, ac.level
		} else if code, ok := commands.GetCommandCode(c.Command); ok {
			ev.Command = code
		}
		ev.Levels = []string{level}
	}
	return ev
}

// queueChange handles the job-queue lines of qmgmt_receivers.cpp and the
// job actions of actOnJobs.
func (p *Processor) queueChange(e *entry) bool {
	msg, h := e.msg, e.hdr
	if m := reNewJob.FindStringSubmatch(msg); m != nil {
		ev := p.actorEvent(h, TypeNewJob, m[1])
		ev.Outcome = audit.OutcomeSuccess
		p.emit(Event{App: ev})
		return true
	}
	if m := reSetAttr.FindStringSubmatch(msg); m != nil {
		ev := p.actorEvent(h, TypeSetAttribute, m[1])
		ev.Outcome = audit.OutcomeSuccess
		p.attrValue(ev.Details, m[2], m[3])
		p.emit(Event{App: ev})
		return true
	}
	if m := reSetAttrCons.FindStringSubmatch(msg); m != nil {
		ev := p.actorEvent(h, TypeSetAttributeByConstraint, "")
		ev.Outcome = audit.OutcomeSuccess
		ev.Details["Constraint"] = m[1]
		p.attrValue(ev.Details, m[2], m[3])
		p.emit(Event{App: ev})
		return true
	}
	if m := reSetTimer.FindStringSubmatch(msg); m != nil {
		ev := p.actorEvent(h, TypeSetTimerAttribute, m[1])
		ev.Details["Attribute"] = m[2]
		if n, err := strconv.ParseInt(m[3], 10, 64); err == nil {
			ev.Details["Duration"] = n
		}
		p.emit(Event{App: ev})
		return true
	}
	for _, re := range []*regexp.Regexp{reActJobs, reActCons} {
		m := re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		typ, extra, ok := jobAction(m[2])
		if !ok {
			continue
		}
		ev := p.actorEvent(h, typ, "")
		ev.Details["Action"] = m[2]
		for k, v := range extra {
			ev.Details[k] = v
		}
		ev.Details["Stage"] = StageRequested
		if m[1] != "" {
			ev.Details["Stage"] = StageFinished
			ev.Outcome = audit.OutcomeSuccess
		}
		if re == reActCons {
			ev.Details["Constraint"] = m[3]
		} else {
			jobsDetail(ev, m[3], ",")
		}
		p.emit(Event{App: ev})
		return true
	}
	return false
}

// jobAction maps getJobActionString's words (enum_utils.cpp) to types.
func jobAction(word string) (typ string, extra map[string]any, ok bool) {
	switch word {
	case "Hold":
		return TypeHoldJobs, nil, true
	case "Release":
		return TypeReleaseJobs, nil, true
	case "Remove":
		return TypeRemoveJobs, nil, true
	case "Remove-Force":
		return TypeRemoveJobs, map[string]any{"Force": true}, true
	case "Vacate":
		return TypeVacateJobs, nil, true
	case "Vacate-Fast":
		return TypeVacateJobs, map[string]any{"Fast": true}, true
	case "ClearDirtyAttrs":
		return TypeClearDirtyAttrs, nil, true
	case "Suspend":
		return TypeSuspendJobs, nil, true
	case "Continue":
		return TypeContinueJobs, nil, true
	case "TransferAndRemove":
		return TypeTransferAndRemoveJobs, nil, true
	case "NULL":
		return TypeActOnJobs, nil, true
	}
	return "", nil, false
}

// jobsDetail sets Details.Jobs from a list of job ids, and Subject when it
// names one job.
func jobsDetail(ev *audit.AppEvent, list, sep string) {
	var jobs []string
	for _, j := range strings.Split(list, sep) {
		if j = strings.TrimSpace(j); j != "" {
			jobs = append(jobs, j)
		}
	}
	ev.Details["Jobs"] = jobs
	if len(jobs) == 1 {
		ev.Subject = jobs[0]
	}
}

// attrValue sets Details.Attribute and, unless the attribute is secret,
// Details.Value. A secret's value is not copied in any form.
func (p *Processor) attrValue(d map[string]any, name, value string) {
	d["Attribute"] = name
	if p.secret(name) {
		d["ValueWithheld"] = true
		return
	}
	d["Value"] = value
}

// requestLine handles file transfer, credential and job-connect lines, and
// the lines the schedd writes when it refuses a request.
func (p *Processor) requestLine(e *entry) bool {
	msg, h := e.msg, e.hdr
	c := p.conn(h)
	switch {
	case reTransferring.MatchString(msg):
		ev := p.actorEvent(h, TypeTransferFiles, "")
		ev.Details["Stage"] = StageRequested
		jobsDetail(ev, reTransferring.FindStringSubmatch(msg)[1], ",")
		p.emit(Event{App: ev})
	case msg == "spoolJobFiles(): started worker process":
		ev := p.actorEvent(h, TypeTransferFiles, "")
		ev.Details["Stage"] = StageStarted
		p.emit(Event{App: ev})
	case msg == "Transfer completed" || msg == "Error received from client":
		ev := p.actorEvent(h, TypeTransferFiles, "")
		ev.Details["Stage"] = StageFinished
		ev.Outcome = audit.OutcomeSuccess
		if msg != "Transfer completed" {
			ev.Outcome, ev.Error = audit.OutcomeFailure, msg
		}
		p.emit(Event{App: ev})
	case reRefresh.MatchString(msg):
		m := reRefresh.FindStringSubmatch(msg)
		ev := p.actorEvent(h, TypeProxyRefreshed, m[1])
		ev.Outcome = audit.OutcomeSuccess
		if m[2] == "failed" {
			ev.Outcome = audit.OutcomeFailure
		}
		p.emit(Event{App: ev})
	case reUpdateCred.MatchString(msg):
		m := reUpdateCred.FindStringSubmatch(msg)
		ev := p.actorEvent(h, TypeProxyRefreshed, m[2])
		ev.Details["Stage"] = StageRequested
		if n, err := strconv.Atoi(m[1]); err == nil {
			if name := commands.GetCommandName(n); name != "" {
				ev.Details["Command"] = name
			}
		}
		p.emit(Event{App: ev})
	case reConnectInfo.MatchString(msg):
		ev := p.actorEvent(h, TypeJobConnectInfo, reConnectInfo.FindStringSubmatch(msg)[1])
		ev.Details["Stage"] = StageRequested
		p.emit(Event{App: ev})
	default:
		for _, pre := range failurePrefixes {
			if !strings.HasPrefix(msg, pre) {
				continue
			}
			typ := TypeRequestFailed
			if strings.HasPrefix(msg, "GET_JOB_CONNECT_INFO failed: ") {
				typ = TypeJobConnectInfo
			}
			ev := p.actorEvent(h, typ, "")
			ev.Outcome, ev.Error = audit.OutcomeFailure, msg
			if c.Command != "" {
				ev.Details["Command"] = c.Command
			}
			p.emit(Event{App: ev})
			return true
		}
		return false
	}
	return true
}

// tokenClaims are the JWT claims an IDTOKEN payload carries.
type tokenClaims struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Jti   string `json:"jti"`
	Scope string `json:"scope"`
	Exp   int64  `json:"exp"`
	Iat   int64  `json:"iat"`
}

// tokenLine handles the IDTOKENS lines of condor_auth_passwd.cpp and the
// collector token line of schedd.cpp. The lines carry a token's claims
// (its payload), never its signature; the bridge copies named claims only.
func (p *Processor) tokenLine(e *entry) bool {
	msg, h := e.msg, e.hdr
	if m := reTokenValid.FindStringSubmatch(msg); m != nil {
		var cl tokenClaims
		if json.Unmarshal([]byte(m[1]), &cl) != nil {
			return false
		}
		c := p.conn(h)
		ev := &cedaraudit.Event{
			Time: h.Time, Type: cedaraudit.AuthAttempt, Outcome: cedaraudit.Success,
			Direction: cedaraudit.Inbound, Stage: cedaraudit.StageAuthenticate,
			Peer: c.Peer, AuthMethod: "IDTOKENS", Authenticated: true,
			Credential: &cedaraudit.Credential{Issuer: cl.Iss, Subject: cl.Sub, ID: cl.Jti, Scopes: strings.Fields(cl.Scope)},
		}
		if cl.Exp > 0 {
			ev.Credential.Expires = time.Unix(cl.Exp, 0)
		}
		p.emit(Event{Cedar: ev})
		return true
	}
	if m := reTokenIssued.FindStringSubmatch(msg); m != nil {
		var cl tokenClaims
		if json.Unmarshal([]byte(m[1]), &cl) != nil {
			return false
		}
		ev := p.actorEvent(h, TypeTokenIssued, cl.Jti)
		ev.Outcome = audit.OutcomeSuccess
		ev.Target = cl.Sub
		ev.Details["Kind"] = "idtoken"
		setNonEmpty(ev.Details, "Jti", cl.Jti)
		setNonEmpty(ev.Details, "Issuer", cl.Iss)
		setNonEmpty(ev.Details, "TokenSubject", cl.Sub)
		if s := strings.Fields(cl.Scope); len(s) > 0 {
			ev.Details["Scopes"] = s
		}
		if cl.Exp > 0 {
			ev.Details["Expires"] = cl.Exp
		}
		if cl.Iat > 0 {
			ev.Details["IssuedAt"] = cl.Iat
		}
		p.emit(Event{App: ev})
		return true
	}
	if m := reCollToken.FindStringSubmatch(msg); m != nil {
		ev := p.actorEvent(h, TypeTokenIssued, "")
		ev.Outcome = audit.OutcomeSuccess
		ev.Target = m[2]
		ev.Details["Kind"] = "collector_token"
		ev.Details["Collector"] = m[1]
		ev.Details["Identity"] = m[2]
		if m[3] != "(none)" {
			ev.Details["BoundingSet"] = m[3]
		}
		if n, err := strconv.ParseInt(m[4], 10, 64); err == nil {
			ev.Details["Lifetime"] = n
		}
		p.emit(Event{App: ev})
		return true
	}
	return false
}

// unparsed writes a record for a message the bridge does not recognize:
// its SHA-256 and length, never its text.
func (p *Processor) unparsed(e *entry) {
	h := e.hdr
	if h.Time.IsZero() {
		h.Time = p.now()
	}
	sum := sha256.Sum256([]byte(e.msg))
	d := p.details(h)
	d["SHA256"] = hex.EncodeToString(sum[:])
	d["Bytes"] = int64(e.bytes)
	d["Offset"] = e.start
	if !e.hasHdr {
		d["NoHeader"] = true
	}
	p.emit(Event{App: p.app(h, TypeUnparsed, d)})
}

// actorEvent returns an application event about the connection the line is
// on: Actor is the connection's mapped user, Peer its address.
func (p *Processor) actorEvent(h Header, typ, subject string) *audit.AppEvent {
	c := p.conn(h)
	d := p.details(h)
	if c.Command != "" {
		d["Command"] = c.Command
	}
	ev := p.app(h, typ, d)
	ev.Actor, ev.Peer, ev.Subject = c.User, c.Peer, subject
	if c.User == "" && c.Command == "" {
		d["ConnectionUnknown"] = true
	}
	return ev
}

func (p *Processor) details(h Header) map[string]any {
	d := map[string]any{DetailBridge: true}
	if h.HasCID {
		d[DetailConnectionID] = int64(h.CID) //nolint:gosec // G115: a dprintf cid fits
	}
	return d
}

func (p *Processor) app(h Header, typ string, d map[string]any) *audit.AppEvent {
	return &audit.AppEvent{Time: h.Time, Type: typ, Details: d}
}

func setNonEmpty(d map[string]any, k, v string) {
	if v != "" {
		d[k] = v
	}
}

// null maps the "(null)" the schedd prints for a missing string to "".
func null(s string) string {
	if s == "(null)" {
		return ""
	}
	return s
}

// peerOf returns host:port from a sinful string such as
// "<10.0.0.5:9618?addrs=10.0.0.5-9618&alias=ap.example.org>".
func peerOf(sinful string) string {
	s := null(sinful)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	return s
}
