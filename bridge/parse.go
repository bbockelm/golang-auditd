package bridge

import (
	"regexp"
	"sort"

	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/golang-htcondor/audit"
)

// Event types the bridge writes. Connection and authentication lines become
// cedar's own types (authz.allowed, authz.denied, auth.attempt); everything
// else is an application event.
//
//nolint:gosec // G101: event type names, not credentials
const (
	TypeNewJob                   = "app.schedd.new_job"
	TypeSetAttribute             = "app.schedd.set_attribute"
	TypeSetAttributeByConstraint = "app.schedd.set_attribute_by_constraint"
	TypeSetTimerAttribute        = "app.schedd.set_timer_attribute"
	TypeActOnJobs                = "app.schedd.act_on_jobs"
	TypeHoldJobs                 = "app.schedd.hold_jobs"
	TypeReleaseJobs              = "app.schedd.release_jobs"
	TypeRemoveJobs               = "app.schedd.remove_jobs"
	TypeVacateJobs               = "app.schedd.vacate_jobs"
	TypeSuspendJobs              = "app.schedd.suspend_jobs"
	TypeContinueJobs             = "app.schedd.continue_jobs"
	TypeClearDirtyAttrs          = "app.schedd.clear_dirty_attrs"
	TypeTransferAndRemoveJobs    = "app.schedd.transfer_and_remove_jobs"
	TypeTransferFiles            = "app.schedd.transfer_files"
	TypeProxyReceived            = "app.schedd.proxy_received"
	TypeProxyRefreshed           = "app.schedd.proxy_refreshed"
	TypeJobConnectInfo           = "app.schedd.job_connect_info"
	TypeRequestFailed            = "app.schedd.request_failed"
	TypeTokenIssued              = audit.AppTokenIssued

	TypeUnparsed      = "app.bridge.unparsed"
	TypeDiscontinuity = "app.bridge.discontinuity"
	TypeStarted       = "app.bridge.started"
)

// Detail names every bridge record carries.
const (
	// DetailBridge is true on every application record the bridge writes:
	// the record was converted from the C++ audit log, whose lines are not
	// themselves chained.
	DetailBridge = "Bridge"
	// DetailConnectionID is the dprintf (cid:N) of the line: the schedd's id
	// for the connection, which joins a connection's lines.
	DetailConnectionID = "ConnectionId"
)

// Stages of a multi-line request (Details.Stage).
const (
	StageRequested = "requested"
	StageStarted   = "started"
	StageFinished  = "finished"
)

// Event is one record to write: a cedar event or an application event.
type Event struct {
	Cedar *cedaraudit.Event
	App   *audit.AppEvent
}

// Type returns the event's type.
func (e Event) Type() string {
	if e.Cedar != nil {
		return string(e.Cedar.Type)
	}
	if e.App != nil {
		return e.App.Type
	}
	return ""
}

// Line is one line of the source log.
type Line struct {
	Offset int64  // where the line starts in its file
	End    int64  // where the next line starts
	Text   string // without its newline
}

// auditedCommand is a command AuditLogNewConnection (schedd.cpp) logs: its
// code and the authorization level the C++ schedd registers it at
// (schedd.cpp, daemon_core_main.cpp).
type auditedCommand struct {
	code  int
	level string
}

// auditedCommands are the commands the schedd's audit log names, by the
// name getCommandString gives them. A command not listed is logged with
// LevelUnknown.
var auditedCommands = map[string]auditedCommand{
	"ACT_ON_JOBS":                   {commands.ACT_ON_JOBS, "WRITE"},
	"SPOOL_JOB_FILES":               {commands.SPOOL_JOB_FILES, "WRITE"},
	"SPOOL_JOB_FILES_WITH_PERMS":    {commands.SPOOL_JOB_FILES_WITH_PERMS, "WRITE"},
	"TRANSFER_DATA":                 {commands.TRANSFER_DATA, "WRITE"},
	"TRANSFER_DATA_WITH_PERMS":      {commands.TRANSFER_DATA_WITH_PERMS, "WRITE"},
	"UPDATE_GSI_CRED":               {commands.UPDATE_GSI_CRED, "WRITE"},
	"DELEGATE_GSI_CRED_SCHEDD":      {commands.DELEGATE_GSI_CRED_SCHEDD, "WRITE"},
	"QMGMT_WRITE_CMD":               {commands.QMGMT_WRITE_CMD, "WRITE"},
	"GET_JOB_CONNECT_INFO":          {commands.GET_JOB_CONNECT_INFO, "WRITE"},
	"DC_EXCHANGE_SCITOKEN":          {commands.DC_EXCHANGE_SCITOKEN, "WRITE"},
	"DC_GET_SESSION_TOKEN":          {commands.DC_GET_SESSION_TOKEN, "DAEMON"},
	"DC_START_TOKEN_REQUEST":        {commands.DC_START_TOKEN_REQUEST, "DAEMON"},
	"DC_FINISH_TOKEN_REQUEST":       {commands.DC_FINISH_TOKEN_REQUEST, "DAEMON"},
	"DC_LIST_TOKEN_REQUEST":         {commands.DC_LIST_TOKEN_REQUEST, "DAEMON"},
	"DC_APPROVE_TOKEN_REQUEST":      {commands.DC_APPROVE_TOKEN_REQUEST, "DAEMON"},
	"DC_AUTO_APPROVE_TOKEN_REQUEST": {commands.DC_AUTO_APPROVE_TOKEN_REQUEST, "ADMINISTRATOR"},
	"COLLECTOR_TOKEN_REQUEST":       {commands.COLLECTOR_TOKEN_REQUEST, "ALLOW"},
}

// LevelUnknown is the level of a command the bridge has no level for.
const LevelUnknown = "UNKNOWN"

// RecordedLevels are the levels of every authz.allowed event the bridge
// writes. The bridge's journal records all of them: the schedd already
// chose which commands to log.
func RecordedLevels() []string {
	seen := map[string]bool{LevelUnknown: true}
	out := []string{LevelUnknown}
	for _, c := range auditedCommands {
		if !seen[c.level] {
			seen[c.level] = true
			out = append(out, c.level)
		}
	}
	sort.Strings(out)
	return out
}

// Conn is what the bridge knows of one schedd connection, from its
// "Command=" and "AuthMethod=" lines.
type Conn struct {
	CID     uint64 `json:"cid"`
	Command string `json:"command,omitempty"`
	Peer    string `json:"peer,omitempty"`
	Method  string `json:"method,omitempty"`
	AuthID  string `json:"authId,omitempty"`
	User    string `json:"user,omitempty"`
}

// maxConns bounds the connection table, which the state file holds.
const maxConns = 1024

// pendingKind is a multi-line entry waiting for its next line.
type pendingKind int

const (
	pendConn  pendingKind = iota + 1 // Command= (and AuthMethod=), until Authorization Denied or another line
	pendProxy                        // Received proxy, until a line that is not proxy detail
)

type pending struct {
	kind  pendingKind
	start int64
	hdr   Header
	conn  Conn
	authd bool // the AuthMethod line was seen
	job   string
	proxy map[string]any
	fail  string
}

// entry is one dprintf message: a header line and its continuation lines.
type entry struct {
	start  int64
	hdr    Header
	hasHdr bool
	msg    string
	bytes  int
}

// The messages the schedd's audit log carries. Each names the C++ source
// that writes it.
var (
	// schedd.cpp, AuditLogNewConnection.
	reCommand    = regexp.MustCompile(`^Command=(.*), peer=(.*)$`)
	reAuthFailed = regexp.MustCompile(`^Authentication Failed, MethodsTried=(.*)$`)
	reAuthMethod = regexp.MustCompile(`^AuthMethod=(.*), AuthId=(.*), CondorId=(.*)$`)
	// qmgmt_receivers.cpp: NewCluster, NewProc, SetAttributeByConstraint,
	// SetAttribute, SetTimerAttribute.
	reNewJob      = regexp.MustCompile(`^Submitting new job (-?\d+\.-?\d+)$`)
	reSetAttrCons = regexp.MustCompile(`(?s)^Set Attribute By Constraint (.*?), ([A-Za-z_][A-Za-z0-9_.]*) = (.*)$`)
	reSetAttr     = regexp.MustCompile(`(?s)^Set Attribute for job (-?\d+\.-?\d+), ([A-Za-z_][A-Za-z0-9_.]*) = (.*)$`)
	reSetTimer    = regexp.MustCompile(`^Set Timer Attribute for job (-?\d+\.-?\d+), attr_name = (.*), duration = (-?\d+)$`)
	// schedd.cpp, actOnJobs.
	reActJobs = regexp.MustCompile(`(?s)^(Finished )?(\S+) jobs (.*)$`)
	reActCons = regexp.MustCompile(`(?s)^(Finished )?(\S+) by constraint (.*)$`)
	// schedd.cpp, spoolJobFiles and generalJobFilesWorkerThread.
	reTransferring = regexp.MustCompile(`(?s)^Transferring files for jobs (.*)$`)
	// schedd.cpp, AuditLogJobProxy.
	reProxy       = regexp.MustCompile(`^Received proxy for job (-?\d+\.-?\d+)$`)
	reProxyDetail = regexp.MustCompile(`^proxy (path|expiration|identity|subject|email|vo name|first fqan|full fqan): (.*)$`)
	// schedd.cpp, updateGSICred and the proxy refresh reaper.
	reRefresh    = regexp.MustCompile(`^Refresh GSI cred for job (-?\d+\.-?\d+) (succeeded|failed)$`)
	reUpdateCred = regexp.MustCompile(`^updateGSICred\((\d+)\): read job id (-?\d+\.-?\d+)$`)
	// schedd.cpp, get_job_connect_info_handler_implementation.
	reConnectInfo = regexp.MustCompile(`^GET_JOB_CONNECT_INFO for job (-?\d+\.-?\d+)$`)
	// schedd.cpp, the COLLECTOR_TOKEN_REQUEST handler.
	reCollToken = regexp.MustCompile(`^Collector (.*) token request for ID (.*), bounding set (.*), and lifetime (-?\d+) issued\.$`)
	// condor_auth_passwd.cpp.
	reTokenIssued = regexp.MustCompile(`(?s)^Token Issued: (\{.*\})$`)
	reTokenValid  = regexp.MustCompile(`(?s)^Remote entity presented valid token with payload (\{.*\})\.$`)
)

// proxyDetails names the Details attribute of each "proxy ...:" line.
var proxyDetails = map[string]string{
	"path":       "Path",
	"expiration": "Expires",
	"identity":   "Identity",
	"subject":    "CertSubject",
	"email":      "Email",
	"vo name":    "VOName",
	"first fqan": "FirstFQAN",
	"full fqan":  "FQAN",
}

// failurePrefixes start the messages the schedd writes when it refuses or
// abandons a request (D_AUDIT|D_ERROR_ALSO in schedd.cpp).
var failurePrefixes = []string{
	"generalJobFilesWorkerThread(): ",
	"spoolJobFiles() aborting: ",
	"spoolJobFiles(): ",
	"updateGSICred(",
	"actOnJobs",
	"init_user_ids() failed",
	"Invalid command request:",
	"Can't read command",
	"ClassAd has both ",
	"GET_JOB_CONNECT_INFO failed: ",
	"getContactInfo() failed",
	"Job ",
}
