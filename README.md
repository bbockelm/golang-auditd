# golang-auditd

`htcondor-auditd` collects the audit journals of Go HTCondor daemons into an HTCondorDB, keeps summaries of them that outlast the raw records, and keeps an inventory of the pool's daemons. `htcondor-audit-query` answers common audit questions from what it collected, through the `query` package. With `AUDITD_HTTP_ADDRESS` set, auditd also serves those answers as a web interface, a JSON API and an MCP endpoint, behind sign-in at your OpenID provider. `htcondor-audit-bridge` turns a C++ condor_schedd's audit log into a journal auditd can collect.

## How it fits

```
  schedd ──── AuditLog ──┐
  collector ─ AuditLog ──┼── AUDIT_READ (CEDAR, DAEMON) ──▶ htcondor-auditd ── dbrpc (CEDAR) ──▶ HTCondorDB
  startd ──── AuditLog ──┘        (pulled, from a cursor)                                       audit, audit_sources
                                                                                                    │
                                                                       htcondor-audit-query ◀───────┤
                                                                       Kafka exporter ◀─────────────┘

  browser ─── OIDC sign-in ──┐
  MCP client ─ OAuth 2.1 ────┼── HTTPS ──▶ htcondor-auditd web tier ── query.Querier ──▶ HTCondorDB (reads)
  script ──── session cookie ┘             (AUDITD_HTTP_ADDRESS)
```

- **Daemons.** Every daemon built on golang-htcondor's `daemon` package keeps an audit journal: one hash-chained ClassAd per security event (handshakes, authentication, sessions, authorization decisions) and per application event, in rotating files beside its log. It serves the journal read-only over the CEDAR command `AUDIT_READ` (74500) at DAEMON level, and publishes `AuditStreamId`, `AuditSeqHead` and `AuditSeqOldest` in its collector ad.
- **auditd.** Finds sources in the collector and in its configuration, and follows each journal over `AUDIT_READ`. It checks the hash chain as records arrive, and stores each record in the HTCondorDB. It keeps no local state: each source's cursor is a row in the HTCondorDB.
- **A dedicated HTCondorDB.** auditd is a client of an HTCondorDB, reached over dbrpc on CEDAR. Use an instance for audit data alone: the records hold user names, addresses and credential identifiers, and anyone with READ on that HTCondorDB can query them.
- **Web interface, API and MCP.** Optional, in the same daemon (below). They read through `query.Querier` only, with their own connection and deadlines, so a slow or failing web request does not hold up collection.
- **Exporters.** The HTCondorDB's Kafka exporter takes any table, so an exporter on `audit` ships the trail to a SIEM unchanged. The OpenSearch exporter applies the job-ad transform and exports nothing from `audit`.

A host whose records auditd has not collected keeps them only in its own journal. That window is the lag (below), and it is worth alerting on.

## Install

### RPMs

Each [GitHub release](https://github.com/bbockelm/golang-auditd/releases) carries two RPMs per architecture (`x86_64`, `aarch64`). Both require `condor`.

| Package | Installs |
|---|---|
| `htcondor-auditd` | `/usr/sbin/htcondor-auditd`, `/usr/bin/htcondor-audit-query`, `/etc/condor/config.d/50-htcondor-auditd.conf` |
| `htcondor-audit-bridge` | `/usr/sbin/htcondor-audit-bridge`, `/etc/condor/config.d/50-htcondor-audit-bridge.conf`. For access points that run the C++ schedd. |

```sh
VERSION=1.2.3   # the release, without its leading v
dnf install https://github.com/bbockelm/golang-auditd/releases/download/v${VERSION}/htcondor-auditd-${VERSION}-1.x86_64.rpm
dnf install https://github.com/bbockelm/golang-auditd/releases/download/v${VERSION}/htcondor-audit-bridge-${VERSION}-1.x86_64.rpm
```

Installing a package does not start anything. Its `config.d` file has the lines that add the daemon to condor_master commented out, with commented examples of its main settings; uncomment them, then `condor_reconfig`. The files are `%config(noreplace)`, so an upgrade keeps your edits.

The release also has static binaries for Linux and macOS (`golang-auditd_<version>_<os>_<arch>.tar.gz`) and `SHA256SUMS.txt`.

### From source

```sh
make build        # build/htcondor-auditd, build/htcondor-audit-query, build/htcondor-audit-bridge
make build-web    # the same, with auditd's web interface pages embedded (needs node and npm)
make rpm          # both RPMs for linux/amd64 in dist/ (PKG_ARCH=arm64 for aarch64; needs nfpm, see .github/tools)
make image        # the container image
```

`make build` gives an auditd whose web tier serves a placeholder page in place of the interface; the JSON API and MCP work either way.

Install `htcondor-auditd` where condor_master can start it, for example `/usr/sbin`, and `htcondor-audit-query` on the path. Install `htcondor-audit-bridge` on access points that run the C++ schedd.

### Container

`ghcr.io/bbockelm/golang-auditd` is built for `linux/amd64` and `linux/arm64`. Tags: `vX.Y.Z` for each release, `latest` for the newest release that is not a pre-release, `main-<UTC timestamp>` for each commit to main (the tag to follow with image automation), and `devel` for the newest commit to main.

The entrypoint is `htcondor-auditd`, run standalone as the `condor` user (uid 1000). `htcondor-audit-query` and `htcondor-audit-bridge` are on the path:

```sh
kubectl exec deploy/auditd -- htcondor-audit-query sources
```

The image holds no configuration. auditd reads it as any HTCondor daemon does:

- `_CONDOR_`-prefixed environment variables, for example `_CONDOR_COLLECTOR_HOST`, `_CONDOR_AUDITD_HTCONDORDB` and `_CONDOR_AUDITD_TOKEN_FILE`. They override any configuration file.
- A configuration file mounted at `/etc/condor/condor_config`, or wherever `CONDOR_CONFIG` points, with its `config.d` as usual. With neither, auditd uses the environment alone.

`LOCAL_DIR` defaults to `/var/lib/condor`, so the daemon log and its own audit journal go to `/var/lib/condor/log`. Set `_CONDOR_AUDITD_LOG=stderr` to send the daemon log to the container's output instead. Mount secrets such as the token file read-only; a pod `fsGroup` of 1000 makes them readable.

```sh
docker run --rm \
  -e _CONDOR_COLLECTOR_HOST=cm.example.org \
  -e _CONDOR_AUDITD_HTCONDORDB=audit-db.example.org:9618 \
  -e _CONDOR_AUDITD_TOKEN_FILE=/etc/condor/tokens.d/auditd \
  -e _CONDOR_AUDITD_LOG=stderr \
  -v /path/to/auditd.token:/etc/condor/tokens.d/auditd:ro \
  ghcr.io/bbockelm/golang-auditd:latest
```

The CA certificates in the image are what auditd verifies TLS against.

## Configure

Three places need configuration: the sources, the HTCondorDB and auditd.

### At each source: AUDIT_READ at DAEMON

`AUDIT_READ` is registered at DAEMON. Grant auditd's identity DAEMON on every daemon it reads:

```conf
ALLOW_DAEMON = $(ALLOW_DAEMON) auditd@example.org
```

The identity is whatever auditd authenticates as. With `AUDITD_TOKEN_FILE`, it is the token's subject. A refused read shows in `audit_sources` as `State = "error"`, with the daemon's refusal in `LastError`.

### At the HTCondorDB: writes, and table owners

auditd creates its tables on first start and writes them, so its identity needs WRITE (or DAEMON) at the HTCondorDB. Make it the only writer of every table it keeps:

```conf
ALLOW_WRITE = $(ALLOW_WRITE) auditd@example.org
# A macro for the owner settings below.
AUDITD_IDENTITY = auditd@example.org
HTCONDORDB_TABLE_AUDIT_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_SOURCES_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_HOURLY_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_PEER_DAILY_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_IDENTITY_DAILY_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_CREDENTIAL_DAILY_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_SESSION_INDEX_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_ACTOR_DAILY_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_AUDIT_ROLLUP_STATE_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_INVENTORY_OWNER = $(AUDITD_IDENTITY)
HTCONDORDB_TABLE_INVENTORY_CHANGES_OWNER = $(AUDITD_IDENTITY)
```

With the owners set, no other client, DAEMON included, can write, delete from or truncate them. Readers need READ. Restrict `ALLOW_READ` on this HTCondorDB to the people who may see audit data.

The export tables (see Exports) are written by `htcondor-audit-query export` and `reidentify`, as the person who runs them, not by auditd. Make the people who export and re-identify their only writers:

```conf
AUDIT_EXPORTERS = alice@example.org bob@example.org
ALLOW_WRITE = $(ALLOW_WRITE) $(AUDIT_EXPORTERS)
HTCONDORDB_TABLE_AUDIT_EXPORTS_OWNER = $(AUDIT_EXPORTERS)
HTCONDORDB_TABLE_AUDIT_EXPORT_PSEUDONYMS_OWNER = $(AUDIT_EXPORTERS)
HTCONDORDB_TABLE_AUDIT_EXPORT_REIDENTIFICATIONS_OWNER = $(AUDIT_EXPORTERS)
```

The pseudonym mapping is readable by anyone with READ here, as the archive it maps is.

auditd needs nothing on the client side beyond authenticating as itself.

### auditd

Under condor_master:

```conf
DAEMON_LIST = $(DAEMON_LIST) AUDITD
AUDITD = /usr/sbin/htcondor-auditd

# The HTCondorDB that holds the trail. Unset: the HTCondorDB on this host.
AUDITD_HTCONDORDB = audit-db.example.org:9618

# Sources: every daemon in COLLECTOR_HOST that publishes a journal (the default), plus a schedd
# behind CCB that is listed by hand.
AUDITD_SOURCES = ap9
AUDITD_SOURCE_AP9_ADDRESS = <10.0.0.9:9618?sock=schedd>
AUDITD_SOURCE_AP9_HOST = ap9.example.org
AUDITD_SOURCE_AP9_SUBSYS = SCHEDD

AUDITD_METRICS_ADDRESS = 127.0.0.1:9180
```

Standalone, it reads `CONDOR_CONFIG` and listens for commands on `-listen` (default `127.0.0.1:0`).

### Settings

| Setting | Default | |
|---|---|---|
| `AUDITD_HTCONDORDB` | the local HTCondorDB | Address of the HTCondorDB (sinful string or `host:port`). Unset, auditd finds the local one as `htcondordb-cli` does: `HTCONDORDB_ADDRESS_FILE` or `HTCONDORDB_HOST` from the environment, else `HTCONDORDB_ADDRESS_FILE` from the configuration (default `$(LOG)/.htcondordb_address`), else `HTCONDORDB_HOST`. Resolved again on every connection, so auditd follows a restarted HTCondorDB. |
| `COLLECTOR_HOST` | | The collector sources are discovered in. Unset: static sources only. |
| `AUDITD_SOURCES_CONSTRAINT` | `AuditStreamId =!= undefined` | Selects daemon ads of any type; it is ANDed with the default. `false` turns discovery off. Needs `COLLECTOR_HOST`. |
| `AUDITD_SOURCES` | | Names of static sources, comma or space separated, for daemons outside a collector or behind CCB or NAT. |
| `AUDITD_SOURCE_<NAME>_ADDRESS` | required | The static source's address. |
| `AUDITD_SOURCE_<NAME>_HOST` | the address's host | `Host` written on its records. |
| `AUDITD_SOURCE_<NAME>_SUBSYS` | | `Subsys` written on its records. |
| `AUDITD_SOURCE_<NAME>_DAEMON_NAME` | `<NAME>` | `DaemonName` written on its records. |
| `AUDITD_SOURCE_<NAME>_TOKEN_FILE` | `AUDITD_TOKEN_FILE` | A token file offered to this source alone over `AUDIT_READ`, so a source can be read with a credential that no other source accepts. |
| `AUDITD_TOKEN_FILE` | | A token file; when set, the only token offered to sources over `AUDIT_READ`. Other methods follow `SEC_CLIENT_*` as usual. |
| `AUDITD_SOURCES_REVERSE_DNS` | `true` | A discovered ad whose address is an IP address is followed only if its `Machine` resolves to that address and the address resolves back to its `Machine`. `false` checks the forward lookup alone. Daemons behind NAT or CCB often advertise private addresses with no reverse DNS: list those statically, or set this to `false`. |
| `AUDITD_DISCOVER_INTERVAL` | `60` | Seconds between collector queries. |
| `AUDITD_STATE_INTERVAL` | `5` | Seconds between writes of `audit_sources` (cursors and status). |
| `AUDITD_STATUS_INTERVAL` | `300` | Seconds between status lines in the log. |
| `AUDITD_METRICS_ADDRESS` | | `host:port` to serve Prometheus metrics on, at `/metrics`. Unauthenticated: bind it to a trusted interface. Read at startup only. |
| `AUDITD_MAX_AGE` | none | Retention of the `audit` archive, measured against `IngestTime`. Applied when auditd creates the archive. |
| `AUDITD_MAX_BYTES` | none | Size cap of the `audit` archive, evicting by `IngestTime`. Applied when auditd creates the archive. |
| `AUDITD_ROLLUP_INTERVAL` | `5m` | Time between summary runs. |
| `AUDITD_SUMMARY_MAX_AGE` | `730d`, or twice `AUDITD_MAX_AGE` if longer | Retention of every summary table, by period. `0` keeps them all. |
| `AUDITD_<TABLE>_MAX_AGE` | `AUDITD_SUMMARY_MAX_AGE` | Retention of one summary table, for example `AUDITD_AUDIT_HOURLY_MAX_AGE = 90d`. |
| `AUDITD_INVENTORY_INTERVAL` | `15m` | Time between collector snapshots. |
| `AUDITD_INVENTORY_CONSTRAINT` | | ANDed with the inventory's own constraint (below). `false` turns the inventory off. Needs `COLLECTOR_HOST`. |
| `AUDITD_INVENTORY_MAX_AGE` | `AUDITD_SUMMARY_MAX_AGE` | Retention of `inventory_changes`, by `Time`. Applied when auditd creates the archive. |

Intervals and ages take seconds or a unit: `90`, `5m`, `2h`, `400d`, `1w`. Sizes take bytes or a unit: `10G`, `512M`. A value that does not parse is logged and the default is used. After the archive exists, change its retention on the HTCondorDB (`.retention audit ...`).

A reconfigure (`condor_reconfig`, SIGHUP) that changes any of these restarts collection; every source resumes from its cursor.

auditd is a daemon built on golang-htcondor's `daemon` package, so the usual per-daemon settings apply: `AUDITD_LOG`, `MAX_AUDITD_LOG`, `AUDITD_DEBUG`, `ALLOW_*`, `SEC_*`. It keeps an audit journal of its own (`AUDITD_AUDIT_LOG`) and serves it over `AUDIT_READ`; list auditd as a static source to collect it.

## C++ schedds: htcondor-audit-bridge

A C++ condor_schedd keeps no journal. It writes an audit log (`SCHEDD_AUDIT_LOG`) with dprintf. `htcondor-audit-bridge` runs beside it, follows that log, converts each entry into a journal record, and serves its journal over `AUDIT_READ`. auditd discovers it as it discovers a Go daemon.

### What it records

| Audit log line (C++ source) | Record |
|---|---|
| `Command=…, peer=…` then `AuthMethod=…, AuthId=…, CondorId=…` (schedd.cpp, `AuditLogNewConnection`) | `authz.allowed`: `Peer`, `User` (CondorId), `AuthenticatedAs` (AuthId), `AuthMethod`, `Command`, `Levels` |
| the same, then `Authorization Denied` | `authz.denied`, `Reason` `level_not_granted` |
| `Command=…` then `Authentication Failed, MethodsTried=…` | `auth.attempt`, `Outcome` `failure`, `Reason` `auth_failed`, `AuthMethod` the methods tried |
| `Remote entity presented valid token with payload {…}.` (condor_auth_passwd.cpp) | `auth.attempt` success, `AuthMethod` `IDTOKENS`, `Credential` (issuer, subject, jti, scopes, expiry) |
| `Submitting new job C.P` (qmgmt_receivers.cpp) | `app.schedd.new_job` |
| `Set Attribute for job C.P, A = V` | `app.schedd.set_attribute`: `Details.Attribute`, `Details.Value` |
| `Set Attribute By Constraint X, A = V` | `app.schedd.set_attribute_by_constraint`: `Details.Constraint` too |
| `Set Timer Attribute for job C.P, attr_name = A, duration = N` | `app.schedd.set_timer_attribute` |
| `<Action> jobs …`, `<Action> by constraint …`, and `Finished …` (schedd.cpp, `actOnJobs`) | `app.schedd.hold_jobs`, `release_jobs`, `remove_jobs` (`Force` for Remove-Force), `vacate_jobs` (`Fast`), `suspend_jobs`, `continue_jobs`, `clear_dirty_attrs`, `transfer_and_remove_jobs`; `Details.Stage` `requested` or `finished` |
| `Transferring files for jobs …`, `spoolJobFiles(): started worker process`, `Transfer completed`, `Error received from client` | `app.schedd.transfer_files` |
| `Received proxy for job C.P` and its `proxy …:` lines (`AuditLogJobProxy`) | one `app.schedd.proxy_received` |
| `updateGSICred(N): read job id C.P`, `Refresh GSI cred for job C.P …` | `app.schedd.proxy_refreshed` |
| `GET_JOB_CONNECT_INFO for job C.P`, `GET_JOB_CONNECT_INFO failed: …` | `app.schedd.job_connect_info` |
| `Token Issued: {…}` (condor_auth_passwd.cpp), `Collector … token request … issued.` | `app.token.issued`: `Details.Kind` `idtoken` or `collector_token` |
| The schedd refusing a request (`spoolJobFiles(): …`, `actOnJobs: …`, `updateGSICred(…`, `init_user_ids() failed …`, …) | `app.schedd.request_failed`, `Error` the message |
| Anything else | `app.bridge.unparsed`: the message's SHA-256 and length, not its text |

Each line's `(cid:N)` names the connection it is about. Application records take `Actor` and `Peer` from that connection's `CondorId` and peer, carry `Details.ConnectionId`, and `Subject` is the job id when a line names one job. A line whose connection the bridge never saw has `Details.ConnectionUnknown`.

Values are withheld (`Details.ValueWithheld`, no `Value`) for HTCondor's private attributes (`ClaimId`, `TransferKey`, `Capability`, `_condor_priv*`), for any attribute whose name contains token, password, passwd, secret, claimid, capability, privatekey or credential, and for those in `AUDIT_BRIDGE_SECRET_ATTRS`. Token lines contribute named claims only.

Every record carries the schedd's identity: `Host` (`FULL_HOSTNAME`), `Subsys` `SCHEDD` and `DaemonName` (the schedd's name). Application records carry `Details.Bridge = true`. Cedar-type records (`authz.*`, `auth.attempt`) have no `Details`; the stream itself is marked by `app.bridge.started` at each start and by `AuditBridge = true` in the bridge's collector ad.

The bridge also writes `app.bridge.started` and `app.bridge.discontinuity` (`Details.Found`: `truncated`, `replaced`, `rotated_away`, `source_changed`, `state_lost`).

### What it cannot record

Only what the C++ log has. There are no handshake, session or resumption events, no commands outside the schedd's audited list (job-queue writes, job actions, spooling, credentials, job connect, token requests), and no queue changes made by the schedd's own daemons unless they ask to be logged. `authz.allowed` and `authz.denied` give the level the C++ schedd registers the command at; a denial's real cause is not in the log. Records from the bridge's own command socket are not journaled.

### Integrity

The hash chain starts at the bridge. The C++ log is plain text: a line changed, added or removed before the bridge read it cannot be detected. Run the bridge continuously, so that window is a poll interval. A gap the bridge can see (the file truncated or replaced, or rotated away before it was read) becomes `app.bridge.discontinuity`.

### Following the log

The C++ schedd rotates its audit log by renaming it to `.old` (`MAX_NUM_SCHEDD_AUDIT_LOG = 1`) or to an ISO timestamp, then starting a new file. The bridge keeps the file it is reading open, reads it to its end once the path names a new file, then reads any rotated files after it, oldest first, then the new file. Files are identified by device, inode and the SHA-256 of their first 1 KiB.

Its place is in a state file: the file's identity, the offset, the connection table, and the journal's head. Before each batch it saves the batch's intent; after a restart it counts how many of the batch's records the journal holds and writes only the rest. A restart neither repeats nor skips a record.

### Configure

On the schedd, the audit log must be on and written to a file. It is by default (`SCHEDD_AUDIT_LOG = $(LOG)/SchedAuditLog`); a configuration that sets it empty turns it off. The bridge refuses to start when the log goes to syslog (`SCHEDD_AUDIT_LOG = SYSLOG`, or `LOG_TO_SYSLOG = true` without `AUDIT_BRIDGE_SOURCE_LOG`), standard output or standard error.

Run the bridge under condor_master on the same host:

```conf
DAEMON_LIST = $(DAEMON_LIST) AUDIT_BRIDGE
AUDIT_BRIDGE = /usr/sbin/htcondor-audit-bridge
# auditd reads the bridge's journal:
ALLOW_DAEMON = $(ALLOW_DAEMON) auditd@example.org
```

It drops to the condor user, which owns the schedd's log, as other daemons do.

| Setting | Default | |
|---|---|---|
| `AUDIT_BRIDGE_SOURCE_LOG` | `$(SCHEDD_AUDIT_LOG)` | The C++ audit log to follow. |
| `AUDIT_BRIDGE_AUDIT_LOG` | `$(LOG)/AuditBridgeAuditLog` | The bridge's journal. `MAX_AUDIT_BRIDGE_AUDIT_LOG`, `MAX_NUM_AUDIT_BRIDGE_AUDIT_LOG` and `AUDIT_LOG_COMPRESS` apply as for any journal. |
| `AUDIT_BRIDGE_STATE_FILE` | `.AuditBridgeAuditLog.bridgestate` beside the journal | Where the bridge keeps its place. |
| `AUDIT_BRIDGE_POLL_INTERVAL` | `1` | Seconds between checks of the log. |
| `AUDIT_BRIDGE_SCHEDD_NAME` | `SCHEDD_NAME` with `@$(FULL_HOSTNAME)` added, else `FULL_HOSTNAME` | `DaemonName` in the records. Set it for a schedd run with a local name. |
| `AUDIT_BRIDGE_SCHEDD_HOST` | `$(FULL_HOSTNAME)` | `Host` in the records. |
| `AUDIT_BRIDGE_SECRET_ATTRS` | none | More job attributes whose values are withheld. |
| `DEBUG_TIME_FORMAT`, `LOGS_USE_TIMESTAMP` | as for the schedd | How the log's timestamps are read. |

`AUDIT_COMMAND_LEVELS` does not apply: every connection line the schedd logged is recorded. The usual daemon settings apply too (`AUDIT_BRIDGE_LOG`, `AUDIT_BRIDGE_DEBUG`, `ALLOW_*`, `SEC_*`). Settings are read at start.

The bridge advertises a `MyType = "AuditBridge"` ad with `AuditStreamId`, `AuditSeqHead`, `AuditSeqOldest`, `AuditBridge = true`, `AuditBridgeSubsys`, `AuditBridgeDaemonName` and `AuditBridgeSourceLog`. auditd stores each row with the identity of the ad it verified, so a discovered bridge's rows have `Subsys` `AUDITBRIDGE` and the bridge's `Name`; the schedd's are in the journal lines and `AuditBridgeDaemonName`. To store them under the schedd's identity, list the bridge as a static source instead:

```conf
AUDITD_SOURCES = $(AUDITD_SOURCES) ap9bridge
# The MyAddress of the bridge's ad (condor_status -any -af MyAddress -constraint 'MyType == "AuditBridge"').
AUDITD_SOURCE_AP9BRIDGE_ADDRESS = <10.0.0.9:9618?sock=...>
AUDITD_SOURCE_AP9BRIDGE_HOST = ap9.example.org
AUDITD_SOURCE_AP9BRIDGE_SUBSYS = SCHEDD
AUDITD_SOURCE_AP9BRIDGE_DAEMON_NAME = ap9.example.org
```

## Sources

- **Discovered.** Every daemon ad matching the constraint that carries `AuditStreamId`, followed as `<Subsys>/<Name>`. An ad is followed only when:
  - its `Name` is on its `Machine` (the part after the last `@`, or the whole name, equals `Machine`, ignoring case), or it is rejected as `name_mismatch`;
  - its `MyAddress` is on its `Machine`: by name, or (for an IP address) by forward and reverse DNS (see `AUDITD_SOURCES_REVERSE_DNS`), or it is rejected as `host_mismatch`;
  - no other ad gives the same source name from another address, and no ad with another `Machine` gives the same address. Otherwise all of them are rejected as `ambiguous`.

  The ads of one daemon (a startd's slots share an address and `Machine`) are followed once, under the lowest name. Ads are combined before any DNS lookup, and each lookup and the collector query have a timeout. Discovery runs apart from the loop that writes `audit_sources`. A discovered source that leaves the collector is stopped and marked `absent`. Its cursor is kept, so it resumes if it returns.
- **Static.** From `AUDITD_SOURCES`, followed from the start without waiting for the collector. Their identity is what the configuration says; they skip the checks above. Two names that differ only in case are refused.
- **One address, one source.** A discovered ad at a static source's address (host, port and shared-port socket, whatever other parameters each address carries) is that source, and is not followed again.
- **One stream, one source.** A stream belongs to one source: the first whose `AUDIT_READ` header names it, or, after a restart, the one whose cursor names it. Any other source whose header names that stream stores nothing, and shows as `duplicate` in `audit_sources`, with the owner in `DuplicateOf`; it tries again with backoff, and takes the stream over if its owner stops being followed. Lines carrying a `StreamId` other than the one their read's header named are never stored as records.

## Tables

**`audit`** (archive). One row per record: the record's own attributes (golang-htcondor's `audit` package), plus

| Attribute | |
|---|---|
| `Host`, `Subsys`, `DaemonName` | The identity auditd verified, **replacing** the record's own: a discovered source's `Machine`, the subsystem of its ad's `MyType`, and its `Name`; a static source's configuration. One daemon cannot write records in another's name. |
| `LineHash` | Hex SHA-256 of the record's line, newline included. With `PrevHash`, the chain can be checked again inside the table. |
| `Source` | The source's `audit_sources` key. |
| `IngestTime` | When the row was stored, Unix seconds. Retention is measured against it. |
| `PeerHost`, `SessionPeerHost` | The host of `Peer` and `SessionPeer`, lowercased. |
| `Identity` | `User`, else `AuthenticatedAs`: the identity authentication established. The identities view also counts the `Actor` of a record without one (see Summaries). |
| `CredKey` | The credential: `jti:<Jti>`, else `cert:<CertSHA256>` (lowercase hex, no colons), else `key:<Issuer>#<KeyId>`. |
| `CredIssuer`, `CredSubject`, `CredKeyId`, `CredJti`, `CredCertSHA256`, `CredCertSubject`, `CredCertIssuer` | Copies of the nested `Credential` ad's attributes. |
| `OpeningProtocol` | On a `handshake.failed` record with an `Opening` (the first bytes, at most eight, of a client that did not send a CEDAR command, in hex): the protocol those bytes begin, below. |
| `DroppedKinds` | On an `audit.dropped` record with `Reason` `rate_limited`: the `<Type>/<Reason>` of each entry of `Dropped`, sorted, comma separated. |

The derived attributes are flat strings, so the HTCondorDB indexes, groups and searches them. Rows stored by an earlier auditd lack them; the summaries count those rows under no peer, identity or credential, and read the `Dropped` list of an `audit.dropped` record without `DroppedKinds` row by row.

`OpeningProtocol` is the first of these that matches the opening bytes:

| Protocol | Opening |
|---|---|
| `tls` | `16 03` (a TLS record), or an SSLv2-format ClientHello |
| `http2-preface` | `PRI * HTTP/2.0` |
| `http` | an HTTP method and a space: `GET `, `POST `, `HEAD `, `PUT `, `DELETE `, `OPTIONS `, `CONNECT `, `PATCH `, `TRACE ` |
| `ssh` | `SSH-` |
| `rdp` | `03 00` (TPKT) with, given six bytes, an X.224 connection request |
| `smb` | a NetBIOS session header and `FF SMB` or `FE SMB` |
| `cedar` | a CEDAR frame header (end flag 0 or 1, a length up to 1 MiB): a CEDAR client whose command never completed |
| `redis` | a RESP array (`*1\r\n...`), or an inline `PING` or `INFO` |
| `other-text` | printable ASCII, tab, CR and LF |
| `other-binary` | anything else |

It is derived as the record is stored, so it can be counted by the HTCondorDB: an `Opening` is the peer's own bytes, and grouping by them would make a row of every random opening.

A record is identified by (`Source`, `StreamId`, `Seq`). auditd adds rows of its own, each identified by (`Source`, `StreamId`, `CheckKey`): two different events never share a key, and the same event processed again has the same one.

| `Type` | Written when | Attributes |
|---|---|---|
| `audit.chain_break` | A record fails a check | `Breaks` (the kinds below), `Detail`, `RecordSeq`, `RecordType`, `LineHash` |
| `audit.gap` | Records cannot be read | `FirstSeq`, `LastSeq`, `Reason` = `expired` (the source no longer holds them) or `write_error` (the source lost them, and said so) |
| `audit.stream_changed` | The source started a new stream | `PrevStreamId`, `RecordSeq` (the last `Seq` applied of the old one) |
| `audit.unstorable` | The HTCondorDB refused a record three times | In the record's place: its `Seq`, `LineHash`, `RecordType`, and the refusal in `Error`. A check row the HTCondorDB refuses is stored the same way, keeping its `Type` and `CheckKey`, with `Unstorable = true`. |

**`audit_sources`** (mutable, keyed by `Source`). One row per source:

- identity: `Address`, `Host`, `Subsys`, `DaemonName`, `Static`;
- status: `State` (`connecting`, `catching_up`, `following`, `error`, `duplicate`, `absent`), `DuplicateOf`, `Connected`, `LagRecords`, `LastError`, `LastErrorTime`, `LastConnected`, `UpdateTime`;
- the cursor: `StreamId`, `AppliedSeq`, `LastLineHash` (the next record's expected `PrevHash`), `RotationSeq`, `RotationExpectStart`, `FileFirstSeq`, `FileHashState` (the open file's hash so far), `HeadSeq`, `OldestSeq`, `LastRecordTime`;
- counts: `Records`, `Gaps`, `GapRecords`, `ChainBreaks`, `StreamChanges`; and the events the source counted in its `audit.dropped` records without recording them: `RateLimited` (kept out by its rate limit), `QueueDropped` (dropped by its full queue) and `WriteLost` (lost to failed writes).

### Delivery

auditd stores each record before it advances the cursor; the HTCondorDB makes each append durable before it answers. The cursor row is written every `AUDITD_STATE_INTERVAL` and at shutdown. After a restart, auditd reads the cursors back, moves each up to the last record the archive holds of that source's stream, and resumes from there, so nothing is stored or checked twice. A lost cursor row replays the source's whole journal, and the archive skips what it holds.

A request the HTCondorDB refuses, or one that times out, fails only that source's read, which is retried with backoff; the shared connection is dialed again only when it fails, or after three calls in a row time out. A record refused three times is stored as an `audit.unstorable` row, so the source can go on.

A read that delivers neither records nor a keepalive for 90 seconds (three of the source's keepalive intervals) is ended and opened again. Every read that ends without progress, a stream change included, waits a backoff that doubles up to 30 seconds.

auditd assumes it is the archive's only writer. Run one auditd per HTCondorDB.

## Checks

For each record, as it arrives:

- `PrevHash` is the SHA-256 of the previous line (of the stream id, for `Seq` 1);
- `Seq` is one more than the previous record's;
- a rotation's `RotationSeq` is one more than the last, and the next file opens with the same one;
- a closing rotation record's `FirstSeq` is the file's first record, its `LastSeq` is its own `Seq`, and its `FileHash` is the hash of the file's lines (when the whole file was read).

A failed check writes an `audit.chain_break` row and counts it, and ingestion continues with the next record. A record repeating a `Seq` already stored is reported and not stored again.

These are expected, and are not breaks:

- the read starts before the oldest record the source keeps: an `audit.gap` row with `Reason = "expired"`;
- an `audit.discontinuity` record with `Found = "write_error"` whose `LostFirstSeq`-`LostLastSeq` is exactly the missing range: an `audit.gap` row with `Reason = "write_error"`;
- the source started a new stream: an `audit.stream_changed` row, and the cursor moves to `Seq` 1 of the new stream.

After an expired gap, the next file's `RotationSeq` starts the rotation checks afresh.

A header whose fields do not fit together, or do not fit the read (a `Gap` that does not start at the requested `Seq` or does not end just before `OldestSeq`, `OldestSeq` past `HeadSeq`+1 or past the requested `Seq` with no gap, `HeadSeq` behind the records already applied), is refused: nothing is stored, and the source is read again after a backoff.

## Lag, metrics and the log

Lag is counted in records: the newest `Seq` the source has reported minus the applied `Seq`. While a read is open, that is the latest header's `HeadSeq` or the newest record received; each header replaces the last. Between reads, the collector ad's `AuditSeqHead` counts too.

| Metric | |
|---|---|
| `auditd_lag_records{source}` | Lag, per source. |
| `auditd_records_total{source}` | Records applied. |
| `auditd_chain_breaks_total{source}` | Records that failed a check. |
| `auditd_gaps_total{source}`, `auditd_gap_records_total{source}` | Gaps, and the records in them. |
| `auditd_stream_changes_total{source}` | New streams. |
| `auditd_connected{source}` | 1 while a read is open. |
| `auditd_sources{state}` | Sources by state, `duplicate` included. |
| `auditd_rejected_sources_total{reason}` | Collector ads not followed (`host_mismatch`, `name_mismatch`, `ambiguous`, `no_address`), per discovery pass. |
| `auditd_duplicate_sources` | Discovered sources in the last discovery pass at a static source's address. |
| `auditd_unstorable_total{source}` | Rows the HTCondorDB refused, stored as stand-ins. |

Every `AUDITD_STATUS_INTERVAL`, and at shutdown, the log gets a line such as:

```
status: 12 sources, 11 following, 1 error; 48211 records, 0 chain breaks, 0 gaps; lag 3 records (most: SCHEDD/ap9.example.org, 3)
```

## Summaries

auditd keeps per-period summaries of the `audit` archive. They hold counts and first and last seen, and are kept longer than the raw records (`AUDITD_SUMMARY_MAX_AGE`). Raw records keep the exact timeline, error text and details.

| Table | One row per | Holds |
|---|---|---|
| `audit_hourly` | hour, `Type`, `Outcome`, `Reason`, `Subsys`, `Host`, `OpeningProtocol` | `Records`; `RateLimited` (events counted in `audit.dropped` records, not recorded); and `Events` (records weighted by `SampleWeight`, plus `RateLimited`) |
| `audit_peer_daily` | day, `PeerHost` | `Records`, `Failures`, `Denials`, `First`, `Last`, `RateLimited`; `Counts` by `Type`, `Outcome` and `Reason`, each with its `Records` and `RateLimited`; `Openings`, failed handshakes by `OpeningProtocol`; `Identities` seen from the peer |
| `audit_identity_daily` | day, `Identity`, `EstablishedBy` | the same totals; `Counts` by `Type` and `Outcome`; `Peers` and `Daemons` (sources) |
| `audit_credential_daily` | day, `CredKey` | the totals; `Issuer`, `Subject`, `KeyId`, `Jti`, `CertSHA256`, `CertSubject`; `Hosts`, `Daemons`, `Users` |
| `audit_session_index` | day, `SessionRef` | the totals; `Identity`; `CreatingPeer`; `Peers`; `Daemons`; `Resumptions`, `ResumeFailures`; `Ended`, `EndedReason`; `ResumedElsewhere` and `ElsewherePeers` |
| `audit_actor_daily` | day, `Actor`, `OnBehalfOf`, `Type` of `app.*` events | the totals (`Failures` and `Denials` by `Outcome`); `Targets` |
| `audit_rollup_state` | summary table, and the watermark | progress: `Pending` periods, `CoveredThrough`, `LastRun`, `LastError`, `Skipped`, `Version`; `IngestedThrough` |

- Periods are UTC hours and days; `Period` is the start, Unix seconds. `First` and `Last` are event times, Unix nanoseconds. Name lists (`Peers`, `Users`, ...) hold at most 64 names, sorted, with `Truncated` set when there were more.
- **Identities.** A record names the identity authentication established (`Identity`: `User`, else `AuthenticatedAs`), with `EstablishedBy` `authentication`; a record with none names the `Actor` an application gave, with `EstablishedBy` `actor`. A name established both ways has a row for each. The events filter `identity` selects records by the same rule, and `establishedBy` narrows it to one way. `failed-auth -by user` counts only identities authentication established.
- A session active on several days has a row per day; a query joins them. `CreatingPeer` is the peer of an inbound `session.created`, else the `SessionPeer` of an inbound `session.resumed`. `ResumedElsewhere` is set when an inbound `session.resumed` came from a host other than `SessionPeer` (or the creating peer).
- **Catch-up and idempotence.** A period is recomputed whole from the archive and its rows replaced. Each run finds the periods holding rows stored since the last run (by `IngestTime`, less 10 minutes for appends in flight) and adds them to the pending set in `audit_rollup_state`; pending periods are recomputed newest first, at most 96 per table per run. The open period is recomputed whenever records arrive; a closed one only when records for it arrive late, as when a source is caught up after downtime. A restarted auditd carries on from `audit_rollup_state`.
- A pending period that starts before `AUDITD_MAX_AGE` and already has rows is not recomputed (it is logged and counted in `Skipped`): the archive may no longer hold all of it.
- **Redefined tables.** A table whose rows an upgrade defines differently has a higher version than its `Version` in `audit_rollup_state`. The first run after the upgrade makes every period the archive holds pending for that table, logs it, and recomputes them as above, newest first, 96 periods a run. Periods the archive no longer holds keep the rows of the earlier definition, and so does the oldest period it holds, when it has rows: records before it may have been evicted (by `AUDITD_MAX_AGE`, `AUDITD_MAX_BYTES` or retention set on the HTCondorDB), so recomputing it could replace complete rows with partial ones. It is logged and counted in `Skipped`. A stored `Version` above the running auditd's is written back as its own, so an auditd rolled back and upgraded again recomputes. Version 1 of `audit_identity_daily` adds the identities applications named (`EstablishedBy` `actor`); its earlier rows, without `EstablishedBy`, are read as `authentication`.
- `CoveredThrough` is the start of the last run that left nothing pending. Records stored since are not in the summaries yet.
- **Rate-limited events.** A source records failures and denials of unauthenticated peers at a limited rate per peer host and `Reason`, and counts the rest in `audit.dropped` records (`Reason` `rate_limited`) naming the peer. The summaries count those events as having occurred: in `audit_hourly` by their `Type` and `Reason` (`Outcome` `denied` for `authz.denied`, else `failure`), and in `audit_peer_daily` in the peer's `Failures`, `Denials` and `Counts`, with `RateLimited` saying how many were not recorded. The `audit.dropped` records themselves are not among a peer's `Records`. They are counted in the period of the `audit.dropped` record's `Time`, each once: the archive holds each record once, however often a source is read. Their opening bytes were not kept, so they have no `OpeningProtocol`. Peers past the number a source tracks share one count under the peer `*`.

### Summaries or raw records

Each windowed query in `htcondor-audit-query` and the `query` package reads summaries when the window has no start, starts before `AUDITD_MAX_AGE`, or is longer than 48 hours; raw records otherwise. `-mode raw` or `-mode summary` forces either. Each result says which it read, the window it answered (whole days for a summary), and the summary's `CoveredThrough`.

| Question | Summaries | Raw records only |
|---|---|---|
| Who failed to authenticate, from where, how often | `failed-auth`, `peers`, `identities` | the error text of each failure (`search -field error`) |
| Where a credential was used, by whom | `credential`: uses, hosts, daemons, users, first and last | per daemon, type and outcome |
| A session's history | `session`: first and last, peers, daemons, resumptions, how it ended | the timeline, record by record |
| Which sessions, which credentials | `sessions`, `credentials` | |
| The records themselves | | `events`, a page at a time; `record`, one whole |
| Sessions resumed from another host | `resumed-elsewhere` | |
| Who acted on behalf of whom | `actors`: outcomes, targets | `Details` |
| Anything by text | | `search` |

### Computed by auditd, not by HTCondorDB schedules

HTCondorDB's scheduled roll-ups (`CREATE SCHEDULE ... AS INSERT ... SELECT`) do not fit:

- a schedule runs over a WRITE session with no identity, so it cannot write a table `HTCONDORDB_TABLE_<NAME>_OWNER` gives to auditd, and `CREATE SCHEDULE` refuses an owned target;
- `CREATE SCHEDULE` needs ADMINISTRATOR, and auditd needs only WRITE;
- an `INSERT ... SELECT` rewrites one row per group; the bounded name lists, the session index and `ResumedElsewhere` are built from several aggregates;
- a schedule recomputes a fixed trailing window, so records that arrive later than the window are never counted, and it never removes rows.

auditd computes the summaries itself with dbrpc server-side aggregates, and writes them as their owner.

## Full-text search

The `audit` archive is created with full-text indexes:

| Index | Attributes |
|---|---|
| error | `Error` |
| identity | `User`, `AuthenticatedAs`, `Actor`, `OnBehalfOf`, `Target`, `Subject`, `Peer` |
| credential | `CredIssuer`, `CredSubject`, `CredKeyId`, `CredJti`, `CredCertSHA256`, `CredCertSubject`, `CredCertIssuer` |
| `*` | every string attribute, for `textMatchAll` |

`htcondor-audit-query search` uses `textMatch` over one set (`-field identity|credential|error`) or `textMatchAll` (`-field all`, the default). A query is words that must all match: `word`, `prefix*`, `"a phrase"`, `-excluded`. Words are runs of letters and digits, compared lowercased, so `alice@pool` is `alice` and `pool`.

Requirements:

- The HTCondorDB must be built with a classad version that has `textMatch` and archive text indexes (github.com/PelicanPlatform/classad after v0.51.0). dbrpc advertises no feature for it; the query tool asks the server with a constraint that only a server with `textMatch` evaluates to true. Against an older server, `search` prints that it is unavailable and why.
- An archive created before the indexes existed lacks them, and searches scan. auditd checks at startup: it adds missing indexes when it holds ADMINISTRATOR or DAEMON, and otherwise logs them. An operator with ADMINISTRATOR adds them with `htcondor-audit-query text-indexes -add` (the dbrpc admin action `index.add.text`).

## Inventory

With `COLLECTOR_HOST` set, auditd snapshots the pool's daemon ads every `AUDITD_INVENTORY_INTERVAL`: masters, schedds, collectors, negotiators, startds (the `StartDaemon` ad, else the first static or partitionable slot), generic ads, and any ad that publishes `AuditStreamId`.

**`inventory`** (mutable, keyed by `Key` = `<Subsys>/<daemon name>`). One row per daemon: `Name`, `MyType`, `Subsys`, `Machine`, `MyAddress`; `CondorVersion` and `CondorPlatform`, with `Version`, `BuildID` and `BuildDate` parsed from the first; `OS` (`OpSysAndVer`, else the platform's) and `Arch`; `OpSysName`, `KernelVersion`; for Go daemons `Go`, `GoStack`, `GolangHTCondorVersion`, `CedarVersion`, `ClassAdVersion`, `DaemonModule`; `DaemonStartTime`; `AuditStream` and `AuditStreamId`; `Present`, `FirstSeen`, `LastSeen`, `UpdateTime` (Unix seconds).

A Go daemon's `Version` is the HTCondor version it is compatible with; its own is `GolangHTCondorVersion`.

**`inventory_changes`** (archive). One row per change: `Time` (Unix seconds), `Kind` (`appear`, `disappear`, `version`, `os`), `Key`, `Name`, `Subsys`, `Machine`, and for a change the `Attribute` and its `Before` and `After` values. Version changes compare `CondorVersion`, `GolangHTCondorVersion`, `CedarVersion`, `ClassAdVersion` and `DaemonModule`; OS changes `OS`, `Arch` and `KernelVersion`. The first snapshot into an empty inventory marks its appearances `Baseline`. A collector query that fails changes nothing. Each change carries a `ChangeKey` and is stored once, so a snapshot repeated after a failure adds nothing.

Filters (`htcondor-audit-query versions`) are terms that must all hold:

| Term | Matches |
|---|---|
| `condor<24.0.5` | a version condition; operators `= != < <= > >=` |
| `condor:24.0` | a version prefix, by component: 24.0.x |
| `go>=v0.30`, `cedar:0.7`, `classad<0.51` | Go component versions (`go` is `golang-htcondor`) |
| `os:el8`, `os=ubuntu22` | the OS, lowercased; `el<N>` is any Enterprise Linux N |
| `arch=aarch64`, `subsys=schedd`, `type=scheduler` | |
| `ap1` | anything else: a substring of the name, machine, address, type, OS or a version |

A daemon that does not publish a version a term names (a C++ daemon has no `go` version) is listed apart as unknown.

`coverage` lists present daemons whose trail auditd does not have: `no_stream` (no `AuditStreamId`: a C++ daemon, which serves no `AUDIT_READ`), `no_source` (a stream, and no source at its address or reading it: a source is matched by address, else by the stream its cursor reads, so a static source listed at a Kubernetes Service's address covers the pod whose `AuditStreamId` it reads), and `not_live` (a source that is not following, with its state and last error).

## Web interface, API and MCP

With `AUDITD_HTTP_ADDRESS` set, auditd serves on one HTTPS listener:

| Path | |
|---|---|
| `/` | The web interface: overview (failed authentication over time, openings by protocol, top peers by failures with their openings and rate-limited counts, sources, coverage gaps), events (raw records, newest first, filtered by window, type, outcome, host, source, subsystem, identity (and how it was established), peer, actor, session, credential or opening protocol; each row opens to the whole record, and a failed handshake's opening bytes show as hex, as ASCII and as the protocol read in them), openings (failed handshakes by opening protocol, and the peers that sent them), search, sessions and a session's timeline, credentials and one credential, identities and one identity (its sessions, credentials, peers, daemons and latest records), actors, sessions resumed elsewhere, inventory (versions with filters such as `condor<24.0.5`, coverage, changes) and sources. Identities, peers, sessions, credentials, hosts and sources link to the views filtered to them; filters are kept in the page's query string. Every table sorts by any column: a paged listing is sorted whole by the server, and the sort is kept in the query string with the filters; raw records (events, search, inventory changes) sort by time across pages, and by other columns within the page shown. Read-only. Every view says what it was read from: raw records, a summary (and the time it covers records through), or a table. |
| `/api/v1/<endpoint>` | JSON, one GET endpoint per `query.Querier` method: `failed-auth`, `failed-auth-trend`, `session`, `sessions`, `credential`, `credentials`, `sources`, `search`, `events`, `record`, `peers`, `openings`, `identities`, `actors`, `resumed-elsewhere`, `versions`, `coverage`, `changes`, `text-indexes`. Query parameters are the request's fields (`since=24h`, `by=user`, `limit=50`, ...); the answer is the result, `basis` included. Listings take `sort` (a column; the OpenAPI document lists each endpoint's, its default first) and `order` (`asc` or `desc`), applied before paging; a cursor holds only for the sort it came with. Raw records sort by `time` only. Times are RFC 3339, or durations back from now (`90m`, `24h`, `7d`, `2w`). A request the query refuses is 400; a failing HTCondorDB 502; past the deadline 504; too many queries running 503. |
| `/api/v1/openapi.json` | The API as an OpenAPI 3.1 document. |
| `/mcp` | MCP over Streamable HTTP: one read-only tool per endpoint (`failed_auth`, `session`, `search`, ...), with input schemas from the request fields and output schemas from the results. |
| `/auth/login`, `/auth/callback`, `/auth/logout`, `/auth/whoami` | Browser sign-in at the OpenID provider. |
| `/.well-known/oauth-protected-resource[/mcp]`, `/.well-known/oauth-authorization-server`, `/oauth2/*` | OAuth 2.1 for MCP clients (below). |
| `/healthz` | `ok`, unauthenticated. |

### Who gets in

Nobody anonymous. A browser signs in at the configured OpenID provider (authorization code with PKCE, a nonce, a verified ID token) and gets a session cookie (`__Host-auditd-session`: `Secure`, `HttpOnly`, `SameSite=Strict`). An MCP client follows the MCP authorization specification against auditd: protected resource metadata (RFC 9728), authorization server metadata (RFC 8414), dynamic client registration (RFC 7591) or a client ID metadata document, authorization code with PKCE S256 and a resource indicator for `/mcp` (RFC 8707), and a bearer token that `/mcp` accepts only for itself. The user authorizing the client signs in at the same OpenID provider and confirms on a consent page.

Only identities in `AUDITD_WEB_ALLOWED_USERS`, or members of a group in `AUDITD_WEB_ALLOWED_GROUPS` (read from the `AUDITD_WEB_OIDC_GROUPS_CLAIM` claim), get in; anyone else gets 403. The policy is checked at sign-in, on every request, and on every token refresh.

A sign-in's claims are the ID token's, plus userinfo's where the ID token lacks one. The username is the `AUDITD_WEB_OIDC_USERNAME_CLAIM` claim, and a sign-in without it is refused. `AUDITD_WEB_OIDC_REQUIREMENTS` is a ClassAd expression over the claims, as `HTTP_API_OAUTH2_REQUIREMENTS` is for the HTCondor API server; with it set, only a sign-in for which it is true gets in. A claim the provider did not send is `UNDEFINED`, which refuses. For example, CILogon sign-ins from UW–Madison only:

```conf
AUDITD_WEB_OIDC_REQUIREMENTS = idp == "https://login.wisc.edu/idp/shibboleth"
```

Every use is recorded in auditd's own audit journal as an application event, so the audit trail's readers are themselves audited (collect auditd's journal as a static source to keep these in the HTCondorDB too):

| `Type` | When |
|---|---|
| `app.auditd.web.login`, `app.auditd.web.logout` | A browser signs in or out. A sign-in's `Details` hold the user's `Groups` and the names of the `Claims` the provider sent (not their values). |
| `app.auditd.web.denied` | An identity the policy or the requirements do not admit is refused (sign-in, request, or token refresh). |
| `app.auditd.web.login_failed` | A sign-in at the provider did not complete. |
| `app.auditd.web.view` | A page of the web interface is opened (`Subject` is the page). |
| `app.auditd.web.query` | An API request (`Subject` is the endpoint; `Details` hold the parameters, the status and the time taken). |
| `app.auditd.mcp.call` | An MCP tool call (likewise, with the client's id). |
| `app.auditd.mcp.grant` | A user authorizes an MCP client (`Outcome` `success`) or declines (`denied`). |

`Actor` is the user's name, `Peer` the client's address.

Sessions, registered MCP clients and grants are kept in memory: restarting auditd signs everyone out, and MCP clients authorize again.

### Containment

The web tier runs in auditd's process. It reaches the HTCondorDB only through `query.Querier` (a test fails if the web packages import anything else of this module), on a connection of its own, with a deadline on every request (`AUDITD_WEB_REQUEST_TIMEOUT`) and at most `AUDITD_WEB_MAX_QUERIES` queries at once. A slow or failing web request does not hold up collection, which writes on its own connections (a test floods the API with stalled and failing queries while records are collected). The web tier uses auditd's identity at the HTCondorDB: auditd's WRITE grant is not narrowed for it, so its safety rests on the code reading only through `query`.

### At the OpenID provider

Register a confidential client whose redirect URI is `<AUDITD_WEB_PUBLIC_URL>/auth/callback`, allowed the scopes in `AUDITD_WEB_OIDC_SCOPES`, and releasing the groups claim if you use `AUDITD_WEB_ALLOWED_GROUPS`.

### Settings

Read at startup.

| Setting | Default | |
|---|---|---|
| `AUDITD_HTTP_ADDRESS` | | `host:port` to serve on. Unset: no listener; auditd collects only. |
| `AUDITD_WEB_PUBLIC_URL` | required | The `https://` origin users and MCP clients reach auditd at, no path. It is the OAuth issuer, and `/mcp` under it is the protected resource. |
| `AUDITD_WEB_TLS_CERT`, `AUDITD_WEB_TLS_KEY` | | A certificate and key to serve TLS with. Unset (both): plain HTTP, for a reverse proxy that terminates TLS in front of auditd; bind `AUDITD_HTTP_ADDRESS` to an address only the proxy reaches. |
| `AUDITD_WEB_TRUSTED_PROXIES` | | Addresses or CIDRs of reverse proxies whose `X-Forwarded-For` is believed, for the client address in the journal and in rate limits. |
| `AUDITD_WEB_OIDC_ISSUER` | required | The OpenID provider's issuer URL. |
| `AUDITD_WEB_OIDC_CLIENT_ID` | required | auditd's client at the provider. |
| `AUDITD_WEB_OIDC_CLIENT_SECRET_FILE` | required | A file holding the client secret. Refused when other users can read it. |
| `AUDITD_WEB_OIDC_SCOPES` | `openid profile email` | Scopes requested at the provider. |
| `AUDITD_WEB_OIDC_USERNAME_CLAIM` | `preferred_username` | The claim that names a user. A sign-in without it is refused. `AUDITD_WEB_ALLOWED_USERS` matches it. |
| `AUDITD_WEB_OIDC_GROUPS_CLAIM` | `groups` | The claim holding a user's groups, from the ID token or else userinfo. |
| `AUDITD_WEB_OIDC_REQUIREMENTS` | | A ClassAd expression over the sign-in's claims that must be true for anyone to get in. A malformed one stops auditd at startup. |
| `AUDITD_WEB_ALLOWED_USERS` | | User names that may get in (comma or space separated; case is ignored). |
| `AUDITD_WEB_ALLOWED_GROUPS` | | Groups whose members may get in (exact). With neither set, auditd does not start. |
| `AUDITD_WEB_SESSION_LIFETIME` | `8h` | How long a browser session lasts. |
| `AUDITD_WEB_ACCESS_TOKEN_LIFETIME` | `1h` | MCP access tokens. |
| `AUDITD_WEB_REFRESH_TOKEN_LIFETIME` | `7d` | MCP refresh tokens, and the longest a grant lasts before its user signs in again. |
| `AUDITD_WEB_REQUEST_TIMEOUT` | `60s` | Deadline of one API request or tool call. |
| `AUDITD_WEB_MAX_QUERIES` | `4` | API requests and tool calls that may query the HTCondorDB at once; more wait, and fail with 503 at their deadline. |

The HTCondorDB is the one auditd writes (`AUDITD_HTCONDORDB`), read with auditd's identity. `AUDITD_MAX_AGE` tells the queries how far back raw records reach.

```conf
AUDITD_HTTP_ADDRESS = 0.0.0.0:8443
AUDITD_WEB_PUBLIC_URL = https://audit.example.org:8443
AUDITD_WEB_TLS_CERT = /etc/pki/tls/certs/audit.example.org.crt
AUDITD_WEB_TLS_KEY = /etc/pki/tls/private/audit.example.org.key
AUDITD_WEB_OIDC_ISSUER = https://cilogon.org
AUDITD_WEB_OIDC_CLIENT_ID = cilogon:/client_id/1234
AUDITD_WEB_OIDC_CLIENT_SECRET_FILE = /etc/condor/auditd-oidc-secret
AUDITD_WEB_OIDC_SCOPES = openid email profile org.cilogon.userinfo
AUDITD_WEB_OIDC_GROUPS_CLAIM = isMemberOf
AUDITD_WEB_ALLOWED_GROUPS = CO:COU:Security:members:active
```

## htcondor-audit-query

```
htcondor-audit-query [-db ADDR] [-token FILE] [-timeout DUR] [-json] COMMAND [ARGS]
```

| Command | |
|---|---|
| `failed-auth [-since 24h] [-by peer\|user]` | Failed handshakes (`handshake.failed`), failed authentication attempts (`auth.attempt`, `Outcome = "failure"`) and refused commands (`authz.denied`), by peer host or by identity, rate-limited events included (and counted apart); by peer, failed handshakes by opening protocol. |
| `session <SessionRef>` | One session's records across daemons, oldest first, and its summary. |
| `credential <jti\|cert-sha256\|CredKey> [-since 0]` | Where a token or certificate was used: uses, hosts, daemons, users, first and last; from raw records, by daemon, type and outcome too. |
| `sources` | The `audit_sources` table. |
| `search <query> [-since 0] [-type T,...] [-field all\|identity\|credential\|error]` | Full-text search, newest first. |
| `peers [-since 24h] [-peer HOST]` | Per peer host: records, failures, denials, rate-limited, first and last, openings by protocol, identities. |
| `openings [-since 24h] [-protocol P] [-peer HOST]` | Failed handshakes of clients that do not speak CEDAR, by the protocol of their opening bytes: totals, and per peer host. |
| `identities [-since 24h] [-identity ID] [-established-by authentication\|actor]` | Per identity, and how it was established (authentication, or an application's actor): records, failures, denials, peers, daemons. |
| `actors [-since 24h] [-actor A] [-on-behalf-of B]` | `app.*` events by actor, the identity acted for, and type. |
| `resumed-elsewhere [-since 24h]` | Sessions resumed from a host other than the one that created them. |
| `versions [FILTER...] [-absent]` | Inventory daemons matching a filter, and counts by version. |
| `coverage` | Present daemons whose audit trail is not collected. |
| `changes [-since 0] [-kind K] [-daemon NAME]` | Inventory changes, newest first. |
| `text-indexes [-add]` | The `audit` archive's text indexes; `-add` adds the missing ones. |
| `export -recipient L -policy F -out DIR [-since 24h] [-until 0] [-asn F]... [-dry-run]` | A de-identified snapshot for someone outside the site (see Exports). |
| `reidentify -export ID [-reason TEXT] PSEUDONYM...` | The values an export's pseudonyms stand for; each lookup is recorded first. |
| `exports` | The exports made, newest first. |

Every command takes `-json`. Windowed commands take `-since` and `-until` (durations back from now; `-since 0` is everything) and `-mode auto|raw|summary`; long results take `-limit` and `-cursor` (the cursor a page prints). Flags may follow the arguments. `-db` defaults to `AUDITD_HTCONDORDB`, then the local HTCondorDB.

The `query` package's `Querier` is the API behind these commands: one method per command, each taking a request struct and returning a JSON-ready result with a `Basis` (what was read, the window, why) and, for long results, a page cursor. User input reaches constraints only as quoted string literals.

## Exports

`htcondor-audit-query export` writes a snapshot of the records a policy selects, de-identified for someone outside the site:

```sh
htcondor-audit-query export -policy honeypot-export-policy.yaml -recipient univ-x-lab \
    -since 7d -out /srv/exports/univ-x-2026-12 \
    -asn ip2asn-v4.tsv -asn ip2asn-v6.tsv.gz -dry-run
```

It writes, into a directory that must not exist or be empty:

- `records.jsonl`: one JSON object per record, oldest first, holding only the attributes the policy keeps, pseudonymizes, truncates or derives.
- `manifest.json`: the export id, recipient, window, the policy's rules and SHA-256 (its source names and internal networks withheld), the enrichment datasets, a schema (each attribute, its treatment, and the record types it appears in) and counts.
- `REVIEW.txt`: for a person to read before the export leaves the site: the sources and record types exported, record counts, each attribute and its treatment, the distinct peers in the clear, truncated, pseudonymized and excluded, the pseudonyms by class, what was dropped, and, flagged loudly with sample values, any free-text attribute the policy allowlists.

`-dry-run` writes `REVIEW.txt` only, and touches no table. A real export stores its pseudonym mapping and its `audit_exports` row before it puts `records.jsonl` in place; if they cannot be stored, no records file is left.

### Policy

A policy is YAML (or JSON). `examples/honeypot-export-policy.yaml` exports the `ospoolccb2` honeypot CCB's records.

```yaml
version: 1
select:                      # which records: every attribute must match
  Source: [ospoolccb2]       # required: the auditd source names
  Type: [handshake.failed, "app.ccb.*"]   # optional; "*" ends a prefix
addresses:
  non_attacker: truncate     # or pseudonymize
  internal_networks: [128.104.0.0/16]     # added to the defaults
  exclude_internal_peers: true
attributes:                  # for every record type
  Time: keep
  Peer: {action: address, enrich: true}
  User: {action: pseudonymize, class: user, keep_values: [unauthenticated@unmapped]}
  Details.Op: keep           # a path into a nested ad
  Error: drop
by_type:                     # per record type, over attributes
  "app.ccb.request":
    Subject: {action: keep, free_text: true, attacker_only: true}
```

- **`select`** names the records. `Source` is required, so no export takes the whole archive by default; further attributes (`Type`, or any other record attribute) narrow it. A record lacking a selected attribute is not selected. The selection is sent to the HTCondorDB as a constraint and checked again on every row read back.
- **Actions**: `keep`; `drop`; `pseudonymize` (with a `class`: `pseudonymize:user` for short); `truncate` (an address to its /24 or /48); `address` (the attacker rule, below). An attribute the policy does not name is dropped; so is one whose nested attributes are named but whose value is not an ad.
- **Free text**: `Error`, `Detail`, `Subject`, `Target`, and the `Details` attributes `Name`, `Error`, `Cause`, `Contact`, `ReturnAddress`, `ClaimedCCBID`, `Route` and `PriorHop` (plus the policy's `free_text` list) hold text a person or a peer wrote. Keeping one, or an ad holding one, needs `free_text: true`, and the review lists every one kept.
- **`attacker_only: true`** keeps a value only on records whose `Peer` is an attacker's, and drops it on every other.
- **`by_type`**: every entry whose pattern matches a record's type applies, least specific first (`*`, then longer prefixes, then the exact type). A rule on a path replaces the rules on paths that contain it or that it contains.
- **Pseudonyms** are `<class>:<16 random base32 characters>`, from `crypto/rand`, never derived from the value: consistent within one export, different in every other, so two exports cannot be joined on them.

**The attacker rule.** An address is kept in the clear only when it is outside the internal networks and never established an identity in any record of any source in the archive, at any time, not only in the window and not only in the selected sources: the `Peer` (or `SessionPeer`) of a record whose `Identity` names someone (`unauthenticated@*` and `anonymous@*` do not), or of an application event with an `Actor` that does not say it went unauthenticated (`Details.Authenticated = false`) and is not a CCB lockout record. Every other address gets `non_attacker`; a host name is pseudonymized as `host:`. The internal networks are RFC 1918, loopback, link-local, ULA and CGNAT, plus `internal_networks` (`default_internal_networks: false` drops the defaults). Kubernetes tcpSocket probes, `handshake.failed` with `Reason` `no_data` from node addresses, are internal; `exclude_internal_peers` leaves out every record whose `Peer` is internal, and the manifest and review count them.

**Enrichment.** `-asn` takes ip2asn datasets (`range_start range_end AS_number country_code AS_description`, tab-separated; IPv4, IPv6 or combined; `.gz` read through gzip). An `address` or `truncate` rule with `enrich: true` adds `<Name>ASN`, `<Name>Country` and `<Name>ASName`, looked up with the full address before it is truncated or pseudonymized. The manifest lists each dataset's name and SHA-256, and says the values describe each address as of the dataset's date, not the record's. Nothing is downloaded and no address is looked up anywhere else.

### Re-identification

```sh
htcondor-audit-query reidentify -export exp-20261212T150000Z-3f9a0c1d2e4b -reason "INC-123" user:mfrgg2lbnfxgq3dp
```

It reads `audit_export_pseudonyms` and prints each pseudonym's class and value. Each lookup (who, when, export, pseudonym, whether found, the reason) is appended to `audit_export_reidentifications` before anything is printed; if it cannot be, nothing is. `exports` lists the exports made.

### Tables

All three are archives, appended to only, with no retention: a mapping lasts as long as anyone may need to re-identify an export.

| Table | One row per | Attributes |
|---|---|---|
| `audit_exports` | export | `ExportId`, `Recipient`, `ExportTime`, `WindowStart`, `WindowEnd` (Unix seconds), `PolicySHA256`, `PolicyBase64` (the policy file), `DatasetsBase64`, `ManifestBase64` (JSON), `Records`, `Excluded`, `Pseudonyms`, `RunBy` (the identity the HTCondorDB authenticated), `RunByOSUser` |
| `audit_export_pseudonyms` | pseudonym issued | `ExportId`, `Recipient`, `Class`, `Pseudonym`, `ValueBase64`, `Value` (when old-ClassAd text can carry it: no backslash or control character), `ExportTime` |
| `audit_export_reidentifications` | lookup | `LookupTime`, `ExportId`, `Pseudonym`, `Found`, `Class`, `RunBy`, `RunByOSUser`, `Reason` |

An export whose `audit_exports` row is missing did not complete. The commands create the tables on first use.

## Development

```sh
make test          # go test -race ./...
make lint          # go vet and golangci-lint
make test-integration
```

`integration/` runs auditd, the summaries, the inventory and the queries against a real HTCondorDB process. It uses `AUDITD_TEST_HTCONDORDB` (a built `htcondordb` binary), else `AUDITD_TEST_HTCONDORDB_SRC` (an htcondordb checkout, which it builds), else `htcondordb` on the path; with none it skips and says so. Search is checked against an htcondordb with `textMatch`; against one without, the test checks that `search` reports it unavailable and logs which it saw. To build an htcondordb with full-text search before its own release carries it, build a copy against the classad version this module pins:

```sh
git clone https://github.com/htcondor/htcondordb /tmp/htcondordb-fts
cd /tmp/htcondordb-fts
CLASSAD=$(cd /path/to/golang-auditd && go list -m -f '{{.Version}}' github.com/PelicanPlatform/classad)
go get $(grep -o 'github.com/PelicanPlatform/classad[^ ]*' go.mod | sort -u | sed "s/\$/@$CLASSAD/")
go build -o /tmp/htcondordb-bin ./cmd/htcondordb
cd /path/to/golang-auditd && AUDITD_TEST_HTCONDORDB=/tmp/htcondordb-bin make test-integration
```

The web interface lives in `web/frontend` (Next.js static export, React, TypeScript, Tailwind): `make frontend-test` typechecks it and runs its component tests, `make frontend` builds it into `web/ui/dist`, and `cd web/frontend && npm run dev` serves it against an auditd at `AUDITD_DEV_BACKEND` (default `https://localhost:8443`).

The unit tests use a real dbrpc server over an in-process catalog (`internal/dbtest`) and a real journal served over `AUDIT_READ` (`internal/journaltest`).

### Layout

| Package | |
|---|---|
| `cmd/htcondor-auditd` | The daemon: settings, reconfigure, metrics endpoint. |
| `cmd/htcondor-audit-query` | The query tool. |
| `cmd/htcondor-audit-bridge` | The bridge daemon for C++ schedds. |
| `bridge` | The C++ audit log parser and follower. |
| `collect` | Discovery, one runner per source, `audit_sources` rows, metrics, status. |
| `ingest` | The checks, and the rows a line becomes. |
| `store` | The HTCondorDB connection, tables, de-duplicating archive writer, cursor codec. |
| `query` | The queries: `Querier`, one typed API for the CLI and other front ends. |
| `summary` | The summary tables: computing, catching up, retention, merging periods. |
| `inventory` | Collector snapshots, change detection, the version filter. |
| `dbconn` | Locating and dialing an HTCondorDB over CEDAR. |
| `export` | Export policies, the attacker rule, pseudonyms, enrichment, re-identification. |
| `web/api` | The endpoint table: the JSON API, the OpenAPI document and the MCP tools. |
| `web/auth` | Browser sign-in, the OAuth authorization server for MCP clients, the access policy. |
| `web/server` | The web tier: routes, sign-in in front of everything, the access records. |
| `web/ui`, `web/frontend` | The web interface, and its embedding. |

## Not yet

- auditd does not advertise itself to the collector, so its own journal is collected only when it is listed as a static source.
- Retention after the archive exists is changed on the HTCondorDB, not by auditd.
- Summary queries merge rows client-side: a year of `audit_identity_daily` for a large pool is read whole.
- The web tier's sessions and MCP grants are not persisted.
- One auditd per HTCondorDB: two would each assume they are the archive's only writer.
