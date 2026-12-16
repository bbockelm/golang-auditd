# golang-auditd

`htcondor-auditd` collects the audit journals of Go HTCondor daemons into an HTCondorDB, keeps summaries of them that outlast the raw records, and keeps an inventory of the pool's daemons. `htcondor-audit-query` answers common audit questions from what it collected, through the `query` package. With `AUDITD_HTTP_ADDRESS` set, auditd also serves those answers as a web interface, a JSON API and an MCP endpoint, behind sign-in at your OpenID provider. `htcondor-audit-bridge` turns a C++ condor_schedd's audit log into a journal auditd can collect.

## How it fits

```
  schedd ──── AuditLog ──┐
  collector ─ AuditLog ──┼── AUDIT_READ (CEDAR) ──▶ htcondor-auditd ── dbrpc (CEDAR) ──▶ HTCondorDB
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

### At each source: ALLOW_AUDIT

Name auditd's identity in `ALLOW_AUDIT` on every daemon it reads, and grant it READ there:

```conf
ALLOW_AUDIT = auditd@example.org
ALLOW_READ = $(ALLOW_READ) auditd@example.org
```

The identity is whatever auditd authenticates as. With `AUDITD_TOKEN_FILE`, it is the token's subject. A token limited to READ is enough:

```
condor_token_create -identity auditd@example.org -authz READ
```

A source whose `ALLOW_AUDIT` is unset, or that was built with golang-htcondor v0.37.0 or earlier, admits identities that hold DAEMON instead (`ALLOW_DAEMON`), and needs a token good for DAEMON. A refused read shows in `audit_sources` as `State = "error"`, with the daemon's refusal in `LastError`.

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
| `AUDITD_ASN_DOWNLOAD` | `true`, or `false` with `AUDITD_ASN_FILES` set | Download the RouteViews prefix-to-AS files (IPv4 and IPv6) from CAIDA and keep them current. See Networks. |
| `AUDITD_ASN_ORG_DOWNLOAD` | `AUDITD_ASN_DOWNLOAD`, or `false` with `AUDITD_ASN_ORG_FILE` set | Download CAIDA's AS Organizations file and keep it current. |
| `AUDITD_ASN_DIR` | `$(SPOOL)/htcondor-auditd-asn` | Where the downloads are kept, with the previous good copy of each and a state file. Must be an absolute path. With it unset and no absolute `SPOOL`, nothing is downloaded, and the log says so. |
| `AUDITD_ASN_URL_V4`, `AUDITD_ASN_URL_V6`, `AUDITD_ASN_ORG_URL` | CAIDA's | Mirrors of the dataset directories: `https://publicdata.caida.org/datasets/routing/routeviews-prefix2as`, `.../routeviews6-prefix2as` and `https://publicdata.caida.org/datasets/as-organizations`. A value that is not an http or https URL stops the downloads rather than falling back to CAIDA; what was downloaded before is still loaded. |
| `AUDITD_ASN_INTERVAL`, `AUDITD_ASN_ORG_INTERVAL` | `1d`, `1w` | How often each is checked for a newer file; at least `1h`. |
| `AUDITD_ASN_FILES` | | Prefix-to-AS files of your own (RouteViews `pfx2as` format, gzip-compressed or not), loaded with the downloaded ones. |
| `AUDITD_ASN_ORG_FILE` | | An AS Organizations file of your own (CAIDA `as-org2info` format), used instead of a downloaded one. |

Intervals and ages take seconds or a unit: `90`, `5m`, `2h`, `400d`, `1w`. Sizes take bytes or a unit: `10G`, `512M`. Booleans take `true` or `false`, `yes` or `no`, `t` or `f`, `1` or `0`, in any case. A value that does not parse is logged and the default is used. After the archive exists, change its retention on the HTCondorDB (`.retention audit ...`).

A reconfigure (`condor_reconfig`, SIGHUP) that changes any of these restarts collection; every source resumes from its cursor. The `AUDITD_ASN_*` settings are applied without a restart of collection: the files are loaded again, and the downloads restart if their settings changed.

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
ALLOW_AUDIT = auditd@example.org
ALLOW_READ = $(ALLOW_READ) auditd@example.org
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
| `PeerASNs`, `PeerASOrgs`, `PeerASCountries`, and the same for `SessionPeer` and `Subject` | The network of the address, as the data loaded when the row was stored had it: see Networks. |
| `ASNPrefixData`, `ASNOrgData` | The data files those came from. |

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
- counts: `Records`, `Gaps`, `GapRecords`, `ChainBreaks`, `StreamChanges`; and the events the source counted in its `audit.dropped` records without recording them: `RateLimited` (kept out by its rate limit), `QueueDropped` (dropped by its full queue) and `WriteLost` (lost to failed writes); and `ForgedNetworkAttrs`, the network attributes (see Networks) the source's records carried themselves, which auditd removed and logged.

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

## Networks

As auditd stores a record, it adds the network of each address the record holds: the autonomous systems (ASes) that originate the address in the RouteViews prefix-to-AS data, and the organization that holds each, with its country, in CAIDA's AS Organizations data. The addresses are:

- `Peer`: the other end of a connection; on an application event, the client's address;
- `SessionPeer`: the address a security session was created with;
- `Subject` on CCB lockout and trust records (`app.ccb.lockout.*`, `app.ccb.trust.*`) only, when it is an IP address or a CIDR prefix: the source a lockout is against, or a block of addresses. A prefix gets every AS that originates any part of it; one wider than a /16 (IPv4) or a /32 (IPv6) gets none, rather than a large part of the Internet's ASes in one row.

For each of them, `<A>`:

| Attribute | |
|---|---|
| `<A>ASNs` | The origin AS numbers, ascending, comma separated: `64496`, or `64496,64497` for a prefix several ASes announce. |
| `<A>ASOrgs` | The name of the organization holding each of those AS numbers, in the same order, separated by `;` (empty for one the data does not name), each with `%` written as `%25` and `;` as `%3B`: `Other GmbH;Quux%3B Ltd`. Absent when the data names none of them. (A string, not a ClassAd list: the HTCondorDB's projected reads do not return lists intact.) |
| `<A>ASCountries` | Each one's organization's country (ISO 3166), likewise: `DE;FR`. Absent when none is known. |

and once per row, when any of them is set, the data they came from:

| Attribute | |
|---|---|
| `ASNPrefixData` | The prefix-to-AS files, comma separated, each `<name>@<date>#<sha>`: CAIDA's file name (which carries its date), the date the data was made (UTC) and the first twelve hex digits of the file's SHA-256, for example `routeviews-rv2-20261209-1200.pfx2as.gz@2026-12-09#3fa1c2d4e5f6`. The previous copy of a download is named the same way. A file of your own is named by its own name and modification time. |
| `ASNOrgData` | The AS Organizations file, likewise. |

The attributes describe the address as routed when the record was stored, not as routed now: a row is never rewritten. An address no prefix covers, a host name, the `Subject` of any other record type (an `app.ccb.request`'s is what the requester asked for), and the addresses a peer wrote into `Details` (a CCB registration's return address, for one) get none. No name is looked up in DNS, and no address is sent anywhere: the only network traffic is the download of the datasets. The attributes are auditd's: any of them a source's record carries is removed (in any case, however many times it is written), counted in the source's `ForgedNetworkAttrs` and logged (a warning at most once an hour per source).

**The data.** auditd downloads the files itself (`AUDITD_ASN_DOWNLOAD`, on by default) into `AUDITD_ASN_DIR`, with golang-ccb's `asn` package, as htc-ccb does: the prefix-to-AS files daily, through each directory's `pfx2as-creation.log`, and the organizations file weekly, with conditional requests, a random time of day per host, backoff after failures (a `Retry-After` honoured up to one interval), checks of each file before it replaces the last (it must decompress and parse, and not shrink to under half), and the previous good copy kept. The requests say only `htcondor-auditd/<version> (+https://github.com/bbockelm/golang-auditd)`. The files on disk are loaded at startup, so a restarted auditd does not wait for the network; each new download is loaded as it is installed. `AUDITD_ASN_FILES` and `AUDITD_ASN_ORG_FILE` name files of your own, for a host with no route to CAIDA or a mirror; they are read again on a reconfigure when they changed. A mirror URL that cannot be used stops the downloads, and the files already downloaded are still loaded.

With no data yet, records are stored without the attributes and the log says so once; records stored before the data arrived are not filled in afterwards (rows of the archive are appended, never rewritten).

The download directory must be a real directory (not a symbolic link) owned by auditd's user and not writable by its group or others; auditd creates it if its parent exists. `condor_preen` removes what it does not know from `SPOOL`. The packaged `htcondor-auditd.conf` names the default directory:

```conf
VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) htcondor-auditd-asn
```

and auditd logs a warning at startup and on reconfigure when `VALID_SPOOL_FILES` does not cover its directory in `SPOOL` (matched as `condor_preen` does: case included, `*` the only wildcard).

**Sharing htc-ccb's directory.** On a host that also runs htc-ccb as the same user, point auditd at htc-ccb's directory and the two share one copy of the data and one daily fetch:

```conf
AUDITD_ASN_DIR = $(SPOOL)/htc-ccb-asn
```

The files and the state file have the same names and format in both. A lock on the directory lets one process download at a time; the other skips a check that the first made within half an interval, and loads what it installed. Both must run as the user that owns the directory.

**Queries.** `events` takes `asn` (`AS64496` or `64496`: records whose peer that AS originates, alone or with others; several, comma separated: records whose peer's network is exactly those) and `asOrg` (an organization holding any part of the peer's network, by its whole name, case ignored). `peers` takes `asn` likewise, and each peer row carries the network its latest record named (`ASNs`, `ASOrgs`, `ASCountries` in `audit_peer_daily`). `networks` groups the peers by their `ASNs`: records, failures, denials, first and last, the peers; `asn` and `asOrg` (part of an organization's name) narrow it. The web interface has a Networks view, and the events view shows each peer's network and filters by it; the MCP tools follow the endpoints.

**Sharing outside the site.** The AS numbers come from the RouteViews prefix-to-AS data; the organization names and countries from CAIDA's AS Organizations data. Both are used under CAIDA's Acceptable Use Agreement for publicly accessible datasets, a limited, non-exclusive and non-transferable license that asks publications using the data to cite it and to be reported to CAIDA (https://www.caida.org/catalog/datasets/publications/report-publication), and says nothing about passing the data on. So a de-identified export for someone outside the site carries the AS numbers (`<A>ASNs`, `ASNPrefixData`) of the addresses it exports, and leaves the organization names and countries (`<A>ASOrgs`, `<A>ASCountries`, `ASNOrgData`) out unless the person exporting asks for them explicitly (`ingest.ExportNetwork`). An export that carries any of them carries CAIDA's citation (`asndata.Citation`):

```
Routeviews Prefix to AS mappings Dataset for IPv4 and IPv6, https://www.caida.org/catalog/datasets/routeviews-prefix2as/
The CAIDA UCSD AS to Organization Mapping Dataset, <date range used>, https://www.caida.org/data/as_organizations/
```

with the date range of the files the exported records name.

## Summaries

auditd keeps per-period summaries of the `audit` archive. They hold counts and first and last seen, and are kept longer than the raw records (`AUDITD_SUMMARY_MAX_AGE`). Raw records keep the exact timeline, error text and details.

| Table | One row per | Holds |
|---|---|---|
| `audit_hourly` | hour, `Type`, `Outcome`, `Reason`, `Subsys`, `Host`, `OpeningProtocol` | `Records`; `RateLimited` (events counted in `audit.dropped` records, not recorded); and `Events` (records weighted by `SampleWeight`, plus `RateLimited`) |
| `audit_peer_daily` | day, `PeerHost` | `Records`, `Failures`, `Denials`, `First`, `Last`, `RateLimited`; `Counts` by `Type`, `Outcome` and `Reason`, each with its `Records` and `RateLimited`; `Openings`, failed handshakes by `OpeningProtocol`; `Identities` seen from the peer; `ASNs`, `ASOrgs`, `ASCountries`, the peer's network as its latest record of the day named it (see Networks) |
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
| `/` | The web interface: overview (failed authentication over time, openings by protocol, top peers by failures with their openings and rate-limited counts, sources, coverage gaps), events (raw records, newest first, filtered by window, type, outcome, host, source, subsystem, identity (and how it was established), peer, the peer's AS number or network holder, actor, session, credential or opening protocol; each row opens to the whole record, and a failed handshake's opening bytes show as hex, as ASCII and as the protocol read in them), openings (failed handshakes by opening protocol, and the peers that sent them), networks (peers grouped by their origin ASes), search, sessions and a session's timeline, credentials and one credential, identities and one identity (its sessions, credentials, peers, daemons and latest records), actors, sessions resumed elsewhere, inventory (versions with filters such as `condor<24.0.5`, coverage, changes) and sources. Identities, peers, sessions, credentials, hosts and sources link to the views filtered to them; filters are kept in the page's query string. Every table sorts by any column: a paged listing is sorted whole by the server, and the sort is kept in the query string with the filters; raw records (events, search, inventory changes) sort by time across pages, and by other columns within the page shown. Read-only. Every view says what it was read from: raw records, a summary (and the time it covers records through), or a table. |
| `/api/v1/<endpoint>` | JSON, one GET endpoint per `query.Querier` method: `failed-auth`, `failed-auth-trend`, `session`, `sessions`, `credential`, `credentials`, `sources`, `search`, `events`, `record`, `peers`, `networks`, `openings`, `identities`, `actors`, `resumed-elsewhere`, `versions`, `coverage`, `changes`, `text-indexes`. Query parameters are the request's fields (`since=24h`, `by=user`, `limit=50`, ...); the answer is the result, `basis` included. Listings take `sort` (a column; the OpenAPI document lists each endpoint's, its default first) and `order` (`asc` or `desc`), applied before paging; a cursor holds only for the sort it came with. Raw records sort by `time` only. Times are RFC 3339, or durations back from now (`90m`, `24h`, `7d`, `2w`). A request the query refuses is 400; a failing HTCondorDB 502; past the deadline 504; too many queries running 503. |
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
| `peers [-since 24h] [-peer HOST] [-asn ASN]` | Per peer host: records, failures, denials, rate-limited, first and last, openings by protocol, identities, network. |
| `networks [-since 24h] [-asn ASN[,ASN...]] [-org TEXT]` | Peer activity by the peers' networks (origin ASes, and the organization and country holding them). |
| `openings [-since 24h] [-protocol P] [-peer HOST]` | Failed handshakes of clients that do not speak CEDAR, by the protocol of their opening bytes: totals, and per peer host. |
| `identities [-since 24h] [-identity ID] [-established-by authentication\|actor]` | Per identity, and how it was established (authentication, or an application's actor): records, failures, denials, peers, daemons. |
| `actors [-since 24h] [-actor A] [-on-behalf-of B]` | `app.*` events by actor, the identity acted for, and type. |
| `resumed-elsewhere [-since 24h]` | Sessions resumed from a host other than the one that created them. |
| `versions [FILTER...] [-absent]` | Inventory daemons matching a filter, and counts by version. |
| `coverage` | Present daemons whose audit trail is not collected. |
| `changes [-since 0] [-kind K] [-daemon NAME]` | Inventory changes, newest first. |
| `text-indexes [-add]` | The `audit` archive's text indexes; `-add` adds the missing ones. |

Every command takes `-json`. Windowed commands take `-since` and `-until` (durations back from now; `-since 0` is everything) and `-mode auto|raw|summary`; long results take `-limit` and `-cursor` (the cursor a page prints). Flags may follow the arguments. `-db` defaults to `AUDITD_HTCONDORDB`, then the local HTCondorDB.

The `query` package's `Querier` is the API behind these commands: one method per command, each taking a request struct and returning a JSON-ready result with a `Basis` (what was read, the window, why) and, for long results, a page cursor. User input reaches constraints only as quoted string literals.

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
| `ingest` | The checks, and the rows a line becomes, network attributes included. |
| `asndata` | The prefix-to-AS and AS Organizations data the network attributes come from: downloads and loading. |
| `store` | The HTCondorDB connection, tables, de-duplicating archive writer, cursor codec. |
| `query` | The queries: `Querier`, one typed API for the CLI and other front ends. |
| `summary` | The summary tables: computing, catching up, retention, merging periods. |
| `inventory` | Collector snapshots, change detection, the version filter. |
| `dbconn` | Locating and dialing an HTCondorDB over CEDAR. |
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
