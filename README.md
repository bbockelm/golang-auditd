# golang-auditd

`htcondor-auditd` collects the audit journals of Go HTCondor daemons into an HTCondorDB. `htcondor-audit-query` answers common audit questions from what it collected.

## How it fits

```
  schedd ──── AuditLog ──┐
  collector ─ AuditLog ──┼── AUDIT_READ (CEDAR, DAEMON) ──▶ htcondor-auditd ── dbrpc (CEDAR) ──▶ HTCondorDB
  startd ──── AuditLog ──┘        (pulled, from a cursor)                                       audit, audit_sources
                                                                                                    │
                                                                       htcondor-audit-query ◀───────┤
                                                                       Kafka exporter ◀─────────────┘
```

- **Daemons.** Every daemon built on golang-htcondor's `daemon` package keeps an audit journal: one hash-chained ClassAd per security event (handshakes, authentication, sessions, authorization decisions) and per application event, in rotating files beside its log. It serves the journal read-only over the CEDAR command `AUDIT_READ` (74008) at DAEMON level, and publishes `AuditStreamId`, `AuditSeqHead` and `AuditSeqOldest` in its collector ad.
- **auditd.** Finds sources in the collector and in its configuration, and follows each journal over `AUDIT_READ`. It checks the hash chain as records arrive, and stores each record in the HTCondorDB. It keeps no local state: each source's cursor is a row in the HTCondorDB.
- **A dedicated HTCondorDB.** auditd is a client of an HTCondorDB, reached over dbrpc on CEDAR. Use an instance for audit data alone: the records hold user names, addresses and credential identifiers, and anyone with READ on that HTCondorDB can query them.
- **Exporters.** The HTCondorDB's Kafka exporter takes any table, so an exporter on `audit` ships the trail to a SIEM unchanged. The OpenSearch exporter applies the job-ad transform and exports nothing from `audit`.

A host whose records auditd has not collected keeps them only in its own journal. That window is the lag (below), and it is worth alerting on.

## Install

```sh
make build        # build/htcondor-auditd, build/htcondor-audit-query
```

Install `htcondor-auditd` where condor_master can start it, for example `/usr/sbin`, and `htcondor-audit-query` on the path.

## Configure

Three places need configuration: the sources, the HTCondorDB and auditd.

### At each source: AUDIT_READ at DAEMON

`AUDIT_READ` is registered at DAEMON. Grant auditd's identity DAEMON on every daemon it reads:

```conf
ALLOW_DAEMON = $(ALLOW_DAEMON) auditd@example.org
```

The identity is whatever auditd authenticates as. With `AUDITD_TOKEN_FILE`, it is the token's subject. A refused read shows in `audit_sources` as `State = "error"`, with the daemon's refusal in `LastError`.

### At the HTCondorDB: writes, and table owners

auditd creates its tables on first start and writes them, so its identity needs WRITE (or DAEMON) at the HTCondorDB. Make it the only writer of both tables:

```conf
ALLOW_WRITE = $(ALLOW_WRITE) auditd@example.org
HTCONDORDB_TABLE_AUDIT_OWNER = auditd@example.org
HTCONDORDB_TABLE_AUDIT_SOURCES_OWNER = auditd@example.org
```

With the owners set, no other client, DAEMON included, can write, delete from or truncate the trail. Readers need READ. Restrict `ALLOW_READ` on this HTCondorDB to the people who may see audit data.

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
| `AUDITD_TOKEN_FILE` | | A token file; when set, the only token offered to sources over `AUDIT_READ`. Other methods follow `SEC_CLIENT_*` as usual. |
| `AUDITD_SOURCES_REVERSE_DNS` | `true` | A discovered ad whose address is an IP address is followed only if its `Machine` resolves to that address and the address resolves back to its `Machine`. `false` checks the forward lookup alone. Daemons behind NAT or CCB often advertise private addresses with no reverse DNS: list those statically, or set this to `false`. |
| `AUDITD_DISCOVER_INTERVAL` | `60` | Seconds between collector queries. |
| `AUDITD_STATE_INTERVAL` | `5` | Seconds between writes of `audit_sources` (cursors and status). |
| `AUDITD_STATUS_INTERVAL` | `300` | Seconds between status lines in the log. |
| `AUDITD_METRICS_ADDRESS` | | `host:port` to serve Prometheus metrics on, at `/metrics`. Unauthenticated: bind it to a trusted interface. Read at startup only. |
| `AUDITD_MAX_AGE` | none | Retention of the `audit` archive, measured against `IngestTime`. Applied when auditd creates the archive. |
| `AUDITD_MAX_BYTES` | none | Size cap of the `audit` archive, evicting by `IngestTime`. Applied when auditd creates the archive. |

Intervals and ages take seconds or a unit: `90`, `5m`, `2h`, `400d`, `1w`. Sizes take bytes or a unit: `10G`, `512M`. A value that does not parse is logged and the default is used. After the archive exists, change its retention on the HTCondorDB (`.retention audit ...`).

A reconfigure (`condor_reconfig`, SIGHUP) that changes any of these restarts collection; every source resumes from its cursor.

auditd is a daemon built on golang-htcondor's `daemon` package, so the usual per-daemon settings apply: `AUDITD_LOG`, `MAX_AUDITD_LOG`, `AUDITD_DEBUG`, `ALLOW_*`, `SEC_*`. It keeps an audit journal of its own (`AUDITD_AUDIT_LOG`) and serves it over `AUDIT_READ`; list auditd as a static source to collect it.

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
- counts: `Records`, `Gaps`, `GapRecords`, `ChainBreaks`, `StreamChanges`.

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

## htcondor-audit-query

```
htcondor-audit-query [-db ADDR] [-token FILE] [-timeout DUR] COMMAND [ARGS]
```

| Command | |
|---|---|
| `failed-auth [-since DUR] [-by peer\|user]` | Counts of failed handshakes (`handshake.failed`), failed authentication attempts (`auth.attempt` with `Outcome = "failure"`) and refused commands (`authz.denied`), by peer host or by user. `-since` defaults to `24h`; `0` counts everything. |
| `session <SessionRef>` | Every record of one session, across daemons, oldest first. |
| `credential <jti-or-cert-sha256>` | Where a token (by its `jti`) or certificate (by its SHA-256 fingerprint, colons allowed) was used: by daemon, type and outcome, with counts and first and last use. |
| `sources` | The `audit_sources` table: state, applied and head `Seq`, lag, breaks, gaps, last record and last error. |

`-db` defaults to `AUDITD_HTCONDORDB`, then the local HTCondorDB. Each command is one dbrpc query or server-side aggregate.

## Development

```sh
make test          # go test -race ./...
make lint          # go vet and golangci-lint
make test-integration
```

`integration/` runs auditd against a real HTCondorDB process. It uses `AUDITD_TEST_HTCONDORDB` (a built `htcondordb` binary), else `AUDITD_TEST_HTCONDORDB_SRC` (an htcondordb checkout, which it builds), else `htcondordb` on the path; with none it skips and says so:

```sh
git clone https://github.com/htcondor/htcondordb ../htcondordb
(cd ../htcondordb && go build -o /path/to/htcondordb ./cmd/htcondordb)
AUDITD_TEST_HTCONDORDB=/path/to/htcondordb make test-integration
```

The unit tests use a real dbrpc server over an in-process catalog (`internal/dbtest`) and a real journal served over `AUDIT_READ` (`internal/journaltest`).

### Layout

| Package | |
|---|---|
| `cmd/htcondor-auditd` | The daemon: settings, reconfigure, metrics endpoint. |
| `cmd/htcondor-audit-query` | The query tool. |
| `collect` | Discovery, one runner per source, `audit_sources` rows, metrics, status. |
| `ingest` | The checks, and the rows a line becomes. |
| `store` | The HTCondorDB connection, tables, de-duplicating archive writer, cursor codec. |
| `query` | The audit queries. |
| `dbconn` | Locating and dialing an HTCondorDB over CEDAR. |

## Not yet

- RPM packaging and release automation.
- auditd does not advertise itself to the collector, so its own journal is collected only when it is listed as a static source.
- Retention after the archive exists is changed on the HTCondorDB, not by auditd.
- One auditd per HTCondorDB: two would each assume they are the archive's only writer.
