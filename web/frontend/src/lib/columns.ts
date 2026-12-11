// The sortable columns of the tables more than one page shows. A paged listing's keys are the
// server's sort keys (query.SortBy).

import { fromNanos, fromSeconds, str } from './format';
import { gapReason } from './labels';
import { count, names, text, time } from './sort';
import type { AuditRecord, CoverageRow, CredentialRow, Daemon, SessionRow } from './types';

export const sessionColumns = {
  sessionRef: text<SessionRow>((s) => s.sessionRef),
  identity: text<SessionRow>((s) => s.identity),
  creatingPeer: text<SessionRow>((s) => s.creatingPeer),
  peers: names<SessionRow>((s) => s.peers),
  elsewherePeers: names<SessionRow>((s) => s.elsewherePeers),
  daemons: names<SessionRow>((s) => s.daemons),
  records: count<SessionRow>((s) => s.records),
  resumptions: count<SessionRow>((s) => s.resumptions),
  // How the session ended; one still open has no value.
  ended: text<SessionRow>((s) => (s.ended ? s.endedReason || 'yes' : '')),
  first: time<SessionRow>((s) => fromNanos(s.first)),
  last: time<SessionRow>((s) => fromNanos(s.last)),
};

export const credentialColumns = {
  credKey: text<CredentialRow>((c) => c.credKey),
  issuer: text<CredentialRow>((c) => c.issuer),
  subject: text<CredentialRow>((c) => c.subject || c.certSubject),
  records: count<CredentialRow>((c) => c.records),
  // Failures and denials, as the listing shows them.
  failures: count<CredentialRow>((c) => c.failures + c.denials),
  users: names<CredentialRow>((c) => c.users),
  hosts: names<CredentialRow>((c) => c.hosts),
  first: time<CredentialRow>((c) => fromNanos(c.first)),
  last: time<CredentialRow>((c) => fromNanos(c.last)),
};

/** fromNanosOrSeconds reads a source's LastRecordTime: a record's Time (Unix nanoseconds), or seconds. */
export function fromNanosOrSeconds(v: unknown): Date | undefined {
  const n = Number(v ?? 0);
  if (!n) return undefined;
  return n > 1e14 ? new Date(n / 1e6) : fromSeconds(n);
}

/** sourceColumns are audit_sources rows'. */
export const sourceColumns = {
  source: text<AuditRecord>((s) => str(s.Source)),
  state: text<AuditRecord>((s) => str(s.State)),
  host: text<AuditRecord>((s) => str(s.Host)),
  subsys: text<AuditRecord>((s) => str(s.Subsys)),
  lag: count<AuditRecord>((s) => Number(s.LagRecords ?? 0)),
  records: count<AuditRecord>((s) => Number(s.Records ?? 0)),
  gaps: count<AuditRecord>((s) => Number(s.Gaps ?? 0)),
  chainBreaks: count<AuditRecord>((s) => Number(s.ChainBreaks ?? 0)),
  rateLimited: count<AuditRecord>((s) => Number(s.RateLimited ?? 0)),
  dropped: count<AuditRecord>((s) => Number(s.QueueDropped ?? 0) + Number(s.WriteLost ?? 0)),
  lastRecord: time<AuditRecord>((s) => fromNanosOrSeconds(s.LastRecordTime)),
  lastError: text<AuditRecord>((s) => str(s.LastError)),
};

/** gapColumns are coverage gaps'. */
export const gapColumns = {
  daemon: text<CoverageRow>((g) => g.daemon.key),
  reason: text<CoverageRow>((g) => gapReason[g.reason] ?? g.reason),
  source: text<CoverageRow>((g) => g.source),
  matchedBy: text<CoverageRow>((g) => g.matchedBy),
  state: text<CoverageRow>((g) => g.state),
  lastError: text<CoverageRow>((g) => g.lastError),
};

/** daemonColumns are inventory daemons'. Versions compare by their numbers (24.0.9 before 24.0.10). */
export const daemonColumns = {
  key: text<Daemon>((d) => d.key),
  machine: text<Daemon>((d) => d.machine),
  version: text<Daemon>((d) => d.version),
  os: text<Daemon>((d) => `${d.os ?? ''} ${d.arch ?? ''}`.trim()),
  auditStream: count<Daemon>((d) => (d.auditStream ? 1 : 0)),
  lastSeen: time<Daemon>((d) => fromSeconds(d.lastSeen)),
};
