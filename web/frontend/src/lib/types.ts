// The JSON htcondor-auditd's /api/v1 returns: query package results.

export interface Basis {
  source: 'raw' | 'summary' | 'table';
  table?: string;
  from?: string;
  to?: string;
  reason?: string;
  coveredThrough?: string;
  pending?: number;
}

export interface PageInfo {
  total?: number;
  next?: string;
}

export type AuditRecord = Record<string, unknown>;

export interface Names {
  list: string[] | null;
  truncated?: boolean;
}

export interface Totals {
  records: number;
  failures: number;
  denials: number;
  first: number; // Unix nanoseconds
  last: number;
}

export interface Count {
  type?: string;
  outcome?: string;
  reason?: string;
  records: number;
  rateLimited?: number; // events a source's rate limit counted without recording them
}

export interface OpeningCount {
  protocol: string;
  records: number;
}

export interface FailedAuthCount {
  key: string;
  handshake: number;
  auth: number;
  authz: number;
  total: number;
  rateLimited?: number; // of total, counted by a rate limit and not recorded
  openings?: OpeningCount[] | null;
}

export interface FailedAuthResult extends PageInfo {
  basis: Basis;
  by: string;
  rows: FailedAuthCount[] | null;
}

export interface TrendPoint {
  start: string;
  handshake: number;
  auth: number;
  authz: number;
  total: number;
  rateLimited?: number;
}

export interface FailedAuthTrendResult {
  basis: Basis;
  bucket: string;
  points: TrendPoint[] | null;
}

export interface SessionRow extends Totals {
  period: number;
  sessionRef: string;
  identity?: string;
  creatingPeer?: string;
  peers: Names;
  daemons: Names;
  resumptions: number;
  resumeFailures: number;
  ended: boolean;
  endedReason?: string;
  resumedElsewhere: boolean;
  elsewherePeers: Names;
}

export interface SessionResult {
  basis: Basis;
  records: AuditRecord[] | null;
  summary?: SessionRow;
}

export interface CredentialRow extends Totals {
  credKey: string;
  issuer?: string;
  subject?: string;
  keyId?: string;
  jti?: string;
  certSHA256?: string;
  certSubject?: string;
  hosts: Names;
  daemons: Names;
  users: Names;
}

export interface CredentialUse {
  Host: string;
  Subsys: string;
  DaemonName: string;
  Type: string;
  Outcome: string;
  Count: number;
  First: string;
  Last: string;
}

export interface CredentialResult {
  basis: Basis;
  summary?: CredentialRow;
  uses?: CredentialUse[] | null;
}

export interface SourcesResult {
  basis: Basis;
  sources: AuditRecord[] | null;
}

export interface SearchResult extends PageInfo {
  basis: Basis;
  supported: boolean;
  message?: string;
  records: AuditRecord[] | null;
}

export interface EventsResult extends PageInfo {
  basis: Basis;
  records: AuditRecord[] | null;
}

export interface RecordResult {
  basis: Basis;
  record?: AuditRecord;
}

export interface SessionsResult extends PageInfo {
  basis: Basis;
  sessions: SessionRow[] | null;
}

export interface CredentialsResult extends PageInfo {
  basis: Basis;
  credentials: CredentialRow[] | null;
}

/** Network is a peer's origin AS numbers (ascending, comma separated) and their holder, as auditd
 * recorded them when it stored the records. */
export interface Network {
  asns?: string;
  /** asOrgs and asCountries hold each AS number's organization and its country, in the order of
   * asns ('' where not known). */
  asOrgs?: string[] | null;
  asCountries?: string[] | null;
}

export interface PeerRow extends Totals, Network {
  peerHost: string;
  rateLimited?: number;
  counts: Count[] | null;
  identities: Names;
  openings?: OpeningCount[] | null;
}

export interface NetworkRow extends Totals, Network {
  rateLimited?: number;
  peers: Names;
  peerCount: number;
}

export interface NetworksResult extends PageInfo {
  basis: Basis;
  networks: NetworkRow[] | null;
}

export interface PeerOpenings {
  peerHost: string;
  total: number;
  openings: OpeningCount[] | null;
  rateLimited?: number;
  first: number; // Unix nanoseconds
  last: number;
}

export interface OpeningsResult extends PageInfo {
  basis: Basis;
  protocols: OpeningCount[] | null;
  peers: PeerOpenings[] | null;
}

export interface PeersResult extends PageInfo {
  basis: Basis;
  rows: PeerRow[] | null;
}

/** EstablishedBy is how a record named its identity: authentication, or an application's actor. */
export type EstablishedBy = 'authentication' | 'actor';

export interface IdentityRow extends Totals {
  identity: string;
  establishedBy: EstablishedBy;
  counts: Count[] | null;
  peers: Names;
  daemons: Names;
}

export interface IdentitiesResult extends PageInfo {
  basis: Basis;
  rows: IdentityRow[] | null;
}

export interface ActorRow extends Totals {
  actor?: string;
  onBehalfOf?: string;
  type: string;
  targets: Names;
}

export interface ActorsResult extends PageInfo {
  basis: Basis;
  rows: ActorRow[] | null;
}

export interface ResumedElsewhereResult extends PageInfo {
  basis: Basis;
  sessions: SessionRow[] | null;
}

export interface Daemon {
  key: string;
  name: string;
  myType: string;
  subsys: string;
  machine?: string;
  myAddress?: string;
  condorVersion?: string;
  version?: string;
  os?: string;
  arch?: string;
  go: boolean;
  golangHTCondorVersion?: string;
  cedarVersion?: string;
  classAdVersion?: string;
  auditStream: boolean;
  auditStreamId?: string;
  present: boolean;
  firstSeen: number; // Unix seconds
  lastSeen: number;
}

export interface VersionCount {
  subsys: string;
  version: string;
  go?: boolean;
  daemons: number;
}

export interface VersionsResult extends PageInfo {
  basis: Basis;
  filter?: string;
  byVersion: VersionCount[] | null;
  daemons: Daemon[] | null;
  unknown?: Daemon[] | null;
}

export interface CoverageRow {
  daemon: Daemon;
  reason: 'no_stream' | 'no_source' | 'not_live';
  source?: string;
  state?: string;
  lastError?: string;
  matchedBy?: 'address' | 'stream';
}

export interface CoverageResult {
  basis: Basis;
  daemons: number;
  following: number;
  gaps: CoverageRow[] | null;
  // The source matched to each present daemon with a stream, by daemon key.
  sources?: Record<string, string> | null;
}

export interface InventoryChange {
  time: number; // Unix seconds
  kind: string;
  key: string;
  name: string;
  subsys: string;
  machine?: string;
  attribute?: string;
  before?: string;
  after?: string;
  baseline?: boolean;
}

export interface ChangesResult extends PageInfo {
  basis: Basis;
  changes: InventoryChange[] | null;
}

export interface WhoAmI {
  sub: string;
  username: string;
  email?: string;
  name?: string;
  groups?: string[];
}
