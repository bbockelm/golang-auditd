'use client';

import { Fragment, useState } from 'react';
import { useAPI } from '@/lib/api';
import type { AuditRecord, RecordResult } from '@/lib/types';
import { formatTime, networkLabel, recordTime, str } from '@/lib/format';
import { recordIdentity } from '@/lib/identity';
import { text, time, useClientSort, type SortSpec, type SortState, type TableSort } from '@/lib/sort';
import { CredentialLink, EventsLink, IdentityLink, SessionLink } from './Links';
import { Opening, RecordNotes } from './Opening';
import { ErrorBox, Loading } from './States';
import { SortNote, Table, Td, Th } from './Table';

/** recordKey names a row of the audit archive: a record by its Seq, a check row by its CheckKey. */
export function recordKey(r: AuditRecord): { source: string; stream: string; seq?: number; checkKey?: string } {
  const key = { source: str(r.Source), stream: str(r.StreamId) };
  if (r.CheckKey !== undefined && r.CheckKey !== null) return { ...key, checkKey: str(r.CheckKey) };
  return { ...key, seq: typeof r.Seq === 'number' ? r.Seq : undefined };
}

const identityOf = (r: AuditRecord) => recordIdentity(r).name;
const detailOf = (r: AuditRecord) =>
  [str(r.CommandName), str(r.AuthMethod), str(r.Reason), str(r.Error), str(r.Subject), str(r.Target)].filter(Boolean).join(' · ');

/** recordColumns are a record listing's sortable columns. Only time is the server's. */
export const recordColumns = {
  time: time<AuditRecord>(recordTime),
  type: text<AuditRecord>((r) => str(r.Type)),
  outcome: text<AuditRecord>((r) => str(r.Outcome)),
  daemon: text<AuditRecord>((r) => `${str(r.Subsys)} ${str(r.Host)}`.trim()),
  peer: text<AuditRecord>((r) => str(r.Peer) || str(r.PeerHost)),
  identity: text<AuditRecord>(identityOf),
  session: text<AuditRecord>((r) => str(r.SessionRef)),
  credential: text<AuditRecord>((r) => str(r.CredKey)),
  detail: text<AuditRecord>(detailOf),
};

/** recordSort is how a record listing sorts: records arrive in arrival, and the server orders them by time. */
export function recordSort(arrival: SortState): SortSpec<AuditRecord> {
  return { columns: recordColumns, arrival, server: ['time'] };
}

const newestFirst: SortState = { key: 'time', dir: 'desc' };

/**
 * RecordTable lists raw audit records. Each value leads to the records, page or session it names,
 * and each row opens to the whole record: shown as it is when whole, else read from the record
 * endpoint. sort is a paged listing's sort; without one the table sorts the records it has,
 * which arrive in arrival's order. partial says there are more records than these, so a sort of
 * these alone says so.
 */
export function RecordTable({
  records,
  caption,
  sessionLinks = true,
  whole = false,
  sort,
  arrival = newestFirst,
  partial = false,
}: {
  records: AuditRecord[];
  caption: string;
  sessionLinks?: boolean;
  whole?: boolean;
  sort?: TableSort<AuditRecord>;
  arrival?: SortState;
  partial?: boolean;
}) {
  const own = useClientSort({ columns: recordColumns, arrival });
  const s = sort ?? own;
  const [open, setOpen] = useState<Set<string>>(new Set());
  const toggle = (i: string) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(i)) n.delete(i);
      else n.add(i);
      return n;
    });
  return (
    <>
      <Table caption={caption}>
        <thead>
          <tr>
            <Th>
              <span className="sr-only">Whole record</span>
            </Th>
            <Th sort={s.th('time')}>Time</Th>
            <Th sort={s.th('type')}>Type</Th>
            <Th sort={s.th('outcome')}>Outcome</Th>
            <Th sort={s.th('daemon')}>Daemon</Th>
            <Th sort={s.th('peer')}>Peer</Th>
            <Th sort={s.th('identity')}>Identity</Th>
            <Th sort={s.th('session')}>Session</Th>
            <Th sort={s.th('credential')}>Credential</Th>
            <Th sort={s.th('detail')}>Detail</Th>
          </tr>
        </thead>
        <tbody>
          {s.apply(records).map((r, i) => {
            const ref = str(r.SessionRef);
            const { name: identity, establishedBy } = recordIdentity(r);
            const actor = str(r.Actor);
            const peerHost = str(r.PeerHost);
            const rowKey = `${str(r.Source)}/${str(r.StreamId)}/${str(r.Seq)}/${str(r.CheckKey)}`;
            const isOpen = open.has(rowKey);
            return (
              <Fragment key={`${rowKey}/${i}`}>
                <tr>
                  <Td>
                    <button
                      type="button"
                      className="px-1 text-ink-500 hover:text-ink-900 dark:hover:text-white"
                      aria-expanded={isOpen}
                      aria-label={isOpen ? 'Hide the whole record' : 'Show the whole record'}
                      onClick={() => toggle(rowKey)}
                    >
                      {isOpen ? '▾' : '▸'}
                    </button>
                  </Td>
                  <Td>{formatTime(recordTime(r))}</Td>
                  <Td mono>{str(r.Type) && <EventsLink filter={{ type: str(r.Type) }}>{str(r.Type)}</EventsLink>}</Td>
                  <Td>{str(r.Outcome)}</Td>
                  <Td>
                    {str(r.Source) ? (
                      <EventsLink filter={{ source: str(r.Source) }} title={`Records of ${str(r.Source)}`}>
                        {str(r.Subsys)} {str(r.Host)}
                      </EventsLink>
                    ) : (
                      `${str(r.Subsys)} ${str(r.Host)}`
                    )}
                  </Td>
                  <Td mono>
                    {peerHost ? (
                      <EventsLink filter={{ peer: peerHost }} title={`Records from ${peerHost}`}>
                        {str(r.Peer) || peerHost}
                      </EventsLink>
                    ) : (
                      str(r.Peer)
                    )}
                    {str(r.PeerASNs) && (
                      <div className="text-xs">
                        <EventsLink filter={{ asn: str(r.PeerASNs).split(',')[0] }} title="Records from this network">
                          {networkLabel(str(r.PeerASNs), str(r.PeerASOrg), str(r.PeerASCountry))}
                        </EventsLink>
                      </div>
                    )}
                  </Td>
                  <Td>
                    {identity && establishedBy === 'actor' ? (
                      <span title="An application named it as the actor; no identity was authenticated">
                        <IdentityLink id={identity} establishedBy="actor" /> <span className="text-xs text-ink-500">(actor)</span>
                      </span>
                    ) : (
                      identity && <IdentityLink id={identity} />
                    )}
                    {actor && actor !== identity && (
                      <div className="text-xs">
                        actor <EventsLink filter={{ actor }}>{actor}</EventsLink>
                      </div>
                    )}
                  </Td>
                  <Td mono>{ref && (sessionLinks ? <SessionLink sessionRef={ref} /> : `${ref.slice(0, 12)}…`)}</Td>
                  <Td mono>{str(r.CredKey) && <CredentialLink credKey={str(r.CredKey)} />}</Td>
                  <Td>
                    {detailOf(r)}
                    <RecordNotes r={r} />
                  </Td>
                </tr>
                {isOpen && (
                  <tr>
                    <td colSpan={10} className="border-b border-ink-100 bg-ink-50 px-3 py-2 dark:border-ink-800 dark:bg-ink-900">
                      {whole ? <RecordDetail record={r} /> : <FetchedRecord r={r} />}
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </Table>
      <SortNote pageOnly={s.pageOnly} partial={partial} />
    </>
  );
}

function FetchedRecord({ r }: { r: AuditRecord }) {
  const key = recordKey(r);
  const named = key.source !== '' && key.stream !== '' && (key.seq !== undefined || key.checkKey !== undefined);
  const res = useAPI<RecordResult>(named ? 'record' : null, key);
  if (!named) return <RecordDetail record={r} />;
  if (res.loading) return <Loading what="Reading the record" />;
  if (res.error) return <ErrorBox error={res.error} />;
  if (!res.data?.record) return <p className="text-sm text-ink-500">The archive no longer holds this record.</p>;
  return <RecordDetail record={res.data.record} />;
}

/** RecordDetail shows every attribute of a record, by name. */
export function RecordDetail({ record }: { record: AuditRecord }) {
  const names = Object.keys(record).sort((a, b) => a.localeCompare(b));
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-0.5 text-xs sm:grid-cols-[max-content_1fr]" aria-label="The whole record">
      {names.map((n) => {
        const v = record[n];
        return (
          <Fragment key={n}>
            <dt className="font-medium text-ink-600 dark:text-ink-300">{n}</dt>
            <dd className="font-mono break-all">
              {n === 'Opening' && typeof v === 'string' ? (
                <Opening hex={v} protocol={str(record.OpeningProtocol)} />
              ) : v !== null && typeof v === 'object' ? (
                <pre className="whitespace-pre-wrap">{JSON.stringify(v, null, 2)}</pre>
              ) : (
                str(v)
              )}
            </dd>
          </Fragment>
        );
      })}
    </dl>
  );
}
