'use client';

import { Fragment, useState } from 'react';
import { useAPI } from '@/lib/api';
import type { AuditRecord, RecordResult } from '@/lib/types';
import { formatTime, recordTime, str } from '@/lib/format';
import { CredentialLink, EventsLink, IdentityLink, SessionLink } from './Links';
import { ErrorBox, Loading } from './States';
import { Table, Td, Th } from './Table';

/** recordKey names a row of the audit archive: a record by its Seq, a check row by its CheckKey. */
export function recordKey(r: AuditRecord): { source: string; stream: string; seq?: number; checkKey?: string } {
  const key = { source: str(r.Source), stream: str(r.StreamId) };
  if (r.CheckKey !== undefined && r.CheckKey !== null) return { ...key, checkKey: str(r.CheckKey) };
  return { ...key, seq: typeof r.Seq === 'number' ? r.Seq : undefined };
}

/**
 * RecordTable lists raw audit records. Each value leads to the records, page or session it names,
 * and each row opens to the whole record: shown as it is when whole, else read from the record
 * endpoint.
 */
export function RecordTable({
  records,
  caption,
  sessionLinks = true,
  whole = false,
}: {
  records: AuditRecord[];
  caption: string;
  sessionLinks?: boolean;
  whole?: boolean;
}) {
  const [open, setOpen] = useState<Set<number>>(new Set());
  const toggle = (i: number) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(i)) n.delete(i);
      else n.add(i);
      return n;
    });
  return (
    <Table caption={caption}>
      <thead>
        <tr>
          <Th>
            <span className="sr-only">Whole record</span>
          </Th>
          <Th>Time</Th>
          <Th>Type</Th>
          <Th>Outcome</Th>
          <Th>Daemon</Th>
          <Th>Peer</Th>
          <Th>Identity</Th>
          <Th>Session</Th>
          <Th>Credential</Th>
          <Th>Detail</Th>
        </tr>
      </thead>
      <tbody>
        {records.map((r, i) => {
          const ref = str(r.SessionRef);
          const identity = str(r.Identity) || str(r.User) || str(r.AuthenticatedAs);
          const actor = str(r.Actor);
          const peerHost = str(r.PeerHost);
          const isOpen = open.has(i);
          return (
            <Fragment key={`${str(r.Source)}/${str(r.StreamId)}/${str(r.Seq)}/${str(r.CheckKey)}/${i}`}>
              <tr>
                <Td>
                  <button
                    type="button"
                    className="px-1 text-ink-500 hover:text-ink-900 dark:hover:text-white"
                    aria-expanded={isOpen}
                    aria-label={isOpen ? 'Hide the whole record' : 'Show the whole record'}
                    onClick={() => toggle(i)}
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
                </Td>
                <Td>
                  {identity && <IdentityLink id={identity} />}
                  {actor && actor !== identity && (
                    <div className="text-xs">
                      actor <EventsLink filter={{ actor }}>{actor}</EventsLink>
                    </div>
                  )}
                </Td>
                <Td mono>{ref && (sessionLinks ? <SessionLink sessionRef={ref} /> : `${ref.slice(0, 12)}…`)}</Td>
                <Td mono>{str(r.CredKey) && <CredentialLink credKey={str(r.CredKey)} />}</Td>
                <Td>
                  {[str(r.CommandName), str(r.AuthMethod), str(r.Reason), str(r.Error), str(r.Subject), str(r.Target)]
                    .filter(Boolean)
                    .join(' · ')}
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
              {v !== null && typeof v === 'object' ? <pre className="whitespace-pre-wrap">{JSON.stringify(v, null, 2)}</pre> : str(v)}
            </dd>
          </Fragment>
        );
      })}
    </dl>
  );
}
