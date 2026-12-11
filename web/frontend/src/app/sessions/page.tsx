'use client';

import { useRouter } from 'next/navigation';
import { useAPI } from '@/lib/api';
import type { SessionRow, SessionsResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { eventsHref, sessionHref } from '@/lib/links';
import { useURLFilters } from '@/lib/url';
import { sessionColumns } from '@/lib/columns';
import { useURLSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { EventsLink, IdentityLink, NameLinks, SessionLink } from '@/components/Links';
import { Pager, useCursors } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { Table, Td, Th } from '@/components/Table';

const defaults = { since: '24h', until: '', mode: 'auto', identity: '', peer: '', daemon: '' };

const sortSpec: SortSpec<SessionRow> = {
  columns: sessionColumns,
  arrival: { key: 'last', dir: 'desc' },
  server: Object.keys(sessionColumns),
};

export default function Sessions() {
  const router = useRouter();
  const { filters, set, key } = useURLFilters(defaults);
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(key + sort.key);
  const res = useAPI<SessionsResult>('sessions', { ...filters, ...sort.params, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.sessions ?? [];
  return (
    <>
      <PageHeader title="Sessions">
        Security sessions active in the window, latest first: who, from where, at which daemons, how often they were
        resumed, and how they ended. Each opens to its timeline.
      </PageHeader>
      <Toolbar
        key={key}
        onSubmit={(f) =>
          set({
            ...filters,
            identity: String(f.get('identity') ?? ''),
            peer: String(f.get('peer') ?? ''),
            daemon: String(f.get('daemon') ?? ''),
          })
        }
      >
        <WindowControls
          since={filters.since}
          setSince={(v) => set({ ...filters, since: v })}
          mode={filters.mode}
          setMode={(v) => set({ ...filters, mode: v })}
        />
        <TextField label="Identity" name="identity" defaultValue={filters.identity} placeholder="alice@example.org" />
        <TextField label="Peer host" name="peer" defaultValue={filters.peer} placeholder="ap1.example.org" />
        <TextField label="Daemon (source contains)" name="daemon" defaultValue={filters.daemon} placeholder="schedd/ap1" />
        <Button>Filter</Button>
      </Toolbar>
      <Toolbar onSubmit={(f) => router.push(sessionHref(String(f.get('ref') ?? '').trim()))}>
        <TextField label="Go to a session by SessionRef" name="ref" wide />
        <Button>Show</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No sessions in this window.</Empty>
      ) : (
        <>
          <Table caption="Sessions, latest first">
            <thead>
              <tr>
                <Th sort={sort.th('sessionRef')}>Session</Th>
                <Th sort={sort.th('identity')}>Identity</Th>
                <Th sort={sort.th('creatingPeer')}>Created from</Th>
                <Th sort={sort.th('peers')}>Peers</Th>
                <Th sort={sort.th('daemons')}>Daemons</Th>
                <Th num sort={sort.th('records')}>
                  Records
                </Th>
                <Th num sort={sort.th('resumptions')}>
                  Resumptions
                </Th>
                <Th sort={sort.th('ended')}>Ended</Th>
                <Th sort={sort.th('first')}>First</Th>
                <Th sort={sort.th('last')}>Last</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.sessionRef}>
                  <Td mono>
                    <SessionLink sessionRef={s.sessionRef} />
                    {s.resumedElsewhere && <div className="font-sans text-xs text-amber-700 dark:text-amber-400">! resumed elsewhere</div>}
                  </Td>
                  <Td>
                    <IdentityLink id={s.identity} />
                  </Td>
                  <Td mono>
                    {s.creatingPeer ? <EventsLink filter={{ peer: s.creatingPeer }}>{s.creatingPeer}</EventsLink> : '—'}
                  </Td>
                  <Td mono>
                    <NameLinks names={s.peers} href={(p) => eventsHref({ peer: p })} />
                  </Td>
                  <Td>
                    <NameLinks names={s.daemons} href={(d) => eventsHref({ source: d })} />
                  </Td>
                  <Td num>
                    <EventsLink filter={{ session: s.sessionRef, since: '0' }}>{formatCount(s.records)}</EventsLink>
                  </Td>
                  <Td num>
                    {formatCount(s.resumptions)}
                    {s.resumeFailures ? ` (${formatCount(s.resumeFailures)} failed)` : ''}
                  </Td>
                  <Td>{s.ended ? s.endedReason || 'yes' : 'no'}</Td>
                  <Td>{formatTime(fromNanos(s.first))}</Td>
                  <Td>{formatTime(fromNanos(s.last))}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <Pager cursors={cursors} setCursors={setCursors} next={res.data?.next} total={res.data?.total} shown={rows.length} />
        </>
      )}
    </>
  );
}
