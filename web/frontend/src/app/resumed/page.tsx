'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { ResumedElsewhereResult, SessionRow } from '@/lib/types';
import { formatTime, fromNanos } from '@/lib/format';
import { sessionColumns } from '@/lib/columns';
import { useURLSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Toolbar, WindowControls } from '@/components/Controls';
import { Pager, useCursors } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { EventsLink, IdentityLink, NameLinks, SessionLink } from '@/components/Links';
import { Table, Td, Th } from '@/components/Table';
import { eventsHref } from '@/lib/links';

const sortSpec: SortSpec<SessionRow> = {
  columns: sessionColumns,
  arrival: { key: 'last', dir: 'desc' },
  server: Object.keys(sessionColumns),
};

export default function Resumed() {
  const [since, setSince] = useState('7d');
  const [mode, setMode] = useState('auto');
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(sort.key);
  const res = useAPI<ResumedElsewhereResult>('resumed-elsewhere', { since, mode, ...sort.params, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.sessions ?? [];
  return (
    <>
      <PageHeader title="Sessions resumed elsewhere">
        Security sessions resumed from a host other than the one that created them. A session&apos;s key is meant to stay
        with the hosts that set it up; one used from another host is worth a look.
      </PageHeader>
      <Toolbar>
        <WindowControls since={since} setSince={(v) => (setCursors(['']), setSince(v))} mode={mode} setMode={setMode} />
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No session was resumed from another host in this window.</Empty>
      ) : (
        <>
          <Table caption="Sessions resumed from another host">
            <thead>
              <tr>
                <Th sort={sort.th('sessionRef')}>Session</Th>
                <Th sort={sort.th('identity')}>Identity</Th>
                <Th sort={sort.th('creatingPeer')}>Created from</Th>
                <Th sort={sort.th('elsewherePeers')}>Resumed from</Th>
                <Th sort={sort.th('daemons')}>Daemons</Th>
                <Th sort={sort.th('last')}>Last</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.sessionRef}>
                  <Td mono>
                    <SessionLink sessionRef={s.sessionRef} />
                  </Td>
                  <Td>
                    <IdentityLink id={s.identity} since={since} />
                  </Td>
                  <Td mono>{s.creatingPeer ? <EventsLink filter={{ peer: s.creatingPeer, since }}>{s.creatingPeer}</EventsLink> : '—'}</Td>
                  <Td mono>
                    <NameLinks names={s.elsewherePeers} href={(p) => eventsHref({ peer: p, session: s.sessionRef, since: '0' })} />
                  </Td>
                  <Td>
                    <NameLinks names={s.daemons} href={(d) => eventsHref({ source: d, since })} />
                  </Td>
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
