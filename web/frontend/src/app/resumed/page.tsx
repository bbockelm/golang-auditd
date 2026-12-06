'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { ResumedElsewhereResult } from '@/lib/types';
import { formatTime, fromNanos } from '@/lib/format';
import { BasisNote } from '@/components/Basis';
import { Toolbar, WindowControls } from '@/components/Controls';
import { Pager } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { NameList, Table, Td, Th } from '@/components/Table';

export default function Resumed() {
  const [since, setSince] = useState('7d');
  const [mode, setMode] = useState('auto');
  const [cursors, setCursors] = useState(['']);
  const res = useAPI<ResumedElsewhereResult>('resumed-elsewhere', { since, mode, cursor: cursors[cursors.length - 1], limit: 100 });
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
                <Th>Session</Th>
                <Th>Identity</Th>
                <Th>Created from</Th>
                <Th>Resumed from</Th>
                <Th>Daemons</Th>
                <Th>Last</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.sessionRef}>
                  <Td mono>
                    <Link className="text-sky-700 underline dark:text-sky-400" href={`/session?ref=${encodeURIComponent(s.sessionRef)}`}>
                      {s.sessionRef.slice(0, 16)}…
                    </Link>
                  </Td>
                  <Td>{s.identity || '—'}</Td>
                  <Td mono>{s.creatingPeer || '—'}</Td>
                  <Td mono>
                    <NameList names={s.elsewherePeers} />
                  </Td>
                  <Td>
                    <NameList names={s.daemons} />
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
