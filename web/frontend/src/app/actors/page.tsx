'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { ActorsResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { Pager } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { NameList, Table, Td, Th } from '@/components/Table';

export default function Actors() {
  const [since, setSince] = useState('24h');
  const [mode, setMode] = useState('auto');
  const [filter, setFilter] = useState({ actor: '', onBehalfOf: '' });
  const [cursors, setCursors] = useState(['']);
  const res = useAPI<ActorsResult>('actors', { since, mode, ...filter, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.rows ?? [];
  return (
    <>
      <PageHeader title="Actors">
        Application events: who acted, on whose behalf, and what they did, from the daemons&apos; own records (a web API
        acting for a user, say). Latest first.
      </PageHeader>
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setFilter({ actor: String(f.get('actor') ?? '').trim(), onBehalfOf: String(f.get('onBehalfOf') ?? '').trim() });
        }}
      >
        <WindowControls since={since} setSince={(v) => (setCursors(['']), setSince(v))} mode={mode} setMode={setMode} />
        <TextField label="Actor" name="actor" />
        <TextField label="On behalf of" name="onBehalfOf" />
        <Button>Filter</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No application events in this window.</Empty>
      ) : (
        <>
          <Table caption="Who acted on behalf of whom">
            <thead>
              <tr>
                <Th>Actor</Th>
                <Th>On behalf of</Th>
                <Th>Event</Th>
                <Th num>Events</Th>
                <Th num>Failures</Th>
                <Th num>Denials</Th>
                <Th>Targets</Th>
                <Th>Last</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={`${r.actor}|${r.onBehalfOf}|${r.type}`}>
                  <Td mono>{r.actor || '—'}</Td>
                  <Td mono>{r.onBehalfOf || '—'}</Td>
                  <Td mono>{r.type}</Td>
                  <Td num>{formatCount(r.records)}</Td>
                  <Td num>{formatCount(r.failures)}</Td>
                  <Td num>{formatCount(r.denials)}</Td>
                  <Td>
                    <NameList names={r.targets} />
                  </Td>
                  <Td>{formatTime(fromNanos(r.last))}</Td>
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
