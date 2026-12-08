'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { IdentitiesResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { Pager } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { EventsLink, IdentityLink, NameLinks } from '@/components/Links';
import { Table, Td, Th } from '@/components/Table';
import { eventsHref } from '@/lib/links';

export default function Identities() {
  const [since, setSince] = useState('24h');
  const [mode, setMode] = useState('auto');
  const [identity, setIdentity] = useState('');
  const [cursors, setCursors] = useState(['']);
  const res = useAPI<IdentitiesResult>('identities', { since, mode, identity, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.rows ?? [];
  return (
    <>
      <PageHeader title="Identities">
        Each identity the records name (the user, else the identity authentication established): its records, failures
        and denials, and the peers and daemons it was seen at. Most failures and denials first.
      </PageHeader>
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setIdentity(String(f.get('identity') ?? '').trim());
        }}
      >
        <WindowControls since={since} setSince={(v) => (setCursors(['']), setSince(v))} mode={mode} setMode={setMode} />
        <TextField label="Identity" name="identity" placeholder="alice@example.org" />
        <Button>Filter</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No identities in this window.</Empty>
      ) : (
        <>
          <Table caption="Identities">
            <thead>
              <tr>
                <Th>Identity</Th>
                <Th num>Records</Th>
                <Th num>Failures</Th>
                <Th num>Denials</Th>
                <Th>Peers</Th>
                <Th>Daemons</Th>
                <Th>Last seen</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.identity}>
                  <Td mono>{r.identity ? <IdentityLink id={r.identity} since={since} /> : <span className="text-ink-400">(none recorded)</span>}</Td>
                  <Td num>{r.identity ? <EventsLink filter={{ identity: r.identity, since }}>{formatCount(r.records)}</EventsLink> : formatCount(r.records)}</Td>
                  <Td num>
                    {r.identity && r.failures ? (
                      <EventsLink filter={{ identity: r.identity, since, outcome: 'failure' }}>{formatCount(r.failures)}</EventsLink>
                    ) : (
                      formatCount(r.failures)
                    )}
                  </Td>
                  <Td num>
                    {r.identity && r.denials ? (
                      <EventsLink filter={{ identity: r.identity, since, outcome: 'denied' }}>{formatCount(r.denials)}</EventsLink>
                    ) : (
                      formatCount(r.denials)
                    )}
                  </Td>
                  <Td mono>
                    <NameLinks names={r.peers} href={(p) => eventsHref({ identity: r.identity, peer: p, since })} />
                  </Td>
                  <Td>
                    <NameLinks names={r.daemons} href={(d) => eventsHref({ identity: r.identity, source: d, since })} />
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
