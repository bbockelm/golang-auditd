'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { IdentitiesResult, IdentityRow } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { count, names, text, time, useURLSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, Select, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { Pager, useCursors } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { EventsLink, IdentityLink, NameLinks } from '@/components/Links';
import { Table, Td, Th } from '@/components/Table';
import { eventsHref } from '@/lib/links';
import { establishedByNote } from '@/lib/labels';

const columns = {
  identity: text<IdentityRow>((r) => r.identity),
  establishedBy: text<IdentityRow>((r) => r.establishedBy),
  records: count<IdentityRow>((r) => r.records),
  failures: count<IdentityRow>((r) => r.failures),
  denials: count<IdentityRow>((r) => r.denials),
  peers: names<IdentityRow>((r) => r.peers),
  daemons: names<IdentityRow>((r) => r.daemons),
  last: time<IdentityRow>((r) => fromNanos(r.last)),
};

// Unasked, the server lists most failures and denials first (its trouble key), which no one column shows.
const sortSpec: SortSpec<IdentityRow> = { columns, arrival: { key: 'trouble', dir: 'desc' }, server: Object.keys(columns) };

export default function Identities() {
  const [since, setSince] = useState('24h');
  const [mode, setMode] = useState('auto');
  const [identity, setIdentity] = useState('');
  const [establishedBy, setEstablishedBy] = useState('');
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(sort.key);
  const res = useAPI<IdentitiesResult>('identities', {
    since,
    mode,
    identity,
    establishedBy,
    ...sort.params,
    cursor: cursors[cursors.length - 1],
    limit: 100,
  });
  const rows = res.data?.rows ?? [];
  return (
    <>
      <PageHeader title="Identities">
        Each identity the records name, and how it was established: by authentication (the user, else the identity
        authentication established), or by an application that named it as the actor of an event with no authenticated
        identity. A name established both ways has a row for each. Its records, failures and denials, and the peers and
        daemons it was seen at. Most failures and denials first.
      </PageHeader>
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setIdentity(String(f.get('identity') ?? '').trim());
        }}
      >
        <WindowControls since={since} setSince={(v) => (setCursors(['']), setSince(v))} mode={mode} setMode={(v) => (setCursors(['']), setMode(v))} />
        <TextField label="Identity" name="identity" placeholder="alice@example.org" />
        <Select
          label="Established by"
          value={establishedBy}
          onChange={(v) => (setCursors(['']), setEstablishedBy(v))}
          options={[
            { value: '', label: 'Either' },
            { value: 'authentication', label: 'Authentication' },
            { value: 'actor', label: 'Actor' },
          ]}
        />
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
                <Th sort={sort.th('identity')}>Identity</Th>
                <Th sort={sort.th('establishedBy')}>Established by</Th>
                <Th num sort={sort.th('records')}>
                  Records
                </Th>
                <Th num sort={sort.th('failures')}>
                  Failures
                </Th>
                <Th num sort={sort.th('denials')}>
                  Denials
                </Th>
                <Th sort={sort.th('peers')}>Peers</Th>
                <Th sort={sort.th('daemons')}>Daemons</Th>
                <Th sort={sort.th('last')}>Last seen</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                // The records behind a row: those naming the identity, exactly, established the row's way.
                const of = { identity: r.identity, identityExact: 'true', establishedBy: r.establishedBy, since };
                return (
                  <tr key={`${r.identity}|${r.establishedBy}`}>
                    <Td mono>{r.identity ? <IdentityLink id={r.identity} since={since} /> : <span className="text-ink-400">(none recorded)</span>}</Td>
                    <Td>
                      <span title={establishedByNote[r.establishedBy]}>{r.establishedBy}</span>
                    </Td>
                    <Td num>{r.identity ? <EventsLink filter={of}>{formatCount(r.records)}</EventsLink> : formatCount(r.records)}</Td>
                    <Td num>
                      {r.identity && r.failures ? (
                        <EventsLink filter={{ ...of, outcome: 'failure' }}>{formatCount(r.failures)}</EventsLink>
                      ) : (
                        formatCount(r.failures)
                      )}
                    </Td>
                    <Td num>
                      {r.identity && r.denials ? (
                        <EventsLink filter={{ ...of, outcome: 'denied' }}>{formatCount(r.denials)}</EventsLink>
                      ) : (
                        formatCount(r.denials)
                      )}
                    </Td>
                    <Td mono>
                      <NameLinks names={r.peers} href={(p) => eventsHref({ ...of, peer: p })} />
                    </Td>
                    <Td>
                      <NameLinks names={r.daemons} href={(d) => eventsHref({ ...of, source: d })} />
                    </Td>
                    <Td>{formatTime(fromNanos(r.last))}</Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
          <Pager cursors={cursors} setCursors={setCursors} next={res.data?.next} total={res.data?.total} shown={rows.length} />
        </>
      )}
    </>
  );
}
