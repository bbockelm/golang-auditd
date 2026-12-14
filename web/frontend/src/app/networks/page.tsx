'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { NetworkRow, NetworksResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos, networkLabel } from '@/lib/format';
import { count, text, time, useURLSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { EventsLink, NameLinks } from '@/components/Links';
import { eventsHref } from '@/lib/links';
import { Pager, useCursors } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { Table, Td, Th } from '@/components/Table';

const columns = {
  trouble: count<NetworkRow>((r) => r.failures + r.denials),
  asns: text<NetworkRow>((r) => r.asns ?? ''),
  asOrgs: text<NetworkRow>((r) => (r.asOrgs ?? []).join(', ')),
  asCountries: text<NetworkRow>((r) => (r.asCountries ?? []).join(', ')),
  peers: count<NetworkRow>((r) => r.peerCount),
  records: count<NetworkRow>((r) => r.records),
  failures: count<NetworkRow>((r) => r.failures),
  denials: count<NetworkRow>((r) => r.denials),
  first: time<NetworkRow>((r) => fromNanos(r.first)),
  last: time<NetworkRow>((r) => fromNanos(r.last)),
};

// Unasked, the server lists the most failures and denials first.
const sortSpec: SortSpec<NetworkRow> = { columns, arrival: { key: 'trouble', dir: 'desc' }, server: Object.keys(columns) };

export default function Networks() {
  const [since, setSince] = useState('24h');
  const [mode, setMode] = useState('auto');
  const [asn, setASN] = useState('');
  const [asOrg, setASOrg] = useState('');
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(sort.key);
  const res = useAPI<NetworksResult>('networks', {
    since,
    mode,
    asn,
    asOrg,
    ...sort.params,
    cursor: cursors[cursors.length - 1],
    limit: 100,
  });
  const rows = res.data?.networks ?? [];
  return (
    <>
      <PageHeader title="Networks">
        Peer hosts grouped by their networks: the autonomous systems originating their addresses, and the organization
        holding them, as auditd recorded them when it stored each record (from the RouteViews prefix-to-AS and CAIDA AS
        Organizations data then loaded). Peers whose records were stored without that data are in the row with no
        network.
      </PageHeader>
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setASN(String(f.get('asn') ?? '').trim());
          setASOrg(String(f.get('asOrg') ?? '').trim());
        }}
      >
        <WindowControls since={since} setSince={(v) => (setCursors(['']), setSince(v))} mode={mode} setMode={setMode} />
        <TextField label="ASN" name="asn" placeholder="AS64496" />
        <TextField label="Organization contains" name="asOrg" placeholder="Example" />
        <Button>Filter</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No peers in this window.</Empty>
      ) : (
        <>
          <Table caption="Networks, most failures and denials first">
            <thead>
              <tr>
                <Th sort={sort.th('asns')}>Network</Th>
                <Th sort={sort.th('asCountries')}>Countries</Th>
                <Th num sort={sort.th('peers')}>
                  Peers
                </Th>
                <Th num sort={sort.th('records')}>
                  Records
                </Th>
                <Th num sort={sort.th('failures')}>
                  Failures
                </Th>
                <Th num sort={sort.th('denials')}>
                  Denials
                </Th>
                <Th sort={sort.th('first')}>First</Th>
                <Th sort={sort.th('last')}>Last</Th>
                <Th>Peer hosts</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.asns ?? ''}>
                  <Td>
                    {r.asns ? (
                      <EventsLink filter={{ asn: r.asns, since }} title="Records from this network">
                        {networkLabel(r.asns, r.asOrgs)}
                      </EventsLink>
                    ) : (
                      <span className="text-ink-500">(no network data)</span>
                    )}
                  </Td>
                  <Td>{[...new Set((r.asCountries ?? []).filter(Boolean))].join(', ')}</Td>
                  <Td num>{formatCount(r.peerCount)}</Td>
                  <Td num>{formatCount(r.records)}</Td>
                  <Td num>{formatCount(r.failures)}</Td>
                  <Td num>{formatCount(r.denials)}</Td>
                  <Td>{formatTime(fromNanos(r.first))}</Td>
                  <Td>{formatTime(fromNanos(r.last))}</Td>
                  <Td mono>
                    <NameLinks names={r.peers} href={(p) => eventsHref({ peer: p, since })} />
                  </Td>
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
