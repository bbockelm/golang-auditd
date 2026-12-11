'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { OpeningsResult, PeerOpenings } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { protocolName, protocols } from '@/lib/opening';
import { count, text, time, useURLSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, Select, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { EventsLink } from '@/components/Links';
import { OpeningBadges, ProtocolTotals } from '@/components/Openings';
import { Pager, useCursors } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { Table, Td, Th } from '@/components/Table';

const protocolOptions = [{ value: '', label: 'Any' }, ...protocols.map((p) => ({ value: p, label: protocolName(p) }))];

const columns = {
  total: count<PeerOpenings>((r) => r.total),
  peerHost: text<PeerOpenings>((r) => r.peerHost),
  protocols: text<PeerOpenings>((r) => (r.openings ?? []).map((o) => o.protocol).join(',')),
  rateLimited: count<PeerOpenings>((r) => r.rateLimited),
  first: time<PeerOpenings>((r) => fromNanos(r.first)),
  last: time<PeerOpenings>((r) => fromNanos(r.last)),
};

// Unasked, the server lists the most openings first.
const sortSpec: SortSpec<PeerOpenings> = { columns, arrival: { key: 'total', dir: 'desc' }, server: Object.keys(columns) };

export default function Openings() {
  const [since, setSince] = useState('24h');
  const [mode, setMode] = useState('auto');
  const [protocol, setProtocol] = useState('');
  const [peer, setPeer] = useState('');
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(sort.key);
  const res = useAPI<OpeningsResult>('openings', { since, mode, protocol, peer, ...sort.params, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.peers ?? [];
  const totals = res.data?.protocols ?? [];
  return (
    <>
      <PageHeader title="Openings">
        Failed handshakes of clients that did not speak CEDAR, by the protocol of the first bytes they sent, and the
        peers that sent them. Handshakes a source&apos;s rate limit only counted kept no bytes, so they are counted
        apart.
      </PageHeader>
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setPeer(String(f.get('peer') ?? '').trim());
        }}
      >
        <WindowControls since={since} setSince={(v) => (setCursors(['']), setSince(v))} mode={mode} setMode={setMode} />
        <Select label="Protocol" value={protocol} onChange={(v) => (setCursors(['']), setProtocol(v))} options={protocolOptions} />
        <TextField label="Peer host" name="peer" placeholder="203.0.113.5" />
        <Button>Filter</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No such openings in this window.</Empty>
      ) : (
        <>
          <ProtocolTotals protocols={totals} since={since} />
          <Table caption="Peers by openings">
            <thead>
              <tr>
                <Th sort={sort.th('peerHost')}>Peer host</Th>
                <Th num sort={sort.th('total')}>
                  Openings
                </Th>
                <Th sort={sort.th('protocols')}>By protocol</Th>
                <Th num sort={sort.th('rateLimited')}>
                  Rate-limited, not classified
                </Th>
                <Th sort={sort.th('first')}>First</Th>
                <Th sort={sort.th('last')}>Last</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.peerHost}>
                  <Td mono>
                    {r.peerHost === '*' ? (
                      <span title="Peers past the number a source tracks share one count">(other peers)</span>
                    ) : (
                      <EventsLink filter={{ peer: r.peerHost, since, type: 'handshake.failed' }}>{r.peerHost}</EventsLink>
                    )}
                  </Td>
                  <Td num>{formatCount(r.total)}</Td>
                  <Td>
                    <OpeningBadges openings={r.openings} since={since} />
                  </Td>
                  <Td num>{formatCount(r.rateLimited)}</Td>
                  <Td>{formatTime(fromNanos(r.first))}</Td>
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
