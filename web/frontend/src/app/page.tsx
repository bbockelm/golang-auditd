'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { AuditRecord, CoverageResult, CoverageRow, FailedAuthCount, FailedAuthResult, FailedAuthTrendResult, SourcesResult } from '@/lib/types';
import { formatCount, str } from '@/lib/format';
import { gapReason } from '@/lib/labels';
import { gapColumns, sourceColumns } from '@/lib/columns';
import { count, text, useClientSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Select } from '@/components/Controls';
import { EventsLink } from '@/components/Links';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { SortNote, Table, Td, Th } from '@/components/Table';
import { TrendChart } from '@/components/TrendChart';
import { OpeningBadges, OpeningsSection } from '@/components/Openings';
import { RateLimitedNote } from '@/components/Opening';

const overviewWindows = [
  { value: '24h', label: 'Last 24 hours', bucket: 'hour' },
  { value: '7d', label: 'Last 7 days', bucket: 'hour' },
  { value: '30d', label: 'Last 30 days', bucket: 'day' },
  { value: '90d', label: 'Last 90 days', bucket: 'day' },
];

const peerSort: SortSpec<FailedAuthCount> = {
  columns: {
    key: text<FailedAuthCount>((r) => r.key),
    handshake: count<FailedAuthCount>((r) => r.handshake),
    auth: count<FailedAuthCount>((r) => r.auth),
    authz: count<FailedAuthCount>((r) => r.authz),
    total: count<FailedAuthCount>((r) => r.total),
  },
  arrival: { key: 'total', dir: 'desc' },
};
const gapSort: SortSpec<CoverageRow> = { columns: gapColumns };
const troubleSort: SortSpec<AuditRecord> = { columns: sourceColumns };

export default function Overview() {
  const [since, setSince] = useState('24h');
  const bucket = overviewWindows.find((w) => w.value === since)?.bucket ?? 'day';
  const trend = useAPI<FailedAuthTrendResult>('failed-auth-trend', { since, bucket });
  const peers = useAPI<FailedAuthResult>('failed-auth', { since, by: 'peer', limit: 10 });
  const sources = useAPI<SourcesResult>('sources');
  const coverage = useAPI<CoverageResult>('coverage');
  const peerOrder = useClientSort(peerSort);
  const gapOrder = useClientSort(gapSort);
  const gaps = coverage.data?.gaps ?? [];

  return (
    <>
      <PageHeader title="Overview">
        Failed authentication across the pool, the peers behind it, and how much of the pool&apos;s audit trail is being
        collected.
      </PageHeader>
      <div className="flex flex-wrap gap-3">
        <Select label="Window" value={since} onChange={setSince} options={overviewWindows} />
      </div>

      <Section title="Failed authentication over time">
        <BasisNote basis={trend.data?.basis} />
        <ErrorBox error={trend.error} />
        {trend.loading ? (
          <Loading />
        ) : trend.data && (trend.data.points ?? []).length > 0 ? (
          <TrendChart points={trend.data.points ?? []} bucket={trend.data.bucket} />
        ) : (
          trend.data && <Empty>No failures in this window.</Empty>
        )}
      </Section>

      <OpeningsSection since={since} />

      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="Top peers by failures">
          <BasisNote basis={peers.data?.basis} />
          <ErrorBox error={peers.error} />
          {peers.loading ? (
            <Loading />
          ) : (peers.data?.rows ?? []).length === 0 ? (
            peers.data && <Empty>No failures in this window.</Empty>
          ) : (
            <Table caption="Peers with the most failures">
              <thead>
                <tr>
                  <Th sort={peerOrder.th('key')}>Peer host</Th>
                  <Th num sort={peerOrder.th('handshake')}>
                    Handshakes
                  </Th>
                  <Th num sort={peerOrder.th('auth')}>
                    Authentication
                  </Th>
                  <Th num sort={peerOrder.th('authz')}>
                    Refused
                  </Th>
                  <Th num sort={peerOrder.th('total')}>
                    Total
                  </Th>
                </tr>
              </thead>
              <tbody>
                {peerOrder.apply(peers.data?.rows ?? []).map((r) => (
                  <tr key={r.key}>
                    <Td mono>
                      {r.key ? (
                        <EventsLink filter={{ peer: r.key, since, outcome: 'failure,denied' }}>{r.key}</EventsLink>
                      ) : (
                        <span className="text-ink-400">(no peer recorded)</span>
                      )}
                      <OpeningBadges openings={r.openings} since={since} />
                    </Td>
                    <Td num>{formatCount(r.handshake)}</Td>
                    <Td num>{formatCount(r.auth)}</Td>
                    <Td num>{formatCount(r.authz)}</Td>
                    <Td num>
                      {r.key ? (
                        <EventsLink filter={{ peer: r.key, since, outcome: 'failure,denied' }}>{formatCount(r.total)}</EventsLink>
                      ) : (
                        formatCount(r.total)
                      )}
                      <RateLimitedNote total={r.total} rateLimited={r.rateLimited} />
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
          <SortNote pageOnly={peerOrder.pageOnly} partial={!!peers.data?.next} />
        </Section>

        <Section title="Sources" aside={<Link href="/sources" className="text-sm text-sky-700 underline dark:text-sky-400">All sources</Link>}>
          <BasisNote basis={sources.data?.basis} />
          <ErrorBox error={sources.error} />
          {sources.loading ? <Loading /> : sources.data && <SourceHealth sources={sources.data} />}
        </Section>
      </div>

      <Section title="Coverage gaps" aside={<Link href="/inventory" className="text-sm text-sky-700 underline dark:text-sky-400">Inventory</Link>}>
        <BasisNote basis={coverage.data?.basis} />
        <ErrorBox error={coverage.error} />
        {coverage.loading ? (
          <Loading />
        ) : (
          coverage.data && (
            <>
              <p className="text-sm">
                auditd follows <strong>{formatCount(coverage.data.following)}</strong> of the{' '}
                <strong>{formatCount(coverage.data.daemons)}</strong> daemons present in the inventory;{' '}
                <strong>{formatCount(gaps.length)}</strong> are not covered.
              </p>
              {gaps.length > 0 && (
                <Table caption="Daemons whose audit trail is not collected">
                  <thead>
                    <tr>
                      <Th sort={gapOrder.th('daemon')}>Daemon</Th>
                      <Th sort={gapOrder.th('reason')}>Why</Th>
                      <Th sort={gapOrder.th('state')}>Source state</Th>
                      <Th sort={gapOrder.th('lastError')}>Last error</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {gapOrder.apply(gaps.slice(0, 10)).map((g) => (
                      <tr key={g.daemon.key}>
                        <Td mono>{g.source ? <EventsLink filter={{ source: g.source }}>{g.daemon.key}</EventsLink> : g.daemon.key}</Td>
                        <Td>{gapReason[g.reason] ?? g.reason}</Td>
                        <Td>{g.state || '—'}</Td>
                        <Td>{g.lastError || '—'}</Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              <SortNote pageOnly={gapOrder.pageOnly} partial={gaps.length > 10} />
            </>
          )
        )}
      </Section>
    </>
  );
}

function SourceHealth({ sources }: { sources: SourcesResult }) {
  const rows = sources.sources ?? [];
  const byState = new Map<string, number>();
  for (const s of rows) byState.set(str(s.State) || 'unknown', (byState.get(str(s.State) || 'unknown') ?? 0) + 1);
  const trouble = rows.filter((s) => str(s.State) !== 'following');
  const sort = useClientSort(troubleSort);
  if (rows.length === 0) return <Empty>No sources yet.</Empty>;
  return (
    <div className="space-y-3">
      <ul className="flex flex-wrap gap-2 text-sm">
        {[...byState.entries()].map(([state, n]) => (
          <li key={state} className="rounded-full border border-ink-200 px-3 py-0.5 dark:border-ink-700">
            {state === 'following' ? '✓ ' : '! '}
            {state}: <strong>{n}</strong>
          </li>
        ))}
      </ul>
      {trouble.length > 0 && (
        <Table caption="Sources that are not following">
          <thead>
            <tr>
              <Th sort={sort.th('source')}>Source</Th>
              <Th sort={sort.th('state')}>State</Th>
              <Th num sort={sort.th('lag')}>
                Lag (records)
              </Th>
              <Th sort={sort.th('lastError')}>Last error</Th>
            </tr>
          </thead>
          <tbody>
            {sort.apply(trouble.slice(0, 10)).map((s) => (
              <tr key={str(s.Source)}>
                <Td mono>
                  <EventsLink filter={{ source: str(s.Source) }}>{str(s.Source)}</EventsLink>
                </Td>
                <Td>{str(s.State)}</Td>
                <Td num>{formatCount(Number(s.LagRecords ?? 0))}</Td>
                <Td>{str(s.LastError) || '—'}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <SortNote pageOnly={sort.pageOnly} partial={trouble.length > 10} />
    </div>
  );
}
