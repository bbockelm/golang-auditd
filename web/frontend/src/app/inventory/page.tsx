'use client';

import { useState } from 'react';
import { useAPI, type Loaded } from '@/lib/api';
import type { ChangesResult, CoverageResult, CoverageRow, Daemon, InventoryChange, VersionCount, VersionsResult } from '@/lib/types';
import { formatCount, formatTime, fromSeconds } from '@/lib/format';
import { gapReason } from '@/lib/labels';
import { daemonColumns, gapColumns } from '@/lib/columns';
import { count, text, time, useClientSort, useURLSort, type SortSpec, type TableSort } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { EventsLink } from '@/components/Links';
import { Button, Select, TextField, Toolbar, windows } from '@/components/Controls';
import { Pager, useCursors } from '@/components/Pager';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { SortNote, Table, Td, Th } from '@/components/Table';

// Daemons arrive by key; the server sorts the matching daemons by any column.
const daemonSort: SortSpec<Daemon> = {
  columns: daemonColumns,
  arrival: { key: 'key', dir: 'asc' },
  server: Object.keys(daemonColumns),
};
const unknownSort: SortSpec<Daemon> = { columns: daemonColumns, arrival: { key: 'key', dir: 'asc' } };
const versionSort: SortSpec<VersionCount> = {
  columns: {
    subsys: text<VersionCount>((v) => v.subsys),
    version: text<VersionCount>((v) => v.version),
    daemons: count<VersionCount>((v) => v.daemons),
  },
};
const gapSort: SortSpec<CoverageRow> = { columns: gapColumns };
// Changes arrive newest first; the server orders them by time either way.
const changeSort: SortSpec<InventoryChange> = {
  columns: {
    time: time<InventoryChange>((c) => fromSeconds(c.time)),
    kind: text<InventoryChange>((c) => c.kind),
    daemon: text<InventoryChange>((c) => c.key),
    attribute: text<InventoryChange>((c) => c.attribute),
    before: text<InventoryChange>((c) => c.before),
    after: text<InventoryChange>((c) => c.after),
  },
  arrival: { key: 'time', dir: 'desc' },
  server: ['time'],
};

export default function Inventory() {
  const coverage = useAPI<CoverageResult>('coverage');
  return (
    <>
      <PageHeader title="Inventory">
        The pool&apos;s daemons as auditd last saw them in the collector: what version each runs, which are audited, and
        what changed.
      </PageHeader>
      <Versions sources={coverage.data?.sources ?? {}} />
      <Coverage res={coverage} />
      <Changes />
    </>
  );
}

// sources is the source matched to each daemon, by daemon key (from coverage).
function Versions({ sources }: { sources: Record<string, string> }) {
  const [filter, setFilter] = useState('');
  const [absent, setAbsent] = useState(false);
  const sort = useURLSort(daemonSort, { sort: 'daemonSort', order: 'daemonOrder' });
  const unknownOrder = useClientSort(unknownSort);
  const versionOrder = useClientSort(versionSort);
  const [cursors, setCursors] = useCursors(sort.key);
  const res = useAPI<VersionsResult>('versions', { filter, absent, ...sort.params, cursor: cursors[cursors.length - 1], limit: 100 });
  const daemons = res.data?.daemons ?? [];
  return (
    <Section title="Versions">
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setFilter(String(f.get('filter') ?? '').trim());
        }}
      >
        <TextField label="Filter" name="filter" placeholder="condor<24.0.5 os:el8" wide />
        <label className="flex items-center gap-2 pb-1.5 text-sm">
          <input type="checkbox" checked={absent} onChange={(e) => (setCursors(['']), setAbsent(e.target.checked))} />
          Include daemons no longer present
        </label>
        <Button>Filter</Button>
      </Toolbar>
      <p className="text-xs text-ink-500">
        Terms must all hold: <code>condor&lt;24.0.5</code> (= != &lt; &lt;= &gt; &gt;=), <code>condor:24.0</code> (a
        version prefix), <code>go&gt;=v0.30</code>, <code>cedar:0.7</code>, <code>os:el8</code>, <code>arch=aarch64</code>,{' '}
        <code>subsys=schedd</code>, or a word matched against names and addresses.
      </p>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : (
        res.data && (
          <>
            {(res.data.byVersion ?? []).length > 0 && (
              <Table caption="Daemons by version">
                <thead>
                  <tr>
                    <Th sort={versionOrder.th('subsys')}>Subsystem</Th>
                    <Th sort={versionOrder.th('version')}>Version</Th>
                    <Th num sort={versionOrder.th('daemons')}>
                      Daemons
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {versionOrder.apply(res.data.byVersion ?? []).map((v) => (
                    <tr key={`${v.subsys}|${v.version}|${v.go}`}>
                      <Td>{v.subsys}</Td>
                      <Td mono>{v.version || '(none published)'}</Td>
                      <Td num>{formatCount(v.daemons)}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            {daemons.length === 0 ? (
              <Empty>No daemon matches.</Empty>
            ) : (
              <DaemonTable daemons={daemons} sources={sources} caption="Matching daemons" sort={sort} />
            )}
            <Pager cursors={cursors} setCursors={setCursors} next={res.data.next} total={res.data.total} shown={daemons.length} />
            {(res.data.unknown ?? []).length > 0 && (
              <details className="text-sm">
                <summary className="cursor-pointer">
                  {(res.data.unknown ?? []).length} daemon(s) publish no version a filter term names
                </summary>
                <DaemonTable
                  daemons={res.data.unknown ?? []}
                  sources={sources}
                  caption="Daemons the filter cannot judge"
                  sort={unknownOrder}
                />
              </details>
            )}
          </>
        )
      )}
    </Section>
  );
}

function DaemonTable({
  daemons,
  sources,
  caption,
  sort,
}: {
  daemons: Daemon[];
  sources: Record<string, string>;
  caption: string;
  sort: TableSort<Daemon>;
}) {
  return (
    <Table caption={caption}>
      <thead>
        <tr>
          <Th sort={sort.th('key')}>Daemon</Th>
          <Th sort={sort.th('machine')}>Machine</Th>
          <Th sort={sort.th('version')}>Version</Th>
          <Th sort={sort.th('os')}>OS</Th>
          <Th sort={sort.th('auditStream')}>Audited</Th>
          <Th sort={sort.th('lastSeen')}>Last seen</Th>
        </tr>
      </thead>
      <tbody>
        {sort.apply(daemons).map((d) => (
          <tr key={d.key}>
            <Td mono>
              {sources[d.key] ? (
                <EventsLink filter={{ source: sources[d.key] }} title={`Records of ${sources[d.key]}`}>
                  {d.key}
                </EventsLink>
              ) : (
                d.key
              )}
            </Td>
            <Td>{d.machine ? <EventsLink filter={{ host: d.machine }}>{d.machine}</EventsLink> : '—'}</Td>
            <Td mono>
              {d.version}
              {d.go && d.golangHTCondorVersion ? ` (golang-htcondor ${d.golangHTCondorVersion})` : ''}
            </Td>
            <Td>
              {d.os} {d.arch}
            </Td>
            <Td>{d.auditStream ? (sources[d.key] ? `✓ yes, as ${sources[d.key]}` : '✓ yes') : 'no'}</Td>
            <Td>{d.present ? formatTime(fromSeconds(d.lastSeen)) : `gone; last ${formatTime(fromSeconds(d.lastSeen))}`}</Td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function Coverage({ res }: { res: Loaded<CoverageResult> }) {
  const gaps = res.data?.gaps ?? [];
  const sort = useClientSort(gapSort);
  return (
    <Section title="Coverage">
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : (
        res.data && (
          <>
            <p className="text-sm">
              auditd follows <strong>{formatCount(res.data.following)}</strong> of{' '}
              <strong>{formatCount(res.data.daemons)}</strong> present daemons.
            </p>
            {gaps.length > 0 && (
              <Table caption="Daemons whose audit trail is not collected">
                <thead>
                  <tr>
                    <Th sort={sort.th('daemon')}>Daemon</Th>
                    <Th sort={sort.th('reason')}>Why</Th>
                    <Th sort={sort.th('source')}>Source</Th>
                    <Th sort={sort.th('matchedBy')}>Matched by</Th>
                    <Th sort={sort.th('state')}>State</Th>
                    <Th sort={sort.th('lastError')}>Last error</Th>
                  </tr>
                </thead>
                <tbody>
                  {sort.apply(gaps).map((g) => (
                    <tr key={g.daemon.key}>
                      <Td mono>{g.daemon.key}</Td>
                      <Td>{gapReason[g.reason] ?? g.reason}</Td>
                      <Td mono>{g.source ? <EventsLink filter={{ source: g.source }}>{g.source}</EventsLink> : '—'}</Td>
                      <Td>{g.matchedBy || '—'}</Td>
                      <Td>{g.state || '—'}</Td>
                      <Td>{g.lastError || '—'}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </>
        )
      )}
    </Section>
  );
}

function Changes() {
  const [since, setSince] = useState('30d');
  const [kind, setKind] = useState('');
  const [daemon, setDaemon] = useState('');
  const sort = useURLSort(changeSort, { sort: 'changeSort', order: 'changeOrder' });
  const [cursors, setCursors] = useCursors(sort.key);
  const res = useAPI<ChangesResult>('changes', { since, kind, daemon, ...sort.params, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = sort.apply(res.data?.changes ?? []);
  return (
    <Section title="Changes">
      <Toolbar
        onSubmit={(f) => {
          setCursors(['']);
          setDaemon(String(f.get('daemon') ?? '').trim());
        }}
      >
        <Select label="Window" value={since} onChange={(v) => (setCursors(['']), setSince(v))} options={windows} />
        <Select
          label="Kind"
          value={kind}
          onChange={(v) => (setCursors(['']), setKind(v))}
          options={[
            { value: '', label: 'Every change' },
            { value: 'appear', label: 'Appeared' },
            { value: 'disappear', label: 'Disappeared' },
            { value: 'version', label: 'Version' },
            { value: 'os', label: 'OS' },
          ]}
        />
        <TextField label="Daemon" name="daemon" placeholder="schedd/ap1" />
        <Button>Filter</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No changes.</Empty>
      ) : (
        <>
          <Table caption="Inventory changes, newest first">
            <thead>
              <tr>
                <Th sort={sort.th('time')}>Time</Th>
                <Th sort={sort.th('kind')}>Kind</Th>
                <Th sort={sort.th('daemon')}>Daemon</Th>
                <Th sort={sort.th('attribute')}>What</Th>
                <Th sort={sort.th('before')}>Before</Th>
                <Th sort={sort.th('after')}>After</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c, i) => (
                <tr key={`${c.key}|${c.time}|${c.attribute}|${i}`}>
                  <Td>{formatTime(fromSeconds(c.time))}</Td>
                  <Td>
                    {c.kind}
                    {c.baseline ? ' (first snapshot)' : ''}
                  </Td>
                  <Td mono>{c.key}</Td>
                  <Td>{c.attribute || '—'}</Td>
                  <Td mono>{c.before || '—'}</Td>
                  <Td mono>{c.after || '—'}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <SortNote pageOnly={sort.pageOnly} partial={cursors.length > 1 || !!res.data?.next} />
          <Pager cursors={cursors} setCursors={setCursors} next={res.data?.next} shown={rows.length} />
        </>
      )}
    </Section>
  );
}
