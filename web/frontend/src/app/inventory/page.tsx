'use client';

import { useState } from 'react';
import { useAPI, type Loaded } from '@/lib/api';
import type { ChangesResult, CoverageResult, Daemon, VersionsResult } from '@/lib/types';
import { formatCount, formatTime, fromSeconds } from '@/lib/format';
import { gapReason } from '@/lib/labels';
import { BasisNote } from '@/components/Basis';
import { EventsLink } from '@/components/Links';
import { Button, Select, TextField, Toolbar, windows } from '@/components/Controls';
import { Pager } from '@/components/Pager';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { Table, Td, Th } from '@/components/Table';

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
  const [cursors, setCursors] = useState(['']);
  const res = useAPI<VersionsResult>('versions', { filter, absent, cursor: cursors[cursors.length - 1], limit: 100 });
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
                    <Th>Subsystem</Th>
                    <Th>Version</Th>
                    <Th num>Daemons</Th>
                  </tr>
                </thead>
                <tbody>
                  {(res.data.byVersion ?? []).map((v) => (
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
              <DaemonTable daemons={daemons} sources={sources} caption="Matching daemons" />
            )}
            <Pager cursors={cursors} setCursors={setCursors} next={res.data.next} total={res.data.total} shown={daemons.length} />
            {(res.data.unknown ?? []).length > 0 && (
              <details className="text-sm">
                <summary className="cursor-pointer">
                  {(res.data.unknown ?? []).length} daemon(s) publish no version a filter term names
                </summary>
                <DaemonTable daemons={res.data.unknown ?? []} sources={sources} caption="Daemons the filter cannot judge" />
              </details>
            )}
          </>
        )
      )}
    </Section>
  );
}

function DaemonTable({ daemons, sources, caption }: { daemons: Daemon[]; sources: Record<string, string>; caption: string }) {
  return (
    <Table caption={caption}>
      <thead>
        <tr>
          <Th>Daemon</Th>
          <Th>Machine</Th>
          <Th>Version</Th>
          <Th>OS</Th>
          <Th>Audited</Th>
          <Th>Last seen</Th>
        </tr>
      </thead>
      <tbody>
        {daemons.map((d) => (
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
                    <Th>Daemon</Th>
                    <Th>Why</Th>
                    <Th>Source</Th>
                    <Th>Matched by</Th>
                    <Th>State</Th>
                    <Th>Last error</Th>
                  </tr>
                </thead>
                <tbody>
                  {gaps.map((g) => (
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
  const [cursors, setCursors] = useState(['']);
  const res = useAPI<ChangesResult>('changes', { since, kind, daemon, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.changes ?? [];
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
                <Th>Time</Th>
                <Th>Kind</Th>
                <Th>Daemon</Th>
                <Th>What</Th>
                <Th>Before</Th>
                <Th>After</Th>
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
          <Pager cursors={cursors} setCursors={setCursors} next={res.data?.next} shown={rows.length} />
        </>
      )}
    </Section>
  );
}
