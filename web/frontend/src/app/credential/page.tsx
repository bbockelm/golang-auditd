'use client';

import { useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useAPI } from '@/lib/api';
import type { CredentialResult, CredentialUse } from '@/lib/types';
import { formatCount, formatTime, fromNanos, parseTime } from '@/lib/format';
import { count, text, time, useClientSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, Select, TextField, Toolbar, windows } from '@/components/Controls';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { A, EventsLink, NameLinks } from '@/components/Links';
import { Table, Td, Th } from '@/components/Table';
import { credentialsHref, eventsHref, identityHref } from '@/lib/links';

const usesSort: SortSpec<CredentialUse> = {
  columns: {
    daemon: text<CredentialUse>((u) => `${u.Subsys} ${u.DaemonName || u.Host}`),
    type: text<CredentialUse>((u) => u.Type),
    outcome: text<CredentialUse>((u) => u.Outcome),
    records: count<CredentialUse>((u) => u.Count),
    first: time<CredentialUse>((u) => parseTime(u.First)),
    last: time<CredentialUse>((u) => parseTime(u.Last)),
  },
};

export default function Credential() {
  const params = useSearchParams();
  const router = useRouter();
  const id = params.get('id') ?? '';
  const [since, setSince] = useState(params.get('since') ?? '30d');
  const res = useAPI<CredentialResult>(id ? 'credential' : null, { id, since });
  const s = res.data?.summary;
  const usesOrder = useClientSort(usesSort);
  return (
    <>
      <PageHeader title="Credential">
        Where a token or certificate was used: by its jti, its SHA-256 fingerprint, or a CredKey (
        <code>jti:…</code>, <code>cert:…</code>, <code>key:&lt;issuer&gt;#&lt;kid&gt;</code>).
      </PageHeader>
      <Toolbar onSubmit={(f) => router.replace(`/credential?id=${encodeURIComponent(String(f.get('id') ?? '').trim())}`)}>
        <TextField label="Credential" name="id" defaultValue={id} wide key={id} />
        <Select label="Window" value={since} onChange={setSince} options={windows} />
        <Button>Show</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading && <Loading />}
      {res.data && !s && <Empty>No use of this credential in the window.</Empty>}
      {s && (
        <Section title="Summary">
          <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
            <dt className="text-ink-500">CredKey</dt>
            <dd className="font-mono text-xs break-all">{s.credKey}</dd>
            <dt className="text-ink-500">Issuer</dt>
            <dd>{s.issuer ? <A href={credentialsHref({ issuer: s.issuer, since })}>{s.issuer}</A> : '—'}</dd>
            <dt className="text-ink-500">Subject</dt>
            <dd>{s.subject || s.certSubject || '—'}</dd>
            <dt className="text-ink-500">Uses</dt>
            <dd>
              <EventsLink filter={{ credential: s.credKey, since }}>{formatCount(s.records)}</EventsLink> ({formatCount(s.failures)}{' '}
              failures, {formatCount(s.denials)} denials)
            </dd>
            <dt className="text-ink-500">First and last</dt>
            <dd>
              {formatTime(fromNanos(s.first))} → {formatTime(fromNanos(s.last))}
            </dd>
            <dt className="text-ink-500">Hosts</dt>
            <dd>
              <NameLinks names={s.hosts} href={(h) => eventsHref({ host: h, credential: s.credKey, since })} />
            </dd>
            <dt className="text-ink-500">Daemons</dt>
            <dd>
              <NameLinks names={s.daemons} href={(d) => eventsHref({ source: d, credential: s.credKey, since })} />
            </dd>
            <dt className="text-ink-500">Users</dt>
            <dd>
              <NameLinks names={s.users} href={(u) => identityHref(u, since)} />
            </dd>
          </dl>
        </Section>
      )}
      {(res.data?.uses ?? []).length > 0 && (
        <Section title="By daemon, type and outcome">
          <Table caption="Uses by daemon, type and outcome">
            <thead>
              <tr>
                <Th sort={usesOrder.th('daemon')}>Daemon</Th>
                <Th sort={usesOrder.th('type')}>Type</Th>
                <Th sort={usesOrder.th('outcome')}>Outcome</Th>
                <Th num sort={usesOrder.th('records')}>
                  Records
                </Th>
                <Th sort={usesOrder.th('first')}>First</Th>
                <Th sort={usesOrder.th('last')}>Last</Th>
              </tr>
            </thead>
            <tbody>
              {usesOrder.apply(res.data?.uses ?? []).map((u, i) => (
                <tr key={i}>
                  <Td>
                    <EventsLink filter={{ host: u.Host, subsys: u.Subsys, credential: s?.credKey || id, since }}>
                      {u.Subsys} {u.DaemonName || u.Host}
                    </EventsLink>
                  </Td>
                  <Td mono>
                    <EventsLink filter={{ type: u.Type, outcome: u.Outcome, host: u.Host, credential: s?.credKey || id, since }}>
                      {u.Type}
                    </EventsLink>
                  </Td>
                  <Td>{u.Outcome}</Td>
                  <Td num>{formatCount(u.Count)}</Td>
                  <Td>{formatTime(parseTime(u.First))}</Td>
                  <Td>{formatTime(parseTime(u.Last))}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Section>
      )}
    </>
  );
}
