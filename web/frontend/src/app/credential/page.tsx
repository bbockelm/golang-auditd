'use client';

import { useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useAPI } from '@/lib/api';
import type { CredentialResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos, parseTime } from '@/lib/format';
import { BasisNote } from '@/components/Basis';
import { Button, Select, TextField, Toolbar, windows } from '@/components/Controls';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { NameList, Table, Td, Th } from '@/components/Table';

export default function Credential() {
  const params = useSearchParams();
  const router = useRouter();
  const id = params.get('id') ?? '';
  const [since, setSince] = useState('30d');
  const res = useAPI<CredentialResult>(id ? 'credential' : null, { id, since });
  const s = res.data?.summary;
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
            <dd>{s.issuer || '—'}</dd>
            <dt className="text-ink-500">Subject</dt>
            <dd>{s.subject || s.certSubject || '—'}</dd>
            <dt className="text-ink-500">Uses</dt>
            <dd>
              {formatCount(s.records)} ({formatCount(s.failures)} failures, {formatCount(s.denials)} denials)
            </dd>
            <dt className="text-ink-500">First and last</dt>
            <dd>
              {formatTime(fromNanos(s.first))} → {formatTime(fromNanos(s.last))}
            </dd>
            <dt className="text-ink-500">Hosts</dt>
            <dd>
              <NameList names={s.hosts} />
            </dd>
            <dt className="text-ink-500">Daemons</dt>
            <dd>
              <NameList names={s.daemons} />
            </dd>
            <dt className="text-ink-500">Users</dt>
            <dd>
              <NameList names={s.users} />
            </dd>
          </dl>
        </Section>
      )}
      {(res.data?.uses ?? []).length > 0 && (
        <Section title="By daemon, type and outcome">
          <Table caption="Uses by daemon, type and outcome">
            <thead>
              <tr>
                <Th>Daemon</Th>
                <Th>Type</Th>
                <Th>Outcome</Th>
                <Th num>Records</Th>
                <Th>First</Th>
                <Th>Last</Th>
              </tr>
            </thead>
            <tbody>
              {(res.data?.uses ?? []).map((u, i) => (
                <tr key={i}>
                  <Td>
                    {u.Subsys} {u.DaemonName || u.Host}
                  </Td>
                  <Td mono>{u.Type}</Td>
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
