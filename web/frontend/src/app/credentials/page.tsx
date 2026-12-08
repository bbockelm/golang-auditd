'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { CredentialsResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { credentialHref, credentialsHref, eventsHref, identityHref } from '@/lib/links';
import { useURLFilters } from '@/lib/url';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { A, CredentialLink, EventsLink, NameLinks } from '@/components/Links';
import { Pager } from '@/components/Pager';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { Table, Td, Th } from '@/components/Table';

const defaults = { since: '7d', until: '', mode: 'auto', identity: '', issuer: '' };

export default function Credentials() {
  const router = useRouter();
  const { filters, set, key } = useURLFilters(defaults);
  const [paging, setPaging] = useState({ key, cursors: [''] });
  const cursors = paging.key === key ? paging.cursors : [''];
  const setCursors = (c: string[]) => setPaging({ key, cursors: c });
  const res = useAPI<CredentialsResult>('credentials', { ...filters, cursor: cursors[cursors.length - 1], limit: 100 });
  const rows = res.data?.credentials ?? [];
  return (
    <>
      <PageHeader title="Credentials">
        Tokens and certificates the daemons saw in the window, latest use first: who issued each, whom it names, how
        often it was used, where, and as whom. Each opens to the credential&apos;s page.
      </PageHeader>
      <Toolbar
        key={key}
        onSubmit={(f) => set({ ...filters, identity: String(f.get('identity') ?? ''), issuer: String(f.get('issuer') ?? '') })}
      >
        <WindowControls
          since={filters.since}
          setSince={(v) => set({ ...filters, since: v })}
          mode={filters.mode}
          setMode={(v) => set({ ...filters, mode: v })}
        />
        <TextField label="Used as identity" name="identity" defaultValue={filters.identity} placeholder="alice@example.org" />
        <TextField label="Issuer" name="issuer" defaultValue={filters.issuer} placeholder="https://issuer.example.org" wide />
        <Button>Filter</Button>
      </Toolbar>
      <Toolbar onSubmit={(f) => router.push(credentialHref(String(f.get('id') ?? '').trim()))}>
        <TextField label="Go to a credential (jti, fingerprint or CredKey)" name="id" wide />
        <Button>Show</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No credentials used in this window.</Empty>
      ) : (
        <>
          <Table caption="Credentials, latest use first">
            <thead>
              <tr>
                <Th>Credential</Th>
                <Th>Issuer</Th>
                <Th>Subject</Th>
                <Th num>Uses</Th>
                <Th num>Failures</Th>
                <Th>Identities</Th>
                <Th>Hosts</Th>
                <Th>First</Th>
                <Th>Last</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.credKey}>
                  <Td mono>
                    <CredentialLink credKey={c.credKey} />
                  </Td>
                  <Td mono>{c.issuer ? <A href={credentialsHref({ since: filters.since, issuer: c.issuer })}>{c.issuer}</A> : '—'}</Td>
                  <Td>{c.subject || c.certSubject || '—'}</Td>
                  <Td num>
                    <EventsLink filter={{ credential: c.credKey, since: filters.since }}>{formatCount(c.records)}</EventsLink>
                  </Td>
                  <Td num>{formatCount(c.failures + c.denials)}</Td>
                  <Td>
                    <NameLinks names={c.users} href={(u) => identityHref(u, filters.since)} />
                  </Td>
                  <Td>
                    <NameLinks names={c.hosts} href={(h) => eventsHref({ host: h, credential: c.credKey, since: filters.since })} />
                  </Td>
                  <Td>{formatTime(fromNanos(c.first))}</Td>
                  <Td>{formatTime(fromNanos(c.last))}</Td>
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
