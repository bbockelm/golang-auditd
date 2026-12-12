'use client';

import { useAPI } from '@/lib/api';
import type { CredentialRow, CredentialsResult, EventsResult, IdentitiesResult, IdentityRow, SessionRow, SessionsResult } from '@/lib/types';
import { formatCount, formatTime, fromNanos } from '@/lib/format';
import { credentialsHref, eventsHref, identityHref, sessionsHref } from '@/lib/links';
import { useURLFilters } from '@/lib/url';
import { credentialColumns, sessionColumns } from '@/lib/columns';
import { establishedByNote } from '@/lib/labels';
import { useClientSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar, WindowControls } from '@/components/Controls';
import { A, CredentialLink, EventsLink, NameLinks, SessionLink } from '@/components/Links';
import { RecordTable } from '@/components/Records';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { SortNote, Table, Td, Th } from '@/components/Table';

const defaults = { id: '', since: '7d', establishedBy: '' };

const sessionSort: SortSpec<SessionRow> = { columns: sessionColumns, arrival: { key: 'last', dir: 'desc' } };
const credentialSort: SortSpec<CredentialRow> = { columns: credentialColumns, arrival: { key: 'last', dir: 'desc' } };

export default function Identity() {
  const { filters, set, key } = useURLFilters(defaults);
  const { id, since, establishedBy } = filters;
  const summary = useAPI<IdentitiesResult>(id ? 'identities' : null, { identity: id, since, establishedBy });
  const sessions = useAPI<SessionsResult>(id ? 'sessions' : null, { identity: id, since, limit: 20 });
  const creds = useAPI<CredentialsResult>(id ? 'credentials' : null, { identity: id, since, limit: 20 });
  const events = useAPI<EventsResult>(id ? 'events' : null, { identity: id, establishedBy, since, limit: 25 });
  const acted = useAPI<EventsResult>(id ? 'events' : null, { actor: id, since, limit: 1 });
  const rows = summary.data?.rows ?? [];
  const sessionOrder = useClientSort(sessionSort);
  const credentialOrder = useClientSort(credentialSort);
  return (
    <>
      <PageHeader title={id ? `Identity ${id}` : 'Identity'}>
        One identity across the pool: its records, failures and denials, the peers and daemons it was seen at, its
        sessions and credentials, and its latest records. The identity is one authentication established, or one an
        application named as the actor of an event with no authenticated identity; the summary counts each apart.
      </PageHeader>
      <Toolbar key={key} onSubmit={(f) => set({ since, id: String(f.get('id') ?? '') })}>
        <TextField label="Identity" name="id" defaultValue={id} placeholder="alice@example.org" wide />
        <WindowControls since={since} setSince={(v) => set({ id, since: v, establishedBy })} />
        <Button>Show</Button>
      </Toolbar>
      {!id && <Empty>Name an identity, or open one from the Identities page.</Empty>}
      {id && (
        <>
          <Section title="Summary">
            {establishedBy && (
              <p className="text-sm">
                Only as established by {establishedBy}. <A href={identityHref(id, since)}>Every way</A>.
              </p>
            )}
            <BasisNote basis={summary.data?.basis} />
            <ErrorBox error={summary.error} />
            {summary.loading ? (
              <Loading />
            ) : rows.length === 0 ? (
              summary.data && <Empty>No records name this identity in the window.</Empty>
            ) : (
              rows.map((row) => <IdentitySummary key={`${row.identity}|${row.establishedBy}`} since={since} row={row} />)
            )}
            {(acted.data?.records ?? []).length > 0 && (
              <p className="text-sm">
                This identity also acted in application events:{' '}
                <EventsLink filter={{ actor: id, since }}>its actions</EventsLink>.
              </p>
            )}
          </Section>

          <Section title="Sessions" aside={<A href={sessionsHref({ identity: id, since })}>All its sessions</A>}>
            <BasisNote basis={sessions.data?.basis} />
            <ErrorBox error={sessions.error} />
            {sessions.loading ? (
              <Loading />
            ) : (sessions.data?.sessions ?? []).length === 0 ? (
              sessions.data && <Empty>No sessions in the window.</Empty>
            ) : (
              <Table caption="The identity's sessions, latest first">
                <thead>
                  <tr>
                    <Th sort={sessionOrder.th('sessionRef')}>Session</Th>
                    <Th sort={sessionOrder.th('creatingPeer')}>Created from</Th>
                    <Th sort={sessionOrder.th('daemons')}>Daemons</Th>
                    <Th num sort={sessionOrder.th('resumptions')}>
                      Resumptions
                    </Th>
                    <Th sort={sessionOrder.th('last')}>Last</Th>
                  </tr>
                </thead>
                <tbody>
                  {sessionOrder.apply(sessions.data?.sessions ?? []).map((s) => (
                    <tr key={s.sessionRef}>
                      <Td mono>
                        <SessionLink sessionRef={s.sessionRef} />
                      </Td>
                      <Td mono>{s.creatingPeer ? <EventsLink filter={{ peer: s.creatingPeer, since }}>{s.creatingPeer}</EventsLink> : '—'}</Td>
                      <Td>
                        <NameLinks names={s.daemons} href={(d) => eventsHref({ source: d, since })} />
                      </Td>
                      <Td num>{formatCount(s.resumptions)}</Td>
                      <Td>{formatTime(fromNanos(s.last))}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            <SortNote pageOnly={sessionOrder.pageOnly} partial={!!sessions.data?.next} />
            {sessions.data?.next && <p className="text-xs text-ink-500">More on the sessions page.</p>}
          </Section>

          <Section title="Credentials" aside={<A href={credentialsHref({ identity: id, since })}>All its credentials</A>}>
            <BasisNote basis={creds.data?.basis} />
            <ErrorBox error={creds.error} />
            {creds.loading ? (
              <Loading />
            ) : (creds.data?.credentials ?? []).length === 0 ? (
              creds.data && <Empty>No credentials used as this identity in the window.</Empty>
            ) : (
              <Table caption="Credentials used as the identity">
                <thead>
                  <tr>
                    <Th sort={credentialOrder.th('credKey')}>Credential</Th>
                    <Th sort={credentialOrder.th('issuer')}>Issuer</Th>
                    <Th num sort={credentialOrder.th('records')}>
                      Uses
                    </Th>
                    <Th sort={credentialOrder.th('last')}>Last</Th>
                  </tr>
                </thead>
                <tbody>
                  {credentialOrder.apply(creds.data?.credentials ?? []).map((c) => (
                    <tr key={c.credKey}>
                      <Td mono>
                        <CredentialLink credKey={c.credKey} />
                      </Td>
                      <Td mono>{c.issuer || '—'}</Td>
                      <Td num>{formatCount(c.records)}</Td>
                      <Td>{formatTime(fromNanos(c.last))}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            <SortNote pageOnly={credentialOrder.pageOnly} partial={!!creds.data?.next} />
          </Section>

          <Section title="Latest records" aside={<A href={eventsHref({ identity: id, establishedBy, since })}>All its records</A>}>
            <BasisNote basis={events.data?.basis} />
            <ErrorBox error={events.error} />
            {events.loading ? (
              <Loading />
            ) : (events.data?.records ?? []).length === 0 ? (
              events.data && <Empty>No raw records name this identity in the window.</Empty>
            ) : (
              <RecordTable records={events.data?.records ?? []} caption="The identity's latest records" partial={!!events.data?.next} />
            )}
          </Section>
        </>
      )}
    </>
  );
}

/** IdentitySummary is the records naming one identity, exactly, established one way. */
function IdentitySummary({ since, row }: { since: string; row: IdentityRow }) {
  // The records behind the row: those naming its identity, exactly, established its way.
  const of = { identity: row.identity, identityExact: 'true', establishedBy: row.establishedBy, since };
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
      <dt className="text-ink-500">Identity</dt>
      <dd className="font-mono text-xs">{row.identity}</dd>
      <dt className="text-ink-500">Established by</dt>
      <dd>
        {row.establishedBy}: <span className="text-ink-500">{establishedByNote[row.establishedBy]}</span>
      </dd>
      <dt className="text-ink-500">Records</dt>
      <dd>
        <EventsLink filter={of}>{formatCount(row.records)}</EventsLink> (
        <EventsLink filter={{ ...of, outcome: 'failure' }}>{formatCount(row.failures)} failures</EventsLink>,{' '}
        <EventsLink filter={{ ...of, outcome: 'denied' }}>{formatCount(row.denials)} denials</EventsLink>)
      </dd>
      <dt className="text-ink-500">First and last seen</dt>
      <dd>
        {formatTime(fromNanos(row.first))} → {formatTime(fromNanos(row.last))}
      </dd>
      <dt className="text-ink-500">Peers</dt>
      <dd className="font-mono text-xs">
        <NameLinks names={row.peers} href={(p) => eventsHref({ ...of, peer: p })} />
      </dd>
      <dt className="text-ink-500">Daemons</dt>
      <dd>
        <NameLinks names={row.daemons} href={(d) => eventsHref({ ...of, source: d })} />
      </dd>
      <dt className="text-ink-500">By type and outcome</dt>
      <dd>
        {(row.counts ?? []).map((c, i) => (
          <span key={`${c.type}|${c.outcome}`}>
            {i > 0 && ', '}
            <EventsLink filter={{ ...of, type: c.type, outcome: c.outcome }}>
              {c.type} {c.outcome}: {formatCount(c.records)}
            </EventsLink>
          </span>
        ))}
      </dd>
    </dl>
  );
}
