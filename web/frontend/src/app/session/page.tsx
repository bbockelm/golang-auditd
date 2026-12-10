'use client';

import { useRouter, useSearchParams } from 'next/navigation';
import { useAPI } from '@/lib/api';
import type { SessionResult } from '@/lib/types';
import { formatTime, fromNanos } from '@/lib/format';
import { BasisNote } from '@/components/Basis';
import { Button, TextField, Toolbar } from '@/components/Controls';
import { RecordTable } from '@/components/Records';
import { PageHeader, Section } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { EventsLink, IdentityLink, NameLinks } from '@/components/Links';
import { eventsHref } from '@/lib/links';

export default function Session() {
  const params = useSearchParams();
  const router = useRouter();
  const ref = params.get('ref') ?? '';
  const res = useAPI<SessionResult>(ref ? 'session' : null, { ref });
  const s = res.data?.summary;
  return (
    <>
      <PageHeader title="Session timeline">
        Every record of one security session across the daemons that saw it, oldest first. A session is named by its
        SessionRef, the same on both ends of the session.
      </PageHeader>
      <Toolbar onSubmit={(f) => router.replace(`/session?ref=${encodeURIComponent(String(f.get('ref') ?? '').trim())}`)}>
        <TextField label="SessionRef" name="ref" defaultValue={ref} wide key={ref} />
        <Button>Show</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading && <Loading />}
      {s && (
        <Section title="Summary">
          <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
            <dt className="text-ink-500">Identity</dt>
            <dd>
              <IdentityLink id={s.identity} />
            </dd>
            <dt className="text-ink-500">Created from</dt>
            <dd>{s.creatingPeer ? <EventsLink filter={{ peer: s.creatingPeer, session: ref, since: '0' }}>{s.creatingPeer}</EventsLink> : '—'}</dd>
            <dt className="text-ink-500">First and last seen</dt>
            <dd>
              {formatTime(fromNanos(s.first))} → {formatTime(fromNanos(s.last))}
            </dd>
            <dt className="text-ink-500">Records</dt>
            <dd>
              {s.records} ({s.failures} failures, {s.denials} denials)
            </dd>
            <dt className="text-ink-500">Peers</dt>
            <dd>
              <NameLinks names={s.peers} href={(p) => eventsHref({ peer: p, session: ref, since: '0' })} />
            </dd>
            <dt className="text-ink-500">Daemons</dt>
            <dd>
              <NameLinks names={s.daemons} href={(d) => eventsHref({ source: d, session: ref, since: '0' })} />
            </dd>
            <dt className="text-ink-500">Resumptions</dt>
            <dd>
              {s.resumptions} ({s.resumeFailures} failed)
            </dd>
            <dt className="text-ink-500">Ended</dt>
            <dd>{s.ended ? s.endedReason || 'yes' : 'no'}</dd>
            {s.resumedElsewhere && (
              <>
                <dt className="text-ink-500">Resumed elsewhere</dt>
                <dd>
                  ! from <NameLinks names={s.elsewherePeers} href={(p) => eventsHref({ peer: p, session: ref, since: '0' })} />
                </dd>
              </>
            )}
          </dl>
        </Section>
      )}
      {res.data &&
        ((res.data.records ?? []).length > 0 ? (
          <Section title="Timeline" aside={<EventsLink filter={{ session: ref, since: '0' }}>As events, newest first</EventsLink>}>
            <RecordTable
              records={res.data.records ?? []}
              caption="The session's records"
              sessionLinks={false}
              whole
              arrival={{ key: 'time', dir: 'asc' }}
            />
          </Section>
        ) : (
          <Empty>
            {s ? 'The raw records of this session have expired; the summary above is kept longer.' : 'No session with this SessionRef.'}
          </Empty>
        ))}
    </>
  );
}
