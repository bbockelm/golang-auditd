'use client';

import Link from 'next/link';
import { useAPI } from '@/lib/api';
import type { OpeningCount, OpeningsResult } from '@/lib/types';
import { formatCount } from '@/lib/format';
import { protocolName } from '@/lib/opening';
import { BasisNote } from './Basis';
import { EventsLink } from './Links';
import { ProtocolBadge } from './Opening';
import { Section } from './Shell';
import { Empty, ErrorBox, Loading } from './States';

/** OpeningBadges lists a peer's failed handshakes by opening protocol: "TLS 12 · HTTP 3". */
export function OpeningBadges({ openings, since }: { openings?: OpeningCount[] | null; since?: string }) {
  const list = openings ?? [];
  if (list.length === 0) return null;
  return (
    <div className="mt-0.5 flex flex-wrap gap-1 font-sans" aria-label="Openings by protocol">
      {list.map((o) => (
        <span key={o.protocol} className="text-xs">
          <ProtocolBadge protocol={o.protocol} since={since} /> {formatCount(o.records)}
        </span>
      ))}
    </div>
  );
}

/** ProtocolTotals lists counts by opening protocol, most first, each leading to its records. */
export function ProtocolTotals({ protocols, since }: { protocols: OpeningCount[]; since?: string }) {
  return (
    <ul className="flex flex-wrap gap-2 text-sm" aria-label="Failed handshakes by opening protocol">
      {protocols.map((p) => (
        <li key={p.protocol} className="rounded-full border border-ink-200 px-3 py-0.5 dark:border-ink-700">
          <EventsLink filter={{ protocol: p.protocol, since }} title={`Failed handshakes that opened with ${protocolName(p.protocol)}`}>
            {protocolName(p.protocol)}
          </EventsLink>
          : <strong>{formatCount(p.records)}</strong>
        </li>
      ))}
    </ul>
  );
}

/** OpeningsSection is the overview's count of what clients that do not speak CEDAR opened with. */
export function OpeningsSection({ since }: { since: string }) {
  const res = useAPI<OpeningsResult>('openings', { since, limit: 1 });
  const protocols = res.data?.protocols ?? [];
  return (
    <Section
      title="Openings of clients that do not speak CEDAR"
      aside={
        <Link href={`/openings?since=${encodeURIComponent(since)}`} className="text-sm text-sky-700 underline dark:text-sky-400">
          By peer
        </Link>
      }
    >
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? <Loading /> : protocols.length === 0 ? res.data && <Empty>No such openings in this window.</Empty> : <ProtocolTotals protocols={protocols} since={since} />}
    </Section>
  );
}
