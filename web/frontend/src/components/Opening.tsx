import type { AuditRecord } from '@/lib/types';
import { str } from '@/lib/format';
import { openingASCII, openingBytes, openingHex, protocolName } from '@/lib/opening';
import { EventsLink } from './Links';

/**
 * Opening shows the first bytes a client sent: as hex, as printable ASCII (other bytes as '.'),
 * and the protocol read in them, which leads to the records of that protocol.
 */
export function Opening({ hex, protocol }: { hex: string; protocol?: string }) {
  const bytes = openingBytes(hex);
  return (
    <span className="inline-flex flex-wrap items-baseline gap-x-2" aria-label="Opening bytes">
      {bytes ? (
        <>
          <code className="font-mono text-xs">{openingHex(bytes)}</code>
          <code className="font-mono text-xs text-ink-500" title="As ASCII; other bytes are shown as '.'">
            &ldquo;{openingASCII(bytes)}&rdquo;
          </code>
        </>
      ) : (
        <code className="font-mono text-xs">{hex}</code>
      )}
      {protocol && <ProtocolBadge protocol={protocol} />}
    </span>
  );
}

/** ProtocolBadge names an opening's protocol, leading to the failed handshakes that opened with it. */
export function ProtocolBadge({ protocol, since }: { protocol: string; since?: string }) {
  return (
    <span className="rounded border border-ink-300 px-1 text-xs dark:border-ink-600">
      <EventsLink filter={{ since, protocol }} title={`Failed handshakes that opened with ${protocolName(protocol)}`}>
        {protocolName(protocol)}
      </EventsLink>
    </span>
  );
}

/** RecordNotes are what a listing adds for a record: its opening, and what an audit.dropped record counts. */
export function RecordNotes({ r }: { r: AuditRecord }) {
  const opening = str(r.Opening);
  const dropped = typeof r.DroppedTotal === 'number' ? r.DroppedTotal : 0;
  if (!opening && !dropped) return null;
  return (
    <div className="text-xs">
      {opening && <Opening hex={opening} protocol={str(r.OpeningProtocol)} />}
      {dropped > 0 && <span>{dropped.toLocaleString('en-US')} events counted, not recorded</span>}
    </div>
  );
}

/** RateLimitedNote says how many of a count were counted by a source's rate limit and not recorded one by one. */
export function RateLimitedNote({ total, rateLimited }: { total: number; rateLimited?: number }) {
  if (!rateLimited) return null;
  const recorded = total - rateLimited;
  return (
    <div className="text-xs text-ink-500" title="A source's rate limit counted these events without recording each one">
      {recorded.toLocaleString('en-US')} recorded, {rateLimited.toLocaleString('en-US')} more rate-limited
    </div>
  );
}
