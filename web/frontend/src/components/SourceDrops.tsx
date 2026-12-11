import type { AuditRecord } from '@/lib/types';
import { formatCount } from '@/lib/format';
import { Td } from './Table';

/**
 * SourceDrops are a source's events counted in its audit.dropped records and not recorded one by
 * one: kept out by its rate limit, and dropped by its full queue or lost to failed writes.
 */
export function SourceDrops({ s }: { s: AuditRecord }) {
  const limited = Number(s.RateLimited ?? 0);
  const queue = Number(s.QueueDropped ?? 0);
  const lost = Number(s.WriteLost ?? 0);
  return (
    <>
      <Td num>{formatCount(limited)}</Td>
      <Td num>
        <span title={`${formatCount(queue)} dropped by a full queue, ${formatCount(lost)} lost to failed writes`}>
          {formatCount(queue + lost)}
        </span>
        {lost > 0 && <div className="text-xs text-ink-500">{formatCount(lost)} lost to write errors</div>}
      </Td>
    </>
  );
}
