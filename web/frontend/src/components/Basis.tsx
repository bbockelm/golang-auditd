import type { Basis } from '@/lib/types';
import { formatAgo, formatTime, parseTime } from '@/lib/format';

const sourceLabel: Record<Basis['source'], string> = {
  raw: 'Raw records',
  summary: 'Summary',
  table: 'Current table',
};

/**
 * BasisNote says what a view was read from: raw records, a summary (and how current it is), or a
 * table; the window answered; and why.
 */
export function BasisNote({ basis, now }: { basis?: Basis; now?: Date }) {
  if (!basis) return null;
  const from = parseTime(basis.from);
  const to = parseTime(basis.to);
  const covered = parseTime(basis.coveredThrough);
  const tone =
    basis.source === 'summary'
      ? 'border-amber-300 bg-amber-50 text-amber-950 dark:border-amber-700 dark:bg-amber-950/40 dark:text-amber-100'
      : 'border-sky-300 bg-sky-50 text-sky-950 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-100';
  return (
    <div role="note" aria-label="What this view was read from" className={`rounded-md border px-3 py-2 text-sm ${tone}`}>
      <span className="font-semibold">{sourceLabel[basis.source] ?? basis.source}</span>
      {basis.table && (
        <>
          {' '}
          from <code className="font-mono">{basis.table}</code>
        </>
      )}
      {(from || to) && (
        <>
          {' · '}
          {from ? formatTime(from) : 'the beginning'} → {to ? formatTime(to) : 'now'}
        </>
      )}
      {basis.reason && <> · {basis.reason}</>}
      {basis.source === 'summary' && (
        <div className="mt-1">
          {covered ? (
            <>
              Covers records stored through <strong>{formatTime(covered)}</strong> ({formatAgo(covered, now)}); later
              records are not counted yet.
            </>
          ) : (
            <>The summary has not caught up with the archive yet; recent records may be missing.</>
          )}
          {basis.pending ? <> {basis.pending} period(s) are waiting to be recomputed.</> : null}
        </div>
      )}
    </div>
  );
}
