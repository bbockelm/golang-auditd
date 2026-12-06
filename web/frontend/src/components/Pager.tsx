'use client';

import { Button } from './Controls';

/**
 * Pager pages through a result by cursor. cursors is the stack of cursors that led to this page
 * ('' is the first page).
 */
export function Pager({
  cursors,
  setCursors,
  next,
  total,
  shown,
}: {
  cursors: string[];
  setCursors: (c: string[]) => void;
  next?: string;
  total?: number;
  shown: number;
}) {
  if (cursors.length <= 1 && !next) {
    return total ? <p className="text-xs text-ink-500">{total.toLocaleString()} in all</p> : null;
  }
  return (
    <div className="flex items-center gap-3 text-sm">
      <Button type="button" disabled={cursors.length <= 1} onClick={() => setCursors(cursors.slice(0, -1))}>
        Previous
      </Button>
      <span className="text-ink-500">
        Page {cursors.length}
        {shown ? ` · ${shown} shown` : ''}
        {total ? ` of ${total.toLocaleString()}` : ''}
      </span>
      <Button type="button" disabled={!next} onClick={() => next && setCursors([...cursors, next])}>
        Next
      </Button>
    </div>
  );
}
