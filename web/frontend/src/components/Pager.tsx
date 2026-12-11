'use client';

import { useState } from 'react';
import { Button } from './Controls';

/**
 * useCursors keeps the stack of cursors that led to a page. It goes back to the first page
 * whenever key changes: key names what the cursors belong to (the filters and the sort).
 */
export function useCursors(key: string): [string[], (c: string[]) => void] {
  const [paging, setPaging] = useState({ key, cursors: [''] });
  const cursors = paging.key === key ? paging.cursors : [''];
  return [cursors, (c) => setPaging({ key, cursors: c })];
}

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
