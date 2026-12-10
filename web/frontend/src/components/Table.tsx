import type { ThSort } from '@/lib/sort';

export function Table({ children, caption }: { children: React.ReactNode; caption?: string }) {
  return (
    <div className="overflow-x-auto rounded-md border border-ink-200 dark:border-ink-700">
      <table className="min-w-full text-left text-sm">
        {caption && <caption className="sr-only">{caption}</caption>}
        {children}
      </table>
    </div>
  );
}

/**
 * Th is a column header. With sort it is a button that sorts the table by the column, and says
 * which way the table is sorted by it (aria-sort and an arrow).
 */
export function Th({ children, num, sort }: { children?: React.ReactNode; num?: boolean; sort?: ThSort }) {
  const ariaSort = sort ? (sort.dir === 'asc' ? 'ascending' : sort.dir === 'desc' ? 'descending' : 'none') : undefined;
  return (
    <th
      scope="col"
      aria-sort={ariaSort}
      className={`whitespace-nowrap border-b border-ink-200 bg-ink-50 px-3 py-2 font-medium text-ink-700 dark:border-ink-700 dark:bg-ink-900 dark:text-ink-200 ${num ? 'text-right' : ''}`}
    >
      {sort ? (
        <button
          type="button"
          onClick={sort.onSort}
          className={`inline-flex items-center gap-1 font-medium hover:text-ink-950 hover:underline dark:hover:text-white ${num ? 'flex-row-reverse' : ''}`}
        >
          {children}
          <span aria-hidden className={sort.dir ? 'text-ink-900 dark:text-white' : 'text-ink-400 dark:text-ink-500'}>
            {sort.dir === 'asc' ? '▲' : sort.dir === 'desc' ? '▼' : '↕'}
          </span>
        </button>
      ) : (
        children
      )}
    </th>
  );
}

/** SortNote says, when a table has more rows than it shows, that its sort covers only those shown. */
export function SortNote({ pageOnly, partial }: { pageOnly: boolean; partial: boolean }) {
  if (!pageOnly || !partial) return null;
  return <p className="text-xs text-ink-500">This sort covers only the rows shown here, not the rows on other pages.</p>;
}

export function Td({ children, num, mono }: { children?: React.ReactNode; num?: boolean; mono?: boolean }) {
  return (
    <td
      className={`border-b border-ink-100 px-3 py-1.5 align-top dark:border-ink-800 ${num ? 'text-right tabular-nums' : ''} ${mono ? 'font-mono text-xs break-all' : ''}`}
    >
      {children}
    </td>
  );
}

/** NameList shows a bounded name list, saying when it was cut short. */
export function NameList({ names }: { names?: { list: string[] | null; truncated?: boolean } }) {
  const list = names?.list ?? [];
  if (list.length === 0) return <span className="text-ink-400">—</span>;
  return (
    <span>
      {list.join(', ')}
      {names?.truncated && <span className="text-ink-500"> (and more)</span>}
    </span>
  );
}
