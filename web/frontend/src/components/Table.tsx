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

export function Th({ children, num }: { children?: React.ReactNode; num?: boolean }) {
  return (
    <th
      scope="col"
      className={`whitespace-nowrap border-b border-ink-200 bg-ink-50 px-3 py-2 font-medium text-ink-700 dark:border-ink-700 dark:bg-ink-900 dark:text-ink-200 ${num ? 'text-right' : ''}`}
    >
      {children}
    </th>
  );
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
