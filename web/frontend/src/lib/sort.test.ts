import { compareValues, count, nextSort, readSort, sortRows, tableSort, text, time, writeSort, type SortSpec, type SortState } from './sort';

interface Row {
  name?: string;
  n?: number | null;
  at?: Date;
}

const columns = {
  name: text<Row>((r) => r.name),
  n: count<Row>((r) => r.n),
  at: time<Row>((r) => r.at),
};

const names = (rows: Row[]) => rows.map((r) => r.name ?? '-');

describe('compareValues', () => {
  it('orders numbers by value, not as text', () => {
    expect(compareValues(9, 10, 'number', 'asc')).toBeLessThan(0);
    expect(compareValues(100, 10, 'number', 'asc')).toBeGreaterThan(0);
    expect(compareValues(9, 10, 'number', 'desc')).toBeGreaterThan(0);
    expect(compareValues(0, -1, 'number', 'asc')).toBeGreaterThan(0);
  });

  it('orders times by value, not by their formatting', () => {
    const early = new Date('2026-12-06T09:00:00Z');
    const late = new Date('2026-12-06T10:00:00Z');
    expect(compareValues(early, late, 'time', 'asc')).toBeLessThan(0);
    expect(compareValues(early, late, 'time', 'desc')).toBeGreaterThan(0);
    // RFC 3339 strings with different offsets: 09:30-01:00 is after 10:00Z.
    expect(compareValues('2026-12-06T09:30:00-01:00', '2026-12-06T10:00:00Z', 'time', 'asc')).toBeGreaterThan(0);
  });

  it('orders text by collation: case aside, numbers within it by value', () => {
    expect(compareValues('alice', 'Bob', 'text', 'asc')).toBeLessThan(0);
    expect(compareValues('24.0.9', '24.0.10', 'text', 'asc')).toBeLessThan(0);
    expect(compareValues('h10', 'h9', 'text', 'desc')).toBeLessThan(0);
  });

  it('puts empty values last in both directions', () => {
    for (const dir of ['asc', 'desc'] as const) {
      for (const empty of [null, undefined, '', '  ', Number.NaN, new Date('not a time')]) {
        expect(compareValues(empty, 'x', 'text', dir)).toBeGreaterThan(0);
        expect(compareValues(1, empty, 'number', dir)).toBeLessThan(0);
        expect(compareValues(empty, empty, 'time', dir)).toBe(0);
      }
    }
  });
});

describe('sortRows', () => {
  const rows: Row[] = [
    { name: 'b', n: 10, at: new Date(2000) },
    { name: 'a', n: 9, at: new Date(3000) },
    { name: 'e', n: null },
    { name: 'c', n: 100, at: new Date(1000) },
    { name: 'd', n: 10, at: new Date(2000) },
  ];

  it('sorts numbers and times both ways, empties last, ties in arrival order', () => {
    expect(names(sortRows(rows, columns.n, 'asc'))).toEqual(['a', 'b', 'd', 'c', 'e']);
    expect(names(sortRows(rows, columns.n, 'desc'))).toEqual(['c', 'b', 'd', 'a', 'e']);
    expect(names(sortRows(rows, columns.at, 'asc'))).toEqual(['c', 'b', 'd', 'a', 'e']);
    expect(names(sortRows(rows, columns.at, 'desc'))).toEqual(['a', 'b', 'd', 'c', 'e']);
  });

  it('leaves the rows it was given alone', () => {
    sortRows(rows, columns.name, 'desc');
    expect(names(rows)).toEqual(['b', 'a', 'e', 'c', 'd']);
  });
});

describe('nextSort', () => {
  it('starts numbers and times descending, text ascending, and flips on a second click', () => {
    expect(nextSort(null, 'n', 'number')).toEqual({ key: 'n', dir: 'desc' });
    expect(nextSort(null, 'at', 'time')).toEqual({ key: 'at', dir: 'desc' });
    expect(nextSort({ key: 'n', dir: 'desc' }, 'name', 'text')).toEqual({ key: 'name', dir: 'asc' });
    expect(nextSort({ key: 'name', dir: 'asc' }, 'name', 'text')).toEqual({ key: 'name', dir: 'desc' });
  });
});

describe('tableSort', () => {
  const spec: SortSpec<Row> = { columns, arrival: { key: 'at', dir: 'desc' }, server: ['at', 'n'] };
  const rows: Row[] = [{ name: 'b', n: 1 }, { name: 'a', n: 2 }];

  it('asks the server to sort by its keys, and sorts the page by the others', () => {
    const byN = tableSort(spec, { key: 'n', dir: 'asc' }, () => {});
    expect(byN.params).toEqual({ sort: 'n', order: 'asc' });
    expect(byN.pageOnly).toBe(false);
    expect(names(byN.apply(rows))).toEqual(['b', 'a']); // as the server sent them

    const byName = tableSort(spec, { key: 'name', dir: 'asc' }, () => {});
    expect(byName.params).toEqual({});
    expect(byName.pageOnly).toBe(true);
    expect(names(byName.apply(rows))).toEqual(['a', 'b']);
  });

  it('asks nothing for the arrival order, and shows it on its header', () => {
    const t = tableSort(spec, spec.arrival ?? null, () => {});
    expect(t.params).toEqual({});
    expect(t.key).toBe('');
    expect(t.th('at').dir).toBe('desc');
    expect(t.th('n').dir).toBeUndefined();
  });

  it('goes back to the arrival order rather than naming it', () => {
    let set: SortState | null | undefined;
    tableSort(spec, { key: 'at', dir: 'asc' }, (s) => (set = s)).th('at').onSort();
    expect(set).toBeNull();
    tableSort(spec, null, (s) => (set = s)).th('n').onSort();
    expect(set).toEqual({ key: 'n', dir: 'desc' });
  });
});

describe('readSort and writeSort', () => {
  const spec: SortSpec<Row> = { columns, arrival: { key: 'at', dir: 'desc' }, server: ['at', 'trouble'] };

  it('keep the sort in the query string next to the filters', () => {
    const q = new URLSearchParams('since=7d&identity=alice');
    const written = writeSort(spec, q, { key: 'n', dir: 'asc' });
    expect(written).toBe('?since=7d&identity=alice&sort=n&order=asc');
    expect(readSort(spec, new URLSearchParams(written))).toEqual({ key: 'n', dir: 'asc' });
    expect(writeSort(spec, new URLSearchParams(written), spec.arrival ?? null)).toBe('?since=7d&identity=alice');
  });

  it("read a key with no order in the column's first direction, and an unknown key as the arrival order", () => {
    expect(readSort(spec, new URLSearchParams('sort=name'))).toEqual({ key: 'name', dir: 'asc' });
    expect(readSort(spec, new URLSearchParams('sort=trouble&order=asc'))).toEqual({ key: 'trouble', dir: 'asc' });
    expect(readSort(spec, new URLSearchParams('sort=colour&order=asc'))).toEqual({ key: 'at', dir: 'desc' });
  });

  it('use their own parameter names for a second table on a page', () => {
    const names = { sort: 'changeSort', order: 'changeOrder' };
    const written = writeSort(spec, new URLSearchParams('sort=n'), { key: 'name', dir: 'desc' }, names);
    expect(written).toBe('?sort=n&changeSort=name&changeOrder=desc');
    expect(readSort(spec, new URLSearchParams(written), names)).toEqual({ key: 'name', dir: 'desc' });
  });
});
