'use client';

import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useState } from 'react';

// Sorting a table by its columns: in the browser for rows already loaded, or by asking the server
// to sort the whole result before it pages it.

export type SortDir = 'asc' | 'desc';

/** SortType is how a column compares: numbers and times by value, text by collation. */
export type SortType = 'number' | 'time' | 'text';

/** SortValue is a cell's value for sorting. null, undefined, '', NaN and an invalid date are empty. */
export type SortValue = number | string | Date | null | undefined;

export interface SortColumn<T> {
  type: SortType;
  value: (row: T) => SortValue;
}

/** SortColumns are a table's sortable columns by key. A paged table's keys are the server's. */
export type SortColumns<T> = Record<string, SortColumn<T>>;

export interface SortState {
  key: string;
  dir: SortDir;
}

/** ThSort is what a sortable header needs: its direction when the table is sorted by it, and its click. */
export interface ThSort {
  dir?: SortDir;
  onSort: () => void;
}

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

function isEmpty(v: SortValue): boolean {
  if (v === null || v === undefined) return true;
  if (typeof v === 'string') return v.trim() === '';
  if (typeof v === 'number') return Number.isNaN(v);
  return Number.isNaN(v.getTime());
}

function toNumber(v: number | string | Date, type: SortType): number {
  if (v instanceof Date) return v.getTime();
  if (typeof v === 'number') return v;
  return type === 'time' ? Date.parse(v) : Number(v);
}

/** compareValues orders two cells of a column in a direction. Empty cells go last either way. */
export function compareValues(a: SortValue, b: SortValue, type: SortType, dir: SortDir): number {
  const ea = isEmpty(a);
  const eb = isEmpty(b);
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
  const x = a as number | string | Date;
  const y = b as number | string | Date;
  let c: number;
  if (type === 'text') {
    c = collator.compare(String(x), String(y));
  } else {
    const nx = toNumber(x, type);
    const ny = toNumber(y, type);
    if (Number.isNaN(nx) || Number.isNaN(ny)) return Number.isNaN(nx) === Number.isNaN(ny) ? 0 : Number.isNaN(nx) ? 1 : -1;
    c = nx < ny ? -1 : nx > ny ? 1 : 0;
  }
  return dir === 'desc' ? -c : c;
}

/** sortRows returns rows ordered by a column; rows that tie keep their order. */
export function sortRows<T>(rows: readonly T[], col: SortColumn<T>, dir: SortDir): T[] {
  return rows
    .map((row, i) => ({ row, i, v: col.value(row) }))
    .sort((p, q) => compareValues(p.v, q.v, col.type, dir) || p.i - q.i)
    .map((p) => p.row);
}

/** firstDir is the direction a column sorts in first: counts and times descending, text ascending. */
export function firstDir(type: SortType | undefined): SortDir {
  return type === 'text' ? 'asc' : 'desc';
}

/** nextSort is the sort after a click on a header: the other way round if sorted by it already. */
export function nextSort(current: SortState | null, key: string, type: SortType | undefined): SortState {
  if (current?.key === key) return { key, dir: current.dir === 'asc' ? 'desc' : 'asc' };
  return { key, dir: firstDir(type) };
}

export interface SortSpec<T> {
  columns: SortColumns<T>;
  /** arrival is the order rows come in when none is asked for, if it is a column's. */
  arrival?: SortState;
  /** server names the keys the server sorts the whole result by; any other is sorted in the page. */
  server?: readonly string[];
}

/** TableSort is a table's sort, whichever keeps it. */
export interface TableSort<T> {
  sort: SortState | null;
  /** apply returns the loaded rows in the table's order. */
  apply: (rows: readonly T[]) => T[];
  /** th is a column's header part. */
  th: (key: string) => ThSort;
  /** pageOnly is true when the sort orders the loaded rows, not the whole result. */
  pageOnly: boolean;
  /** params are what to ask the server for: nothing for its own order. */
  params: { sort?: string; order?: string };
  /** key changes whenever the sort does, to send paging back to the first page. */
  key: string;
}

const same = (a: SortState | null | undefined, b: SortState | null | undefined) =>
  (a ?? null) === (b ?? null) || (!!a && !!b && a.key === b.key && a.dir === b.dir);

/** tableSort makes a TableSort of a sort state and its setter. */
export function tableSort<T>(spec: SortSpec<T>, sort: SortState | null, set: (s: SortState | null) => void): TableSort<T> {
  const arrival = spec.arrival ?? null;
  const asArrived = !sort || same(sort, arrival);
  const onServer = !asArrived && !!sort && (spec.server ?? []).includes(sort.key);
  const inPage = !asArrived && !onServer && !!sort && !!spec.columns[sort.key];
  return {
    sort,
    apply: (rows) => (inPage && sort ? sortRows(rows, spec.columns[sort.key], sort.dir) : [...rows]),
    th: (key) => ({
      dir: sort?.key === key ? sort.dir : undefined,
      onSort: () => {
        const next = nextSort(sort, key, spec.columns[key]?.type);
        set(same(next, arrival) ? null : next);
      },
    }),
    pageOnly: inPage,
    params: onServer && sort ? { sort: sort.key, order: sort.dir } : {},
    key: sort && !asArrived ? `${sort.key}.${sort.dir}` : '',
  };
}

/** useClientSort keeps an unpaged table's sort in the page's state. */
export function useClientSort<T>(spec: SortSpec<T>): TableSort<T> {
  const [sort, setSort] = useState<SortState | null>(null);
  return tableSort(spec, sort ?? spec.arrival ?? null, setSort);
}

/** SortParams name the query string parameters a table's sort is kept in. */
export interface SortParams {
  sort: string;
  order: string;
}

const defaultParams: SortParams = { sort: 'sort', order: 'order' };

/** readSort reads a sort from a query string; an unknown key is the arrival order. */
export function readSort<T>(spec: SortSpec<T>, q: URLSearchParams, names: SortParams = defaultParams): SortState | null {
  const key = q.get(names.sort) ?? '';
  const known = !!spec.columns[key] || (spec.server ?? []).includes(key);
  if (!known) return spec.arrival ?? null;
  const order = q.get(names.order);
  const dir: SortDir = order === 'asc' || order === 'desc' ? order : firstDir(spec.columns[key]?.type);
  return { key, dir };
}

/** writeSort returns the query string q with a sort in it; the arrival order is left out. */
export function writeSort<T>(spec: SortSpec<T>, q: URLSearchParams, s: SortState | null, names: SortParams = defaultParams): string {
  const out = new URLSearchParams(q);
  if (!s || same(s, spec.arrival)) {
    out.delete(names.sort);
    out.delete(names.order);
  } else {
    out.set(names.sort, s.key);
    out.set(names.order, s.dir);
  }
  const str = out.toString();
  return str ? `?${str}` : '';
}

/**
 * useURLSort keeps a paged table's sort in the page's query string, next to its filters, so it
 * survives a reload and goes with a link.
 */
export function useURLSort<T>(spec: SortSpec<T>, names: SortParams = defaultParams): TableSort<T> {
  const params = useSearchParams();
  const router = useRouter();
  const path = usePathname();
  const q = new URLSearchParams(params?.toString() ?? '');
  return tableSort(spec, readSort(spec, q, names), (s) => router.replace(`${path}${writeSort(spec, q, s, names)}`));
}

// Column helpers.

export const text = <T>(value: (row: T) => string | null | undefined): SortColumn<T> => ({ type: 'text', value });
export const count = <T>(value: (row: T) => number | null | undefined): SortColumn<T> => ({ type: 'number', value });
export const time = <T>(value: (row: T) => Date | number | string | null | undefined): SortColumn<T> => ({ type: 'time', value });
/** names sorts a name list by its text as shown. */
export const names = <T>(value: (row: T) => { list: string[] | null } | undefined): SortColumn<T> => ({
  type: 'text',
  value: (r) => (value(r)?.list ?? []).join(', '),
});
