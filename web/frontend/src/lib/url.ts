'use client';

import { usePathname, useRouter, useSearchParams } from 'next/navigation';

/**
 * filtersQuery is the query string of a page's filters: values that are empty or equal to their
 * default are left out.
 */
export function filtersQuery<K extends string>(defaults: Record<K, string>, next: Partial<Record<K, string>>): string {
  const q = new URLSearchParams();
  for (const k of Object.keys(defaults) as K[]) {
    const v = (next[k] ?? '').trim();
    if (v !== '' && v !== defaults[k]) q.set(k, v);
  }
  const s = q.toString();
  return s ? `?${s}` : '';
}

/**
 * useURLFilters keeps a page's filters in its query string, so the page can be linked to and
 * shared. defaults fill in what the URL leaves out; set replaces the filters. key changes whenever
 * the filters do.
 */
export function useURLFilters<K extends string>(
  defaults: Record<K, string>,
): { filters: Record<K, string>; set: (next: Partial<Record<K, string>>) => void; key: string } {
  const params = useSearchParams();
  const router = useRouter();
  const path = usePathname();
  const filters = {} as Record<K, string>;
  for (const k of Object.keys(defaults) as K[]) filters[k] = params.get(k) ?? defaults[k];
  return {
    filters,
    set: (next) => router.replace(`${path}${filtersQuery(defaults, next)}`),
    key: filtersQuery(defaults, filters),
  };
}
