'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useAPI } from '@/lib/api';
import type { WhoAmI } from '@/lib/types';

// also lists the pages a view leads to that count as part of it (a session from the sessions).
export const nav: { href: string; label: string; also?: string[] }[] = [
  { href: '/', label: 'Overview' },
  { href: '/events', label: 'Events' },
  { href: '/search', label: 'Search' },
  { href: '/sessions', label: 'Sessions', also: ['/session'] },
  { href: '/credentials', label: 'Credentials', also: ['/credential'] },
  { href: '/identities', label: 'Identities', also: ['/identity'] },
  { href: '/openings', label: 'Openings' },
  { href: '/networks', label: 'Networks' },
  { href: '/actors', label: 'Actors' },
  { href: '/resumed', label: 'Resumed elsewhere' },
  { href: '/inventory', label: 'Inventory' },
  { href: '/sources', label: 'Sources' },
];

/** current reports whether path is the nav entry's page, or one counted as part of it. */
export function current(path: string | null, n: { href: string; also?: string[] }): boolean {
  const p = (path ?? '').replace(/\/+$/, '') || '/';
  if (n.href === '/') return p === '/';
  return [n.href, ...(n.also ?? [])].some((h) => p === h || p.startsWith(`${h}/`));
}

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const me = useAPI<WhoAmI>('/auth/whoami');
  return (
    <div className="min-h-screen">
      <header className="border-b border-ink-200 bg-white dark:border-ink-800 dark:bg-ink-950">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <Link href="/" className="font-semibold text-ink-900 dark:text-ink-50">
            HTCondor audit
          </Link>
          <nav aria-label="Views" className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            {nav.map((n) => {
              const here = current(path, n);
              return (
                <Link
                  key={n.href}
                  href={n.href}
                  aria-current={here ? 'page' : undefined}
                  className={
                    here
                      ? 'font-medium text-sky-800 underline underline-offset-4 dark:text-sky-300'
                      : 'text-ink-600 hover:text-ink-900 dark:text-ink-300 dark:hover:text-white'
                  }
                >
                  {n.label}
                </Link>
              );
            })}
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm text-ink-600 dark:text-ink-300">
            {me.data && <span title={me.data.sub}>{me.data.username}</span>}
            <form method="post" action="/auth/logout">
              <button type="submit" className="underline">
                Sign out
              </button>
            </form>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6">{children}</main>
      <footer className="mx-auto max-w-7xl px-4 pb-6 text-xs text-ink-500">
        Read-only. Every view you open here is recorded in htcondor-auditd&apos;s own audit journal.
      </footer>
    </div>
  );
}

export function PageHeader({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="space-y-1">
      <h1 className="text-xl font-semibold text-ink-900 dark:text-ink-50">{title}</h1>
      {children && <p className="max-w-3xl text-sm text-ink-600 dark:text-ink-300">{children}</p>}
    </div>
  );
}

export function Section({ title, children, aside }: { title: string; children: React.ReactNode; aside?: React.ReactNode }) {
  return (
    <section className="space-y-3 rounded-lg border border-ink-200 bg-white p-4 dark:border-ink-800 dark:bg-ink-950">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="font-semibold text-ink-900 dark:text-ink-50">{title}</h2>
        {aside}
      </div>
      {children}
    </section>
  );
}
