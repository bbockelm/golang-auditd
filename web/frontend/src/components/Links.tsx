import Link from 'next/link';
import { credentialHref, eventsHref, identityHref, sessionHref, type EventFilters } from '@/lib/links';

const linkClass = 'text-sky-700 underline decoration-sky-700/40 hover:decoration-sky-700 dark:text-sky-400 dark:decoration-sky-400/40';

/** A is an in-app link. */
export function A({ href, children, title }: { href: string; children: React.ReactNode; title?: string }) {
  return (
    <Link className={linkClass} href={href} title={title}>
      {children}
    </Link>
  );
}

const none = <span className="text-ink-400">—</span>;

/** IdentityLink leads to an identity's page; with establishedBy, to the identity established that way. */
export function IdentityLink({ id, since, establishedBy }: { id?: string; since?: string; establishedBy?: string }) {
  if (!id) return none;
  return <A href={identityHref(id, since, establishedBy)}>{id}</A>;
}

/** SessionLink leads to a session's timeline; the SessionRef is shortened. */
export function SessionLink({ sessionRef, full }: { sessionRef?: string; full?: boolean }) {
  if (!sessionRef) return none;
  return (
    <A href={sessionHref(sessionRef)} title={sessionRef}>
      {full || sessionRef.length <= 16 ? sessionRef : `${sessionRef.slice(0, 12)}…`}
    </A>
  );
}

/** CredentialLink leads to a credential's page. */
export function CredentialLink({ credKey, label }: { credKey?: string; label?: string }) {
  if (!credKey) return none;
  return (
    <A href={credentialHref(credKey)} title={credKey}>
      {label ?? (credKey.length > 40 ? `${credKey.slice(0, 36)}…` : credKey)}
    </A>
  );
}

/** EventsLink leads to the events a filter selects. */
export function EventsLink({ filter, children, title }: { filter: EventFilters; children: React.ReactNode; title?: string }) {
  return (
    <A href={eventsHref(filter)} title={title ?? 'The records behind this'}>
      {children}
    </A>
  );
}

/** NameLinks is a NameList whose names are links. */
export function NameLinks({
  names,
  href,
}: {
  names?: { list: string[] | null; truncated?: boolean };
  href: (name: string) => string;
}) {
  const list = names?.list ?? [];
  if (list.length === 0) return none;
  return (
    <span>
      {list.map((n, i) => (
        <span key={n}>
          {i > 0 && ', '}
          <A href={href(n)}>{n}</A>
        </span>
      ))}
      {names?.truncated && <span className="text-ink-500"> (and more)</span>}
    </span>
  );
}
