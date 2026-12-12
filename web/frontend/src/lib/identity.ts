import type { AuditRecord, EstablishedBy } from './types';

const text = (v: unknown) => (typeof v === 'string' ? v : '');

/**
 * recordIdentity is the identity a record names and how it was established, by the rule the
 * server counts identities by: the identity authentication established (Identity: the user, else
 * the identity it authenticated as), else the actor an application named.
 */
export function recordIdentity(r: AuditRecord): { name: string; establishedBy?: EstablishedBy } {
  const authenticated = text(r.Identity) || text(r.User) || text(r.AuthenticatedAs);
  if (authenticated) return { name: authenticated, establishedBy: 'authentication' };
  const actor = text(r.Actor);
  if (actor) return { name: actor, establishedBy: 'actor' };
  return { name: '' };
}
