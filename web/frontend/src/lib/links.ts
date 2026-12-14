// Where each kind of value leads: the page, filtered to it, with the filters in the query string so
// the link can be shared.

import { queryString, type Params } from './api';

/** EventFilters are the events page's filters, as the events endpoint takes them. */
export interface EventFilters {
  since?: string;
  until?: string;
  type?: string;
  outcome?: string;
  host?: string;
  source?: string;
  subsys?: string;
  identity?: string;
  /** identityExact, 'true', matches identity case included, as an identities row names it. */
  identityExact?: string;
  establishedBy?: string;
  peer?: string;
  actor?: string;
  onBehalfOf?: string;
  session?: string;
  credential?: string;
  text?: string;
  protocol?: string;
  asn?: string;
  asOrg?: string;
}

/** eventsHref is the events page filtered to f. */
export function eventsHref(f: EventFilters): string {
  return `/events${queryString(f as Params)}`;
}

/** sessionsHref is the sessions page filtered to f. */
export function sessionsHref(f: { since?: string; identity?: string; peer?: string; daemon?: string }): string {
  return `/sessions${queryString(f)}`;
}

/** credentialsHref is the credentials page filtered to f. */
export function credentialsHref(f: { since?: string; identity?: string; issuer?: string }): string {
  return `/credentials${queryString(f)}`;
}

/** networksHref is the networks page filtered to f. */
export function networksHref(f: { since?: string; asn?: string; asOrg?: string }): string {
  return `/networks${queryString(f)}`;
}

export const identityHref = (id: string, since?: string, establishedBy?: string) =>
  `/identity${queryString({ id, since, establishedBy })}`;
export const sessionHref = (ref: string) => `/session${queryString({ ref })}`;
export const credentialHref = (id: string) => `/credential${queryString({ id })}`;
