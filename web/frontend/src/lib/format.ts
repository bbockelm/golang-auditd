// Formatting of times and counts as the API gives them.

/** fromNanos converts Unix nanoseconds (as summaries carry them) to a Date; 0 is undefined. */
export function fromNanos(ns: number | undefined | null): Date | undefined {
  if (!ns) return undefined;
  return new Date(ns / 1e6);
}

/** fromSeconds converts Unix seconds to a Date; 0 is undefined. */
export function fromSeconds(s: number | undefined | null): Date | undefined {
  if (!s) return undefined;
  return new Date(s * 1000);
}

/** parseTime reads an RFC 3339 time; Go's zero time and empty are undefined. */
export function parseTime(s: string | undefined | null): Date | undefined {
  if (!s || s.startsWith('0001-01-01')) return undefined;
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

const pad = (n: number) => String(n).padStart(2, '0');

/** formatTime writes a time in UTC, to the second: 2026-12-06 14:03:22Z. */
export function formatTime(d: Date | undefined): string {
  if (!d) return '—';
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}Z`
  );
}

/** formatAgo says how long ago a time was, roughly. */
export function formatAgo(d: Date | undefined, now: Date = new Date()): string {
  if (!d) return '—';
  const s = Math.round((now.getTime() - d.getTime()) / 1000);
  if (s < 0) return 'in the future';
  if (s < 90) return `${s}s ago`;
  if (s < 90 * 60) return `${Math.round(s / 60)}m ago`;
  if (s < 36 * 3600) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function formatCount(n: number | undefined | null): string {
  return (n ?? 0).toLocaleString('en-US');
}

/** str reads a record attribute as text. */
export function str(v: unknown): string {
  if (v === undefined || v === null) return '';
  if (typeof v === 'string') return v;
  return JSON.stringify(v);
}

/** recordTime is a raw record's event time (Time, Unix nanoseconds). */
export function recordTime(r: Record<string, unknown>): Date | undefined {
  const t = r.Time;
  return typeof t === 'number' ? fromNanos(t) : undefined;
}

/** decodeNames splits a record's PeerASOrgs or PeerASCountries: names separated by ';', with '%'
 * written '%25' and ';' '%3B'. */
export function decodeNames(s: string): string[] {
  if (!s) return [];
  return s.split(';').map((p) => p.replace(/%3B|%25/gi, (m) => (m === '%25' ? '%' : ';')));
}

/** networkLabel writes a peer's network, each AS number with its organization and country:
 * "AS64497 Other GmbH (DE), AS64498 Quux; Ltd (FR)"; "" without AS numbers. */
export function networkLabel(asns: string | undefined, orgs?: unknown, countries?: unknown): string {
  // orgs and countries: lists (a summary's), or a record's attributes as stored (decodeNames).
  if (!asns) return '';
  const list = (v: unknown): string[] =>
    Array.isArray(v) ? v.map((x) => (typeof x === 'string' ? x : '')) : typeof v === 'string' ? decodeNames(v) : [];
  const o = list(orgs);
  const c = list(countries);
  return asns
    .split(',')
    .map((n, i) => {
      let s = `AS${n}`;
      if (o[i]) s += ` ${o[i]}`;
      if (c[i]) s += ` (${c[i]})`;
      return s;
    })
    .join(', ');
}
