'use client';

import { useEffect, useState } from 'react';

// Parameters as the API takes them: strings, numbers, booleans, lists; empty values are left out.
export type Params = Record<string, string | number | boolean | string[] | undefined | null>;

export class APIError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

/** queryString builds an endpoint's query string, leaving out empty values. */
export function queryString(params: Params = {}): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '' || v === false) continue;
    if (Array.isArray(v)) {
      for (const x of v) if (x !== '') q.append(k, x);
    } else {
      q.set(k, String(v));
    }
  }
  const s = q.toString();
  return s ? `?${s}` : '';
}

/** signIn sends the browser to sign in, coming back to the current page. */
export function signIn(): void {
  const here = window.location.pathname + window.location.search;
  window.location.assign(`/auth/login?return_to=${encodeURIComponent(here)}`);
}

/** getJSON reads an /api/v1 endpoint (or another same-origin path). */
export async function getJSON<T>(path: string, params?: Params, signal?: AbortSignal): Promise<T> {
  const url = (path.startsWith('/') ? path : `/api/v1/${path}`) + queryString(params);
  const resp = await fetch(url, { credentials: 'same-origin', signal, headers: { Accept: 'application/json' } });
  if (resp.status === 401) {
    signIn();
    throw new APIError(401, 'Signing in…');
  }
  let body: unknown = null;
  try {
    body = await resp.json();
  } catch {
    // not JSON
  }
  if (!resp.ok) {
    const msg = (body as { error?: string } | null)?.error ?? resp.statusText;
    throw new APIError(resp.status, msg);
  }
  return body as T;
}

export interface Loaded<T> {
  data?: T;
  error?: APIError;
  loading: boolean;
}

/**
 * useAPI reads an endpoint whenever its parameters change. A null endpoint reads nothing (a page
 * waiting for its input).
 */
export function useAPI<T>(endpoint: string | null, params?: Params): Loaded<T> {
  const key = endpoint === null ? null : endpoint + queryString(params);
  const [state, setState] = useState<Loaded<T> & { key: string | null }>({ loading: endpoint !== null, key: null });
  useEffect(() => {
    if (key === null || endpoint === null) return;
    const ctl = new AbortController();
    setState((s) => ({ ...s, loading: true, error: undefined, key }));
    getJSON<T>(endpoint, params, ctl.signal)
      .then((data) => setState({ data, loading: false, key }))
      .catch((e: unknown) => {
        if (ctl.signal.aborted) return;
        const err = e instanceof APIError ? e : new APIError(0, String(e));
        setState({ error: err, loading: false, key });
      });
    return () => ctl.abort();
    // params are captured by key
  }, [key]);
  if (endpoint === null) return { loading: false };
  return { data: state.key === key ? state.data : undefined, error: state.error, loading: state.loading || state.key !== key };
}
