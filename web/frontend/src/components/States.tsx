import type { APIError } from '@/lib/api';

export function Loading({ what = 'Loading' }: { what?: string }) {
  return (
    <p role="status" className="py-6 text-sm text-ink-500">
      {what}…
    </p>
  );
}

export function ErrorBox({ error }: { error?: APIError }) {
  if (!error) return null;
  const hint =
    error.status === 403
      ? 'Your account may not read the audit trail.'
      : error.status === 502 || error.status === 504
        ? 'The HTCondorDB did not answer in time, or failed.'
        : error.status === 503
          ? 'Too many audit queries are running; try again shortly.'
          : '';
  return (
    <div role="alert" className="rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-100">
      <strong>{error.status ? `Error ${error.status}` : 'Error'}:</strong> {error.message}
      {hint && <div className="mt-1">{hint}</div>}
    </div>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <p className="py-6 text-sm text-ink-500">{children}</p>;
}
