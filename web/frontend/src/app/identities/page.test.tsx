import { render, screen, within } from '@testing-library/react';
import { vi } from 'vitest';
import type { IdentitiesResult, IdentityRow } from '@/lib/types';
import Identities from './page';

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(''),
  usePathname: () => '/identities',
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

const row = (identity: string, establishedBy: IdentityRow['establishedBy'], records: number): IdentityRow => ({
  identity,
  establishedBy,
  records,
  failures: 0,
  denials: 0,
  first: 1,
  last: 2,
  counts: [],
  peers: { list: [] },
  daemons: { list: ['SCHEDD/ap1'] },
});

const data: IdentitiesResult = {
  basis: { source: 'summary' },
  rows: [row('Carol', 'actor', 1), row('carol', 'actor', 2), row('alice@pool', 'authentication', 5)],
};

vi.mock(import('@/lib/api'), async (importOriginal) => ({
  ...(await importOriginal()),
  useAPI: (() => ({ data, loading: false })) as never,
}));

describe('the identities table', () => {
  it('shows how each identity was established, and links each row to exactly its own records', () => {
    render(<Identities />);
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    const cells = within(rows[0]).getAllByRole('cell');
    expect(cells[0]).toHaveTextContent('Carol');
    expect(cells[1]).toHaveTextContent('actor');
    const records = within(rows[0]).getByRole('link', { name: '1' }).getAttribute('href') ?? '';
    const q = new URLSearchParams(records.split('?')[1]);
    expect(q.get('identity')).toBe('Carol');
    expect(q.get('identityExact')).toBe('true');
    expect(q.get('establishedBy')).toBe('actor');
    const daemon = within(rows[2]).getByRole('link', { name: 'SCHEDD/ap1' }).getAttribute('href') ?? '';
    expect(new URLSearchParams(daemon.split('?')[1]).get('establishedBy')).toBe('authentication');
  });
});
