import { fireEvent, render, screen } from '@testing-library/react';
import { vi } from 'vitest';
import type { Params } from '@/lib/api';
import type { SessionsResult } from '@/lib/types';
import Sessions from './page';

const nav = vi.hoisted(() => ({ query: '', replace: vi.fn(), calls: [] as unknown[] }));

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(nav.query),
  usePathname: () => '/sessions',
  useRouter: () => ({ replace: nav.replace, push: vi.fn() }),
}));

const data: SessionsResult = {
  basis: { source: 'summary' },
  sessions: [
    {
      period: 0,
      sessionRef: 'sr-1',
      records: 3,
      failures: 0,
      denials: 0,
      first: 1,
      last: 2,
      peers: { list: [] },
      daemons: { list: [] },
      resumptions: 0,
      resumeFailures: 0,
      ended: false,
      resumedElsewhere: false,
      elsewherePeers: { list: [] },
    },
  ],
  next: 'records.asc:1',
};

vi.mock(import('@/lib/api'), async (importOriginal) => ({
  ...(await importOriginal()),
  useAPI: ((endpoint: string, params: Params) => {
    nav.calls.push({ endpoint, params });
    return { data, loading: false };
  }) as never,
}));

describe('the sessions table', () => {
  beforeEach(() => {
    nav.replace.mockReset();
    nav.calls = [];
  });

  it('asks the server for the sort in the address, and shows it', () => {
    nav.query = 'identity=alice&sort=records&order=asc';
    render(<Sessions />);
    expect(nav.calls.at(-1)).toMatchObject({ endpoint: 'sessions', params: { identity: 'alice', sort: 'records', order: 'asc', cursor: '' } });
    expect(screen.getByRole('columnheader', { name: 'Records' })).toHaveAttribute('aria-sort', 'ascending');
    expect(screen.getByRole('columnheader', { name: 'Last' })).toHaveAttribute('aria-sort', 'none');
    // Sorted by the server, the order covers every page.
    expect(screen.queryByText(/This sort covers only/)).toBeNull();
  });

  it('keeps a new sort in the address with the filters, and the default out of it', () => {
    nav.query = 'identity=alice';
    render(<Sessions />);
    expect(nav.calls.at(-1)).toMatchObject({ params: { identity: 'alice' } });
    expect((nav.calls.at(-1) as { params: Params }).params.sort).toBeUndefined();
    expect(screen.getByRole('columnheader', { name: 'Last' })).toHaveAttribute('aria-sort', 'descending');
    fireEvent.click(screen.getByRole('button', { name: 'Identity' }));
    expect(nav.replace).toHaveBeenLastCalledWith('/sessions?identity=alice&sort=identity&order=asc');
    fireEvent.click(screen.getByRole('button', { name: 'Last' }));
    expect(nav.replace).toHaveBeenLastCalledWith('/sessions?identity=alice&sort=last&order=asc');
  });

  it('goes back to the default order by leaving the sort out', () => {
    nav.query = 'sort=last&order=asc';
    render(<Sessions />);
    fireEvent.click(screen.getByRole('button', { name: 'Last' }));
    expect(nav.replace).toHaveBeenLastCalledWith('/sessions');
  });

  it('keeps the sort when the filters change', () => {
    nav.query = 'sort=records&order=asc';
    render(<Sessions />);
    const field = screen.getByLabelText('Identity');
    fireEvent.change(field, { target: { value: 'bob' } });
    fireEvent.submit(field.closest('form') as HTMLFormElement);
    expect(nav.replace).toHaveBeenLastCalledWith('/sessions?identity=bob&sort=records&order=asc');
  });
});
