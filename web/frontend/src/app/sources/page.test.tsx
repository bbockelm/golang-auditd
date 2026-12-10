import { fireEvent, render, screen, within } from '@testing-library/react';
import { vi } from 'vitest';
import type { SourcesResult } from '@/lib/types';
import Sources from './page';

const ns = (iso: string) => Date.parse(iso) * 1e6;

const data: SourcesResult = {
  basis: { source: 'table', table: 'audit_sources' },
  sources: [
    { Source: 'SCHEDD/a', State: 'following', Records: 9, LagRecords: 0, LastRecordTime: ns('2026-12-06T10:00:00Z') },
    { Source: 'SCHEDD/b', State: 'error', Records: 100, LagRecords: 5 },
    { Source: 'SCHEDD/c', State: 'following', Records: 10, LagRecords: 2, LastRecordTime: ns('2026-12-06T12:00:00Z') },
    { Source: 'SCHEDD/d', State: 'following', Records: 10, LagRecords: 1, LastRecordTime: ns('2026-12-06T09:00:00Z') },
  ],
};

vi.mock(import('@/lib/api'), async (importOriginal) => ({
  ...(await importOriginal()),
  useAPI: (() => ({ data, loading: false })) as never,
}));

const order = () =>
  screen
    .getAllByRole('row')
    .slice(1)
    .map((r) => within(r).getAllByRole('cell')[0].textContent);

// A header's name is its label; its arrow is shown, not read (aria-sort says it).
const header = (name: string, arrow: string) => {
  const th = screen.getByRole('columnheader', { name });
  expect(th).toHaveTextContent(`${name}${arrow}`);
  return th;
};

describe('the sources table', () => {
  it('arrives by name, and says so', () => {
    render(<Sources />);
    expect(order()).toEqual(['SCHEDD/a', 'SCHEDD/b', 'SCHEDD/c', 'SCHEDD/d']);
    expect(header('Source', '▲')).toHaveAttribute('aria-sort', 'ascending');
    expect(header('Records', '↕')).toHaveAttribute('aria-sort', 'none');
  });

  it('sorts counts as numbers, most first, then least first', () => {
    render(<Sources />);
    fireEvent.click(screen.getByRole('button', { name: 'Records' }));
    // 100, 10, 10, 9: not 9, 100, 10 as text; the tied 10s stay in their order.
    expect(order()).toEqual(['SCHEDD/b', 'SCHEDD/c', 'SCHEDD/d', 'SCHEDD/a']);
    expect(header('Records', '▼')).toHaveAttribute('aria-sort', 'descending');
    expect(header('Source', '↕')).toHaveAttribute('aria-sort', 'none');
    fireEvent.click(screen.getByRole('button', { name: 'Records' }));
    expect(order()).toEqual(['SCHEDD/a', 'SCHEDD/c', 'SCHEDD/d', 'SCHEDD/b']);
    expect(header('Records', '▲')).toHaveAttribute('aria-sort', 'ascending');
  });

  it('sorts times by when they were, with no time last either way', () => {
    render(<Sources />);
    fireEvent.click(screen.getByRole('button', { name: 'Last record' }));
    expect(order()).toEqual(['SCHEDD/c', 'SCHEDD/a', 'SCHEDD/d', 'SCHEDD/b']);
    expect(header('Last record', '▼')).toHaveAttribute('aria-sort', 'descending');
    fireEvent.click(screen.getByRole('button', { name: 'Last record' }));
    expect(order()).toEqual(['SCHEDD/d', 'SCHEDD/a', 'SCHEDD/c', 'SCHEDD/b']);
  });
});
