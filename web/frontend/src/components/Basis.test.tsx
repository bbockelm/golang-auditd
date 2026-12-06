import { render, screen } from '@testing-library/react';
import { BasisNote } from './Basis';

const now = new Date('2026-12-06T12:00:00Z');

describe('BasisNote', () => {
  it('says a summary is a summary, and how current it is', () => {
    render(
      <BasisNote
        now={now}
        basis={{
          source: 'summary',
          table: 'audit_peer_daily',
          from: '2026-11-06T00:00:00Z',
          to: '2026-12-06T12:00:00Z',
          reason: 'the window is longer than 48h0m0s',
          coveredThrough: '2026-12-06T11:55:00Z',
          pending: 2,
        }}
      />,
    );
    const note = screen.getByRole('note');
    expect(note).toHaveTextContent('Summary from audit_peer_daily');
    expect(note).toHaveTextContent('2026-11-06 00:00:00Z → 2026-12-06 12:00:00Z');
    expect(note).toHaveTextContent('Covers records stored through 2026-12-06 11:55:00Z (5m ago)');
    expect(note).toHaveTextContent('2 period(s) are waiting');
  });

  it('warns when a summary has not caught up', () => {
    render(<BasisNote basis={{ source: 'summary', table: 'audit_hourly', coveredThrough: '0001-01-01T00:00:00Z' }} />);
    expect(screen.getByRole('note')).toHaveTextContent('has not caught up');
  });

  it('says raw records are raw, with no currency note', () => {
    render(<BasisNote basis={{ source: 'raw', table: 'audit', reason: 'the window is at most 48h0m0s' }} />);
    const note = screen.getByRole('note');
    expect(note).toHaveTextContent('Raw records from audit');
    expect(note).not.toHaveTextContent('Covers records');
  });
});
