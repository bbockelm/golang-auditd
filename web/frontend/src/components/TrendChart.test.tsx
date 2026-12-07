import { fireEvent, render, screen } from '@testing-library/react';
import { TrendChart } from './TrendChart';

const points = [
  { start: '2026-12-06T10:00:00Z', handshake: 1, auth: 2, authz: 0, total: 3 },
  { start: '2026-12-06T11:00:00Z', handshake: 0, auth: 0, authz: 0, total: 0 },
];

describe('TrendChart', () => {
  it('has a legend and a table view of the same numbers', () => {
    render(<TrendChart points={points} bucket="hour" />);
    expect(screen.getByRole('img')).toHaveAccessibleName('Failures per hour: 3 in 2 hours');
    expect(screen.getByLabelText('Legend')).toHaveTextContent('Failed handshakesFailed authenticationRefused commands');
    fireEvent.click(screen.getByRole('button', { name: 'Show as table' }));
    const rows = screen.getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent('2026-12-06 10:00:00Z1203');
  });
});
