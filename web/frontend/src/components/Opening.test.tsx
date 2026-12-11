import { render, screen } from '@testing-library/react';
import { Opening, RateLimitedNote, RecordNotes } from './Opening';
import { OpeningBadges } from './Openings';
import { RecordTable } from './Records';

describe('Opening', () => {
  it('shows hex, ASCII and the protocol, which leads to its records', () => {
    render(<Opening hex="474554202f204854" protocol="http" />);
    const o = screen.getByLabelText('Opening bytes');
    expect(o).toHaveTextContent('47 45 54 20 2f 20 48 54');
    expect(o).toHaveTextContent('“GET / HT”');
    expect(screen.getByRole('link', { name: 'HTTP' }).getAttribute('href')).toBe('/events?protocol=http');
  });

  it('shows bytes that are not printable as dots', () => {
    render(<Opening hex="1603010200010001" protocol="tls" />);
    const o = screen.getByLabelText('Opening bytes');
    expect(o).toHaveTextContent('16 03 01 02 00 01 00 01');
    expect(o).toHaveTextContent('“........”');
    expect(screen.getByRole('link', { name: 'TLS' }).getAttribute('href')).toBe('/events?protocol=tls');
  });

  it('shows what is not hex as it is', () => {
    render(<Opening hex="nothex" />);
    expect(screen.getByLabelText('Opening bytes')).toHaveTextContent(/^nothex$/);
  });

  it('notes the records of a listing that carry an opening or drop counts, and only those', () => {
    const { container, rerender } = render(<RecordNotes r={{ Type: 'auth.attempt' }} />);
    expect(container).toBeEmptyDOMElement();
    rerender(<RecordNotes r={{ Type: 'audit.dropped', DroppedTotal: 1234 }} />);
    expect(container).toHaveTextContent('1,234 events counted, not recorded');
  });

  it('opens a record listing to its opening', () => {
    render(
      <RecordTable
        records={[{ Source: 's', StreamId: 'x', Seq: 1, Type: 'handshake.failed', Opening: '5353482d322e302d', OpeningProtocol: 'ssh' }]}
        caption="Records"
        whole
      />,
    );
    expect(screen.getByLabelText('Opening bytes')).toHaveTextContent('53 53 48 2d 32 2e 30 2d“SSH-2.0-”SSH');
  });
});

describe('RateLimitedNote', () => {
  it('says how many were recorded and how many only counted', () => {
    const { container, rerender } = render(<RateLimitedNote total={63} rateLimited={60} />);
    expect(container).toHaveTextContent('3 recorded, 60 more rate-limited');
    rerender(<RateLimitedNote total={5} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe('OpeningBadges', () => {
  it('lists a peer’s openings by protocol', () => {
    render(<OpeningBadges openings={[{ protocol: 'tls', records: 12 }, { protocol: 'ssh', records: 3 }]} since="7d" />);
    const list = screen.getByLabelText('Openings by protocol');
    expect(list).toHaveTextContent('TLS 12');
    expect(list).toHaveTextContent('SSH 3');
    expect(screen.getByRole('link', { name: 'SSH' }).getAttribute('href')).toBe('/events?since=7d&protocol=ssh');
  });
});
