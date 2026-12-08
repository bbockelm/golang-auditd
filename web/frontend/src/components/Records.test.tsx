import { fireEvent, render, screen } from '@testing-library/react';
import { RecordTable, recordKey } from './Records';

const record = {
  Source: 'SCHEDD/ap1.example.org',
  StreamId: 's1',
  Seq: 42,
  Time: Date.parse('2026-12-06T10:00:00Z') * 1e6,
  Type: 'auth.attempt',
  Outcome: 'failure',
  Subsys: 'SCHEDD',
  Host: 'ap1.example.org',
  Peer: '<192.0.2.1:9618>',
  PeerHost: '192.0.2.1',
  Identity: 'alice@pool',
  SessionRef: 'abcdef0123456789abcdef',
  CredKey: 'jti:tok-1',
  Details: { Attribute: 'Owner' },
};

describe('RecordTable', () => {
  it('links each value to what it names', () => {
    render(<RecordTable records={[record]} caption="Records" whole />);
    const href = (name: string | RegExp) => screen.getByRole('link', { name }).getAttribute('href');
    expect(href('auth.attempt')).toBe('/events?type=auth.attempt');
    expect(href('SCHEDD ap1.example.org')).toBe('/events?source=SCHEDD%2Fap1.example.org');
    expect(href('<192.0.2.1:9618>')).toBe('/events?peer=192.0.2.1');
    expect(href('alice@pool')).toBe('/identity?id=alice%40pool');
    expect(href(/^abcdef012345/)).toBe('/session?ref=abcdef0123456789abcdef');
    expect(href('jti:tok-1')).toBe('/credential?id=jti%3Atok-1');
  });

  it('opens a row to the whole record', () => {
    render(<RecordTable records={[record]} caption="Records" whole />);
    expect(screen.queryByLabelText('The whole record')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Show the whole record' }));
    const detail = screen.getByLabelText('The whole record');
    expect(detail).toHaveTextContent('StreamIds1');
    expect(detail).toHaveTextContent('"Attribute": "Owner"');
    fireEvent.click(screen.getByRole('button', { name: 'Hide the whole record' }));
    expect(screen.queryByLabelText('The whole record')).toBeNull();
  });

  it('names a record by its seq, and a check row by its key', () => {
    expect(recordKey(record)).toEqual({ source: 'SCHEDD/ap1.example.org', stream: 's1', seq: 42 });
    expect(recordKey({ Source: 'x', StreamId: 's', CheckKey: 'gap-1' })).toEqual({ source: 'x', stream: 's', checkKey: 'gap-1' });
  });
});
