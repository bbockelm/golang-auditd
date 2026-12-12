import { fireEvent, render, screen, within } from '@testing-library/react';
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

  it('links the actor of a record with no authenticated identity as its identity', () => {
    const app = { ...record, Seq: 43, Type: 'app.api.submit', Identity: undefined, Actor: 'carol' };
    const both = { ...record, Seq: 44, Type: 'app.api.submit', Actor: 'dave' };
    render(<RecordTable records={[app, both]} caption="Records" whole />);
    const href = (name: string) => screen.getByRole('link', { name }).getAttribute('href');
    expect(href('carol')).toBe('/identity?id=carol&establishedBy=actor');
    // An authenticated identity is the record's; its actor is only its actor.
    expect(href('alice@pool')).toBe('/identity?id=alice%40pool');
    expect(href('dave')).toBe('/events?actor=dave');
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

describe('RecordTable sorting', () => {
  const at = (iso: string) => Date.parse(iso) * 1e6;
  const records = [
    { ...record, Seq: 3, Time: at('2026-12-06T11:00:00Z'), Type: '' },
    { ...record, Seq: 1, Time: at('2026-12-06T10:00:00Z'), Type: 'session.created' },
    { ...record, Seq: 2, Time: at('2026-12-06T09:00:00Z'), Type: 'auth.attempt' },
  ];
  const types = () =>
    screen
      .getAllByRole('row')
      .slice(1)
      .map((r) => within(r).getAllByRole('cell')[2].textContent);

  it('shows the order records arrive in, and sorts the rows it has by another column', () => {
    render(<RecordTable records={records} caption="Records" partial />);
    expect(screen.getByRole('columnheader', { name: 'Time' })).toHaveAttribute('aria-sort', 'descending');
    expect(types()).toEqual(['', 'session.created', 'auth.attempt']);
    expect(screen.queryByText(/This sort covers only/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Type' }));
    expect(types()).toEqual(['auth.attempt', 'session.created', '']);
    expect(screen.getByRole('columnheader', { name: 'Type' })).toHaveAttribute('aria-sort', 'ascending');
    expect(screen.getByRole('columnheader', { name: 'Time' })).toHaveAttribute('aria-sort', 'none');
    expect(screen.getByText(/This sort covers only the rows shown here/)).toBeInTheDocument();
    // Back to newest first, then oldest first.
    fireEvent.click(screen.getByRole('button', { name: 'Time' }));
    expect(types()).toEqual(['', 'session.created', 'auth.attempt']);
    fireEvent.click(screen.getByRole('button', { name: 'Time' }));
    expect(types()).toEqual(['auth.attempt', 'session.created', '']);
    expect(screen.getByRole('columnheader', { name: 'Time' })).toHaveAttribute('aria-sort', 'ascending');
  });

  it('says nothing of other pages when it has every record', () => {
    render(<RecordTable records={records} caption="Records" arrival={{ key: 'time', dir: 'asc' }} />);
    expect(screen.getByRole('columnheader', { name: 'Time' })).toHaveAttribute('aria-sort', 'ascending');
    fireEvent.click(screen.getByRole('button', { name: 'Type' }));
    expect(screen.queryByText(/This sort covers only/)).toBeNull();
  });
});
