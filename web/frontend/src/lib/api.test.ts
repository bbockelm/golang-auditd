import { queryString } from './api';
import { formatAgo, fromNanos, parseTime } from './format';

describe('queryString', () => {
  it('leaves out empty values and repeats lists', () => {
    expect(queryString({ since: '24h', mode: '', by: undefined, absent: false, types: ['a', 'b'], limit: 10 })).toBe(
      '?since=24h&types=a&types=b&limit=10',
    );
    expect(queryString({})).toBe('');
  });
});

describe('format', () => {
  it('reads Go zero times as absent', () => {
    expect(parseTime('0001-01-01T00:00:00Z')).toBeUndefined();
    expect(fromNanos(0)).toBeUndefined();
    expect(formatAgo(fromNanos(Date.parse('2026-12-06T11:00:00Z') * 1e6), new Date('2026-12-06T12:00:00Z'))).toBe('60m ago');
  });
});
