import { credentialHref, eventsHref, identityHref, sessionHref, sessionsHref } from './links';
import { filtersQuery } from './url';
import { current } from '@/components/Shell';

describe('links', () => {
  it('put filters in the query string, leaving out empty ones', () => {
    expect(eventsHref({ peer: 'ap1.example.org', since: '7d', outcome: 'failure,denied', identity: '' })).toBe(
      '/events?peer=ap1.example.org&since=7d&outcome=failure%2Cdenied',
    );
    expect(eventsHref({})).toBe('/events');
    expect(eventsHref({ identity: 'carol', establishedBy: 'actor', since: '7d' })).toBe(
      '/events?identity=carol&establishedBy=actor&since=7d',
    );
    expect(sessionsHref({ identity: 'alice@pool' })).toBe('/sessions?identity=alice%40pool');
    expect(identityHref('alice@pool', '24h')).toBe('/identity?id=alice%40pool&since=24h');
    expect(sessionHref('a+b/c')).toBe('/session?ref=a%2Bb%2Fc');
    expect(credentialHref('key:https://i.example#k1')).toBe('/credential?id=key%3Ahttps%3A%2F%2Fi.example%23k1');
  });
});

describe('filtersQuery', () => {
  it('leaves out defaults and empty values', () => {
    const defaults = { since: '24h', identity: '', peer: '' };
    expect(filtersQuery(defaults, { since: '24h', identity: ' alice ', peer: '' })).toBe('?identity=alice');
    expect(filtersQuery(defaults, { since: '0' })).toBe('?since=0');
    expect(filtersQuery(defaults, {})).toBe('');
  });
});

describe('nav', () => {
  it('counts a detail page as part of its list', () => {
    const sessions = { href: '/sessions', also: ['/session'] };
    expect(current('/session', sessions)).toBe(true);
    expect(current('/sessions/', sessions)).toBe(true);
    expect(current('/sessionsx', sessions)).toBe(false);
    expect(current('/session', { href: '/search' })).toBe(false);
    expect(current('/', { href: '/' })).toBe(true);
    expect(current('/events', { href: '/' })).toBe(false);
  });
});
