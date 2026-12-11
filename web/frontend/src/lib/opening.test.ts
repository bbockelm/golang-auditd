import { openingASCII, openingBytes, openingHex, protocolName, protocols } from './opening';

describe('opening', () => {
  it('decodes hex, and refuses what is not', () => {
    expect(openingBytes('474554202f204854')).toEqual([0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48, 0x54]);
    expect(openingBytes('16')).toEqual([0x16]);
    expect(openingBytes('')).toBeUndefined();
    expect(openingBytes('abc')).toBeUndefined();
    expect(openingBytes('zz')).toBeUndefined();
  });

  it('writes hex pairs and printable ASCII', () => {
    const tls = openingBytes('1603010200010001')!;
    expect(openingHex(tls)).toBe('16 03 01 02 00 01 00 01');
    expect(openingASCII(tls)).toBe('........');
    expect(openingASCII(openingBytes('5353482d322e302d')!)).toBe('SSH-2.0-');
    expect(openingASCII([0x1f, 0x20, 0x7e, 0x7f])).toBe('. ~.');
  });

  it('names the protocols', () => {
    expect(protocolName('tls')).toBe('TLS');
    expect(protocolName('http2-preface')).toBe('HTTP/2');
    expect(protocolName('something-new')).toBe('something-new');
    expect(protocolName(undefined)).toBe('');
    expect(protocols).toEqual(['tls', 'http', 'http2-preface', 'ssh', 'rdp', 'smb', 'redis', 'cedar', 'other-text', 'other-binary']);
  });
});
