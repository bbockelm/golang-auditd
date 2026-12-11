// A failed handshake's Opening: the first bytes (at most eight) a client that did not speak CEDAR
// sent, as lowercase hex, and the protocol auditd read in them (OpeningProtocol).

/** openingBytes decodes an Opening; undefined when it is not hex. */
export function openingBytes(hex: string): number[] | undefined {
  const h = hex.trim();
  if (h.length === 0 || h.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(h)) return undefined;
  const out: number[] = [];
  for (let i = 0; i < h.length; i += 2) out.push(parseInt(h.slice(i, i + 2), 16));
  return out;
}

/** openingHex writes the bytes as hex pairs: "16 03 01 02". */
export function openingHex(bytes: number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join(' ');
}

/** openingASCII writes the bytes as printable ASCII, each other byte as '.'. */
export function openingASCII(bytes: number[]): string {
  return bytes.map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.')).join('');
}

/** protocolNames are how the protocols auditd reads in an opening are shown. */
export const protocolNames: Record<string, string> = {
  tls: 'TLS',
  http: 'HTTP',
  'http2-preface': 'HTTP/2',
  ssh: 'SSH',
  rdp: 'RDP',
  smb: 'SMB',
  redis: 'Redis',
  cedar: 'CEDAR (incomplete)',
  'other-text': 'Other text',
  'other-binary': 'Other binary',
};

/** protocols lists them in the order auditd tries them. */
export const protocols = Object.keys(protocolNames);

export function protocolName(p: string | undefined): string {
  if (!p) return '';
  return protocolNames[p] ?? p;
}
