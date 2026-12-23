// Shared IP-literal classification for every SSRF-sensitive surface
// (backup destinations, icon proxy, WebAuthn allowed origins, and
// DNS-resolved backup addresses). One classifier, fail-closed:
// anything that is not clearly a globally routable unicast address
// is blocked, including IANA special-purpose ranges and IPv6 forms
// that embed an IPv4 destination (mapped, compatible, NAT64).

function parseIpv4Octets(value: string): number[] | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    // Reject leading zeros: URL parsers normalize them away, but a
    // resolver or config value carrying "0177.0.0.1" must not be read
    // as decimal here while another layer reads it as octal.
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    octets.push(octet);
  }
  return octets;
}

function isBlockedIpv4Octets(octets: number[]): boolean {
  const [a, b, c] = octets;
  return (
    a === 0 ||                                            // 0.0.0.0/8 "this host"
    a === 10 ||                                           // private
    (a === 100 && b >= 64 && b <= 127) ||                 // 100.64.0.0/10 CGNAT
    a === 127 ||                                          // loopback
    (a === 169 && b === 254) ||                           // link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||                  // private
    (a === 192 && b === 0) ||                             // 192.0.0.0/24 protocol assignments + 192.0.2.0/24 TEST-NET-1
    (a === 192 && b === 31 && c === 196) ||               // AS112 anycast
    (a === 192 && b === 52 && c === 193) ||               // AMT relay anycast
    (a === 192 && b === 12 && c === 109) ||               // AS112-v4 (direct delegation)
    (a === 192 && b === 88 && c === 99) ||                // deprecated 6to4 relay anycast
    (a === 192 && b === 168) ||                           // private
    (a === 192 && b === 175 && c === 48) ||               // direct delegation AS112
    (a === 198 && (b === 18 || b === 19)) ||              // benchmarking
    (a === 198 && b === 51 && c === 100) ||               // TEST-NET-2
    (a === 203 && b === 0 && c === 113) ||                 // TEST-NET-3
    a >= 224                                              // multicast + reserved + broadcast
  );
}

// Expands an IPv6 literal into eight hextets, including a dotted-quad
// tail. Returns null for anything unparseable.
function parseIpv6Hextets(value: string): number[] | null {
  let text = value.replace(/^\[|\]$/g, '');
  if (!text.includes(':')) return null;
  // A zone identifier only makes sense on link-local addresses, and a
  // public destination never carries one: treat it as unparseable.
  if (text.includes('%')) return null;
  const dotted = text.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (dotted) {
    const octets = parseIpv4Octets(dotted[0]);
    if (!octets) return null;
    text = text.slice(0, text.length - dotted[0].length)
      + ((octets[0] << 8) | octets[1]).toString(16) + ':'
      + ((octets[2] << 8) | octets[3]).toString(16);
  } else if (text.includes('.')) {
    return null;
  }
  const sides = text.split('::');
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (sides.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...left, ...Array<string>(Math.max(missing, 0)).fill('0'), ...right];
  const hextets = groups.map((group) => (/^[0-9a-f]{1,4}$/.test(group) ? Number.parseInt(group, 16) : Number.NaN));
  return hextets.some(Number.isNaN) ? null : hextets;
}

function embeddedIpv4Blocked(high: number, low: number): boolean {
  return isBlockedIpv4Octets([high >> 8, high & 0xff, low >> 8, low & 0xff]);
}

function isBlockedIpv6Hextets(hextets: number[]): boolean {
  const [first, second] = hextets;
  // IPv4-mapped (::ffff:a.b.c.d) and the deprecated IPv4-compatible
  // form (::a.b.c.d, which includes ::1 loopback and :: unspecified)
  // inherit the embedded IPv4 verdict.
  if (hextets.slice(0, 5).every((part) => part === 0) && (hextets[5] === 0xffff || hextets[5] === 0)) {
    return embeddedIpv4Blocked(hextets[6], hextets[7]);
  }
  // NAT64 well-known prefix 64:ff9b::/96 embeds the IPv4 destination
  // in the last 32 bits; the local-use 64:ff9b:1::/48 is never public.
  if (first === 0x64 && second === 0xff9b) {
    if (hextets.slice(2, 6).every((part) => part === 0)) {
      return embeddedIpv4Blocked(hextets[6], hextets[7]);
    }
    return true;
  }
  // Only global unicast 2000::/3 can pass. This default-denies
  // loopback/unspecified (first hextet 0), discard-only 100::/64,
  // unique-local fc00::/7, link-local fe80::/10, site-local fec0::/10,
  // multicast ff00::/8, SRv6 SIDs 5f00::/16, and every unallocated
  // range outside 2000::/3.
  if ((first & 0xe000) !== 0x2000) return true;
  return (
    // 2001::/23 IANA special-purpose block: Teredo 2001::/32,
    // benchmarking 2001:2::/48, AMT 2001:3::/32, AS112
    // 2001:4:112::/48, ORCHID/ORCHIDv2 2001:10::/28 + 2001:20::/28.
    (first === 0x2001 && second < 0x200) ||
    (first === 0x2001 && second === 0x0db8) ||            // documentation
    first === 0x2002 ||                                   // 6to4 embeds an unchecked IPv4
    (first === 0x3fff && second < 0x1000)                 // 3fff::/20 documentation
  );
}

/**
 * Classifies an IP literal.
 * Returns true when blocked, false when clearly globally routable,
 * and null when the value is not an IP literal at all (a hostname).
 * An IPv6-looking value that cannot be parsed returns true:
 * fail closed rather than guess it is public.
 */
export function isBlockedIpLiteral(value: string): boolean | null {
  const normalized = value.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!normalized) return true;
  if (normalized.includes(':')) {
    const hextets = parseIpv6Hextets(normalized);
    return hextets ? isBlockedIpv6Hextets(hextets) : true;
  }
  const octets = parseIpv4Octets(normalized);
  if (octets) return isBlockedIpv4Octets(octets);
  // A dotted-quad lookalike that failed strict parsing (leading zeros,
  // out-of-range octet) is not a hostname we should wave through.
  if (/^[\d.]+$/.test(normalized)) return true;
  return null;
}
