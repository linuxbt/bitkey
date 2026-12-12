import type { Env } from '../types';

// Keep this list aligned with Bitwarden server's default FIDO2 origins.
// These are the stable store IDs for the official Chromium-based extensions.
export const OFFICIAL_BITWARDEN_BROWSER_EXTENSION_ORIGINS = [
  'chrome-extension://nngceckbapebfimnlniiiahkandclblb',
  'chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh',
  'chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn',
] as const;

// Bitwarden desktop is migrating from file:// to this privileged Electron
// origin. Official clients keep the legacy file:// path as a compatibility
// fallback while self-hosted servers add CORS support for the new origin.
export const OFFICIAL_BITWARDEN_DESKTOP_ORIGINS = [
  'bw-desktop-file://bundle',
] as const;

export function normalizeOrigin(value: unknown): string | null {
  const raw = String(value || '').trim();
  if (!raw) return null;

  try {
    const url = new URL(raw);
    if (!url.protocol || !url.host) return null;
    return `${url.protocol}//${url.host}`;
  } catch {
    return null;
  }
}

export function isBrowserExtensionOrigin(origin: unknown): boolean {
  const normalized = normalizeOrigin(origin);
  return !!normalized && (
    normalized.startsWith('chrome-extension://')
    || normalized.startsWith('moz-extension://')
    || normalized.startsWith('safari-web-extension://')
  );
}

export function isOfficialBitwardenDesktopOrigin(origin: unknown): boolean {
  const normalized = normalizeOrigin(origin);
  return !!normalized && OFFICIAL_BITWARDEN_DESKTOP_ORIGINS.includes(
    normalized as (typeof OFFICIAL_BITWARDEN_DESKTOP_ORIGINS)[number]
  );
}

// ---------------------------------------------------------------------------
// Security: block private / reserved / loopback origins from user-provided
// WEBAUTHN_ALLOWED_ORIGINS. Browser-extension and desktop-App origins are
// exempt because they are hard-coded and already trusted.
// ---------------------------------------------------------------------------

function normalizeHostnameForPolicy(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function parseIpv4Address(hostname: string): number[] | null {
  const parts = hostname.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (!Number.isInteger(value) || value < 0 || value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function isBlockedIpv4Address(octets: number[]): boolean {
  const [a, b, c] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

function expandIpv6Address(hostname: string): string[] | null {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!normalized.includes(':')) return null;
  if (normalized.includes('.')) return null;
  if ((normalized.match(/::/g) || []).length > 1) return null;
  const sides = normalized.split('::');
  const left = sides[0] ? sides[0].split(':').filter((part) => part.length > 0) : [];
  const right = sides.length > 1 && sides[1] ? sides[1].split(':').filter((part) => part.length > 0) : [];
  if (left.length + right.length > 8) return null;
  if (sides.length === 1 && left.length !== 8) return null;
  const missing = 8 - left.length - right.length;
  if (sides.length > 1 && missing < 0) return null;
  const middle = sides.length > 1 ? Array.from({ length: missing }, () => '0') : [];
  const parts = [...left, ...middle, ...right];
  if (parts.length !== 8) return null;
  const hextets: string[] = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/i.test(part)) return null;
    hextets.push(part.padStart(4, '0'));
  }
  return hextets;
}

function isBlockedIpv6Address(hostname: string): boolean {
  if (!hostname.includes(':')) return false;
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const mappedIpv4 = normalized.match(/::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mappedIpv4) {
    const octets = parseIpv4Address(mappedIpv4[1]);
    return !octets || isBlockedIpv4Address(octets);
  }
  const mappedHex = normalized.match(/::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (mappedHex) {
    const hi = Number.parseInt(mappedHex[1], 16);
    const lo = Number.parseInt(mappedHex[2], 16);
    if (!Number.isFinite(hi) || !Number.isFinite(lo)) return true;
    const octets = [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
    return isBlockedIpv4Address(octets);
  }
  const hextets = expandIpv6Address(normalized);
  if (!hextets) return true;
  const firstHextet = Number.parseInt(hextets[0], 16);
  if (!Number.isFinite(firstHextet)) return true;
  return (
    firstHextet === 0 ||
    (firstHextet & 0xfe00) === 0xfc00 ||
    (firstHextet & 0xffc0) === 0xfe80 ||
    (firstHextet & 0xff00) === 0xff00 ||
    hextets.join(':').startsWith('2001:0db8:')
  );
}

function isBlockedHostname(hostname: string): boolean {
  const normalized = normalizeHostnameForPolicy(hostname);
  if (!normalized) return true;
  const blockedSuffixes = [
    '.localhost.localdomain', '.localhost', '.local', '.home.arpa',
    '.internal', '.lan',
  ];
  if (
    normalized === 'localhost' ||
    normalized === 'localhost.localdomain' ||
    blockedSuffixes.some((s) => normalized.endsWith(s)) ||
    normalized === 'metadata.google.internal' ||
    normalized === 'localtest.me' || normalized.endsWith('.localtest.me') ||
    normalized === 'lvh.me' || normalized.endsWith('.lvh.me') ||
    normalized === 'vcap.me' || normalized.endsWith('.vcap.me') ||
    normalized === 'nip.io' || normalized.endsWith('.nip.io') ||
    normalized === 'sslip.io' || normalized.endsWith('.sslip.io') ||
    normalized === 'xip.io' || normalized.endsWith('.xip.io')
  ) {
    return true;
  }
  const ipv4 = parseIpv4Address(normalized);
  if (ipv4 && isBlockedIpv4Address(ipv4)) return true;
  if (isBlockedIpv6Address(normalized)) return true;
  return false;
}

/**
 * Returns true when the origin is safe to use as a WebAuthn allowed origin.
 * Hard-coded browser-extension / desktop origins are always allowed.
 * User-provided origins must be HTTPS and must not resolve to a private or
 * reserved host.
 */
export function isAllowedWebAuthnOrigin(rawValue: unknown): boolean {
  const origin = normalizeOrigin(rawValue);
  if (!origin) return false;

  // Hard-coded trusted origins are exempt from the network-level check.
  if (
    isBrowserExtensionOrigin(rawValue) ||
    isOfficialBitwardenDesktopOrigin(rawValue)
  ) {
    return true;
  }

  // Non-https origins are rejected for user-provided entries.
  const parsed = new URL(origin);
  if (parsed.protocol !== 'https:') return false;

  // Block private / reserved / loopback hosts.
  return !isBlockedHostname(parsed.hostname);
}

export function getConfiguredWebAuthnAllowedOrigins(
  env: Pick<Env, 'WEBAUTHN_ALLOWED_ORIGINS'>
): string[] {
  const seen = new Set<string>([
    ...OFFICIAL_BITWARDEN_BROWSER_EXTENSION_ORIGINS,
    ...OFFICIAL_BITWARDEN_DESKTOP_ORIGINS,
  ]);
  for (const item of String(env.WEBAUTHN_ALLOWED_ORIGINS || '').split(',')) {
    const origin = normalizeOrigin(item);
    // Only add user-provided origins that pass the security check.
    if (origin && isAllowedWebAuthnOrigin(item)) seen.add(origin);
  }
  return Array.from(seen);
}

export function isConfiguredWebAuthnAllowedOrigin(
  env: Pick<Env, 'WEBAUTHN_ALLOWED_ORIGINS'>,
  origin: unknown
): boolean {
  const normalized = normalizeOrigin(origin);
  return !!normalized && getConfiguredWebAuthnAllowedOrigins(env).includes(normalized);
}
