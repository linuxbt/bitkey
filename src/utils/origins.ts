import type { Env } from '../types';
import { isBlockedIpLiteral } from './ip-address';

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
  // IP literals go through the shared fail-closed classifier;
  // hostnames (null) are judged by the suffix rules above.
  return isBlockedIpLiteral(normalized) === true;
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

let lastWarnedWebAuthnOrigins: string | null = null;

export function getConfiguredWebAuthnAllowedOrigins(
  env: Pick<Env, 'WEBAUTHN_ALLOWED_ORIGINS'>
): string[] {
  const seen = new Set<string>([
    ...OFFICIAL_BITWARDEN_BROWSER_EXTENSION_ORIGINS,
    ...OFFICIAL_BITWARDEN_DESKTOP_ORIGINS,
  ]);
  let invalidCount = 0;
  for (const item of String(env.WEBAUTHN_ALLOWED_ORIGINS || '').split(',')) {
    if (!item.trim()) continue;
    const origin = normalizeOrigin(item);
    // Only add user-provided origins that pass the security check.
    if (origin && isAllowedWebAuthnOrigin(item)) seen.add(origin);
    else invalidCount += 1;
  }
  // deep1440: surface misconfiguration as a count (never the values),
  // once per distinct config string so requests do not spam the log.
  const configKey = String(env.WEBAUTHN_ALLOWED_ORIGINS || '');
  if (invalidCount > 0 && lastWarnedWebAuthnOrigins !== configKey) {
    lastWarnedWebAuthnOrigins = configKey;
    console.warn('WEBAUTHN_ALLOWED_ORIGINS contains invalid entries', { invalidCount });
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
