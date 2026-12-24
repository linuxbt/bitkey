import type { Cipher } from './types';

export function firstCipherUri(cipher: Cipher): string {
  const uris = cipher.login?.uris || [];
  for (const uri of uris) {
    const raw = uri.decUri || ''; // deep2280: never use ciphertext as a URI/host
    if (raw.trim()) return raw.trim();
  }
  return '';
}

export function hostFromUri(uri: string): string {
  const raw = uri.trim();
  if (!raw) return '';
  // deep3000: only web URIs have a website host — an androidapp:// /
  // iosapp:// first URI must not yield its scheme as a "host".
  const scheme = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i)?.[1]?.toLowerCase();
  if (scheme && scheme !== 'http' && scheme !== 'https') return '';
  try {
    const normalized = scheme ? raw : `https://${raw}`;
    // URL hostname is already punycode-canonical for IDN hosts.
    return new URL(normalized).hostname || '';
  } catch {
    return '';
  }
}

// deep3000: first URI that actually yields a web host, scanning past
// app-scheme / malformed entries instead of giving up on the first.
export function firstCipherWebHost(cipher: Cipher): string {
  for (const uri of cipher.login?.uris || []) {
    const host = hostFromUri(uri.decUri || '');
    if (host) return host;
  }
  return '';
}

export function websiteIconUrl(host: string): string {
  return `/icons/${encodeURIComponent(host)}/icon.png?fallback=404`;
}
