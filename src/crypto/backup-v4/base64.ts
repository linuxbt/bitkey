/*
 * Base64url helpers shared by the Backup V4 modules.
 * Works in Cloudflare Workers, browsers and Node without platform APIs.
 */

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let text = '';
  // Chunked fromCharCode: per-byte concatenation is quadratic
  // on multi-megabyte payloads crossing to base64.
  for (let index = 0; index < bytes.length; index += 32768) {
    text += String.fromCharCode(...bytes.subarray(index, index + 32768));
  }
  return stripTrailingEquals(btoa(text).replace(/\+/g, '-').replace(/\//g, '_'));
}

export function base64UrlToBytes(value: string): Uint8Array {
  if (typeof value !== 'string' || /[^A-Za-z0-9\-_]/.test(value)) {
    throw new Error('Invalid base64url input');
  }
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  // deep1440: canonical form only — reject non-zero trailing bits
  // and impossible lengths instead of accepting aliases of the
  // same bytes.
  if (value.length % 4 === 1 || bytesToBase64Url(bytes) !== value) {
    throw new Error('Invalid base64url input');
  }
  return bytes;
}
