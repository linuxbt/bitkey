import { createPasswordVerifier, verifyPasswordVerifier } from './password-verifier';
import type { Send } from '../types';

// Tokens carry only a fingerprint, never the stored password verifier itself.
export async function sendPasswordVersion(send: Send): Promise<string> {
  const data = new TextEncoder().encode(JSON.stringify([send.passwordHash, send.passwordSalt, send.passwordIterations, send.authType]));
  const digest = await crypto.subtle.digest('SHA-256', data);
  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

// Official clients submit 32-byte password hashes using either base64 alphabet.
// Canonicalize before the server KDF so both encodings continue to work.
export function normalizeSendPasswordHash(value: string): string | null {
  const raw = value.trim();
  if (!/^[A-Za-z0-9+/_-]{43}=?$/.test(raw)) return null;
  try {
    const bytes = atob(raw.replace(/-/g, '+').replace(/_/g, '/') + (raw.length === 43 ? '=' : ''));
    return bytes.length === 32 ? btoa(bytes) : null;
  } catch {
    return null;
  }
}

export async function protectSendPasswordHash(clientHash: string): Promise<string> {
  return createPasswordVerifier(normalizeSendPasswordHash(clientHash) ?? clientHash);
}

export async function verifyProtectedSendPasswordHash(stored: string, candidate: string): Promise<boolean> {
  const normalized = normalizeSendPasswordHash(candidate);
  if (!normalized || !stored.startsWith('$s2$')) return false;
  return verifyPasswordVerifier(normalized, stored, '');
}
