export interface AccountSignatures {
  wrappedSigningKey: string;
  verifyingKey: string;
  signedPublicKey: string;
  securityState: string;
}

// The server stores only the four public or wrapped values. The SDK verifies the
// signatures after unlocking the signing key on the user's device.
export function readAccountSignatures(value: unknown): AccountSignatures | null {
  if (!value || typeof value !== 'object') return null;
  const { wrappedSigningKey, verifyingKey, signedPublicKey, securityState } = value as AccountSignatures;
  const isEncoded = (s: unknown) => typeof s === 'string' && s.length >= 1700 && s.length <= 8192
    && s.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(s);
  if (typeof wrappedSigningKey !== 'string' || !wrappedSigningKey.startsWith('7.') || !isEncoded(wrappedSigningKey.slice(2))
    || !isEncoded(verifyingKey) || !isEncoded(signedPublicKey) || !isEncoded(securityState)) return null;
  return { wrappedSigningKey, verifyingKey, signedPublicKey, securityState };
}
