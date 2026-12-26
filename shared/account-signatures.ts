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
  // deep25440 G2: canonical base64 only — decode and re-encode must
  // reproduce the input byte for byte. The regex alone accepts
  // non-canonical spellings (nonzero padding bits, wrong pad count
  // for the payload), which would let the same signature material
  // be stored under multiple spellings and defeat equality checks
  // that compare the stored set verbatim.
  const isEncoded = (s: unknown): s is string => {
    if (typeof s !== 'string' || s.length < 1700 || s.length > 8192
      || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return false;
    try {
      return btoa(atob(s)) === s;
    } catch {
      return false;
    }
  };
  if (typeof wrappedSigningKey !== 'string' || !wrappedSigningKey.startsWith('7.') || !isEncoded(wrappedSigningKey.slice(2))
    || !isEncoded(verifyingKey) || !isEncoded(signedPublicKey) || !isEncoded(securityState)) return null;
  return { wrappedSigningKey, verifyingKey, signedPublicKey, securityState };
}
