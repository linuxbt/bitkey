interface SealedCipherBlob {
  format_version: 1;
  wrapped_cek: string;
  envelope: string;
}

// Even without the COSE headers, a wrapped 32-byte key needs a 24-byte nonce and a 16-byte tag.
function isWrappedKey(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 98 && value.length <= 4096 && (value.length - 2) % 4 === 0 && /^7\.[A-Za-z0-9+/]+={0,2}$/.test(value);
}

// The server can validate the transport shape only. Authentication happens in the unlocked client.
export function parseSealedCipherBlob(data: unknown, key: unknown): SealedCipherBlob | null {
  // deep840: parse caps before JSON/regex work.
  if (typeof data !== 'string' || data.length > 4 * 1024 * 1024 || !isWrappedKey(key)) return null;
  try {
    const blob = JSON.parse(data);
    if (blob?.format_version !== 1 || typeof blob.wrapped_cek !== 'string' || typeof blob.envelope !== 'string') return null;
    if (!isWrappedKey(blob.wrapped_cek) &&
        !/^2\.[A-Za-z0-9+/]{22}==\|[A-Za-z0-9+/]{64,}={0,2}\|[A-Za-z0-9+/]{43}=$/.test(blob.wrapped_cek)) return null;
    if (blob.envelope.length < 64 || blob.envelope.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob.envelope)) return null;
    return blob;
  } catch {
    return null;
  }
}
