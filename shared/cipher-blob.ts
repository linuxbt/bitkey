interface SealedCipherBlob {
  format_version: 1;
  wrapped_cek: string;
  envelope: string;
}

// Even without the COSE headers, a wrapped 32-byte key needs a 24-byte nonce and a 16-byte tag.
function isWrappedKey(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 98 && value.length <= 4096 && (value.length - 2) % 4 === 0 && /^7\.[A-Za-z0-9+/]+={0,2}$/.test(value);
}

// deep25440: JSON.parse collapses duplicate top-level keys (the
// last value wins), so a blob carrying e.g. two "envelope" entries
// — one of them arbitrary plaintext — passes the exact-three-keys
// check while the raw string persists verbatim into storage/sync/
// backups. Write paths reject that shape; reads (parseSealedCipherBlob
// itself) stay lenient so stored rows remain readable/editable.
// Keys are compared after JSON string decoding, so an escaped
// spelling ("format\u005fversion") still counts as a duplicate.
// Returns true on any duplicate, and on input that is not a
// scannable top-level object (callers only invoke it after
// parseSealedCipherBlob succeeded, so that is fail-closed defense).
export function sealedCipherBlobHasDuplicateTopLevelKeys(data: unknown): boolean {
  if (typeof data !== 'string') return true;
  let i = 0;
  const skipWhitespace = () => {
    while (i < data.length && (data[i] === ' ' || data[i] === '\t'
      || data[i] === '\n' || data[i] === '\r')) i += 1;
  };
  // Scan one JSON string starting at data[i] === '"'; returns the
  // decoded value, or null when the token is malformed.
  const scanString = (): string | null => {
    const start = i;
    i += 1;
    while (i < data.length) {
      const ch = data[i];
      if (ch === '\\') { i += 2; continue; }
      if (ch === '"') {
        i += 1;
        try {
          const decoded: unknown = JSON.parse(data.slice(start, i));
          return typeof decoded === 'string' ? decoded : null;
        } catch {
          return null;
        }
      }
      i += 1;
    }
    return null;
  };
  // Skip one JSON value (string, object, array, or literal).
  const skipValue = (): boolean => {
    skipWhitespace();
    const ch = data[i];
    if (ch === '"') return scanString() !== null;
    if (ch === '{' || ch === '[') {
      let depth = 0;
      while (i < data.length) {
        const c = data[i];
        if (c === '"') {
          if (scanString() === null) return false;
          continue;
        }
        if (c === '{' || c === '[') depth += 1;
        else if (c === '}' || c === ']') {
          depth -= 1;
          if (depth === 0) { i += 1; return true; }
        }
        i += 1;
      }
      return false;
    }
    while (i < data.length && data[i] !== ',' && data[i] !== '}') i += 1;
    return i < data.length;
  };
  skipWhitespace();
  if (data[i] !== '{') return true;
  i += 1;
  const seen = new Set<string>();
  skipWhitespace();
  if (data[i] === '}') return false;
  for (;;) {
    skipWhitespace();
    if (data[i] !== '"') return true;
    const key = scanString();
    if (key === null) return true;
    if (seen.has(key)) return true;
    seen.add(key);
    skipWhitespace();
    if (data[i] !== ':') return true;
    i += 1;
    if (!skipValue()) return true;
    skipWhitespace();
    if (data[i] === '}') return false;
    if (data[i] !== ',') return true;
    i += 1;
  }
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
