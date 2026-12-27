interface SealedCipherBlob {
  format_version: 1;
  wrapped_cek: string;
  envelope: string;
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

// deep31440: canonical standard base64 only — correct padding
// placement and zero trailing bits. A non-canonical spelling decodes
// to the same bytes under lenient decoders, so two different stored
// strings could carry the same key/envelope and slip past
// byte-equality dedupe/change checks. Legitimately generated values
// are always canonical.
function isCanonicalBase64(value: string): boolean {
  if (value.length % 4 !== 0) return false;
  // Linear scan, not a grouped-repeat regex: that form overflowed
  // the stack on multi-megabyte envelopes. Same acceptance:
  // alphabet chars only, '=' padding (at most two) only at the end.
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  for (let i = 0; i < value.length - padding; i += 1) {
    const code = value.charCodeAt(i);
    const alphabet = (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
      || (code >= 48 && code <= 57) || code === 43 || code === 47;
    if (!alphabet) return false;
  }
  if (value.endsWith('==')) {
    return BASE64_ALPHABET.indexOf(value[value.length - 3]) % 16 === 0;
  }
  if (value.endsWith('=')) {
    return BASE64_ALPHABET.indexOf(value[value.length - 2]) % 4 === 0;
  }
  return true;
}

// Even without the COSE headers, a wrapped 32-byte key needs a 24-byte nonce and a 16-byte tag.
function isWrappedKey(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 98 && value.length <= 4096
    && value.startsWith('7.') && isCanonicalBase64(value.slice(2));
}

function isLegacyWrappedKey(value: string): boolean {
  const match = value.match(/^2\.([A-Za-z0-9+/]{22}==)\|([A-Za-z0-9+/]+={0,2})\|([A-Za-z0-9+/]{43}=)$/);
  if (!match || match[2].length < 64) return false;
  return isCanonicalBase64(match[1]) && isCanonicalBase64(match[2]) && isCanonicalBase64(match[3]);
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
    if (!isWrappedKey(blob.wrapped_cek) && !isLegacyWrappedKey(blob.wrapped_cek)) return null;
    if (blob.envelope.length < 64 || !isCanonicalBase64(blob.envelope)) return null;
    return blob;
  } catch {
    return null;
  }
}

// deep115440 H-L1: write-path canonical spelling. Validation alone
// let the submitted raw string persist verbatim, so one sealed blob
// could be stored under many spellings — reordered keys, pretty
// whitespace, \uXXXX-escaped keys/values, format_version written
// 1.0 — slipping past byte-equality dedupe/change checks and
// bloating storage/sync/backups. A newly written blob is therefore
// re-serialized in producer order after validation; what is stored
// is byte-identical to what the real producer writes. Exactly the
// three fields, no duplicates (same bar as the write checks this
// replaces). Reads and verbatim echoes of a stored row never pass
// through here, so legacy rows stay readable/editable. Exported for
// the import write path to adopt the same canonicalization.
export function canonicalizeSealedCipherBlob(data: unknown, key: unknown): string | null {
  const blob = parseSealedCipherBlob(data, key);
  if (!blob) return null;
  if (sealedCipherBlobHasDuplicateTopLevelKeys(data)) return null;
  try {
    if (Object.keys(JSON.parse(data as string)).length !== 3) return null;
  } catch {
    return null;
  }
  return JSON.stringify({
    format_version: 1,
    wrapped_cek: blob.wrapped_cek,
    envelope: blob.envelope,
  });
}
