import { Decoder, Encoder } from 'cbor-x';
import { assertCborStructure } from '@shared/cbor-precheck';

export const WEB_CRYPTO_UNAVAILABLE_MESSAGE =
  'Secure browser cryptography is unavailable. Open Bitkey over HTTPS in a supported browser.';

export class WebCryptoUnavailableError extends Error {
  constructor() {
    super(WEB_CRYPTO_UNAVAILABLE_MESSAGE);
    this.name = 'WebCryptoUnavailableError';
  }
}

interface WebCryptoEnvironment {
  crypto?: Crypto;
  isSecureContext?: boolean;
}

export function requireWebCrypto(
  environment: WebCryptoEnvironment = globalThis as unknown as WebCryptoEnvironment
): Crypto {
  const cryptoApi = environment.crypto;
  if (
    environment.isSecureContext === false ||
    !cryptoApi ||
    typeof cryptoApi.getRandomValues !== 'function' ||
    !cryptoApi.subtle ||
    typeof cryptoApi.subtle.importKey !== 'function'
  ) {
    throw new WebCryptoUnavailableError();
  }
  return cryptoApi;
}

export function bytesToBase64(bytes: Uint8Array): string {
  // Chunked fromCharCode: per-byte string concatenation is quadratic
  // on multi-megabyte payloads crossing to base64.
  let s = '';
  for (let i = 0; i < bytes.length; i += 32768) {
    s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  }
  return btoa(s);
}

// deep31440: canonical standard base64 only. atob alone tolerates
// whitespace, missing padding and non-zero trailing bits, so two
// different strings could decode to the same key bytes (and a
// tampered encoding would be silently accepted). Require the exact
// padded form bytesToBase64 produces: re-encoding the decoded bytes
// must reproduce the input byte for byte. Callers holding base64url
// convert to the standard alphabet (with padding) first.
function isCanonicalBase64Shape(value: string): boolean {
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  const bodyLength = value.length - padding;
  for (let i = 0; i < bodyLength; i += 1) {
    const code = value.charCodeAt(i);
    const alphabet = (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
      || (code >= 48 && code <= 57) || code === 43 || code === 47;
    if (!alphabet) return false;
  }
  return true;
}

export function base64ToBytes(b64: string): Uint8Array {
  // Linear scan, not a grouped-repeat regex: the previous
  // /^(?:[A-Za-z0-9+/]{4})*...$/ form overflowed the stack on
  // multi-megabyte attachment payloads (RangeError, counted as a
  // skipped import record). Same acceptance: alphabet chars only,
  // '=' padding (at most two) only at the very end.
  if (typeof b64 !== 'string' || b64.length % 4 !== 0 || !isCanonicalBase64Shape(b64)) {
    throw new Error('Invalid base64 encoding');
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  if (bytesToBase64(out) !== b64) {
    out.fill(0);
    throw new Error('Invalid base64 encoding');
  }
  return out;
}

export function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export function toBufferSource(bytes: Uint8Array): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

export async function sha256Base64(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const hash = await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(bytes));
  return bytesToBase64(new Uint8Array(hash));
}

const aesCbcEncryptKeyCache = new WeakMap<Uint8Array, Promise<CryptoKey>>();
const aesCbcDecryptKeyCache = new WeakMap<Uint8Array, Promise<CryptoKey>>();
const hmacSha256KeyCache = new WeakMap<Uint8Array, Promise<CryptoKey>>();
const xaesCmacSubkeyCache = new WeakMap<Uint8Array, Promise<Uint8Array>>();

function getCachedCryptoKey(
  cache: WeakMap<Uint8Array, Promise<CryptoKey>>,
  keyBytes: Uint8Array,
  create: () => Promise<CryptoKey>
): Promise<CryptoKey> {
  const cached = cache.get(keyBytes);
  if (cached) return cached;
  const pending = create().catch((error) => {
    cache.delete(keyBytes);
    throw error;
  });
  cache.set(keyBytes, pending);
  return pending;
}

function getAesCbcEncryptKey(keyBytes: Uint8Array): Promise<CryptoKey> {
  return getCachedCryptoKey(
    aesCbcEncryptKeyCache,
    keyBytes,
    () => requireWebCrypto().subtle.importKey('raw', toBufferSource(keyBytes), { name: 'AES-CBC' }, false, ['encrypt'])
  );
}

function getAesCbcDecryptKey(keyBytes: Uint8Array): Promise<CryptoKey> {
  return getCachedCryptoKey(
    aesCbcDecryptKeyCache,
    keyBytes,
    () => requireWebCrypto().subtle.importKey('raw', toBufferSource(keyBytes), { name: 'AES-CBC' }, false, ['decrypt'])
  );
}

function getHmacSha256Key(keyBytes: Uint8Array): Promise<CryptoKey> {
  return getCachedCryptoKey(
    hmacSha256KeyCache,
    keyBytes,
    () => requireWebCrypto().subtle.importKey('raw', toBufferSource(keyBytes), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  );
}

export async function pbkdf2(
  passwordOrBytes: string | Uint8Array,
  saltOrBytes: string | Uint8Array,
  iterations: number,
  keyLen: number
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > 2000000
    || !Number.isSafeInteger(keyLen) || keyLen < 16 || keyLen > 128) {
    throw new Error('Invalid PBKDF2 parameters');
  }
  const pwdBytes = typeof passwordOrBytes === 'string' ? new TextEncoder().encode(passwordOrBytes) : passwordOrBytes;
  const saltBytes = typeof saltOrBytes === 'string' ? new TextEncoder().encode(saltOrBytes) : saltOrBytes;
  try {
    const subtle = requireWebCrypto().subtle;
    const key = await subtle.importKey('raw', toBufferSource(pwdBytes), 'PBKDF2', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: toBufferSource(saltBytes), iterations },
      key,
      keyLen * 8
    );
    return new Uint8Array(bits);
  } finally {
    // Only the copy this function made from a string; caller-owned
    // byte arrays stay the caller's to wipe.
    if (typeof passwordOrBytes === 'string') pwdBytes.fill(0);
  }
}

export async function hkdfExpand(prk: Uint8Array, info: string, length: number): Promise<Uint8Array> {
  if (prk.length < 16 || prk.length > 128 || !Number.isSafeInteger(length) || length < 1 || length > 8160
    || String(info || '').length > 1024) {
    throw new Error('Invalid HKDF parameters');
  }
  const infoBytes = new TextEncoder().encode(info || '');
  const subtle = requireWebCrypto().subtle;
  const key = await subtle.importKey('raw', toBufferSource(prk), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const result = new Uint8Array(length);
  let previous = new Uint8Array(0);
  let offset = 0;
  let counter = 1;

  try {
    while (offset < length) {
      const input = new Uint8Array(previous.length + infoBytes.length + 1);
      input.set(previous, 0);
      input.set(infoBytes, previous.length);
      input[input.length - 1] = counter & 0xff;
      const block = new Uint8Array(await subtle.sign('HMAC', key, toBufferSource(input)));
      input.fill(0);
      previous.fill(0);
      previous = block;
      const copyLen = Math.min(previous.length, length - offset);
      result.set(previous.slice(0, copyLen), offset);
      offset += copyLen;
      counter += 1;
    }
    return result;
  } finally {
    previous.fill(0);
  }
}

export async function hkdf(
  ikm: Uint8Array,
  salt: string | Uint8Array,
  info: string | Uint8Array,
  outputByteSize: number
): Promise<Uint8Array> {
  const saltBytes = typeof salt === 'string' ? new TextEncoder().encode(salt) : salt;
  const infoBytes = typeof info === 'string' ? new TextEncoder().encode(info) : info;
  if (!ikm.length || ikm.length > 4096 || saltBytes.length > 4096 || infoBytes.length > 4096
    || !Number.isSafeInteger(outputByteSize) || outputByteSize < 1 || outputByteSize > 8160) {
    throw new Error('Invalid HKDF parameters');
  }
  const params: HkdfParams = {
    name: 'HKDF',
    salt: toBufferSource(saltBytes),
    info: toBufferSource(infoBytes),
    hash: 'SHA-256',
  };
  const subtle = requireWebCrypto().subtle;
  const key = await subtle.importKey('raw', toBufferSource(ikm), 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(params, key, outputByteSize * 8);
  return new Uint8Array(bits);
}

async function encryptAesCbc(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await getAesCbcEncryptKey(key);
  return new Uint8Array(await requireWebCrypto().subtle.encrypt({ name: 'AES-CBC', iv: toBufferSource(iv) }, cryptoKey, toBufferSource(data)));
}

async function decryptAesCbc(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await getAesCbcDecryptKey(key);
  return new Uint8Array(await requireWebCrypto().subtle.decrypt({ name: 'AES-CBC', iv: toBufferSource(iv) }, cryptoKey, toBufferSource(data)));
}

async function hmacSha256(keyBytes: Uint8Array, dataBytes: Uint8Array): Promise<Uint8Array> {
  const key = await getHmacSha256Key(keyBytes);
  return new Uint8Array(await requireWebCrypto().subtle.sign('HMAC', key, toBufferSource(dataBytes)));
}

/** Hex HMAC-SHA256 of a UTF-8 string (import idempotency binding). */
export async function hmacSha256Hex(keyBytes: Uint8Array, text: string): Promise<string> {
  const mac = await hmacSha256(keyBytes, new TextEncoder().encode(text));
  return Array.from(mac).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function encryptLegacyBw(data: Uint8Array, encKey: Uint8Array, macKey: Uint8Array): Promise<string> {
  if (encKey.length !== 32 || macKey.length !== 32) throw new Error('Invalid legacy encryption key');
  const iv = requireWebCrypto().getRandomValues(new Uint8Array(16));
  const cipher = await encryptAesCbc(data, encKey, iv);
  const mac = await hmacSha256(macKey, concatBytes(iv, cipher));
  return `2.${bytesToBase64(iv)}|${bytesToBase64(cipher)}|${bytesToBase64(mac)}`;
}

export function parseLegacyBw(cipherString: string) {
  const match = /^2\.([A-Za-z0-9+/]+={0,2})\|([A-Za-z0-9+/]+={0,2})\|([A-Za-z0-9+/]+={0,2})$/.exec(cipherString);
  if (!match) throw new Error('Unsupported legacy encrypted string');
  const iv = base64ToBytes(match[1]);
  const cipher = base64ToBytes(match[2]);
  const mac = base64ToBytes(match[3]);
  if (iv.length !== 16 || !cipher.length || cipher.length % 16 !== 0 || mac.length !== 32) {
    throw new Error('Invalid legacy encrypted string');
  }
  return { iv, cipher, mac };
}

export async function decryptLegacyBw(cipherString: string, encKey: Uint8Array, macKey: Uint8Array): Promise<Uint8Array> {
  if (encKey.length !== 32 || macKey.length !== 32) throw new Error('Invalid legacy encryption key');
  const { iv, cipher, mac } = parseLegacyBw(cipherString);
  const expected = await hmacSha256(macKey, concatBytes(iv, cipher));
  if (!constantTimeEqual(expected, mac)) throw new Error('MAC mismatch');
  return decryptAesCbc(cipher, encKey, iv);
}

async function encryptAesBlock(key: Uint8Array, block: Uint8Array): Promise<Uint8Array> {
  if (key.length !== 32 || block.length !== 16) throw new Error('Invalid AES-256 block input');
  return (await encryptAesCbc(block, key, new Uint8Array(16))).slice(0, 16);
}

function shiftAesBlock(block: Uint8Array): Uint8Array {
  const shifted = new Uint8Array(16);
  let carry = 0;
  for (let index = block.length - 1; index >= 0; index -= 1) {
    shifted[index] = ((block[index] << 1) | carry) & 0xff;
    carry = block[index] >>> 7;
  }
  if (carry) shifted[15] ^= 0x87;
  return shifted;
}

function xorAesBlocks(a: Uint8Array, b: Uint8Array): Uint8Array {
  const result = new Uint8Array(16);
  for (let index = 0; index < result.length; index += 1) result[index] = a[index] ^ b[index];
  return result;
}

async function getXaesCmacSubkey(key: Uint8Array): Promise<Uint8Array> {
  const cached = xaesCmacSubkeyCache.get(key);
  if (cached) return cached;
  const pending = encryptAesBlock(key, new Uint8Array(16)).then(shiftAesBlock).catch((error) => {
    xaesCmacSubkeyCache.delete(key);
    throw error;
  });
  xaesCmacSubkeyCache.set(key, pending);
  return pending;
}

// C2SP XAES-256-GCM derives a fresh AES key from the first half of the nonce.
async function deriveXaesGcmKey(key: Uint8Array, nonce: Uint8Array): Promise<CryptoKey> {
  if (key.length !== 32 || nonce.length !== 24) throw new Error('Invalid XAES-256-GCM key or nonce');
  const cmacSubkey = await getXaesCmacSubkey(key);
  const context = nonce.slice(0, 12);
  const m1 = new Uint8Array([0, 1, 0x58, 0, ...context]);
  const m2 = new Uint8Array([0, 2, 0x58, 0, ...context]);
  const derivedKey = concatBytes(
    await encryptAesBlock(key, xorAesBlocks(m1, cmacSubkey)),
    await encryptAesBlock(key, xorAesBlocks(m2, cmacSubkey))
  );
  try {
    return await requireWebCrypto().subtle.importKey('raw', toBufferSource(derivedKey), 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    // deep1200: zero the derived key bytes once imported (the
    // caller's key and the cached CMAC subkey stay alive by design).
    derivedKey.fill(0);
  }
}

export async function xaes256GcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array()
): Promise<Uint8Array> {
  const gcmKey = await deriveXaesGcmKey(key, nonce);
  return new Uint8Array(await requireWebCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv: toBufferSource(nonce.slice(12)), additionalData: toBufferSource(aad), tagLength: 128 },
    gcmKey,
    toBufferSource(plaintext)
  ));
}

export async function xaes256GcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array = new Uint8Array()
): Promise<Uint8Array> {
  if (ciphertext.length < 16) throw new Error('Invalid XAES-256-GCM ciphertext');
  const gcmKey = await deriveXaesGcmKey(key, nonce);
  return new Uint8Array(await requireWebCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv: toBufferSource(nonce.slice(12)), additionalData: toBufferSource(aad), tagLength: 128 },
    gcmKey,
    toBufferSource(ciphertext)
  ));
}

const coseEncoder = new Encoder({ useRecords: false, structuredClone: false, pack: false, mapsAsObjects: false, tagUint8Array: false });
const coseDecoder = new Decoder({ mapsAsObjects: false });
// deep840: size/depth pre-check before every COSE decode.
export function decodeCborChecked(bytes: Uint8Array, maxBytes = 1024 * 1024): any {
  assertCborStructure(bytes, { maxBytes });
  return coseDecoder.decode(bytes);
}
const COSE_XAES_256_GCM = -70010;
const PADDED_TEXT = 'application/x.bitwarden.utf8-padded';
const LEGACY_ITEM_KEY = 'application/x.bitwarden.legacy-key';
const binaryTypes = { bytes: 42, coseKey: 101, pkcs8: 284, spki: 'application/x.bitwarden.spki-public-key' } as const;
type BinaryType = keyof typeof binaryTypes;
type ContentType = typeof PADDED_TEXT | typeof LEGACY_ITEM_KEY | typeof binaryTypes[BinaryType];

export interface XaesKeyParts {
  enc: Uint8Array;
  kid: Uint8Array;
}

export function encodeXaesKey(enc: Uint8Array, kid: Uint8Array, padded = true): Uint8Array {
  if (enc.length !== 32 || kid.length !== 16) throw new Error('Invalid XAES key material');
  const coseKey = new Uint8Array(coseEncoder.encode(new Map<number, unknown>([
    [1, 4], [2, kid], [3, COSE_XAES_256_GCM], [4, [3, 4, 5, 6]], [-1, enc],
  ])));
  // The fixed-size COSE key already exceeds 64 bytes. Only the legacy envelope adds padding.
  return padded ? concatBytes(coseKey, new Uint8Array([1])) : coseKey;
}

export function parseXaesKey(encoded: Uint8Array, padded = true): XaesKeyParts {
  if (padded && (encoded.length <= 64 || encoded[encoded.length - 1] !== 1)) throw new Error('Invalid XAES key padding');
  const key = decodeCborChecked(padded ? encoded.subarray(0, -1) : encoded);
  if (!(key instanceof Map)) throw new Error('Invalid COSE symmetric key');
  const enc = key.get(-1);
  const kid = key.get(2);
  const ops = key.get(4);
  // deep1440: strict shape — exact encoded length (68 unpadded /
  // 69 padded), exactly the five known entries, exact ops list.
  if (encoded.length !== (padded ? 69 : 68) || key.size !== 5
      || key.get(1) !== 4 || key.get(3) !== COSE_XAES_256_GCM
      || !Array.isArray(ops) || ops.length !== 4
      || ops[0] !== 3 || ops[1] !== 4 || ops[2] !== 5 || ops[3] !== 6
      || !(enc instanceof Uint8Array) || enc.length !== 32
      || !(kid instanceof Uint8Array) || kid.length !== 16) {
    throw new Error('Invalid COSE symmetric key');
  }
  return { enc, kid };
}

export function createXaesKey(): XaesKeyParts & { encoded: Uint8Array } {
  const random = requireWebCrypto().getRandomValues(new Uint8Array(48));
  const enc = random.slice(0, 32);
  const kid = random.slice(32);
  // deep1200: slices are copies; wipe the source buffer.
  random.fill(0);
  return { enc, kid, encoded: encodeXaesKey(enc, kid) };
}

interface CoseEncrypt0 {
  protectedHeaders: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  kid: Uint8Array;
  contentType: ContentType;
}

// deep127440 batchB: field ciphertexts stay capped at the 1 MiB
// decodeCborChecked default, but attachment/Send file data is a
// whole file (export collection already bounds it at 128 MiB), so
// the file path passes an explicit larger cap. Without it every
// file over ~1 MiB encrypted fine and then failed to decrypt.
const MAX_COSE_FILE_BYTES = 128 * 1024 * 1024;

function parseCoseEncrypt0(encoded: Uint8Array, maxBytes?: number): CoseEncrypt0 {
  const cose = decodeCborChecked(encoded, maxBytes);
  if (!Array.isArray(cose) || cose.length !== 3 || !(cose[0] instanceof Uint8Array) ||
      !(cose[1] instanceof Map) || !(cose[2] instanceof Uint8Array)) {
    throw new Error('Invalid COSE_Encrypt0 structure');
  }
  const protectedHeaders = decodeCborChecked(cose[0]);
  const nonce = cose[1].get(5);
  const kid = protectedHeaders instanceof Map ? protectedHeaders.get(4) : null;
  const contentType = protectedHeaders instanceof Map ? protectedHeaders.get(3) : null;
  if (!(protectedHeaders instanceof Map) || protectedHeaders.size !== 3 || cose[1].size !== 1 || protectedHeaders.get(1) !== COSE_XAES_256_GCM ||
      !(nonce instanceof Uint8Array) || nonce.length !== 24 || !(kid instanceof Uint8Array) || kid.length !== 16 ||
      (contentType !== PADDED_TEXT && contentType !== LEGACY_ITEM_KEY && !Object.values(binaryTypes).includes(contentType)) || cose[2].length < 16) {
    throw new Error('Invalid COSE_Encrypt0 headers');
  }
  return { protectedHeaders: cose[0], nonce, ciphertext: cose[2], kid, contentType };
}

function coseAad(protectedHeaders: Uint8Array): Uint8Array {
  return new Uint8Array(coseEncoder.encode(['Encrypt0', protectedHeaders, new Uint8Array()]));
}

async function encryptCose(data: Uint8Array, encKey: Uint8Array, kid: Uint8Array, contentType: ContentType): Promise<Uint8Array> {
  if (encKey.length !== 32 || kid.length !== 16) throw new Error('Invalid XAES key material');
  const nonce = requireWebCrypto().getRandomValues(new Uint8Array(24));
  const protectedHeaders = new Uint8Array(coseEncoder.encode(new Map<number, unknown>([
    [1, COSE_XAES_256_GCM], [3, contentType], [4, kid],
  ])));
  const ciphertext = await xaes256GcmEncrypt(encKey, nonce, data, coseAad(protectedHeaders));
  return new Uint8Array(coseEncoder.encode([protectedHeaders, new Map([[5, nonce]]), ciphertext]));
}

async function decryptCose(encoded: Uint8Array, encKey: Uint8Array, kid: Uint8Array, expectedContentType: ContentType, maxBytes?: number): Promise<Uint8Array> {
  if (encKey.length !== 32 || kid.length !== 16) throw new Error('Invalid XAES key material');
  const parsed = parseCoseEncrypt0(encoded, maxBytes);
  if (!constantTimeEqual(parsed.kid, kid)) throw new Error('Wrong XAES key ID');
  if (parsed.contentType !== expectedContentType) throw new Error('Unexpected COSE content type');
  return xaes256GcmDecrypt(encKey, parsed.nonce, parsed.ciphertext, coseAad(parsed.protectedHeaders));
}

export async function encryptBw(data: Uint8Array, encKey: Uint8Array, kid: Uint8Array, type: BinaryType = 'bytes'): Promise<string> {
  return `7.${bytesToBase64(await encryptCose(data, encKey, kid, binaryTypes[type]))}`;
}

export async function encryptStr(value: string, encKey: Uint8Array, kid: Uint8Array): Promise<string> {
  const text = new TextEncoder().encode(value);
  const padding = 32 - text.length % 32;
  const padded = concatBytes(text, new Uint8Array(padding).fill(padding));
  return `7.${bytesToBase64(await encryptCose(padded, encKey, kid, PADDED_TEXT))}`;
}

function decodeCipherString(cipherString: string): Uint8Array {
  if (!cipherString.startsWith('7.')) throw new Error('Unsupported encrypted string type');
  const encoded = cipherString.slice(2);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error('Invalid COSE encrypted string');
  return base64ToBytes(encoded);
}

export async function decryptBw(cipherString: string, encKey: Uint8Array, kid: Uint8Array, type: BinaryType = 'bytes'): Promise<Uint8Array> {
  return decryptCose(decodeCipherString(cipherString), encKey, kid, binaryTypes[type]);
}

export async function decryptStr(cipherString: string | null | undefined, encKey: Uint8Array, kid: Uint8Array): Promise<string> {
  if (!cipherString || typeof cipherString !== 'string') return '';
  const padded = await decryptCose(decodeCipherString(cipherString), encKey, kid, PADDED_TEXT);
  const n = padded[padded.length - 1];
  if (!n || n > 32 || padded.length % 32 || !padded.subarray(-n).every(byte => byte === n)) throw new Error('Invalid text padding');
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(padded.subarray(0, -n));
}

export async function encryptBwFileData(data: Uint8Array, encKey: Uint8Array, kid: Uint8Array): Promise<Uint8Array> {
  return concatBytes(new Uint8Array([7]), await encryptCose(data, encKey, kid, 42));
}

export async function decryptBwFileData(encrypted: Uint8Array, encKey: Uint8Array, kid: Uint8Array): Promise<Uint8Array> {
  if (!encrypted || encrypted.length < 2 || encrypted[0] !== 7) throw new Error('Invalid XAES-GCM file data');
  return decryptCose(encrypted.slice(1), encKey, kid, 42, MAX_COSE_FILE_BYTES);
}

// User-key rotation: rewrap a key string from the old user key to
// the new one, preserving its COSE content type (item key, legacy
// item key, send key bytes, pkcs8 private key). Returns null when
// the value does not decrypt under the old user key at all (it is
// wrapped by an item/send key and must stay untouched).
export async function rewrapKeyString(
  value: string,
  oldEnc: Uint8Array, oldKid: Uint8Array,
  newEnc: Uint8Array, newKid: Uint8Array,
): Promise<string | null> {
  if (!value.startsWith('7.')) return null;
  const attempts: Array<{ type: ContentType; binary?: BinaryType }> = [
    { type: binaryTypes.coseKey, binary: 'coseKey' },
    { type: LEGACY_ITEM_KEY },
    { type: binaryTypes.bytes, binary: 'bytes' },
    { type: binaryTypes.pkcs8, binary: 'pkcs8' },
  ];
  for (const attempt of attempts) {
    let raw: Uint8Array;
    try {
      raw = await decryptCose(decodeCipherString(value), oldEnc, oldKid, attempt.type);
    } catch {
      continue;
    }
    try {
      if (attempt.binary) return await encryptBw(raw, newEnc, newKid, attempt.binary);
      return `7.${bytesToBase64(await encryptCose(raw, newEnc, newKid, attempt.type))}`;
    } finally {
      raw.fill(0);
    }
  }
  return null;
}

export async function unwrapXaesKey(value: string, enc: Uint8Array, kid: Uint8Array): Promise<XaesKeyParts> {
  return parseXaesKey(await decryptBw(value, enc, kid, 'coseKey'), false);
}

function unpadBlobBytes(bytes: Uint8Array): Uint8Array {
  const count = bytes[bytes.length - 1];
  if (!count || count >= bytes.length || !bytes.subarray(-count).every(b => b === count)) throw new Error('Invalid blob padding');
  return bytes.subarray(0, -count);
}

// Bitwarden wraps a one-use AES-GCM content key under the item key. Only the SDK's
// authenticated type-2 wrapper uses a padded COSE key inside a legacy item key.
export async function decryptVaultItemEnvelope(
  key: string, wrappedCek: string, envelope: string, userEnc: Uint8Array, userKid: Uint8Array
): Promise<Uint8Array> {
  let encodedCek: Uint8Array;
  if (wrappedCek.startsWith('2.')) {
    const raw = await decryptCose(decodeCipherString(key), userEnc, userKid, LEGACY_ITEM_KEY);
    try {
      if (raw.length !== 64) throw new Error('Invalid item key');
      const paddedCek = await decryptLegacyBw(wrappedCek, raw.subarray(0, 32), raw.subarray(32));
      encodedCek = new Uint8Array(unpadBlobBytes(paddedCek));
      paddedCek.fill(0);
    } finally {
      raw.fill(0);
    }
  } else {
    const item = await unwrapXaesKey(key, userEnc, userKid);
    try {
      encodedCek = await decryptBw(wrappedCek, item.enc, item.kid, 'coseKey');
    } finally {
      item.enc.fill(0);
      item.kid.fill(0);
    }
  }
  let cek: any;
  let box: any;
  try {
    cek = decodeCborChecked(encodedCek);
    box = decodeCborChecked(base64ToBytes(envelope));
  } catch (error) {
    encodedCek.fill(0);
    throw error;
  }
  if (!(cek instanceof Map) || cek.get(1) !== 4 || cek.get(3) !== 3 || !Array.isArray(cek.get(4)) || !cek.get(4).includes(4) ||
      !(cek.get(-1) instanceof Uint8Array) || cek.get(-1).length !== 32 || !(cek.get(2) instanceof Uint8Array) || cek.get(2).length !== 16 ||
      !Array.isArray(box) || box.length !== 3 || !(box[0] instanceof Uint8Array) || !(box[1] instanceof Map) ||
      box[1].size !== 1 || !(box[2] instanceof Uint8Array) || box[2].length < 16) {
    encodedCek.fill(0);
    throw new Error('Invalid vault item envelope');
  }
  // The CBOR decoder hands back zero-copy views into encodedCek:
  // wiping encodedCek right after decode (the previous order)
  // zeroed the CEK key and kid in place, so every sealed item
  // failed the header kid check. Copy the key material out first,
  // then wipe the encoded form; the copies are wiped in finally.
  const cekKey = new Uint8Array(cek.get(-1));
  const cekKid = new Uint8Array(cek.get(2));
  encodedCek.fill(0);
  try {
    const headers = decodeCborChecked(box[0]);
    const iv = box[1].get(5);
    // The protected namespaces bind this envelope to DataEnvelope / VaultItem.
    if (!(headers instanceof Map) || headers.size !== 5 || headers.get(1) !== 3 || headers.get(3) !== 'application/x.bitwarden.cbor-padded' ||
        headers.get(-80002) !== 2 || headers.get(-80001) !== 1 || !(headers.get(4) instanceof Uint8Array) ||
        !constantTimeEqual(headers.get(4), cekKid) || !(iv instanceof Uint8Array) || iv.length !== 12) throw new Error('Invalid vault item headers');
    const subtle = requireWebCrypto().subtle;
    const aes = await subtle.importKey('raw', toBufferSource(cekKey), 'AES-GCM', false, ['decrypt']);
    const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: toBufferSource(iv), additionalData: toBufferSource(coseAad(box[0])) }, aes, toBufferSource(box[2])));
    const unpadded = new Uint8Array(unpadBlobBytes(plain));
    plain.fill(0);
    return unpadded;
  } finally {
    cekKey.fill(0);
    cekKid.fill(0);
  }
}

export async function decryptLegacyStr(cipherString: string, encKey: Uint8Array, macKey: Uint8Array): Promise<string> {
  return new TextDecoder().decode(await decryptLegacyBw(cipherString, encKey, macKey));
}

function normalizeTotpSecret(secret: string): string {
  const normalized = secret.toUpperCase().replace(/[\s-]/g, '');
  // Manual tail scan instead of a trailing-repeat regex
  // (CodeQL js/polynomial-redos): linear on any '=' run.
  let end = normalized.length;
  while (end > 0 && normalized[end - 1] === '=') end -= 1;
  return normalized.slice(0, end);
}

function readOtpAuthParam(raw: string, name: string): string {
  const queryStart = raw.indexOf('?');
  if (queryStart < 0) return '';
  const fragmentStart = raw.indexOf('#', queryStart + 1);
  const query = raw.slice(queryStart + 1, fragmentStart > queryStart ? fragmentStart : undefined);
  for (const part of query.split('&')) {
    const eq = part.indexOf('=');
    const key = eq >= 0 ? part.slice(0, eq) : part;
    if (key.trim().toLowerCase() !== name.toLowerCase()) continue;
    const value = eq >= 0 ? part.slice(eq + 1) : '';
    try {
      return decodeURIComponent(value.replace(/\+/g, ' '));
    } catch {
      return value;
    }
  }
  return '';
}

function parseSteamSecret(raw: string): string {
  const match = raw.trim().match(/^steam:\/\/([^/?#]+)(?:[/?#].*)?$/i);
  if (!match?.[1]) return '';
  try {
    return normalizeTotpSecret(decodeURIComponent(match[1]));
  } catch {
    return normalizeTotpSecret(match[1]);
  }
}

type TotpHashAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

interface TotpConfig {
  secret: string;
  steam: boolean;
  algorithm: TotpHashAlgorithm;
  digits: number;
  period: number;
}

interface GoogleAuthenticatorMigrationTotp {
  secret: string;
  name: string;
  issuer: string;
  algorithm: TotpHashAlgorithm;
  digits: number;
  period: number;
}

const DEFAULT_TOTP_CONFIG: Omit<TotpConfig, 'secret' | 'steam'> = {
  algorithm: 'SHA-1',
  digits: 6,
  period: 30,
};

// deep31440: clamp otpauth parameters to the interoperable range
// (digits 6-8, period 10-300s). Out-of-range values from a crafted
// or corrupted entry previously produced 0-10 digit codes or a
// 1-second/huge period that no authenticator agrees with. Steam
// codes stay fixed at 5 chars / 30s and never pass through here.
function parseTotpDigits(value: string | null): number {
  if (!value) return DEFAULT_TOTP_CONFIG.digits;
  const parsed = Number(value);
  if (!Number.isInteger(parsed)) return DEFAULT_TOTP_CONFIG.digits;
  return Math.max(6, Math.min(8, parsed));
}

function parseTotpPeriod(value: string | null): number {
  if (!value) return DEFAULT_TOTP_CONFIG.period;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) return DEFAULT_TOTP_CONFIG.period;
  return Math.max(10, Math.min(300, parsed));
}

function parseTotpHashAlgorithm(value: string | null): TotpHashAlgorithm {
  const normalized = (value || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (normalized === 'SHA256') return 'SHA-256';
  if (normalized === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

function base64ToBytesLoose(value: string): Uint8Array {
  const normalized = value.trim().replace(/\s/g, '+').replace(/-/g, '+').replace(/_/g, '/');
  if (!normalized) return new Uint8Array();
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  try {
    const binary = atob(padded);
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    return new Uint8Array();
  }
}

function bytesToBase32(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += alphabet[(value << (5 - bits)) & 31];
  }
  return out;
}

function readProtoVarint(bytes: Uint8Array, state: { offset: number }): number | null {
  let result = 0;
  let factor = 1;
  for (let i = 0; i < 10 && state.offset < bytes.length; i += 1) {
    const byte = bytes[state.offset++];
    result += (byte & 0x7f) * factor;
    if ((byte & 0x80) === 0) return Number.isSafeInteger(result) ? result : null;
    factor *= 128;
  }
  return null;
}

function readProtoBytes(bytes: Uint8Array, state: { offset: number }): Uint8Array | null {
  const length = readProtoVarint(bytes, state);
  if (length == null || length < 0 || state.offset + length > bytes.length) return null;
  const out = bytes.slice(state.offset, state.offset + length);
  state.offset += length;
  return out;
}

function skipProtoField(bytes: Uint8Array, state: { offset: number }, wireType: number): boolean {
  if (wireType === 0) return readProtoVarint(bytes, state) != null;
  if (wireType === 1 && state.offset + 8 <= bytes.length) {
    state.offset += 8;
    return true;
  }
  if (wireType === 2) return readProtoBytes(bytes, state) != null;
  if (wireType === 5 && state.offset + 4 <= bytes.length) {
    state.offset += 4;
    return true;
  }
  return false;
}

function googleMigrationAlgorithm(value: number): TotpHashAlgorithm | null {
  if (value === 0 || value === 1) return 'SHA-1';
  if (value === 2) return 'SHA-256';
  if (value === 3) return 'SHA-512';
  return null;
}

function googleMigrationDigits(value: number): number {
  if (value === 2) return 8;
  return 6;
}

function parseGoogleMigrationOtpParameter(bytes: Uint8Array): GoogleAuthenticatorMigrationTotp | null {
  const state = { offset: 0 };
  let secretBytes: Uint8Array | null = null;
  let name = '';
  let issuer = '';
  let algorithm: TotpHashAlgorithm | null = 'SHA-1';
  let digits = 6;
  let otpType = 0;
  const decoder = new TextDecoder();

  while (state.offset < bytes.length) {
    const key = readProtoVarint(bytes, state);
    if (key == null) return null;
    const fieldNumber = Math.floor(key / 8);
    const wireType = key % 8;

    if (fieldNumber === 1 && wireType === 2) {
      secretBytes = readProtoBytes(bytes, state);
    } else if (fieldNumber === 2 && wireType === 2) {
      const value = readProtoBytes(bytes, state);
      name = value ? decoder.decode(value) : '';
    } else if (fieldNumber === 3 && wireType === 2) {
      const value = readProtoBytes(bytes, state);
      issuer = value ? decoder.decode(value) : '';
    } else if (fieldNumber === 4 && wireType === 0) {
      const value = readProtoVarint(bytes, state);
      algorithm = value == null ? null : googleMigrationAlgorithm(value);
    } else if (fieldNumber === 5 && wireType === 0) {
      const value = readProtoVarint(bytes, state);
      digits = googleMigrationDigits(value ?? 0);
    } else if (fieldNumber === 6 && wireType === 0) {
      otpType = readProtoVarint(bytes, state) ?? 0;
    } else if (!skipProtoField(bytes, state, wireType)) {
      return null;
    }
  }

  if (!secretBytes?.length || !algorithm || otpType === 1) return null;
  return {
    secret: bytesToBase32(secretBytes),
    name,
    issuer,
    algorithm,
    digits,
    period: DEFAULT_TOTP_CONFIG.period,
  };
}

function parseGoogleAuthenticatorMigration(raw: string): GoogleAuthenticatorMigrationTotp[] {
  let data = '';
  try {
    data = new URL(raw).searchParams.get('data') || '';
  } catch {
    data = readOtpAuthParam(raw, 'data');
  }
  const bytes = base64ToBytesLoose(data);
  if (!bytes.length) return [];

  const state = { offset: 0 };
  const out: GoogleAuthenticatorMigrationTotp[] = [];
  while (state.offset < bytes.length) {
    const key = readProtoVarint(bytes, state);
    if (key == null) return [];
    const fieldNumber = Math.floor(key / 8);
    const wireType = key % 8;
    if (fieldNumber === 1 && wireType === 2) {
      const parameterBytes = readProtoBytes(bytes, state);
      const parameter = parameterBytes ? parseGoogleMigrationOtpParameter(parameterBytes) : null;
      if (parameter) out.push(parameter);
    } else if (!skipProtoField(bytes, state, wireType)) {
      return [];
    }
  }
  return out;
}

function buildOtpAuthUri(account: GoogleAuthenticatorMigrationTotp): string {
  const issuer = account.issuer.trim();
  const name = account.name.trim();
  const label = issuer && name && !name.toLowerCase().startsWith(`${issuer.toLowerCase()}:`)
    ? `${issuer}:${name}`
    : name || issuer || 'TOTP';
  const params = new URLSearchParams({
    secret: account.secret,
    algorithm: account.algorithm.replace('-', ''),
    digits: String(account.digits),
    period: String(account.period),
  });
  if (issuer) params.set('issuer', issuer);
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

export function normalizeTotpInput(raw: string): string {
  const s = raw.trim();
  if (!s) return '';
  if (/^otpauth-migration:\/\//i.test(s)) {
    const accounts = parseGoogleAuthenticatorMigration(s);
    return accounts.length === 1 ? buildOtpAuthUri(accounts[0]) : '';
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && !/^otpauth:\/\//i.test(s) && !/^steam:\/\//i.test(s)) {
    return '';
  }
  return s;
}

function parseTotpConfig(raw: string): TotpConfig {
  const s = normalizeTotpInput(raw);
  if (!s) return { secret: '', steam: false, ...DEFAULT_TOTP_CONFIG };
  if (/^steam:\/\//i.test(s)) {
    return {
      secret: parseSteamSecret(s),
      steam: true,
      algorithm: 'SHA-1',
      digits: 5,
      period: 30,
    };
  }
  if (/^otpauth:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      return {
        secret: normalizeTotpSecret(u.searchParams.get('secret') || ''),
        steam: false,
        algorithm: parseTotpHashAlgorithm(u.searchParams.get('algorithm')),
        digits: parseTotpDigits(u.searchParams.get('digits')),
        period: parseTotpPeriod(u.searchParams.get('period')),
      };
    } catch {
      return {
        secret: normalizeTotpSecret(readOtpAuthParam(s, 'secret')),
        steam: false,
        algorithm: parseTotpHashAlgorithm(readOtpAuthParam(s, 'algorithm')),
        digits: parseTotpDigits(readOtpAuthParam(s, 'digits')),
        period: parseTotpPeriod(readOtpAuthParam(s, 'period')),
      };
    }
  }
  return { secret: normalizeTotpSecret(s), steam: false, ...DEFAULT_TOTP_CONFIG };
}

export function extractTotpSecret(raw: string): string {
  return parseTotpConfig(raw).secret;
}

function base32ToBytes(input: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = alphabet.indexOf(clean.charAt(i));
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export interface TotpCodeResult {
  code: string;
  remain: number;
  period: number;
}

export async function calcTotpNow(rawSecret: string, nowMs: number = Date.now()): Promise<TotpCodeResult | null> {
  const { secret, steam, algorithm, digits, period } = parseTotpConfig(rawSecret);
  if (!secret) return null;
  const keyBytes = base32ToBytes(secret);
  if (!keyBytes.length) return null;
  const epoch = Math.floor(nowMs / 1000);
  const counter = Math.floor(epoch / period);
  const remain = period - (epoch % period);

  const message = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i -= 1) {
    message[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const subtle = requireWebCrypto().subtle;
  let hs: Uint8Array;
  try {
    const key = await subtle.importKey('raw', toBufferSource(keyBytes), { name: 'HMAC', hash: algorithm }, false, ['sign']);
    hs = new Uint8Array(await subtle.sign('HMAC', key, toBufferSource(message)));
  } finally {
    keyBytes.fill(0);
  }
  const offset = hs[hs.length - 1] & 0x0f;
  const bin = ((hs[offset] & 0x7f) << 24) | ((hs[offset + 1] & 0xff) << 16) | ((hs[offset + 2] & 0xff) << 8) | (hs[offset + 3] & 0xff);
  hs.fill(0);
  let code = (bin % (10 ** digits)).toString().padStart(digits, '0');
  if (steam) {
    const chars = '23456789BCDFGHJKMNPQRTVWXY';
    let value = bin;
    code = '';
    for (let i = 0; i < 5; i += 1) {
      code += chars[value % chars.length];
      value = Math.floor(value / chars.length);
    }
  }
  return { code, remain, period };
}
