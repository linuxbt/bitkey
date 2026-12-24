/*
 * XAES-256-GCM adapter for Backup V4.
 * Implements C2SP XAES-256-GCM v1.0.1 on top of Web Crypto AES primitives
 * (AES-CBC block encryption + AES-GCM), available in Cloudflare Workers,
 * browsers and Node.js.
 */
import { Encoder, Decoder } from 'cbor-x';
import { BACKUP_V4 } from './suite.js';
import { assertCborStructure } from '../../../shared/cbor-precheck';

export interface XaesEncryptionResult {
  ciphertext: Uint8Array;
  nonce: Uint8Array;
  kid: Uint8Array;
}

export interface XaesDecryptionInput {
  ciphertext: Uint8Array;
  nonce: Uint8Array;
  kid: Uint8Array;
}

const COSE_XAES_256_GCM = -70010;

// Cache of CMAC subkeys, keyed by a domain-separated SHA-256 hash of the
// AES key — never by the raw key itself, so a heap dump of the cache map
// does not hand out key material. Entries expire after a short TTL
// (refreshed on use, swept lazily on acquire) and the cache is bounded,
// so a long-running Worker cannot accumulate derived subkeys in memory
// indefinitely; an expired/evicted idle subkey is zeroed, one still in
// use is zeroed by its last release().
const MAX_XAES_CMAC_SUBKEY_CACHE = 32;
const XAES_CMAC_SUBKEY_TTL_MS = 5 * 60 * 1000;
interface CachedCmacSubkey {
  // deep2160: only the settled subkey is cached, never the
  // in-flight promise (a rejected/never-settling derivation must
  // not occupy the cache or be shared by later acquires).
  subkey: Uint8Array;
  refs: number;
  expiresAt: number;
}
const xaesCmacSubkeyCache = new Map<string, CachedCmacSubkey>();

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const result = new Uint8Array(a.length + b.length);
  result.set(a, 0);
  result.set(b, a.length);
  return result;
}

function toBufferSource(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function requireWebCrypto(): Crypto {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (!cryptoObj || !cryptoObj.subtle) {
    throw new Error('Web Crypto API not available');
  }
  return cryptoObj;
}

async function encryptAesCbc(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await requireWebCrypto().subtle.importKey('raw', toBufferSource(key), 'AES-CBC', false, ['encrypt']);
  return new Uint8Array(await requireWebCrypto().subtle.encrypt({ name: 'AES-CBC', iv: toBufferSource(iv) }, cryptoKey, toBufferSource(data)));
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

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function xaesCmacCacheKey(key: Uint8Array): Promise<string> {
  const domain = new TextEncoder().encode('bitkey-xaes-cmac-subkey-cache:v1\0');
  const material = concatBytes(domain, key);
  try {
    const digest = await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(material));
    return hexOf(new Uint8Array(digest));
  } finally {
    material.fill(0);
  }
}

function evictXaesCmacSubkey(cacheKey: string, entry: CachedCmacSubkey): void {
  if (xaesCmacSubkeyCache.get(cacheKey) === entry) xaesCmacSubkeyCache.delete(cacheKey);
  // Zero an idle evicted subkey now; one still in use is zeroed by its
  // last release() so an active derivation never reads a wiped buffer.
  if (entry.refs === 0) entry.subkey.fill(0);
}

async function acquireXaesCmacSubkey(key: Uint8Array): Promise<{ subkey: Uint8Array; release: () => void }> {
  const cacheKey = await xaesCmacCacheKey(key);
  const now = Date.now();
  // Lazy TTL sweep: expired idle entries are evicted and zeroed here, so
  // subkeys do not linger past the TTL in a long-lived isolate.
  for (const [cachedKey, cached] of xaesCmacSubkeyCache) {
    if (cached.expiresAt <= now && cached.refs === 0) evictXaesCmacSubkey(cachedKey, cached);
  }
  let entry = xaesCmacSubkeyCache.get(cacheKey);
  if (entry && entry.expiresAt <= now) {
    // Expired but possibly in use: replace it; the old entry's last
    // release() zeroes its subkey.
    evictXaesCmacSubkey(cacheKey, entry);
    entry = undefined;
  }
  if (!entry) {
    // Derive first, cache only the settled value. A concurrent
    // acquire may insert meanwhile; keep the first entry and zero
    // our duplicate.
    const derived = shiftAesBlock(await encryptAesBlock(key, new Uint8Array(16)));
    entry = xaesCmacSubkeyCache.get(cacheKey);
    if (entry && entry.expiresAt > Date.now()) {
      derived.fill(0);
    } else {
      if (entry) evictXaesCmacSubkey(cacheKey, entry);
      if (xaesCmacSubkeyCache.size >= MAX_XAES_CMAC_SUBKEY_CACHE) {
        const oldestKey = xaesCmacSubkeyCache.keys().next().value;
        if (oldestKey !== undefined) {
          const oldest = xaesCmacSubkeyCache.get(oldestKey);
          if (oldest) evictXaesCmacSubkey(oldestKey, oldest);
        }
      }
      entry = {
        subkey: derived,
        refs: 0,
        expiresAt: Date.now() + XAES_CMAC_SUBKEY_TTL_MS,
      };
      xaesCmacSubkeyCache.set(cacheKey, entry);
    }
  }
  entry.expiresAt = Date.now() + XAES_CMAC_SUBKEY_TTL_MS;
  entry.refs += 1;
  const owner = entry;
  const subkey = owner.subkey;
  let released = false;
  return {
    subkey,
    release: () => {
      if (released) return;
      released = true;
      owner.refs -= 1;
      if (owner.refs === 0 && xaesCmacSubkeyCache.get(cacheKey) !== owner) subkey.fill(0);
    },
  };
}

// C2SP XAES-256-GCM derives a fresh AES key from the first half of the nonce.
async function deriveXaesGcmKey(key: Uint8Array, nonce: Uint8Array): Promise<CryptoKey> {
  if (key.length !== 32 || nonce.length !== 24) throw new Error('Invalid XAES-256-GCM key or nonce');
  const { subkey: cmacSubkey, release } = await acquireXaesCmacSubkey(key);
  try {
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
      derivedKey.fill(0);
    }
  } finally {
    release();
  }
}

/**
 * Encrypt with XAES-256-GCM, binding the provided AAD.
 * @param key - 32-byte key
 * @param plaintext - data to encrypt
 * @param aad - additional authenticated data (must include headerBinding)
 * @returns {ciphertext, nonce, kid}
 */
export async function encrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<XaesEncryptionResult> {
  if (key.length !== BACKUP_V4.xaesKeyBytes) {
    throw new Error('Invalid XAES-256-GCM key length');
  }
  const nonce = requireWebCrypto().getRandomValues(new Uint8Array(BACKUP_V4.xaesNonceBytes));
  const gcmKey = await deriveXaesGcmKey(key, nonce);
  const ciphertext = new Uint8Array(await requireWebCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv: toBufferSource(nonce.slice(12)), additionalData: toBufferSource(aad), tagLength: 128 },
    gcmKey,
    toBufferSource(plaintext)
  ));
  const kid = requireWebCrypto().getRandomValues(new Uint8Array(16));
  return { ciphertext, nonce, kid };
}

/**
 * Decrypt with XAES-256-GCM, verifying the provided AAD.
 * @param key - 32-byte key
 * @param input - {ciphertext, nonce, kid}
 * @param aad - additional authenticated data (must match encryption AAD exactly)
 * @returns plaintext
 */
export async function decrypt(
  key: Uint8Array,
  input: XaesDecryptionInput,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (key.length !== BACKUP_V4.xaesKeyBytes) {
    throw new Error('Invalid XAES-256-GCM key length');
  }
  if (input.nonce.length !== BACKUP_V4.xaesNonceBytes) {
    throw new Error('Invalid XAES-256-GCM nonce length');
  }
  if (input.ciphertext.length < BACKUP_V4.xaesTagBytes) {
    throw new Error('Ciphertext too short for XAES-256-GCM');
  }
  const gcmKey = await deriveXaesGcmKey(key, input.nonce);
  return new Uint8Array(await requireWebCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv: toBufferSource(input.nonce.slice(12)), additionalData: toBufferSource(aad), tagLength: 128 },
    gcmKey,
    toBufferSource(input.ciphertext)
  ));
}

/**
 * Compute the AAD for a manifest or chunk.
 * AAD = headerBinding || purpose || chunkIndex || plaintextLength
 */
export function computeAad(
  headerBinding: Uint8Array,
  purpose: 'manifest' | 'chunk',
  chunkIndex: number,
  plaintextLength: number
): Uint8Array {
  const purposeBytes = new TextEncoder().encode(purpose);
  const indexBytes = new Uint8Array(4);
  indexBytes[0] = (chunkIndex >>> 24) & 0xff;
  indexBytes[1] = (chunkIndex >>> 16) & 0xff;
  indexBytes[2] = (chunkIndex >>> 8) & 0xff;
  indexBytes[3] = chunkIndex & 0xff;
  const lengthBytes = new Uint8Array(8);
  const view = new DataView(lengthBytes.buffer);
  view.setUint32(0, Math.floor(plaintextLength / 0x100000000), false); // high 32 bits
  view.setUint32(4, plaintextLength >>> 0, false); // low 32 bits

  const totalLength = headerBinding.length + purposeBytes.length + indexBytes.length + lengthBytes.length;
  const aad = new Uint8Array(totalLength);
  let offset = 0;
  aad.set(headerBinding, offset); offset += headerBinding.length;
  aad.set(purposeBytes, offset); offset += purposeBytes.length;
  aad.set(indexBytes, offset); offset += indexBytes.length;
  aad.set(lengthBytes, offset);
  return aad;
}

/**
 * Validate XAES-256-GCM key material lengths.
 */
export function validateXaesKey(enc: Uint8Array, kid: Uint8Array): boolean {
  return enc instanceof Uint8Array && enc.length === BACKUP_V4.xaesKeyBytes &&
         kid instanceof Uint8Array && kid.length === 16;
}

/**
 * Validate XAES-256-GCM nonce length.
 */
export function validateXaesNonce(nonce: Uint8Array): boolean {
  return nonce instanceof Uint8Array && nonce.length === BACKUP_V4.xaesNonceBytes;
}

/**
 * Validate XAES-256-GCM ciphertext minimum length (tag + at least 1 byte).
 */
export function validateXaesCiphertext(ciphertext: Uint8Array): boolean {
  return ciphertext instanceof Uint8Array && ciphertext.length >= BACKUP_V4.xaesTagBytes;
}

const coseEncoder = new Encoder({ useRecords: false, structuredClone: false, pack: false, mapsAsObjects: false, tagUint8Array: false });
const coseDecoder = new Decoder({ mapsAsObjects: false });

/**
 * Encode XAES key material to COSE Symmetric Key format.
 */
export function encodeXaesKey(enc: Uint8Array, kid: Uint8Array, padded = true): Uint8Array {
  if (enc.length !== 32 || kid.length !== 16) throw new Error('Invalid XAES key material');
  const coseKey = new Uint8Array(coseEncoder.encode(new Map<number, unknown>([
    [1, 4], [2, kid], [3, COSE_XAES_256_GCM], [4, [3, 4, 5, 6]], [-1, enc],
  ])));
  return padded ? concatBytes(coseKey, new Uint8Array([1])) : coseKey;
}

/**
 * Parse XAES key material from COSE Symmetric Key format.
 */
export function parseXaesKey(encoded: Uint8Array, padded = true): { enc: Uint8Array; kid: Uint8Array } {
  if (padded && (encoded.length <= 64 || encoded[encoded.length - 1] !== 1)) throw new Error('Invalid XAES key padding');
  const coseBytes = padded ? encoded.subarray(0, -1) : encoded;
  assertCborStructure(coseBytes, { maxBytes: 4096 });
  const key = coseDecoder.decode(coseBytes);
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

/**
 * Generate a new random XAES-256-GCM key.
 */
export function generateXaesKey() {
  const random = requireWebCrypto().getRandomValues(new Uint8Array(48));
  const enc = random.slice(0, 32);
  const kid = random.slice(32);
  // deep1200: slices are copies; wipe the source buffer.
  random.fill(0);
  return { enc, kid, encoded: encodeXaesKey(enc, kid) };
}
