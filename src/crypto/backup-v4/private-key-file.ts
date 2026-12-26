/*
 * Local recovery file format for backup private keys.
 * ML-KEM-1024 decapsulation key + P-384 PKCS#8 private key, length-prefixed
 * bundle, hybrid fingerprint binds both public keys. Pure ML-KEM recovery
 * files are not read or written.
 * Protected with Argon2id-derived KEK and XAES-256-GCM.
 */
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { BACKUP_CLASSICAL, BACKUP_HYBRID_FORMAT_VERSION, BACKUP_KEM_PARAMS, BACKUP_V4 } from './suite.js';
import { encrypt, decrypt } from './xaes.js';
import { validatePrivateKey, computeHybridKeyId, getPublicKey } from './mlkem.js';
import { deriveEcdhPublicKey } from '../../utils/hybrid-kem.js';
import { bytesToBase64Url, base64UrlToBytes } from './base64.js';
import { validateRecoveryPassphrase } from './passphrase-policy.js';

export interface RecoveryFileHeader {
  format: 'bitkey-recovery-private';
  formatVersion: number;
  kem: string;
  /** Classical leg: always 'P-384'. */
  classical: string;
  /** Recipient P-384 SPKI public key, base64url (AAD-bound). */
  ecdhPublicKey: string;
  privateKeyEncoding: string;
  keyId: string;
  kdf: {
    name: string;
    profile: string;
    salt: string; // base64url
  };
  aead: {
    name: string;
    nonce: string; // base64url
  };
}

export interface RecoveryFile {
  header: RecoveryFileHeader;
  ciphertext: string; // base64url
}

const base64urlEncode = bytesToBase64Url;
const base64urlDecode = base64UrlToBytes;

/**
 * Derive the file protection key from a recovery passphrase.
 */
async function deriveKek(passphrase: string, salt: Uint8Array): Promise<Uint8Array> {
  const normalized = passphrase.normalize('NFC');
  const passwordBytes = new TextEncoder().encode(normalized);
  try {
    return await argon2idAsync(passwordBytes, salt, {
      t: BACKUP_V4.localKdfIterations,
      m: BACKUP_V4.localKdfMemoryKiB,
      p: BACKUP_V4.localKdfParallelism,
      dkLen: BACKUP_V4.localKeyBytes,
      maxmem: BACKUP_V4.localKdfMemoryKiB * 1024 + 1024 * 1024,
      asyncTick: 10,
    });
  } finally {
    // deep1440: zero even when Argon2 throws.
    passwordBytes.fill(0);
  }
}

/**
 * Build the AAD for the recovery file.
 */
function recoveryAad(header: RecoveryFileHeader): Uint8Array {
  const parts = [
    header.format,
    String(header.formatVersion),
    header.kem,
    header.privateKeyEncoding,
    header.keyId,
    header.kdf.name,
    header.kdf.profile,
    header.kdf.salt,
    header.aead.name,
  ];
  parts.push(header.classical ?? '', header.ecdhPublicKey ?? '');
  const text = parts.join('\u0000');
  return new TextEncoder().encode(text);
}

export const HYBRID_PRIVATE_KEY_ENCODING =
  `${BACKUP_KEM_PARAMS['ML-KEM-1024'].privateKeyEncoding}+${BACKUP_CLASSICAL.privateKeyEncoding}`;

function bundlePrivateKeys(mlkemPrivateKey: Uint8Array, ecdhPrivateKey: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + mlkemPrivateKey.length + 4 + ecdhPrivateKey.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, mlkemPrivateKey.length, false);
  out.set(mlkemPrivateKey, 4);
  view.setUint32(4 + mlkemPrivateKey.length, ecdhPrivateKey.length, false);
  out.set(ecdhPrivateKey, 8 + mlkemPrivateKey.length);
  return out;
}

function unbundlePrivateKeys(bundle: Uint8Array): { mlkemPrivateKey: Uint8Array; ecdhPrivateKey: Uint8Array } {
  if (bundle.length < 8) throw new Error('Recovery file private key bundle is malformed');
  const view = new DataView(bundle.buffer, bundle.byteOffset, bundle.byteLength);
  const mlkemLength = view.getUint32(0, false);
  if (mlkemLength !== BACKUP_KEM_PARAMS['ML-KEM-1024'].privateKeyBytes) {
    throw new Error('Recovery file private key bundle is malformed');
  }
  if (bundle.length < 8 + mlkemLength) throw new Error('Recovery file private key bundle is malformed');
  const ecdhLength = view.getUint32(4 + mlkemLength, false);
  if (ecdhLength !== BACKUP_CLASSICAL.privateKeyBytes) {
    throw new Error('Recovery file private key bundle is malformed');
  }
  if (bundle.length !== 8 + mlkemLength + ecdhLength) {
    throw new Error('Recovery file private key bundle is malformed');
  }
  return {
    mlkemPrivateKey: bundle.slice(4, 4 + mlkemLength),
    ecdhPrivateKey: bundle.slice(8 + mlkemLength),
  };
}

export interface RecoveryPrivateKeys {
  mlkemPrivateKey: Uint8Array;
  /** P-384 PKCS#8 private key. */
  ecdhPrivateKey: Uint8Array;
  publicKey: Uint8Array;
  ecdhPublicKey: Uint8Array;
  keyId: string;
}

/**
 * Encrypt a hybrid (ML-KEM-1024 + P-384) private key bundle into a
 * recovery file. The header carries the P-384 public key (AAD-bound) and the
 * hybrid fingerprint over both public keys.
 */
export async function encryptHybridPrivateKeyFile(
  keys: { mlkemPrivateKey: Uint8Array; ecdhPrivateKey: Uint8Array; ecdhPublicKey: Uint8Array },
  passphrase: string
): Promise<RecoveryFile> {
  if (!validatePrivateKey('ML-KEM-1024', keys.mlkemPrivateKey)) {
    throw new Error('Invalid ML-KEM-1024 private key');
  }
  if (keys.ecdhPrivateKey.length !== BACKUP_CLASSICAL.privateKeyBytes) {
    throw new Error('Invalid P-384 private key');
  }
  if (keys.ecdhPublicKey.length !== BACKUP_CLASSICAL.publicKeyBytes) {
    throw new Error('Invalid P-384 public key');
  }
  const derivedPublicKey = await deriveEcdhPublicKey(keys.ecdhPrivateKey);
  if (!derivedPublicKey.every((byte, i) => byte === keys.ecdhPublicKey[i])) {
    throw new Error('P-384 public key does not match private key');
  }
  const passphraseError = validateRecoveryPassphrase(passphrase);
  if (passphraseError) throw new Error(passphraseError);
  const publicKey = await getPublicKey('ML-KEM-1024', keys.mlkemPrivateKey);
  const keyId = await computeHybridKeyId(publicKey, keys.ecdhPublicKey);
  const salt = crypto.getRandomValues(new Uint8Array(BACKUP_V4.localSaltBytes));
  const kek = await deriveKek(passphrase, salt);
  const bundle = bundlePrivateKeys(keys.mlkemPrivateKey, keys.ecdhPrivateKey);
  try {
    const header: RecoveryFileHeader = {
      format: 'bitkey-recovery-private',
      formatVersion: BACKUP_HYBRID_FORMAT_VERSION,
      kem: 'ML-KEM-1024',
      classical: BACKUP_CLASSICAL.alg,
      ecdhPublicKey: base64urlEncode(keys.ecdhPublicKey),
      privateKeyEncoding: HYBRID_PRIVATE_KEY_ENCODING,
      keyId,
      kdf: {
        name: BACKUP_V4.localKdf,
        profile: BACKUP_V4.localKdfProfile,
        salt: base64urlEncode(salt),
      },
      aead: {
        name: BACKUP_V4.aead,
        nonce: '',
      },
    };
    const aad = recoveryAad(header);
    const encrypted = await encrypt(kek, bundle, aad);
    header.aead.nonce = base64urlEncode(encrypted.nonce);
    return { header, ciphertext: base64urlEncode(encrypted.ciphertext) };
  } finally {
    bundle.fill(0);
    kek.fill(0);
  }
}

/**
 * Decrypt a hybrid recovery file and return all private key material plus
 * the derived public keys and fingerprint. Pure ML-KEM recovery files are
 * rejected.
 */
export async function decryptRecoveryPrivateKeys(
  recovery: RecoveryFile,
  passphrase: string
): Promise<RecoveryPrivateKeys> {
  // deep1320: DoS bound before KDF (legacy passphrases up to this
  // length still verify).
  if (typeof passphrase !== 'string' || passphrase.length > 4096) {
    throw new Error('Recovery passphrase is too long');
  }
  const { header, ciphertext } = recovery;
  assertRecoveryHeaderShape(header);
  if (header.format !== 'bitkey-recovery-private') throw new Error('Unsupported recovery file format');
  if (header.formatVersion !== BACKUP_HYBRID_FORMAT_VERSION) {
    throw new Error('Unsupported recovery file version');
  }
  if (header.kem !== 'ML-KEM-1024') throw new Error('Unsupported KEM in recovery file');
  if (header.privateKeyEncoding !== HYBRID_PRIVATE_KEY_ENCODING) {
    throw new Error('Unsupported private key encoding');
  }
  if (header.classical !== BACKUP_CLASSICAL.alg) throw new Error('Unsupported classical leg in recovery file');
  if (header.kdf.name !== BACKUP_V4.localKdf) throw new Error('Unsupported KDF in recovery file');
  if (header.kdf.profile !== BACKUP_V4.localKdfProfile) throw new Error('Unsupported KDF profile');
  if (header.aead.name !== BACKUP_V4.aead) throw new Error('Unsupported AEAD in recovery file');

  const salt = base64urlDecode(header.kdf.salt);
  if (salt.length !== BACKUP_V4.localSaltBytes) throw new Error('Invalid KDF salt length');
  const nonce = base64urlDecode(header.aead.nonce);
  if (nonce.length !== BACKUP_V4.xaesNonceBytes) throw new Error('Invalid AEAD nonce length');
  const encryptedBytes = base64urlDecode(ciphertext);
  const plaintextBytes = 8 + BACKUP_KEM_PARAMS['ML-KEM-1024'].privateKeyBytes +
    BACKUP_CLASSICAL.privateKeyBytes;
  if (encryptedBytes.length !== plaintextBytes + BACKUP_V4.xaesTagBytes) {
    throw new Error('Recovery file ciphertext has invalid length');
  }

  const kek = await deriveKek(passphrase, salt);
  const aad = recoveryAad(header);
  let plaintext: Uint8Array;
  try {
    plaintext = await decrypt(kek, { ciphertext: encryptedBytes, nonce, kid: new Uint8Array(16) }, aad);
  } catch {
    throw new Error('Recovery file authentication failed: wrong passphrase or corrupted file');
  } finally {
    kek.fill(0);
  }

  // The decrypted bundle is a second full copy of both private keys:
  // zero it on every path. unbundlePrivateKeys slices the component
  // keys out, so the returned keys survive the bundle wipe; on failure
  // the slices are wiped too, leaving no key material behind.
  let mlkemPrivateKey: Uint8Array | undefined;
  let ecdhPrivateKey: Uint8Array | undefined;
  try {
    ({ mlkemPrivateKey, ecdhPrivateKey } = unbundlePrivateKeys(plaintext));
    const publicKey = await getPublicKey('ML-KEM-1024', mlkemPrivateKey);
    const ecdhPublicKey = await deriveEcdhPublicKey(ecdhPrivateKey);
    const headerEcdhPublicKey = header.ecdhPublicKey ? base64urlDecode(header.ecdhPublicKey) : new Uint8Array(0);
    if (headerEcdhPublicKey.length !== BACKUP_CLASSICAL.publicKeyBytes ||
        !headerEcdhPublicKey.every((byte, i) => byte === ecdhPublicKey[i])) {
      throw new Error('Recovery file classical public key mismatch');
    }
    const computedKeyId = await computeHybridKeyId(publicKey, ecdhPublicKey);
    if (computedKeyId !== header.keyId) throw new Error('Recovery file key ID mismatch');
    return { mlkemPrivateKey, ecdhPrivateKey, publicKey, ecdhPublicKey, keyId: computedKeyId };
  } catch (error) {
    mlkemPrivateKey?.fill(0);
    ecdhPrivateKey?.fill(0);
    throw error;
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Serialize a recovery file to JSON string.
 */
export function serializeRecoveryFile(file: RecoveryFile): string {
  return JSON.stringify(file, null, 2);
}

/**
 * Parse and validate a recovery file from JSON string.
 * Rejects duplicate keys by parsing manually.
 */
export function parseRecoveryFile(source: string): RecoveryFile {
  if (source.length > 64 * 1024) throw new Error('Recovery file too large');
  // Reject duplicate keys within the same object scope before JSON.parse
  // silently keeps the last one. A flat scan would wrongly flag the same key
  // name reused in sibling objects (e.g. kdf.name and aead.name).
  assertNoDuplicateKeys(source);
  const parsed = JSON.parse(source) as RecoveryFile;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)
    || typeof parsed.ciphertext !== 'string'
    // deep25440 G3: exact top-level key set (see header check below).
    || Object.keys(parsed).sort().join(',') !== 'ciphertext,header') {
    throw new Error('Invalid recovery file structure');
  }
  assertRecoveryHeaderShape(parsed.header);
  return parsed;
}

// deep3000: kdf/aead (and the other header fields) must be plain
// objects / bounded strings — a missing or array kdf previously
// crashed with a bare TypeError instead of a clean refusal.
function assertRecoveryHeaderShape(header: unknown): asserts header is RecoveryFileHeader {
  const fail = (): never => { throw new Error('Invalid recovery file structure'); };
  if (!header || typeof header !== 'object' || Array.isArray(header)) fail();
  const h = header as Record<string, unknown>;
  // deep25440 G3: exact key sets for header/kdf/aead. Extra keys are
  // not AAD-bound (recoveryAad names its fields), so a smuggled key
  // would ride the file unauthenticated and could confuse other
  // readers; the producer writes exactly these sets.
  const exactKeys = (obj: Record<string, unknown>, expected: string[]) =>
    Object.keys(obj).sort().join(',') === [...expected].sort().join(',');
  if (!exactKeys(h, ['format', 'formatVersion', 'kem', 'classical',
    'ecdhPublicKey', 'privateKeyEncoding', 'keyId', 'kdf', 'aead'])) fail();
  for (const key of ['format', 'kem', 'classical', 'ecdhPublicKey',
    'privateKeyEncoding', 'keyId'] as const) {
    if (typeof h[key] !== 'string' || (h[key] as string).length > 4096) fail();
  }
  if (typeof h.formatVersion !== 'number') fail();
  const kdf = h.kdf as Record<string, unknown> | null;
  if (!kdf || typeof kdf !== 'object' || Array.isArray(kdf)
    || !exactKeys(kdf, ['name', 'profile', 'salt'])
    || typeof kdf.name !== 'string' || typeof kdf.profile !== 'string'
    || typeof kdf.salt !== 'string' || kdf.salt.length > 1024) fail();
  const aead = h.aead as Record<string, unknown> | null;
  if (!aead || typeof aead !== 'object' || Array.isArray(aead)
    || !exactKeys(aead, ['name', 'nonce'])
    || typeof aead.name !== 'string'
    || typeof aead.nonce !== 'string' || aead.nonce.length > 1024) fail();
}

function assertNoDuplicateKeys(source: string): void {
  const stack: Array<Set<string>> = [];
  let inString = false;
  let escaped = false;
  let stringStart = -1;
  let expectKey = false;
  for (let i = 0; i < source.length; i += 1) {
    const char = source[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') {
        inString = false;
        if (expectKey && stack.length) {
          const key = JSON.parse(source.slice(stringStart, i + 1)) as string;
          const scope = stack[stack.length - 1];
          if (scope.has(key)) throw new Error(`Duplicate key in recovery file: ${key}`);
          scope.add(key);
        }
        expectKey = false;
      }
      continue;
    }
    if (char === '"') {
      inString = true;
      stringStart = i;
      // A string is a key when the next non-space token is ':'.
      let j = i + 1;
      let localEscaped = false;
      while (j < source.length) {
        const c = source[j];
        if (localEscaped) { localEscaped = false; j += 1; continue; }
        if (c === '\\') { localEscaped = true; j += 1; continue; }
        if (c === '"') break;
        j += 1;
      }
      let k = j + 1;
      while (k < source.length && /\s/.test(source[k])) k += 1;
      expectKey = source[k] === ':';
      continue;
    }
    if (char === '{' || char === '[') stack.push(new Set());
    else if (char === '}' || char === ']') stack.pop();
  }
}
