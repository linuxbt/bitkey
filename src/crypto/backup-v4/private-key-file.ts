/*
 * Local recovery file format for an ML-KEM private key (768 or 1024)
 * Protected with Argon2id-derived KEK and XAES-256-GCM
 */
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { BACKUP_KEM_PARAMS, BACKUP_V4, normalizeBackupKem } from './suite.js';
import { encrypt, decrypt } from './xaes.js';
import { validatePrivateKey, computeKeyId, getPublicKey } from './mlkem.js';
import { bytesToBase64Url, base64UrlToBytes } from './base64.js';
import { validateRecoveryPassphrase } from './passphrase-policy.js';

export interface RecoveryFileHeader {
  format: 'bitkey-recovery-private';
  formatVersion: number;
  kem: string;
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
  const key = await argon2idAsync(passwordBytes, salt, {
    t: BACKUP_V4.localKdfIterations,
    m: BACKUP_V4.localKdfMemoryKiB,
    p: BACKUP_V4.localKdfParallelism,
    dkLen: BACKUP_V4.localKeyBytes,
    maxmem: BACKUP_V4.localKdfMemoryKiB * 1024 + 1024 * 1024,
    asyncTick: 10,
  });
  passwordBytes.fill(0);
  return key;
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
  const text = parts.join('\u0000');
  return new TextEncoder().encode(text);
}

/**
 * Encrypt an ML-KEM private key into a recovery file object.
 * @param privateKey - FIPS 203 decapsulation key (2400 bytes for 768, 3168 for 1024)
 * @param passphrase - user-supplied recovery passphrase (must be strong)
 * @param kem - KEM suite; defaults to the deployment default
 * @returns RecoveryFile object ready to be serialized as JSON
 */
export async function encryptPrivateKeyFile(
  privateKey: Uint8Array,
  passphrase: string,
  kem: 'ML-KEM-768' | 'ML-KEM-1024' = BACKUP_V4.kem
): Promise<RecoveryFile> {
  const params = BACKUP_KEM_PARAMS[kem];
  if (!validatePrivateKey(kem, privateKey)) {
    throw new Error(`Invalid ${kem} private key`);
  }
  const passphraseError = validateRecoveryPassphrase(passphrase);
  if (passphraseError) {
    throw new Error(passphraseError);
  }
  const publicKey = await getPublicKey(kem, privateKey);
  const keyId = await computeKeyId(publicKey);
  const salt = crypto.getRandomValues(new Uint8Array(BACKUP_V4.localSaltBytes));
  const kek = await deriveKek(passphrase, salt);
  try {

  const header: RecoveryFileHeader = {
    format: 'bitkey-recovery-private',
    formatVersion: BACKUP_V4.formatVersion,
    kem,
    privateKeyEncoding: params.privateKeyEncoding,
    keyId,
    kdf: {
      name: BACKUP_V4.localKdf,
      profile: BACKUP_V4.localKdfProfile,
      salt: base64urlEncode(salt),
    },
    aead: {
      name: BACKUP_V4.aead,
      nonce: '', // filled below after encryption
    },
  };

  // AAD binds header fields except the nonce itself (which is random per file)
  const aad = recoveryAad(header);
    const encrypted = await encrypt(kek, privateKey, aad);
    header.aead.nonce = base64urlEncode(encrypted.nonce);
    return {
      header,
      ciphertext: base64urlEncode(encrypted.ciphertext),
    };
  } finally {
    kek.fill(0);
  }
}

/**
 * Decrypt an ML-KEM private key from a recovery file object.
 * @param recovery - parsed RecoveryFile JSON
 * @param passphrase - user-supplied recovery passphrase
 * @returns FIPS 203 decapsulation key (2400 bytes for 768, 3168 for 1024)
 */
export async function decryptPrivateKeyFile(
  recovery: RecoveryFile,
  passphrase: string
): Promise<Uint8Array> {
  const { header, ciphertext } = recovery;
  if (header.format !== 'bitkey-recovery-private') throw new Error('Unsupported recovery file format');
  if (header.formatVersion !== BACKUP_V4.formatVersion) throw new Error('Unsupported recovery file version');
  const kem = normalizeBackupKem(header.kem);
  if (!kem) throw new Error('Unsupported KEM in recovery file');
  const params = BACKUP_KEM_PARAMS[kem];
  if (header.privateKeyEncoding !== params.privateKeyEncoding) throw new Error('Unsupported private key encoding');
  if (header.kdf.name !== BACKUP_V4.localKdf) throw new Error('Unsupported KDF in recovery file');
  if (header.kdf.profile !== BACKUP_V4.localKdfProfile) throw new Error('Unsupported KDF profile');
  if (header.aead.name !== BACKUP_V4.aead) throw new Error('Unsupported AEAD in recovery file');

  const salt = base64urlDecode(header.kdf.salt);
  if (salt.length !== BACKUP_V4.localSaltBytes) throw new Error('Invalid KDF salt length');
  const nonce = base64urlDecode(header.aead.nonce);
  if (nonce.length !== BACKUP_V4.xaesNonceBytes) throw new Error('Invalid AEAD nonce length');
  const encryptedBytes = base64urlDecode(ciphertext);
  if (encryptedBytes.length < params.privateKeyBytes + BACKUP_V4.xaesTagBytes) {
    throw new Error('Recovery file ciphertext too short');
  }

  const kek = await deriveKek(passphrase, salt);
  const aad = recoveryAad(header);
  let privateKey: Uint8Array;
  try {
    privateKey = await decrypt(kek, { ciphertext: encryptedBytes, nonce, kid: new Uint8Array(16) }, aad);
  } catch {
    throw new Error('Recovery file authentication failed: wrong passphrase or corrupted file');
  } finally {
    kek.fill(0);
  }

  if (!validatePrivateKey(kem, privateKey)) throw new Error('Decrypted private key has invalid length');

  // Verify the keyId matches the public key derived from the private key
  const publicKey = await getPublicKey(kem, privateKey);
  const computedKeyId = await computeKeyId(publicKey);
  if (computedKeyId !== header.keyId) {
    privateKey.fill(0);
    throw new Error('Recovery file key ID mismatch');
  }
  return privateKey;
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
  if (!parsed || typeof parsed !== 'object' || !parsed.header || typeof parsed.ciphertext !== 'string') {
    throw new Error('Invalid recovery file structure');
  }
  return parsed;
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
