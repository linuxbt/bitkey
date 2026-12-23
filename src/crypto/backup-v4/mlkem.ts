/*
 * ML-KEM-1024 adapter for Backup V4. Uses @noble/post-quantum.
 */
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  BACKUP_KEM_PARAMS,
  type BackupKemId,
} from './suite.js';

type MlKemImpl = typeof ml_kem1024;

const KEMS: Record<BackupKemId, MlKemImpl> = {
  'ML-KEM-1024': ml_kem1024,
};

// Verify the library's constants match our expectations for every suite.
// FIPS 203 ML-KEM-1024: ek=1568, dk=3168, ct=1568.
for (const kem of Object.keys(BACKUP_KEM_PARAMS) as BackupKemId[]) {
  const params = BACKUP_KEM_PARAMS[kem];
  const impl = KEMS[kem];
  if (impl.lengths.publicKey !== params.publicKeyBytes) {
    throw new Error(`${kem} publicKey length mismatch: expected ${params.publicKeyBytes}, got ${impl.lengths.publicKey}`);
  }
  if (impl.lengths.secretKey !== params.privateKeyBytes) {
    throw new Error(`${kem} secretKey length mismatch: expected ${params.privateKeyBytes}, got ${impl.lengths.secretKey}`);
  }
  if (impl.lengths.cipherText !== params.ciphertextBytes) {
    throw new Error(`${kem} cipherText length mismatch: expected ${params.ciphertextBytes}, got ${impl.lengths.cipherText}`);
  }
}

function kemFor(kem: BackupKemId): MlKemImpl {
  return KEMS[kem];
}

export interface MlkemKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

/**
 * Generate a new key pair for the given suite.
 * @returns {publicKey: ek bytes, privateKey: dk bytes (FIPS 203 decapsulation key)}
 */
export async function generateKeyPair(kem: BackupKemId): Promise<MlkemKeyPair> {
  const impl = kemFor(kem);
  const seedLength = impl.lengths.seed;
  if (!seedLength) throw new Error(`${kem} seed length unavailable`);
  const seed = crypto.getRandomValues(new Uint8Array(seedLength));
  const { secretKey, publicKey } = impl.keygen(seed);
  seed.fill(0);
  return { publicKey, privateKey: secretKey };
}

/** Derive the public key from a raw decapsulation key. */
export async function getPublicKey(kem: BackupKemId, privateKey: Uint8Array): Promise<Uint8Array> {
  return kemFor(kem).getPublicKey(privateKey);
}




/** deep1320: encapsulation probe; throws on a malformed public key. */
export function probeMlkemPublicKey(publicKey: Uint8Array): void {
  const { cipherText, sharedSecret } = kemFor('ML-KEM-1024').encapsulate(publicKey);
  cipherText.fill(0);
  sharedSecret.fill(0);
}

/** Validate a public key for the given suite. */
export function validatePublicKey(kem: BackupKemId, publicKey: Uint8Array): boolean {
  return publicKey instanceof Uint8Array && publicKey.length === BACKUP_KEM_PARAMS[kem].publicKeyBytes;
}

/** Validate a private key (decapsulation key) for the given suite. */
export function validatePrivateKey(kem: BackupKemId, privateKey: Uint8Array): boolean {
  return privateKey instanceof Uint8Array && privateKey.length === BACKUP_KEM_PARAMS[kem].privateKeyBytes;
}



/**
 * Hybrid recipient fingerprint: SHA-256 over length-prefixed
 * ML-KEM public key || P-384 SPKI public key, so the keyId binds both legs
 * and a swapped classical public key is detectable against the fingerprint.
 */
export async function computeHybridKeyId(
  mlkemPublicKey: Uint8Array,
  ecdhPublicKey: Uint8Array
): Promise<string> {
  const parts = [mlkemPublicKey, ecdhPublicKey];
  const total = parts.reduce((sum, part) => sum + 4 + part.length, 0);
  const combined = new Uint8Array(total);
  const view = new DataView(combined.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length, false);
    offset += 4;
    combined.set(part, offset);
    offset += part.length;
  }
  const hash = await crypto.subtle.digest('SHA-256', combined);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}
