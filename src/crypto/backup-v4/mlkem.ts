/*
 * ML-KEM adapter for Backup V4 (ML-KEM-768 and ML-KEM-1024)
 * Uses @noble/post-quantum. The KEM is selected per key/archive, never from
 * global configuration, so old archives stay decryptable.
 */
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  BACKUP_KEM_PARAMS,
  type BackupKemId,
} from './suite.js';

type MlKemImpl = typeof ml_kem768;

const KEMS: Record<BackupKemId, MlKemImpl> = {
  'ML-KEM-768': ml_kem768,
  'ML-KEM-1024': ml_kem1024,
};

// Verify the library's constants match our expectations for every suite.
// FIPS 203: ML-KEM-768 ek=1184, dk=2400, ct=1088; ML-KEM-1024 ek=1568, dk=3168, ct=1568.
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

export function kemFor(kem: BackupKemId): MlKemImpl {
  return KEMS[kem];
}

export interface MlkemKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface MlkemEncapsulation {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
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

/** Encapsulate a shared secret to a public key. */
export async function encapsulate(kem: BackupKemId, publicKey: Uint8Array): Promise<MlkemEncapsulation> {
  const { cipherText, sharedSecret } = kemFor(kem).encapsulate(publicKey);
  return { ciphertext: cipherText, sharedSecret };
}

/** Decapsulate a ciphertext with a private key. */
export async function decapsulate(kem: BackupKemId, ciphertext: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
  const impl = kemFor(kem);
  const decap = impl.decapsulate.bind(impl);
  return decap(ciphertext, privateKey);
}

/** Compute the public key fingerprint (SHA-256 of raw public key) as hex. */
export async function computeKeyId(publicKey: Uint8Array): Promise<string> {
  const data = publicKey.buffer.slice(publicKey.byteOffset, publicKey.byteOffset + publicKey.byteLength) as ArrayBuffer;
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Validate a public key for the given suite. */
export function validatePublicKey(kem: BackupKemId, publicKey: Uint8Array): boolean {
  return publicKey instanceof Uint8Array && publicKey.length === BACKUP_KEM_PARAMS[kem].publicKeyBytes;
}

/** Validate a private key (decapsulation key) for the given suite. */
export function validatePrivateKey(kem: BackupKemId, privateKey: Uint8Array): boolean {
  return privateKey instanceof Uint8Array && privateKey.length === BACKUP_KEM_PARAMS[kem].privateKeyBytes;
}

/** Validate a ciphertext for the given suite. */
export function validateCiphertext(kem: BackupKemId, ciphertext: Uint8Array): boolean {
  return ciphertext instanceof Uint8Array && ciphertext.length === BACKUP_KEM_PARAMS[kem].ciphertextBytes;
}

/** Validate a shared secret. */
export function validateSharedSecret(sharedSecret: Uint8Array): boolean {
  return sharedSecret instanceof Uint8Array && sharedSecret.length === 32;
}
