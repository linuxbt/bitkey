/*
 * ML-KEM-768 adapter
 * Uses @noble/post-quantum for ML-KEM-768 operations.
 * This module only exposes the minimal interface needed for Backup V4.
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { BACKUP_V4 } from './suite.js';

// Verify the library's ML-KEM-768 constants match our expectations.
// FIPS 203 ML-KEM-768: ek=1184, dk=2400, ct=1088, ss=32.
if (ml_kem768.lengths.publicKey !== BACKUP_V4.kemPublicKeyBytes) {
  throw new Error(`ML-KEM-768 publicKey length mismatch: expected ${BACKUP_V4.kemPublicKeyBytes}, got ${ml_kem768.lengths.publicKey}`);
}
if (ml_kem768.lengths.secretKey !== BACKUP_V4.kemPrivateKeyBytes) {
  throw new Error(`ML-KEM-768 secretKey length mismatch: expected ${BACKUP_V4.kemPrivateKeyBytes}, got ${ml_kem768.lengths.secretKey}`);
}
if (ml_kem768.lengths.cipherText !== BACKUP_V4.kemCiphertextBytes) {
  throw new Error(`ML-KEM-768 cipherText length mismatch: expected ${BACKUP_V4.kemCiphertextBytes}, got ${ml_kem768.lengths.cipherText}`);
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
 * Generate a new ML-KEM-768 key pair.
 * @returns {publicKey: 1184 bytes, privateKey: 2400 bytes (FIPS 203 decapsulation key)}
 */
export async function generateKeyPair(): Promise<MlkemKeyPair> {
  const seedLength = ml_kem768.lengths.seed;
  if (!seedLength) throw new Error('ML-KEM-768 seed length unavailable');
  const seed = crypto.getRandomValues(new Uint8Array(seedLength));
  const { secretKey, publicKey } = ml_kem768.keygen(seed);
  // Validate lengths
  if (publicKey.length !== BACKUP_V4.kemPublicKeyBytes) {
    throw new Error('Generated public key has invalid length');
  }
  if (secretKey.length !== BACKUP_V4.kemPrivateKeyBytes) {
    throw new Error('Generated private key has invalid length');
  }
  seed.fill(0);
  return { publicKey, privateKey: secretKey };
}

/**
 * Derive public key from a raw seed private key.
 * @param privateKey - 2400-byte FIPS 203 decapsulation key
 * @returns 1184-byte public key
 */
export async function getPublicKey(privateKey: Uint8Array): Promise<Uint8Array> {
  if (privateKey.length !== BACKUP_V4.kemPrivateKeyBytes) {
    throw new Error('Invalid ML-KEM-768 private key length');
  }
  const publicKey = ml_kem768.getPublicKey(privateKey);
  if (publicKey.length !== BACKUP_V4.kemPublicKeyBytes) {
    throw new Error('Derived public key has invalid length');
  }
  return publicKey;
}

/**
 * Encapsulate a shared secret to a public key.
 * @param publicKey - 1184-byte ML-KEM-768 public key
 * @returns {ciphertext: 1088 bytes, sharedSecret: 32 bytes}
 */
export async function encapsulate(publicKey: Uint8Array): Promise<MlkemEncapsulation> {
  if (publicKey.length !== BACKUP_V4.kemPublicKeyBytes) {
    throw new Error('Invalid ML-KEM-768 public key length');
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  if (cipherText.length !== BACKUP_V4.kemCiphertextBytes) {
    throw new Error('Encapsulation ciphertext has invalid length');
  }
  if (sharedSecret.length !== BACKUP_V4.kemSharedSecretBytes) {
    throw new Error('Encapsulation shared secret has invalid length');
  }
  return { ciphertext: cipherText, sharedSecret };
}

/**
 * Decapsulate a ciphertext with a private key.
 * @param ciphertext - 1088-byte ML-KEM-768 ciphertext
 * @param privateKey - 2400-byte FIPS 203 decapsulation key
 * @returns 32-byte shared secret
 */
export async function decapsulate(ciphertext: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
  if (ciphertext.length !== BACKUP_V4.kemCiphertextBytes) {
    throw new Error('Invalid ML-KEM-768 ciphertext length');
  }
  if (privateKey.length !== BACKUP_V4.kemPrivateKeyBytes) {
    throw new Error('Invalid ML-KEM-768 private key length');
  }
  const decap = ml_kem768.decapsulate.bind(ml_kem768);
  const sharedSecret = decap(ciphertext, privateKey);
  if (sharedSecret.length !== BACKUP_V4.kemSharedSecretBytes) {
    throw new Error('Decapsulation shared secret has invalid length');
  }
  return sharedSecret;
}

/**
 * Compute the public key fingerprint (SHA-256 of raw public key).
 * @param publicKey - 1184-byte ML-KEM-768 public key
 * @returns 32-byte hash as hex string
 */
export async function computeKeyId(publicKey: Uint8Array): Promise<string> {
  if (publicKey.length !== BACKUP_V4.kemPublicKeyBytes) {
    throw new Error('Invalid ML-KEM-768 public key length');
  }
  const data = publicKey.buffer.slice(publicKey.byteOffset, publicKey.byteOffset + publicKey.byteLength) as ArrayBuffer;
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Validate an ML-KEM-768 public key format.
 * @param publicKey - bytes to validate
 * @returns true if valid format
 */
export function validatePublicKey(publicKey: Uint8Array): boolean {
  return publicKey instanceof Uint8Array && publicKey.length === BACKUP_V4.kemPublicKeyBytes;
}

/**
 * Validate an ML-KEM-768 private key (decapsulation key) format.
 * @param privateKey - bytes to validate
 * @returns true if valid format
 */
export function validatePrivateKey(privateKey: Uint8Array): boolean {
  return privateKey instanceof Uint8Array && privateKey.length === BACKUP_V4.kemPrivateKeyBytes;
}

/**
 * Validate an ML-KEM-768 ciphertext format.
 * @param ciphertext - bytes to validate
 * @returns true if valid format
 */
export function validateCiphertext(ciphertext: Uint8Array): boolean {
  return ciphertext instanceof Uint8Array && ciphertext.length === BACKUP_V4.kemCiphertextBytes;
}

/**
 * Validate an ML-KEM-768 shared secret format.
 * @param sharedSecret - bytes to validate
 * @returns true if valid format
 */
export function validateSharedSecret(sharedSecret: Uint8Array): boolean {
  return sharedSecret instanceof Uint8Array && sharedSecret.length === BACKUP_V4.kemSharedSecretBytes;
}
