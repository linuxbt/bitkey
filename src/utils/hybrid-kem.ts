import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { expand } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

/**
 * Hybrid KEM: ML-KEM-1024 + RSA-OAEP-SHA256
 * 
 * Following the IETF hybrid KEM draft approach (draft-irtf-cfrg-hybrid-kems):
 * - Both KEMs are run independently
 * - Shared secrets are concatenated and fed to an HKDF combiner
 * - Domain separation ensures keys from different purposes don't mix
 * 
 * The RSA path remains compatible with Bitwarden clients.
 * The ML-KEM path provides post-quantum security for new clients.
 * 
 * Label structure for domain separation:
 * - "bitkey-hybrid-kem" as the context
 * - "encapsulate" for encryption, "decapsulate" for decryption
 * - Purpose-specific labels: "passkey", "backup-settings", "device"
 */

export interface HybridKemResult {
  /** ML-KEM ciphertext */
  mlkemCiphertext: Uint8Array;
  /** RSA ciphertext (standard Bitwarden format) */
  rsaCiphertext: Uint8Array;
  /** Combined shared secret after HKDF */
  sharedSecret: Uint8Array;
}

export interface HybridKemDecapsulateInput {
  mlkemCiphertext: Uint8Array;
  rsaCiphertext: Uint8Array;
}

export interface HybridKemKeyPair {
  /** ML-KEM public key (1568 bytes for ML-KEM-1024) */
  mlkemPublicKey: Uint8Array;
  /** ML-KEM secret key (3168 bytes for ML-KEM-1024) */
  mlkemSecretKey: Uint8Array;
  /** RSA public key (SPKI) */
  rsaPublicKey: Uint8Array;
  /** RSA private key (PKCS#8) */
  rsaPrivateKey: Uint8Array;
}

const HYBRID_KEM_CONTEXT = 'bitkey-hybrid-kem';

/** HKDF-SHA256 expand with domain separation */
async function hkdfExpandCombiner(
  ikm: Uint8Array,
  label: string,
  length: number
): Promise<Uint8Array> {
  const info = new TextEncoder().encode(`${HYBRID_KEM_CONTEXT}:${label}`);
  return expand(sha256, ikm, info, length);
}

/** Generate a hybrid key pair (ML-KEM-1024 + RSA-2048-OAEP-SHA256) */
export async function generateHybridKeyPair(): Promise<HybridKemKeyPair> {
  // ML-KEM-1024 keygen
  const mlkemSeedLength = ml_kem1024.lengths.seed;
  if (mlkemSeedLength === undefined) throw new Error("ML-KEM-1024 seed length is undefined");
  const mlkemSeed = crypto.getRandomValues(new Uint8Array(mlkemSeedLength));
  const mlkemKeys = ml_kem1024.keygen(mlkemSeed);

  // RSA-2048-OAEP-SHA256 keygen
  const rsaPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt']
  ) as CryptoKeyPair;
  const rsaPublicKey = new Uint8Array(await crypto.subtle.exportKey("spki", rsaPair.publicKey) as ArrayBuffer);
  const rsaPrivateKey = new Uint8Array(await crypto.subtle.exportKey("pkcs8", rsaPair.privateKey) as ArrayBuffer);

  const mlkemSecretKey = mlkemKeys.secretKey;
  return {
    mlkemPublicKey: mlkemKeys.publicKey,
    mlkemSecretKey,
    rsaPublicKey,
    rsaPrivateKey,
  };
}

/** Encapsulate: generate shared secret for both KEMs and combine */
export async function hybridEncapsulate(
  mlkemPublicKey: Uint8Array,
  rsaPublicKey: Uint8Array,
  purpose: 'passkey' | 'backup-settings' | 'device'
): Promise<HybridKemResult> {
  // ML-KEM encapsulate
  const { cipherText: mlkemCiphertext, sharedSecret: mlkemSecret } = ml_kem1024.encapsulate(mlkemPublicKey);

  // RSA-OAEP-SHA256 encapsulate (generate random DEK and wrap it)
  const dek = crypto.getRandomValues(new Uint8Array(32));
  const rsaKey = await crypto.subtle.importKey(
    'spki',
    rsaPublicKey as BufferSource,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt']
  );
  const rsaCiphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, rsaKey, dek));

  // Combine: concatenate both shared secrets and HKDF-expand
  const combined = new Uint8Array(mlkemSecret.length + dek.length);
  combined.set(mlkemSecret, 0);
  combined.set(dek, mlkemSecret.length);

  const sharedSecret = await hkdfExpandCombiner(combined, purpose, 32);

  return {
    mlkemCiphertext,
    rsaCiphertext,
    sharedSecret,
  };
}

/** Decapsulate: recover shared secret from both ciphertexts and combine */
export async function hybridDecapsulate(
  input: HybridKemDecapsulateInput,
  mlkemSecretKey: Uint8Array,
  rsaPrivateKey: Uint8Array,
  purpose: 'passkey' | 'backup-settings' | 'device'
): Promise<Uint8Array> {
  // ML-KEM decapsulate
  const mlkemSecret = ml_kem1024.decapsulate(input.mlkemCiphertext, mlkemSecretKey);

  // RSA decapsulate
  const rsaKey = await crypto.subtle.importKey(
    'pkcs8',
    rsaPrivateKey as BufferSource,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt']
  );
  const dek = new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, rsaKey, input.rsaCiphertext as BufferSource));

  // Combine
  const combined = new Uint8Array(mlkemSecret.length + dek.length);
  combined.set(mlkemSecret, 0);
  combined.set(dek, mlkemSecret.length);

  return hkdfExpandCombiner(combined, purpose, 32);
}

/** Export ML-KEM public key as base64 for storage */
export function exportMlkemPublicKey(key: Uint8Array): string {
  return btoa(String.fromCharCode(...key));
}

/** Import ML-KEM public key from base64 */
export function importMlkemPublicKey(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Check if a credential has hybrid KEM fields */
export function hasHybridKemFields(credential: {
  mlkemPublicKey?: string | null;
  mlkemEncryptedPrivateKey?: string | null;
}): boolean {
  return !!(credential.mlkemPublicKey && credential.mlkemEncryptedPrivateKey);
}

/**
 * RSA-only encapsulate for backward compatibility with official Bitwarden clients
 * Returns the RSA-wrapped DEK in the standard format (type 4 prefix)
 */
export async function rsaOnlyEncapsulate(
  rsaPublicKey: Uint8Array,
  dek: Uint8Array
): Promise<Uint8Array> {
  const rsaKey = await crypto.subtle.importKey(
    'spki',
    rsaPublicKey as BufferSource,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt']
  );
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, rsaKey, dek as BufferSource));
}

/**
 * RSA-only decapsulate for backward compatibility
 */
export async function rsaOnlyDecapsulate(
  rsaCiphertext: Uint8Array,
  rsaPrivateKey: Uint8Array
): Promise<Uint8Array> {
  const rsaKey = await crypto.subtle.importKey(
    'pkcs8',
    rsaPrivateKey as BufferSource,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt']
  );
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, rsaKey, rsaCiphertext as BufferSource));
}

/**
 * Check if the environment has ML-KEM support (WebCrypto for RSA, native for ML-KEM)
 */
export function isHybridKemSupported(): boolean {
  // ML-KEM is pure JS, RSA-OAEP-SHA256 requires WebCrypto
  return typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined';
}

/**
 * Compatibility: derive the combined shared secret from a legacy RSA-only decapsulation
 * Used when only RSA ciphertext is available (official Bitwarden client path)
 */
export async function legacyRsaToSharedSecret(
  rsaCiphertext: Uint8Array,
  rsaPrivateKey: Uint8Array,
  purpose: 'passkey' | 'backup-settings' | 'device'
): Promise<Uint8Array> {
  const dek = await rsaOnlyDecapsulate(rsaCiphertext, rsaPrivateKey);
  // For backward compatibility, we use a fixed zero ML-KEM secret to match
  // the HKDF input structure, but with only the RSA-derived DEK
  const combined = new Uint8Array(32 + 32); // ML-KEM-1024 shared secret is 32 bytes
  combined.set(new Uint8Array(32), 0); // zero ML-KEM secret
  combined.set(dek, 32);
  return hkdfExpandCombiner(combined, `${purpose}:legacy`, 32);
}

/**
 * Check if the runtime supports the hybrid KEM
 * Note: ML-KEM is pure JS, so it's always available. The RSA part needs WebCrypto.
 */
export function getHybridKemAvailability(): { mlkem: boolean; rsa: boolean } {
  return {
    mlkem: true,
    rsa: isHybridKemSupported(),
  };
}
