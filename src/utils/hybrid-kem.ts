import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

/**
 * Hybrid KEM for Bitkey-owned surfaces (passkey vault-key unwrapping).
 *
 * v3 (current): ML-KEM-1024 + P-384 ECDH, combined following the CFRG
 * hybrid-KEM framework (draft-irtf-cfrg-hybrid-kems): both component
 * shared secrets feed HKDF-Extract+Expand, and the HKDF info binds the
 * purpose label, both ciphertexts, and both recipient public keys, so a
 * combined secret cannot be transplanted across purposes, ciphertexts, or
 * recipients. P-384 is the classical leg matching ML-KEM-1024's category
 * (cf. the SecP384r1MLKEM1024 hybrid in draft-irtf-cfrg-concrete-hybrid-kems).
 *
 * The pre-v3 ML-KEM + RSA-2048-OAEP format (v1/v2) is no longer read:
 * no legacy decapsulation path exists, only v3 blobs unlock.
 *
 * The Bitwarden protocol surface (account RSA key pair, organization
 * sharing) is untouched by this module and stays RSA for official-client
 * compatibility.
 */

export type HybridKemPurpose = 'passkey' | 'backup';

/** P-384 SPKI public key length (bytes). */
export const P384_SPKI_BYTES = 120;
/** P-384 PKCS#8 private key length (bytes). */
export const P384_PKCS8_BYTES = 185;

export interface HybridKemResult {
  /** ML-KEM-1024 ciphertext (1568 bytes) */
  mlkemCiphertext: Uint8Array;
  /** Ephemeral P-384 public key, SPKI-encoded (120 bytes) */
  ecdhCiphertext: Uint8Array;
  /** Combined shared secret after the HKDF combiner (32 bytes) */
  sharedSecret: Uint8Array;
}

export interface HybridKemDecapsulateInput {
  mlkemCiphertext: Uint8Array;
  ecdhCiphertext: Uint8Array;
  /** Recipient ML-KEM public key, bound into the combiner info */
  mlkemPublicKey: Uint8Array;
  /** Recipient P-384 public key (SPKI), bound into the combiner info */
  ecdhPublicKey: Uint8Array;
}

export interface HybridKemKeyPair {
  mlkemPublicKey: Uint8Array;
  mlkemSecretKey: Uint8Array;
  /** P-384 public key, SPKI-encoded */
  ecdhPublicKey: Uint8Array;
  /** P-384 private key, PKCS#8-encoded */
  ecdhPrivateKey: Uint8Array;
}

const HYBRID_KEM_LABEL = 'ML-KEM-1024+P-384-ECDH';

function lengthPrefixed(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + 4 + part.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length, false);
    offset += 4;
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * CFRG-style combiner: HKDF-Extract(salt = label, IKM = ss_MLKEM || ss_ECDH)
 * then HKDF-Expand with info binding label, ciphertexts, and recipient
 * public keys (all length-prefixed to avoid concatenation ambiguity).
 */
export type HybridCombinerHash = 'sha256' | 'sha512';

function hybridCombiner(args: {
  purpose: HybridKemPurpose;
  /** sha512 = backup container v3 (64-byte output); default legacy. */
  combinerHash?: HybridCombinerHash;
  mlkemSecret: Uint8Array;
  ecdhSecret: Uint8Array;
  mlkemCiphertext: Uint8Array;
  ecdhCiphertext: Uint8Array;
  mlkemPublicKey: Uint8Array;
  ecdhPublicKey: Uint8Array;
}): Uint8Array {
  const useSha512 = args.combinerHash === 'sha512';
  const label = new TextEncoder().encode(
    `bitkey-hybrid-kem:${useSha512 ? 'v4' : 'v3'}:${args.purpose}:${HYBRID_KEM_LABEL}`);
  // ikm carries both component secrets and prk is key-equivalent: wipe
  // both once the combined secret is expanded. The component secrets
  // themselves are wiped by the encapsulate/decapsulate callers.
  const ikm = lengthPrefixed([args.mlkemSecret, args.ecdhSecret]);
  let prk: Uint8Array | undefined;
  try {
    prk = extract(useSha512 ? sha512 : sha256, ikm, label);
    const info = lengthPrefixed([
      label,
      args.mlkemCiphertext,
      args.ecdhCiphertext,
      args.mlkemPublicKey,
      args.ecdhPublicKey,
    ]);
    return expand(useSha512 ? sha512 : sha256, prk, info, useSha512 ? 64 : 32);
  } finally {
    ikm.fill(0);
    prk?.fill(0);
  }
}

// Workers and DOM lib types disagree on the ECDH derive-params shape
// (`public` vs `$public`); the runtime object is the standard one.
async function deriveEcdhBits(publicKey: CryptoKey, privateKey: CryptoKey): Promise<Uint8Array> {
  const params = { name: 'ECDH', public: publicKey };
  return new Uint8Array(await crypto.subtle.deriveBits(params as never, privateKey, 384));
}

async function importEcdhPublicKey(spki: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'spki',
    spki as BufferSource,
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    []
  );
}

async function importEcdhPrivateKey(pkcs8: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'pkcs8',
    pkcs8 as BufferSource,
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    ['deriveBits']
  );
}

/** Generate a hybrid key pair (ML-KEM-1024 + P-384 ECDH) */
export async function generateHybridKeyPair(): Promise<HybridKemKeyPair> {
  const mlkemSeedLength = ml_kem1024.lengths.seed;
  if (mlkemSeedLength === undefined) throw new Error('ML-KEM-1024 seed length is undefined');
  const mlkemSeed = crypto.getRandomValues(new Uint8Array(mlkemSeedLength));
  const mlkemKeys = ml_kem1024.keygen(mlkemSeed);
  // The seed alone regenerates the secret key; it has no further use.
  mlkemSeed.fill(0);

  const ecdhPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveBits']
  ) as CryptoKeyPair;
  const ecdhPublicKey = new Uint8Array(await crypto.subtle.exportKey('spki', ecdhPair.publicKey) as ArrayBuffer);
  const ecdhPrivateKey = new Uint8Array(await crypto.subtle.exportKey('pkcs8', ecdhPair.privateKey) as ArrayBuffer);

  return {
    mlkemPublicKey: mlkemKeys.publicKey,
    mlkemSecretKey: mlkemKeys.secretKey,
    ecdhPublicKey,
    ecdhPrivateKey,
  };
}

/** Encapsulate: run both KEMs independently and combine (v3) */
export async function hybridEncapsulate(
  mlkemPublicKey: Uint8Array,
  ecdhPublicKey: Uint8Array,
  purpose: HybridKemPurpose,
  combinerHash: HybridCombinerHash = 'sha256'
): Promise<HybridKemResult> {
  // deep1440: exact field lengths before any KEM work.
  if (mlkemPublicKey.length !== 1568 || ecdhPublicKey.length !== P384_SPKI_BYTES) {
    throw new Error('Invalid hybrid public key length');
  }
  const { cipherText: mlkemCiphertext, sharedSecret: mlkemSecret } = ml_kem1024.encapsulate(mlkemPublicKey);
  let ecdhSecret: Uint8Array | undefined;
  try {
    const ephemeral = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-384' },
      false, // deep1080: ephemeral private key never exportable
      ['deriveBits']
    ) as CryptoKeyPair;
    const ecdhCiphertext = new Uint8Array(await crypto.subtle.exportKey('spki', ephemeral.publicKey) as ArrayBuffer);
    const recipientKey = await importEcdhPublicKey(ecdhPublicKey);
    ecdhSecret = await deriveEcdhBits(recipientKey, ephemeral.privateKey);

    const sharedSecret = hybridCombiner({
      purpose,
      combinerHash,
      mlkemSecret,
      ecdhSecret,
      mlkemCiphertext,
      ecdhCiphertext,
      mlkemPublicKey,
      ecdhPublicKey,
    });

    return { mlkemCiphertext, ecdhCiphertext, sharedSecret };
  } finally {
    // Component secrets have no use past the combiner.
    mlkemSecret.fill(0);
    ecdhSecret?.fill(0);
  }
}

/** Decapsulate a v3 encapsulation */
export async function hybridDecapsulate(
  input: HybridKemDecapsulateInput,
  mlkemSecretKey: Uint8Array,
  ecdhPrivateKey: Uint8Array,
  purpose: HybridKemPurpose,
  combinerHash: HybridCombinerHash = 'sha256'
): Promise<Uint8Array> {
  if (input.mlkemCiphertext.length !== 1568
    || input.ecdhCiphertext.length !== P384_SPKI_BYTES
    || input.mlkemPublicKey.length !== 1568
    || input.ecdhPublicKey.length !== P384_SPKI_BYTES
    || mlkemSecretKey.length !== 3168
    || ecdhPrivateKey.length !== P384_PKCS8_BYTES) {
    throw new Error('Invalid hybrid encapsulation length');
  }
  const mlkemSecret = ml_kem1024.decapsulate(input.mlkemCiphertext, mlkemSecretKey);
  let ecdhSecret: Uint8Array | undefined;
  try {
    const ephemeralKey = await importEcdhPublicKey(input.ecdhCiphertext);
    const recipientKey = await importEcdhPrivateKey(ecdhPrivateKey);
    ecdhSecret = await deriveEcdhBits(ephemeralKey, recipientKey);

    return hybridCombiner({
      purpose,
      combinerHash,
      mlkemSecret,
      ecdhSecret,
      mlkemCiphertext: input.mlkemCiphertext,
      ecdhCiphertext: input.ecdhCiphertext,
      mlkemPublicKey: input.mlkemPublicKey,
      ecdhPublicKey: input.ecdhPublicKey,
    });
  } finally {
    // Component secrets have no use past the combiner. The caller's
    // long-term secret keys are not wiped — ownership stays with it.
    mlkemSecret.fill(0);
    ecdhSecret?.fill(0);
  }
}

/**
 * Derive the SPKI public key from a PKCS#8 P-384 private key.
 * WebCrypto cannot export a public key from a private key directly, so go
 * through the JWK form and rebuild the fixed SPKI prefix + uncompressed point.
 */
export async function deriveEcdhPublicKey(ecdhPrivateKey: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    ecdhPrivateKey as BufferSource,
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveBits']
  );
  const jwk = await crypto.subtle.exportKey('jwk', key) as JsonWebKey;
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-384' || !jwk.x || !jwk.y) {
    throw new Error('Invalid P-384 private key');
  }
  const decode = (value: string): Uint8Array => {
    const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
    return out;
  };
  const x = decode(jwk.x);
  const y = decode(jwk.y);
  // Coordinates are public, but wipe the decoded copies anyway once
  // they are copied into the SPKI below (deep1440).
  if (x.length !== 48 || y.length !== 48) throw new Error('Invalid P-384 private key coordinates');
  // SPKI prefix for id-ecPublicKey + prime384v1, then BIT STRING header.
  const prefix = new Uint8Array([
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
  ]);
  const spki = new Uint8Array(P384_SPKI_BYTES);
  spki.set(prefix, 0);
  spki[prefix.length] = 0x04;
  spki.set(x, prefix.length + 1);
  spki.set(y, prefix.length + 49);
  x.fill(0);
  y.fill(0);
  // Round-trip through importKey so a malformed point fails closed here.
  await importEcdhPublicKey(spki);
  return spki;
}
