import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { Encoder } from 'cbor-x';
import type { AccountSignatures } from '../../../shared/account-signatures';
import { base64ToBytes, bytesToBase64, decryptBw, decodeCborChecked, encryptBw, requireWebCrypto, toBufferSource, type XaesKeyParts } from './crypto';

const encoder = new Encoder({ useRecords: false, mapsAsObjects: false, tagUint8Array: false });
const encode = (value: unknown) => new Uint8Array(encoder.encode(value));
const SIGNATURE_NAMESPACE_PUBLIC_KEY = 1;
const SIGNATURE_NAMESPACE_SECURITY_STATE = 2;
const COSE_ALG_ML_DSA_44 = -48;

function decodeCoseKey(encoded: string) {
  const value = decodeCborChecked(base64ToBytes(encoded), 64 * 1024);
  if (!(value instanceof Map)) throw new Error('Invalid COSE key');
  return value;
}

function coseKeyId(key: Map<unknown, unknown>): Uint8Array {
  // cbor-x may decode byte strings as Uint8Array, Buffer or a number array,
  // depending on runtime and decoder options; normalize all of them.
  const kid = key.get(2);
  if (kid instanceof Uint8Array) return kid;
  if (Array.isArray(kid) && kid.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
    return new Uint8Array(kid);
  }
  throw new Error('Invalid COSE key id');
}

function verifyingPublicKey(verifyingKey: string): { kid: Uint8Array; publicKey: Uint8Array } {
  const cose = decodeCoseKey(verifyingKey);
  // deep43440 H6: exact producer shape — COSE_Key with exactly the
  // five entries {1:7, 2:kid(16), 3:-48, 4:[2] (verify only),
  // -1:ML-DSA-44 public key (1312 bytes)}. Extra entries, a signing
  // key_ops, or a truncated key are not values createAccountSignatures
  // (or the official client) writes.
  const ops = cose.get(4);
  if (cose.size !== 5 || cose.get(1) !== 7 || cose.get(3) !== COSE_ALG_ML_DSA_44
      || !Array.isArray(ops) || ops.length !== 1 || ops[0] !== 2) {
    throw new Error('Unsupported account signing key');
  }
  const publicKey = cose.get(-1);
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 1312) {
    throw new Error('Invalid account signing key');
  }
  const kid = coseKeyId(cose);
  if (kid.length !== 16) throw new Error('Invalid COSE key id');
  return { kid, publicKey };
}

// Verify a COSE_Sign1 value produced by sign(). The signature must commit to
// the same key id as the verifying key and to the expected namespace, so a
// signature for one purpose cannot be replayed as another.
function verifyCoseSign1(encoded: string, verifyingKey: string, namespace: 1 | 2): unknown {
  const { kid, publicKey } = verifyingPublicKey(verifyingKey);
  const decoded = decodeCborChecked(base64ToBytes(encoded), 64 * 1024);
  if (!Array.isArray(decoded) || decoded.length !== 4) throw new Error('Invalid account signature');
  const [protectedBytes, unprotected, payload, signature] = decoded;
  if (!(protectedBytes instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) {
    throw new Error('Invalid account signature');
  }
  // deep43440 H6: the producer writes an empty unprotected header
  // map; anything there is unauthenticated metadata riding along.
  if (!(unprotected instanceof Map) || unprotected.size !== 0) {
    throw new Error('Invalid account signature');
  }
  const headers = decodeCborChecked(protectedBytes, 4096);
  // In COSE_Sign1 protected headers the key id is parameter 4 (kid); in a
  // COSE_Key it is parameter 2.
  const headerKid = headers instanceof Map ? headers.get(4) : null;
  // deep43440 H6: protected headers are exactly {1:-48, 3:60 (CBOR
  // content type), 4:kid, -80000:namespace} — four entries, no more.
  if (!(headers instanceof Map) || headers.size !== 4 || headers.get(1) !== COSE_ALG_ML_DSA_44 ||
      headers.get(3) !== 60 ||
      headers.get(-80000) !== namespace || !(headerKid instanceof Uint8Array) || !bytesEqual(headerKid, kid)) {
    throw new Error('Account signature metadata mismatch');
  }
  const input = encode(['Signature1', protectedBytes, new Uint8Array(), payload]);
  if (!ml_dsa44.verify(signature, input, publicKey)) throw new Error('Account signature verification failed');
  return decodeCborChecked(payload, 64 * 1024);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Verify that a server-supplied account public key was signed by the account's
// ML-DSA-44 signing key. Call this before trusting a public key for encryption.
export function verifyAccountPublicKey(signatures: AccountSignatures, publicKey: string): void {
  const content = verifyCoseSign1(signatures.signedPublicKey, signatures.verifyingKey, SIGNATURE_NAMESPACE_PUBLIC_KEY);
  if (!(content instanceof Map) || content.get('algorithm') !== 0 || content.get('contentFormat') !== 0 ||
      bytesToBase64(content.get('publicKey') as Uint8Array) !== publicKey) {
    throw new Error('Signed account public key mismatch');
  }
  const state = verifyCoseSign1(signatures.securityState, signatures.verifyingKey, SIGNATURE_NAMESPACE_SECURITY_STATE);
  if (!(state instanceof Map) || state.get('version') !== 2) throw new Error('Unsupported account security state');
}

export async function createAccountSignatures(publicKey: Uint8Array, userKey: XaesKeyParts): Promise<AccountSignatures> {
  const crypto = requireWebCrypto();
  const kid = crypto.getRandomValues(new Uint8Array(16));
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const pair = ml_dsa44.keygen(seed);
  // COSE AKP with ML-DSA-44. Private and public forms share a key ID.
  const coseKey = new Map<number, unknown>([[1, 7], [2, kid], [3, -48], [4, [2]], [-1, pair.publicKey]]);
  const verifyingKey = bytesToBase64(encode(coseKey));
  const signingKey = encode(coseKey.set(4, [1]).set(-2, seed));
  try {
    // Bitwarden's COSE_Sign1 domain separation uses header -80000 for the
    // signed public key (1) and signed security state (2). Content type 60 is CBOR.
    function sign(namespace: 1 | 2, payload: Uint8Array): string {
      const headers = encode(new Map<number, unknown>([[1, -48], [3, 60], [4, kid], [-80000, namespace]]));
      const input = encode(['Signature1', headers, new Uint8Array(), payload]);
      const signature = ml_dsa44.sign(input, pair.secretKey);
      return bytesToBase64(encode([headers, new Map(), payload, signature]));
    }
    return {
      wrappedSigningKey: await encryptBw(signingKey, userKey.enc, userKey.kid, 'coseKey'),
      verifyingKey,
      signedPublicKey: sign(SIGNATURE_NAMESPACE_PUBLIC_KEY, encode(new Map<string, unknown>([['algorithm', 0], ['contentFormat', 0], ['publicKey', publicKey]]))),
      securityState: sign(SIGNATURE_NAMESPACE_SECURITY_STATE, encode(new Map([['version', 2]]))),
    };
  } finally {
    signingKey.fill(0);
    seed.fill(0);
    pair.secretKey.fill(0);
  }
}

// For existing Bitkey 2.0 accounts only sign the public key derived from the
// authenticated private key. Never sign a public key supplied solely by the server.
export async function completeAccountSignatures(wrappedPrivateKey: string, publicKey: string, userKey: XaesKeyParts) {
  const subtle = requireWebCrypto().subtle;
  const pkcs8 = await decryptBw(wrappedPrivateKey, userKey.enc, userKey.kid, 'pkcs8');
  try {
    const algorithm = { name: 'RSA-OAEP', hash: 'SHA-256' };
    const key = await subtle.importKey('pkcs8', toBufferSource(pkcs8), algorithm, true, ['decrypt']);
    const { n, e, kty } = await subtle.exportKey('jwk', key);
    const pub = await subtle.importKey('jwk', { n, e, kty }, algorithm, true, ['encrypt']);
    const spki = new Uint8Array(await subtle.exportKey('spki', pub));
    if (bytesToBase64(spki) !== publicKey) throw new Error('Account public key mismatch');
    return createAccountSignatures(spki, userKey);
  } finally {
    pkcs8.fill(0);
  }
}
