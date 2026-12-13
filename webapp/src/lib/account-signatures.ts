import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { Encoder } from 'cbor-x';
import type { AccountSignatures } from '../../../shared/account-signatures';
import { bytesToBase64, decryptBw, encryptBw, requireWebCrypto, toBufferSource, type XaesKeyParts } from './crypto';

const encoder = new Encoder({ useRecords: false, mapsAsObjects: false, tagUint8Array: false });
const encode = (value: unknown) => new Uint8Array(encoder.encode(value));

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
      signedPublicKey: sign(1, encode(new Map<string, unknown>([['algorithm', 0], ['contentFormat', 0], ['publicKey', publicKey]]))),
      securityState: sign(2, encode(new Map([['version', 2]]))),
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
    const algorithm = { name: 'RSA-OAEP', hash: 'SHA-1' };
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
