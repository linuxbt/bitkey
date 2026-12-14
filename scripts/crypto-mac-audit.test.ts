import assert from 'node:assert/strict';
import test from 'node:test';
import { buildAccountPasskeyPrfKeySetFromPrfKey, unlockVaultKeyWithAccountPasskeyPrf } from '../webapp/src/lib/account-passkeys';
import {
  base64ToBytes,
  bytesToBase64,
  createXaesKey,
  decryptBw,
  decryptBwFileData,
  decryptLegacyBw,
  decryptStr,
  encodeXaesKey,
  encryptBw,
  encryptBwFileData,
  encryptLegacyBw,
  encryptStr,
  parseXaesKey,
  xaes256GcmDecrypt,
  xaes256GcmEncrypt,
} from '../webapp/src/lib/crypto';

test('XAES-256-GCM matches the C2SP fixed vectors', async () => {
  const nonce = Uint8Array.from('ABCDEFGHIJKLMNOPQRSTUVWX', char => char.charCodeAt(0));
  const plaintext = new TextEncoder().encode('XAES-256-GCM');
  const first = await xaes256GcmEncrypt(new Uint8Array(32).fill(1), nonce, plaintext);
  assert.equal(Buffer.from(first).toString('hex'), 'ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271');

  const aad = new TextEncoder().encode('c2sp.org/XAES-256-GCM');
  const second = await xaes256GcmEncrypt(new Uint8Array(32).fill(3), nonce, plaintext, aad);
  assert.equal(Buffer.from(second).toString('hex'), '986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d');
  assert.deepEqual(await xaes256GcmDecrypt(new Uint8Array(32).fill(3), nonce, second, aad), plaintext);
});

test('COSE symmetric key serialization matches the established Bitwarden key encoding', () => {
  const enc = Uint8Array.from({ length: 32 }, (_, index) => index);
  const kid = Uint8Array.from({ length: 16 }, (_, index) => index);
  const encoded = encodeXaesKey(enc, kid);
  // SDK fixed_xaes_key has encrypt/decrypt permissions. New keys can also wrap and unwrap.
  const sdkKey = base64ToBytes('pQEEAlAAAQIDBAUGBwgJCgsMDQ4PAzoAARF5BIIDBCBYIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAQ==');
  assert.deepEqual(parseXaesKey(sdkKey), { enc, kid });
  assert.equal(bytesToBase64(encoded), 'pQEEAlAAAQIDBAUGBwgJCgsMDQ4PAzoAARF5BIQDBAUGIFggAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8B');
  assert.deepEqual(parseXaesKey(encoded), { enc, kid });
  assert.equal(parseXaesKey(createXaesKey().encoded).kid.length, 16);
});

test('COSE Encrypt0 XAES strings authenticate the key ID, payload and protected headers', async () => {
  const key = createXaesKey();
  const plaintext = 'vault secret with several blocks of plaintext';
  const encrypted = await encryptStr(plaintext, key.enc, key.kid);
  assert.equal(await decryptStr(encrypted, key.enc, key.kid), plaintext);
  const bytes = new TextEncoder().encode(plaintext);
  const binary = await encryptBw(bytes, key.enc, key.kid);
  assert.deepEqual(await decryptBw(binary, key.enc, key.kid), bytes);
  await assert.rejects(decryptBw(encrypted, key.enc, key.kid), /content type/i);
  await assert.rejects(decryptStr(binary, key.enc, key.kid), /content type/i);
  await assert.rejects(decryptStr(encrypted, key.enc, createXaesKey().kid), /key ID/i);
  await assert.rejects(decryptStr(encrypted, createXaesKey().enc, key.kid));

  const body = base64ToBytes(encrypted.slice(2));
  body[body.length - 1] ^= 1;
  await assert.rejects(decryptStr(`7.${bytesToBase64(body)}`, key.enc, key.kid));
  const header = base64ToBytes(binary.slice(2));
  header[9] ^= 1;
  await assert.rejects(decryptBw(`7.${bytesToBase64(header)}`, key.enc, key.kid), /headers/i);
});

test('both passkey formats recover the XAES key and strict mode creates only direct wrapping', async () => {
  const key = createXaesKey();
  const user = { symEncKey: bytesToBase64(key.enc), symMacKey: bytesToBase64(key.kid) };
  const prf = crypto.getRandomValues(new Uint8Array(48));
  const option = await buildAccountPasskeyPrfKeySetFromPrfKey(prf, user);
  const legacy = { EncryptedUserKey: option.encryptedUserKey, EncryptedPrivateKey: option.encryptedPrivateKey };
  assert.deepEqual(await unlockVaultKeyWithAccountPasskeyPrf(prf, legacy), user);
  await assert.rejects(unlockVaultKeyWithAccountPasskeyPrf(new Uint8Array(48), legacy));
  const strict = await buildAccountPasskeyPrfKeySetFromPrfKey(prf, user, true);
  assert.deepEqual(Object.keys(strict), ['encryptedDirectUserKey']);
  for (const keySet of [option, strict]) {
    assert.match(keySet.encryptedDirectUserKey, /^7\./);
    const direct = { BitkeyEncryptedUserKey: keySet.encryptedDirectUserKey };
    assert.deepEqual(await unlockVaultKeyWithAccountPasskeyPrf(prf, direct), user);
    await assert.rejects(unlockVaultKeyWithAccountPasskeyPrf(new Uint8Array(48), direct));
  }
  await assert.rejects(unlockVaultKeyWithAccountPasskeyPrf(prf, { ...legacy, BitkeyEncryptedUserKey: '7.AA==' }));
});

test('type 7 attachment payloads use COSE Encrypt0 and reject tampering', async () => {
  const key = createXaesKey();
  const plaintext = new TextEncoder().encode('attachment bytes');
  const encrypted = await encryptBwFileData(plaintext, key.enc, key.kid);
  assert.equal(encrypted[0], 7);
  assert.deepEqual(await decryptBwFileData(encrypted, key.enc, key.kid), plaintext);
  encrypted[encrypted.length - 1] ^= 1;
  await assert.rejects(decryptBwFileData(encrypted, key.enc, key.kid));
});

test('type 2 legacy CBC/HMAC is isolated and never accepted by the XAES decryptor', async () => {
  const encKey = crypto.getRandomValues(new Uint8Array(32));
  const macKey = crypto.getRandomValues(new Uint8Array(32));
  const plaintext = new TextEncoder().encode('wrapped user-key bytes');
  const encrypted = await encryptLegacyBw(plaintext, encKey, macKey);
  assert.deepEqual(await decryptLegacyBw(encrypted, encKey, macKey), plaintext);
  await assert.rejects(decryptBw(encrypted, encKey, macKey), /unsupported encrypted string type/i);

  for (const i of [0, 1, 2]) {
    const parts = encrypted.slice(2).split('|');
    const bytes = base64ToBytes(parts[i]);
    bytes[0] ^= 1;
    parts[i] = bytesToBase64(bytes);
    await assert.rejects(decryptLegacyBw(`2.${parts.join('|')}`, encKey, macKey), /MAC mismatch/);
  }
  for (const type of [0, 1]) await assert.rejects(decryptLegacyBw(type + encrypted.slice(1), encKey, macKey));
});
