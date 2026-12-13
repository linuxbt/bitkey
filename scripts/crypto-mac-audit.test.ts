import assert from 'node:assert/strict';
import test from 'node:test';
import { base64ToBytes, bytesToBase64, decryptBw, encryptBw } from '../webapp/src/lib/crypto';

const encKey = crypto.getRandomValues(new Uint8Array(32));
const macKey = crypto.getRandomValues(new Uint8Array(32));
const plain = new TextEncoder().encode('vault secret with several blocks of plaintext');

test('authenticated encrypted strings decrypt with the correct encryption and MAC keys', async () => {
  const encrypted = await encryptBw(plain, encKey, macKey);
  assert.deepEqual(await decryptBw(encrypted, encKey, macKey), plain);
});

test('type 2 encrypted strings cannot silently decrypt without a MAC key', async () => {
  const encrypted = await encryptBw(plain, encKey, macKey);
  await assert.rejects(decryptBw(encrypted, encKey), /MAC key is required/);
});

test('tampered ciphertext, IV and MAC fail authentication', async () => {
  const encrypted = await encryptBw(plain, encKey, macKey);
  const parts = encrypted.slice(2).split('|');
  for (let index = 0; index < parts.length; index++) {
    const modified = [...parts];
    const bytes = base64ToBytes(modified[index]);
    bytes[0] ^= 1;
    modified[index] = bytesToBase64(bytes);
    await assert.rejects(decryptBw('2.' + modified.join('|'), encKey, macKey), /MAC mismatch/);
  }
  await assert.rejects(decryptBw(encrypted, encKey, crypto.getRandomValues(new Uint8Array(32))), /MAC mismatch/);
});

test('removing the MAC and downgrading to unauthenticated formats is rejected', async () => {
  const encrypted = await encryptBw(plain, encKey, macKey);
  const body = encrypted.slice(2).split('|').slice(0, 2).join('|');
  for (const type of [0, 1, 4]) {
    await assert.rejects(decryptBw(type + '.' + body, encKey, macKey), /unsupported enc type/);
    await assert.rejects(decryptBw(type + '.' + body + '|ignored', encKey, macKey), /unsupported enc type/);
  }
});
