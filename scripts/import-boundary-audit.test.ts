import assert from 'node:assert/strict';
import test from 'node:test';
import { ZipReader } from '@zip.js/zip.js';
import { zipSync } from 'fflate';
import { derivePasswordProtectedFileKey, readBitwardenZipPayload } from '../webapp/src/components/ImportPage';

const encode = (value: string) => new TextEncoder().encode(value);
const file = () => new File([new Uint8Array([1])], 'test.zip');
const writeData = (text: string) => async (stream: WritableStream<Uint8Array>) => {
  const writer = stream.getWriter(); await writer.write(encode(text)); await writer.close();
};

test('Bitwarden ZIP skips unknown entries before decompression', async ctx => {
  let junkReads = 0;
  const entries = [
    { filename: 'junk.bin', directory: false, uncompressedSize: Number.MAX_SAFE_INTEGER,
      getData: async () => { junkReads++; throw new Error('must not decompress junk'); } },
    { filename: 'data.json', directory: false, uncompressedSize: 12, getData: writeData('{"items":[]}') },
    { filename: 'attachments/item/example.txt', directory: false, uncompressedSize: 5, getData: writeData('hello') },
  ];
  ctx.mock.method(ZipReader.prototype, 'getEntries', async () => entries as any);
  const result = await readBitwardenZipPayload(file(), '');
  assert.equal(junkReads, 0);
  assert.equal(result.jsonText, '{"items":[]}');
  assert.equal(result.attachments.length, 1);
  assert.equal(result.attachments[0].sourceCipherId, 'item');
  assert.deepEqual(result.attachments[0].bytes, encode('hello'));
});

test('ZIP output exceeding declared size aborts before buffering the oversized chunk', async ctx => {
  let completed = false;
  ctx.mock.method(ZipReader.prototype, 'getEntries', async () => [{
    filename: 'data.json', directory: false, uncompressedSize: 5,
    async getData(stream: WritableStream<Uint8Array>) {
      const writer = stream.getWriter();
      await writer.write(encode('1234'));
      await writer.write(encode('56'));
      completed = true;
    },
  }] as any);
  await assert.rejects(readBitwardenZipPayload(file(), ''));
  assert.equal(completed, false);
});

test('recognized ZIP entries with invalid or excessive metadata are rejected before decompression', async ctx => {
  let reads = 0;
  let entries: any[] = [];
  ctx.mock.method(ZipReader.prototype, 'getEntries', async () => entries as any);
  for (const filename of ['data.json', 'attachments/item/data.bin']) {
    for (const uncompressedSize of [undefined, null, '12', -1, 1.5, NaN, Infinity, 101 * 1024 * 1024]) {
      entries = [{ filename, directory: false, uncompressedSize,
        getData: async () => { reads++; return encode('{}'); } }];
      await assert.rejects(readBitwardenZipPayload(file(), ''));
    }
  }
  assert.equal(reads, 0);
});

test('ordinary ZIP metadata from zip.js still imports and unknown files remain ignored', async () => {
  const archive = zipSync({
    'data.json': encode('{"items":[]}'),
    'attachments/item/photo.txt': encode('photo'),
    'other.dat': encode('unrelated'),
  });
  const result = await readBitwardenZipPayload(new File([archive], 'ordinary.zip'), '');
  assert.equal(result.jsonText, '{"items":[]}');
  assert.deepEqual(result.attachments[0].bytes, encode('photo'));
});

test('password-protected import refuses excessive, fractional and weak KDF parameters', async () => {
  const base = { encrypted: true, passwordProtected: true, salt: 'base64SaltText', kdfType: 0, kdfIterations: 600000 };
  for (const extra of [
    { kdfIterations: 1 }, { kdfIterations: 100000.5 }, { kdfIterations: 2000001 },
    { kdfType: 1, kdfIterations: 1, kdfMemory: 64, kdfParallelism: 4 },
    { kdfType: 1, kdfIterations: 11, kdfMemory: 64, kdfParallelism: 4 },
    { kdfType: 1, kdfIterations: 3, kdfMemory: 257, kdfParallelism: 4 },
    { kdfType: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4.5 },
  ]) await assert.rejects(derivePasswordProtectedFileKey({ ...base, ...extra } as any, 'password'), /PBKDF2 iterations|Argon2id/);
});
