// deep127440 batchB (webapp): file-data size cap split, generator
// identity fields cleared on storage, sealed/object import drafts,
// duplicate cipher-id attachment indexing, lock-sync persisted
// message clearing helper (App no longer clears on unlock: a
// suspended tab must not miss the lock broadcast - list-only).
import assert from 'node:assert/strict';
import test from 'node:test';
import { createXaesKey, encryptBwFileData, decryptBwFileData, encryptStr, decryptStr } from '../webapp/src/lib/crypto';
import { defaultGeneratorSettings, generatorSettingsForStorage } from '../webapp/src/lib/password-generator';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { buildExportableCipherIndexById, buildExportableCipherIndexByIdentity, buildNodeWardenAttachmentRecords } from '../webapp/src/lib/export-formats';
import { broadcastLockSync, clearStoredLockSyncMessage } from '../webapp/src/lib/lock-sync';

test('file data over 1 MiB round-trips', async () => {
  const key = createXaesKey();
  const plain = new Uint8Array(2 * 1024 * 1024 + 123);
  for (let i = 0; i < plain.length; i += 4096) plain[i] = i % 251;
  const encrypted = await encryptBwFileData(plain, key.enc, key.kid);
  assert.ok(encrypted.length > 1024 * 1024);
  assert.deepEqual(await decryptBwFileData(encrypted, key.enc, key.kid), plain);
});

test('field ciphertext over 1 MiB still rejected', async () => {
  const key = createXaesKey();
  const big = 'x'.repeat(2 * 1024 * 1024);
  const encrypted = await encryptStr(big, key.enc, key.kid);
  await assert.rejects(decryptStr(encrypted, key.enc, key.kid));
});

test('generator storage clears identity fields', () => {
  const settings = structuredClone(defaultGeneratorSettings);
  settings.email.email = 'me@example.com';
  settings.email.domain = 'example.com';
  settings.username.customWord = 'fluffy';
  settings.sshKey.comment = 'me@host';
  const stored = generatorSettingsForStorage(settings);
  assert.equal(stored.email.email, '');
  assert.equal(stored.email.domain, 'example.com');
  assert.equal(stored.username.customWord, '');
  assert.equal(stored.sshKey.comment, '');
  assert.equal(settings.email.email, 'me@example.com');
});

test('sealed data dropped+counted, object slot preserved, no [object Object]', () => {
  const draft: any = importCipherToDraft({
    type: 1,
    name: { nested: 'name' },
    data: { format_version: 1, wrapped_cek: 'x', envelope: 'y' },
    login: { username: { a: 1 }, password: 'pw', uris: [] },
    fields: [{ name: 'f', value: { b: 2 }, type: 0 }],
  }, null);
  assert.equal(draft.name, 'Untitled');
  assert.equal(draft.loginUsername, '');
  assert.equal(draft.droppedSealedDataCount, 1);
  const labels = draft.customFields.map((f: any) => f.label);
  assert.ok(!labels.includes('data'));
  assert.ok(labels.includes('login.username'));
  assert.ok(labels.includes('name'));
  assert.ok(labels.includes('f.value'));
  assert.ok(!JSON.stringify(draft).includes('[object Object]'));
});

test('unencodable preserved value counted, import does not throw', () => {
  const cyclic: any = { a: 1 };
  cyclic.self = cyclic;
  const draft: any = importCipherToDraft({ type: 2, name: 'n', weird: cyclic }, null);
  assert.equal(draft.droppedUnencodableCount, 1);
});

test('nodewarden duplicate cipher ids indexed by identity', async () => {
  const a: any = { id: 'dup', deletedDate: null };
  const b: any = { id: 'dup', deletedDate: null };
  const ciphers = [a, b];
  const records = await buildNodeWardenAttachmentRecords([
    { cipherId: 'dup', cipherRef: a, attachmentId: '1', fileName: 'a.txt', bytes: new Uint8Array([1]) },
    { cipherId: 'dup', cipherRef: b, attachmentId: '2', fileName: 'b.txt', bytes: new Uint8Array([2]) },
  ], buildExportableCipherIndexById(ciphers), buildExportableCipherIndexByIdentity(ciphers));
  assert.equal(records[0].cipherIndex, 0);
  assert.equal(records[1].cipherIndex, 1);
});

test('clearStoredLockSyncMessage removes persisted message', () => {
  const store = new Map<string, string>();
  (globalThis as any).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => { store.set(k, v); },
    removeItem: (k: string) => { store.delete(k); },
  };
  broadcastLockSync('lock');
  assert.ok(store.has('bitkey.lock-sync.v1'));
  clearStoredLockSyncMessage();
  assert.ok(!store.has('bitkey.lock-sync.v1'));
});
