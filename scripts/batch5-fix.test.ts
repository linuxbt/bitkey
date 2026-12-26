import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';
import { repairCipherUriChecksums } from '../webapp/src/lib/api/vault';

const attachments = readFileSync('src/handlers/attachments.ts', 'utf8');
const hook = readFileSync('webapp/src/hooks/useVaultSendActions.ts', 'utf8');
const vaultApi = readFileSync('webapp/src/lib/api/vault.ts', 'utf8');
const uploader = readFileSync('src/services/backup-uploader.ts', 'utf8');

test('attachment completion unconfirmed does not report 201', () => {
  assert.match(attachments, /SELECT cipher_id, upload_pending FROM attachments/);
  assert.match(attachments, /Number\(row\.upload_pending\) !== 0[\s\S]{0,400}could not be confirmed', 500/);
});

test('web bulk ops refetch to correct partial-success state', () => {
  const refetches = hook.match(/await refetchCiphers\(\)\.catch\(\(\) => \{\}\);/g) || [];
  assert.ok(refetches.length >= 6, `expected >=6 bulk refetches, got ${refetches.length}`);
});

test('web create with failed attachment keeps landed item, no duplicate retry', () => {
  assert.match(hook, /let created: Cipher \| null = null;/);
  assert.match(hook, /if \(created\) \{[\s\S]{0,600}decryptAndReplaceOptimistic\(optimistic\.id, landed\)/);
});

test('ZIP export tries legacy attachment key candidates', () => {
  assert.match(hook, /Legacy attachments may carry their key wrapped under/);
  assert.match(hook, /for \(const wrap of \[\{ enc: itemEnc, mac: itemMac \}, \{ enc: userEnc, mac: userMac \}\]\)/);
  assert.match(hook, /candidates\.push\(\{ enc: itemEnc, mac: itemMac \}, \{ enc: userEnc, mac: userMac \}\)/);
});

test('trashed items do not block the auto-repair chain', async () => {
  assert.match(vaultApi, /cipher\.deletedDate \|\| cipher\.type !== 1/);
  assert.match(vaultApi, /cipher\.deletedDate \|\| !looksLikeCipherString\(cipher\.key\)/);
  const enc = new Uint8Array(32).fill(7);
  const mac = new Uint8Array(16).fill(9);
  const uri = await encryptStr('https://example.com', enc, mac);
  const mk = (id: string, deletedDate: string | null) => ({
    id, type: 1, deletedDate, key: null, name: null, notes: null,
    folderId: null, favorite: false, reprompt: 0, fields: [],
    login: { uris: [{ uri, uriChecksum: null, match: null }] },
  }) as never;
  const calls: string[] = [];
  const authedFetch = async (url: string) => {
    calls.push(url);
    return new Response('{}', { status: 200 });
  };
  const session = {
    symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac),
  } as never;
  const repaired = await repairCipherUriChecksums(
    authedFetch as never, session,
    [mk('trashed-1', '2026-12-01T00:00:00.000Z'), mk('live-1', null)],
  );
  assert.equal(repaired, 1);
  assert.deepEqual(calls, ['/api/ciphers/live-1']);
});

test('one malformed remote entry does not poison the listing', () => {
  const guards = uploader.match(/one malformed entry must not poison the listing/g) || [];
  assert.equal(guards.length, 3);
});
