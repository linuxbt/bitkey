import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { strToU8, unzipSync, zipSync } from 'fflate';
import { handleUpdateCipher, purgeExpiredTrash } from '../src/handlers/ciphers';
import {
  handleAccessSend,
  handleAccessSendFile,
  handleAccessSendFileV2,
  handleAccessSendV2,
  handleDownloadSendFile,
  issueSendAccessToken,
} from '../src/handlers/sends-public';
import { handleUpdateSend } from '../src/handlers/sends-private';
import { parseMaxAccessCount, sendToResponse } from '../src/handlers/sends-shared';
import { handleSync } from '../src/handlers/sync';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { mapCipherRows } from '../src/services/storage-cipher-repo';
import { readZipText } from '../webapp/src/components/ImportPage';
import { buildBitwardenZipBytes, uniqueAttachmentFileName } from '../webapp/src/lib/export-formats';
import type { Env, Send } from '../src/types';

// deep23040 batch B (low):
// 1. Sync-incompatible legacy Sends are inaccessible on every public
//    entry point (same 404), before password budget / access count.
// 2. A file Send whose blob is missing must not burn maxAccessCount.
// 3. Cipher update: attachment metadata sync throwing after the row
//    landed still bumps revision, then propagates (no fake success).
// 4. Trash purge orders its bounded batch by instant, like the due
//    predicate, not lexically.
// 5. Import ZIP preferred payload matches by exact basename; two
//    same-basename candidates are refused.
// 6. Cipher data parsing to a non-plain-object is corrupt (null for
//    list/sync, stub for delete paths); favorite only 1/'1'/true.
// 7. maxAccessCount clamped-echo retains the stored over-limit cap;
//    export ZIP unique-name fallback stays unique and registered.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();
const accessIdOf = (uuid: string) =>
  Buffer.from(uuid.replace(/-/g, ''), 'hex').toString('base64url');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'error', () => undefined);
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    JWT_SECRET: 'deep23040-batchb-test-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: createHash('sha256').update('23040b-account-key').digest().toString('base64'),
    ATTACHMENTS_KV: {
      get: async (key: string) => blobs.get(key) ?? null,
      getWithMetadata: async (key: string) => ({
        value: blobs.get(key)?.buffer ?? null,
        metadata: null,
      }),
      put: async (key: string, value: Uint8Array) => { blobs.set(key, value); },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [...blobs.keys()].filter((key) => key.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true,
        cursor: '',
      }),
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body?: unknown, headers: Record<string, string> = {}) => new Request('https://vault.test/api/x', {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER,
      (over.type as number) ?? 0,
      (over.name as string) ?? enc(1),
      null,
      typeof over.data === 'string' ? over.data : JSON.stringify(over.data ?? { text: enc(2), hidden: false }),
      (over.key as string) ?? enc(3),
      (over.passwordHash as string | null) ?? null,
      null, null,
      (over.authType as number) ?? 2,
      null,
      (over.maxAccessCount as number | null) ?? null,
      (over.accessCount as number) ?? 0,
      0, null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      null,
      (over.deletionDate as string) ?? inDays(7),
      0, null
    );
  };
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,?,?,0,NULL,?,?,NULL,?)'
    ).run(
      id, OWNER,
      (over.name as string) ?? enc(1),
      'favorite' in over ? over.favorite : 0,
      (over.data as string) ?? '{"login":null}',
      (over.createdAt as string) ?? '2026-01-01T00:00:00.000Z',
      (over.updatedAt as string) ?? '2026-01-01T00:00:00.000Z',
      (over.deletedAt as string | null) ?? null
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const budgetRows = () => one('SELECT COUNT(*) AS n FROM login_attempts_ip').n as number;
  return { sqlite, db, env, req, seedSend, seedCipher, one, blobs, budgetRows };
}

test('deep23040 B1: sync-incompatible Send is 404 on public entries before budget/count', async (ctx) => {
  const f = await fixture(ctx);
  const textId = '11111111-1111-4111-8111-111111111111';
  const fileId = '22222222-2222-4222-8222-222222222222';
  const fileSendId = '33333333-3333-4333-8333-333333333333';
  // Plaintext name + password set: a wrong-password guess must get
  // the inaccessible 404 and burn neither budget nor access count.
  f.seedSend(textId, { name: 'plain-name', authType: 1, passwordHash: '$stored-verifier', maxAccessCount: 5 });
  let res = await handleAccessSend(f.req({ password: 'wrong-guess' }), f.env, accessIdOf(textId));
  assert.equal(res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', textId).n, 0);
  assert.equal(f.budgetRows(), 0, 'no password budget rows reserved');

  const issued = await issueSendAccessToken(f.env, textId, null, 'wrong-guess');
  assert.ok('error' in issued);
  assert.equal(issued.error.status, 400);
  const issuedBody: any = await issued.error.json();
  assert.equal(issuedBody.send_access_error_type, 'send_not_available');
  assert.equal(f.budgetRows(), 0, 'token issuance burned no budget either');

  // Legacy file entry, same shape.
  f.seedSend(fileSendId, {
    type: 1, name: 'plain-name', authType: 1, passwordHash: '$stored-verifier',
    data: { fileName: enc(4), id: fileId, size: 3, sizeName: '3 Bytes' },
    maxAccessCount: 5,
  });
  res = await handleAccessSendFile(f.req({ password: 'wrong-guess' }), f.env, fileSendId, fileId);
  assert.equal(res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', fileSendId).n, 0);
  assert.equal(f.budgetRows(), 0);

  // V2 entries: token minted while compatible, row then mutated to
  // incompatible — both metadata and file V2 refuse with 404.
  f.sqlite.prepare('UPDATE sends SET name=?, password_hash=NULL, auth_type=2 WHERE id=?').run(enc(1), textId);
  const textToken = await issueSendAccessToken(f.env, textId);
  assert.ok('token' in textToken);
  f.sqlite.prepare('UPDATE sends SET name=? WHERE id=?').run('plain-name', textId);
  res = await handleAccessSendV2(
    f.req(undefined, { Authorization: `Bearer ${textToken.token}` }), f.env);
  assert.equal(res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', textId).n, 0);

  f.sqlite.prepare('UPDATE sends SET name=?, password_hash=NULL, auth_type=2 WHERE id=?').run(enc(1), fileSendId);
  f.blobs.set(`sends/${fileSendId}/${fileId}`, new Uint8Array([1, 2, 3]));
  const fileToken = await issueSendAccessToken(f.env, fileSendId);
  assert.ok('token' in fileToken);
  f.sqlite.prepare('UPDATE sends SET name=? WHERE id=?').run('plain-name', fileSendId);
  res = await handleAccessSendFileV2(
    f.req(undefined, { Authorization: `Bearer ${fileToken.token}` }), f.env, fileId);
  assert.equal(res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', fileSendId).n, 0);

  // Download entry: mint a download token while compatible, mutate,
  // then the download itself is the same 404.
  f.sqlite.prepare('UPDATE sends SET name=? WHERE id=?').run(enc(1), fileSendId);
  res = await handleAccessSendFile(f.req({}), f.env, fileSendId, fileId);
  assert.equal(res.status, 200, await res.clone().text());
  const download: any = await res.json();
  const token = new URL(download.url).searchParams.get('t');
  assert.ok(token);
  f.sqlite.prepare('UPDATE sends SET name=? WHERE id=?').run('plain-name', fileSendId);
  res = await handleDownloadSendFile(
    new Request(`https://vault.test/api/sends/${fileSendId}/${fileId}?t=${token}`),
    f.env, fileSendId, fileId);
  assert.equal(res.status, 404);
});

test('deep23040 B2: missing file blob is 404 before counting, both file paths', async (ctx) => {
  const f = await fixture(ctx);
  const sendId = '44444444-4444-4444-8444-444444444444';
  const fileId = '55555555-5555-4555-8555-555555555555';
  f.seedSend(sendId, {
    type: 1,
    data: { fileName: enc(4), id: fileId, size: 3, sizeName: '3 Bytes' },
    maxAccessCount: 1,
  });
  // Blob absent: legacy path refuses without spending the one access.
  let res = await handleAccessSendFile(f.req({}), f.env, sendId, fileId);
  assert.equal(res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', sendId).n, 0);

  // V2 path likewise.
  const issued = await issueSendAccessToken(f.env, sendId);
  assert.ok('token' in issued);
  res = await handleAccessSendFileV2(
    f.req(undefined, { Authorization: `Bearer ${issued.token}` }), f.env, fileId);
  assert.equal(res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', sendId).n, 0);

  // Blob restored: the preserved access still works exactly once.
  f.blobs.set(`sends/${sendId}/${fileId}`, new Uint8Array([1, 2, 3]));
  res = await handleAccessSendFile(f.req({}), f.env, sendId, fileId);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', sendId).n, 1);
});

test('deep23040 B3: metadata sync throw after cipher landed bumps revision, still throws', async (ctx) => {
  const f = await fixture(ctx);
  const cipherId = '66666666-6666-4666-8666-666666666666';
  const attachmentId = '77777777-7777-4777-8777-777777777777';
  f.seedCipher(cipherId, { data: '{}' });
  f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?, ?,0,NULL)'
  ).run(attachmentId, cipherId, enc(2), 3, '3 Bytes', enc(3));
  f.sqlite.prepare(
    'INSERT INTO user_revisions(user_id, revision_date) VALUES(?,?)'
  ).run(OWNER, '2026-01-01T00:00:00.000Z');

  const original = StorageService.prototype.getAttachmentsByCipher;
  let calls = 0;
  ctx.mock.method(StorageService.prototype, 'getAttachmentsByCipher',
    async function (this: StorageService, ...args: any[]) {
      calls += 1;
      // Calls: echo validation, proof-time snapshot, then the
      // post-CAS metadata sync — fail only the last one.
      if (calls === 3) throw new Error('metadata sync boom');
      return (original as any).apply(this, args);
    });

  const edit = (name: string) => handleUpdateCipher(
    f.req({
      type: 1, name, login: {},
      attachments2: { [attachmentId]: { fileName: enc(2), key: enc(3) } },
    }), f.env, OWNER, cipherId);

  await assert.rejects(edit(enc(5)), /metadata sync boom/);
  // Cipher row landed and revision moved despite the throw.
  assert.equal(f.one('SELECT name FROM ciphers WHERE id=?', cipherId).name, enc(5));
  const revision = f.one('SELECT revision_date AS d FROM user_revisions WHERE user_id=?', OWNER).d;
  assert.notEqual(revision, '2026-01-01T00:00:00.000Z');

  // Success path unchanged: a clean edit still answers 200.
  const res = await edit(enc(6));
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT name FROM ciphers WHERE id=?', cipherId).name, enc(6));
});

test('deep23040 B4: trash purge batch orders by instant, not lexically', async (ctx) => {
  const f = await fixture(ctx);
  const now = new Date('2026-06-15T12:00:00.000Z');
  const cutoffMs = now.getTime() - 30 * 24 * 60 * 60 * 1000;
  // 200 rows due by one hour (Z stamps).
  const newerStamp = new Date(cutoffMs - 3600_000).toISOString();
  for (let i = 0; i < 200; i += 1) {
    f.seedCipher(`a-${String(i).padStart(3, '0')}`, { deletedAt: newerStamp });
  }
  // Oldest by instant (due by two hours) but lexically last: wall
  // clock cutoff+12h at +14:00. Lexical ordering would purge all
  // 200 newer rows first and starve this one.
  const oldestStamp = new Date(cutoffMs + 12 * 3600_000).toISOString().replace('Z', '+14:00');
  f.seedCipher('oldest-offset', { deletedAt: oldestStamp });

  const purged = await purgeExpiredTrash(f.env, now);
  assert.equal(purged, 200);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM ciphers WHERE id='oldest-offset'").n, 0,
    'oldest instant purged inside the bounded batch');
  assert.equal(f.one('SELECT COUNT(*) AS n FROM ciphers').n, 1, 'one newer row remains');
});

test('deep23040 B5: import ZIP preferred payload exact basename, duplicates refused', () => {
  // 'xexport.json' is not the canonical payload; the nested exact
  // basename wins even though the impostor is listed first.
  const zip1 = zipSync({
    'xexport.json': strToU8('{"bad":1}'),
    'a/export.json': strToU8('{"good":1}'),
  });
  assert.equal(readZipText(zip1, 'protonpass_json').text, '{"good":1}');

  const zip2 = zipSync({
    'xexport.data': strToU8('{"bad":1}'),
    'export.data': strToU8('{"good":2}'),
  });
  assert.equal(readZipText(zip2, 'onepassword_1pux').text, '{"good":2}');

  // Same basename in two folders (case variants included) is
  // ambiguous: refuse rather than import whichever came first.
  const zip3 = zipSync({
    'a/export.json': strToU8('{"one":1}'),
    'b/EXPORT.JSON': strToU8('{"two":2}'),
  });
  assert.throws(() => readZipText(zip3, 'protonpass_json'));
  const zip4 = zipSync({
    'a/export.data': strToU8('{"one":1}'),
    'b/export.data': strToU8('{"two":2}'),
  });
  assert.throws(() => readZipText(zip4, 'onepassword_1pux'));
});

test('deep23040 B6: non-plain-object cipher data is corrupt; favorite is strict', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY);
  for (const [id, data] of [
    ['22222222-2222-4222-8222-222222222222', '[]'], ['c-string', '"x"'], ['c-number', '123'],
    ['c-bool', 'true'], ['33333333-3333-4333-8333-333333333333', 'null'], ['c-corrupt', '{corrupt'],
  ] as const) {
    f.seedCipher(id, { data });
    assert.equal(await storage.getCipherForUser(id, OWNER), null, id);
    const stub: any = await storage.getCipherForDelete(id, OWNER);
    assert.equal(stub.__corruptCipherData, true, `${id} reaches delete via stub`);
  }
  f.seedCipher('11111111-1111-4111-8111-111111111111', { data: '{"login":null}' });
  const all = await storage.getAllCiphers(OWNER);
  assert.deepEqual(all.map((cipher) => cipher.id), ['11111111-1111-4111-8111-111111111111'],
    'list drops every non-plain-object row');
  const withCorrupt: any[] = await storage.getCiphersByIdsIncludingCorrupt(
    ['22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333333', '11111111-1111-4111-8111-111111111111'], OWNER);
  assert.equal(withCorrupt.length, 3);
  assert.equal(withCorrupt.find((cipher) => cipher.id === '22222222-2222-4222-8222-222222222222').__corruptCipherData, true);
  assert.equal(withCorrupt.find((cipher) => cipher.id === '33333333-3333-4333-8333-333333333333').__corruptCipherData, true);

  // Sync must not regress: null/array rows stay out, good row rides.
  const syncRes = await handleSync(f.req(), f.env, OWNER);
  assert.equal(syncRes.status, 200);
  const sync: any = await syncRes.json();
  assert.deepEqual(sync.ciphers.map((cipher: any) => cipher.id), ['11111111-1111-4111-8111-111111111111']);

  // favorite: only 1 / '1' / true count, in column or JSON fallback.
  const favCases: Array<[string, Record<string, unknown>, boolean]> = [
    ['f-col-1', { favorite: 1 }, true],
    ['f-col-0', { favorite: 0 }, false],
    ['f-col-2', { favorite: 2 }, false],
    ['f-col-false', { favorite: 'false' }, false],
    ['f-col-yes', { favorite: 'yes' }, false],
  ];
  for (const [id, over, expected] of favCases) {
    f.seedCipher(id, over);
    const cipher = await storage.getCipherForUser(id, OWNER);
    assert.equal(cipher?.favorite, expected, id);
  }
  // JSON fallback (legacy nullable column): same strict rule.
  const jsonFavCases: Array<[string, boolean]> = [
    ['{"login":null,"favorite":true}', true],
    ['{"login":null,"favorite":1}', true],
    ['{"login":null,"favorite":"1"}', true],
    ['{"login":null,"favorite":"false"}', false],
    ['{"login":null,"favorite":2}', false],
    ['{"login":null,"favorite":"yes"}', false],
  ];
  for (const [data, expected] of jsonFavCases) {
    const [cipher] = mapCipherRows([{
      id: 'f-json', user_id: OWNER, type: 1, folder_id: null,
      name: enc(1), notes: null, favorite: null, data, reprompt: 0,
      key: null, created_at: '2026-01-01T00:00:00.000Z',
      updated_at: '2026-01-01T00:00:00.000Z', archived_at: null, deleted_at: null,
    }]);
    assert.equal(cipher?.favorite, expected, data);
  }
  // Corrupt stub favorite follows the same rule.
  f.seedCipher('f-stub', { favorite: 'false', data: '[]' });
  const stub: any = await storage.getCipherForDelete('f-stub', OWNER);
  assert.equal(stub.favorite, false);
});

test('deep23040 B7: clamped maxAccessCount echo retains stored cap; export fallback unique', async (ctx) => {
  // Unit: the clamped wire echo of an over-limit stored cap.
  assert.deepEqual(parseMaxAccessCount(1_000_000, 2_000_000), { ok: true, value: 2_000_000 });
  assert.deepEqual(parseMaxAccessCount(999_999, 2_000_000), { ok: true, value: 999_999 });
  assert.equal(parseMaxAccessCount(1_000_001, 2_000_000).ok, false);
  assert.deepEqual(parseMaxAccessCount(1_000_000, null), { ok: true, value: 1_000_000 });
  const wire = sendToResponse({
    id: 'x', type: 0, name: enc(1), key: enc(3),
    data: JSON.stringify({ text: enc(2) }), maxAccessCount: 2_000_000,
  } as unknown as Send);
  assert.equal(wire.maxAccessCount, 1_000_000, 'response still clamps');

  // Integration: echoing the clamped value on update keeps 2,000,000;
  // a deliberate lowering still applies.
  const f = await fixture(ctx);
  const sendId = '88888888-8888-4888-8888-888888888888';
  f.seedSend(sendId, { maxAccessCount: 2_000_000 });
  let res = await handleUpdateSend(
    f.req({ name: enc(9), maxAccessCount: 1_000_000 }), f.env, OWNER, sendId);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT max_access_count AS n FROM sends WHERE id=?', sendId).n, 2_000_000);
  res = await handleUpdateSend(
    f.req({ name: enc(10), maxAccessCount: 500 }), f.env, OWNER, sendId);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT max_access_count AS n FROM sends WHERE id=?', sendId).n, 500);

  // Export ZIP: exhaust the (1)..(9999) suffixes; fallback names
  // must still be unique (registered, incrementing) — no entry lost
  // to a same-name overwrite inside the archive. (Unit-level: a
  // 10002-entry zipSync is minutes-slow in fflate, unrelated here.)
  const used = new Set<string>(['c1/a.txt']);
  for (let i = 1; i < 10000; i += 1) used.add(`c1/a (${i}).txt`);
  const first = uniqueAttachmentFileName('c1', 'a.txt', used);
  const second = uniqueAttachmentFileName('c1', 'a.txt', used);
  assert.notEqual(first.toLowerCase(), second.toLowerCase(),
    'fallback increments instead of colliding');
  assert.ok(used.has(`c1/${first}`.toLowerCase()), 'fallback registered in used');
  assert.ok(used.has(`c1/${second}`.toLowerCase()), 'second fallback registered too');
  // A long base cannot make sanitize truncation erase the counter.
  const longName = `${'x'.repeat(300)}.txt`;
  const usedLong = new Set<string>();
  const longFirst = uniqueAttachmentFileName('c1', longName, usedLong);
  assert.ok(usedLong.has(`c1/${longFirst}`.toLowerCase()));
  // Ordinary duplicate names still dedupe inside a real archive.
  const names = Object.keys(unzipSync(buildBitwardenZipBytes('{}', [
    { cipherId: 'c1', fileName: 'A.txt', bytes: new Uint8Array([1]) },
    { cipherId: 'c1', fileName: 'a.txt', bytes: new Uint8Array([2]) },
  ]))).sort();
  assert.deepEqual(names, ['attachments/c1/A.txt', 'attachments/c1/a (1).txt', 'data.json']);
});
