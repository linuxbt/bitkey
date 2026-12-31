import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { zipSync } from 'fflate';
import { handleCiphersImport } from '../src/handlers/import';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  createInvite, deleteExpiredActiveInvites, listInvites, markInviteUsed,
} from '../src/services/storage-admin-repo';
import { chunkRemoteAttachmentSyncItems } from '../src/handlers/backup';
import { isCanonicalBase64 } from '../src/utils/canonical-base64';
import {
  assertZipCentralDirectoryBounds, cliBackupUnzipFilter,
} from './bitkey-recovery';
import { buildRotationPayload } from '../webapp/src/lib/user-key-rotation';
import { createXaesKey, encryptStr } from '../webapp/src/lib/crypto';
import type { Env } from '../src/types';

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-at-least-32-characters-long',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, env, db };
}

const login = (seed: number) => ({
  type: 1, name: enc(seed),
  login: { username: enc(seed + 1), password: enc(seed + 2), uris: [] },
});

async function importChunk(
  env: Env, body: unknown, headers: Record<string, string> = {}
): Promise<Response> {
  return handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    }), env, 'u1');
}

test('closeout2: payload HMAC makes re-encrypted retry idempotent', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const hmac = 'a'.repeat(64);
  const headers = { 'Idempotency-Key': 'chunk-1', 'X-Import-Payload-Hmac': hmac };
  // Same plaintext chunk, different wire bytes (fresh IVs on retry).
  const first = await importChunk(env,
    { folders: [], ciphers: [login(10)], folderRelationships: [] }, headers);
  assert.equal(first.status, 200);
  const retry = await importChunk(env,
    { folders: [], ciphers: [login(40)], folderRelationships: [] }, headers);
  assert.equal(retry.status, 200);
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 1);
  // Same key, different plaintext (different HMAC) still separates.
  const other = await importChunk(env,
    { folders: [], ciphers: [login(70)], folderRelationships: [] },
    { 'Idempotency-Key': 'chunk-1', 'X-Import-Payload-Hmac': 'b'.repeat(64) });
  assert.equal(other.status, 200);
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 2);
  // Malformed HMAC header is refused, not ignored.
  const bad = await importChunk(env,
    { folders: [], ciphers: [login(90)], folderRelationships: [] },
    { 'Idempotency-Key': 'chunk-2', 'X-Import-Payload-Hmac': 'xyz' });
  assert.equal(bad.status, 400);
});

test('closeout2: folder sourceKey is one folder across chunks', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const sourceKey = 'c'.repeat(64);
  for (let chunk = 0; chunk < 3; chunk += 1) {
    const res = await importChunk(env, {
      folders: [{ name: enc(5), sourceKey }],
      ciphers: [login(10 + chunk * 10)],
      folderRelationships: [{ key: 0, value: 0 }],
    }, {
      'Idempotency-Key': `base:${chunk}`,
      'X-Import-Payload-Hmac': String(chunk).repeat(64),
    });
    assert.equal(res.status, 200);
  }
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM folders').get() as any).n, 1);
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 3);
  const folderIds = sqlite.prepare(
    'SELECT DISTINCT folder_id FROM ciphers').all() as any[];
  assert.equal(folderIds.length, 1);
  assert.ok(folderIds[0].folder_id);
});

test('closeout2: CLI zip EOCD comment forgery and filter caps', () => {
  const zip = zipSync({
    'manifest.json': new TextEncoder().encode('{}'),
    'db.enc': new Uint8Array([1, 2, 3]),
  });
  assert.doesNotThrow(() => assertZipCentralDirectoryBounds(zip));
  // Append a comment carrying a forged EOCD signature that declares
  // a zero-length comment: it does not land on EOF, so the real
  // record must win and the archive still validates.
  const forged = new Uint8Array(zip.length + 22);
  forged.set(zip);
  const view = new DataView(forged.buffer);
  // Rewrite the real EOCD comment length to cover the forged record.
  const realEocd = zip.length - 22;
  view.setUint16(realEocd + 20, 22, true);
  view.setUint32(zip.length, 0x06054b50, true);
  assert.doesNotThrow(() => assertZipCentralDirectoryBounds(forged));

  const filter = cliBackupUnzipFilter();
  assert.equal(filter({ name: 'manifest.json', originalSize: 2 }), true);
  assert.throws(
    () => filter({ name: 'manifest.json', originalSize: 2 }),
    /duplicate/);
  const totalFilter = cliBackupUnzipFilter();
  assert.throws(
    () => totalFilter({ name: 'attachments/a.bin', originalSize: 65 * 1024 * 1024 }),
    /expands beyond/);
  const manifestOnly = cliBackupUnzipFilter('manifest.json');
  assert.equal(manifestOnly({ name: 'db.enc', originalSize: 3 }), false);
  assert.equal(manifestOnly({ name: 'manifest.json', originalSize: 2 }), true);
});

test('closeout2: garbage invite expires_at is expired everywhere', async (ctx) => {
  const { sqlite, db } = await fixture(ctx);
  const insert = (code: string, expiresAt: string) => sqlite.prepare(
    "INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) VALUES(?, 'u1', NULL, ?, 'active', 'now', 'now')"
  ).run(code, expiresAt);
  insert('garbage1', 'zzz-not-a-date');
  insert('garbage2', '9999-99-99T99:99:99Z');
  insert('epochfuture', String(Math.floor(Date.now() / 1000) + 3600));
  insert('epochpast', String(Math.floor(Date.now() / 1000) - 3600));
  const active = await listInvites(db, false);
  assert.equal(active.length, 1); // legacy code migrated to its hash on read
  assert.equal(await markInviteUsed(db, 'garbage1', 'u1'), false);
  const deleted = await deleteExpiredActiveInvites(db);
  assert.equal(deleted, 3);
  const remaining = sqlite.prepare('SELECT code FROM invites').all() as any[];
  assert.equal(remaining.length, 1);
  // createInvite still works with a normal ISO expiry.
  const created = await createInvite(db, {
    code: 'fresh-code', createdBy: 'u1', usedBy: null,
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    status: 'active', createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  } as any);
  assert.equal(created, true);
});

test('closeout2: rotation strips data scalar copies, required type0 aborts', async () => {
  const oldKey = createXaesKey();
  const newKey = createXaesKey();
  const name = await encryptStr('item', oldKey.enc, oldKey.kid);
  const payload = await buildRotationPayload({
    ciphers: [{
      id: 'c1', name, notes: null, key: null,
      data: JSON.stringify({
        key: enc(3), name: enc(4), notes: enc(5),
        attachments: [{ id: 'a1', key: enc(6) }],
        login: { username: name },
      }),
    }],
    folders: [], sends: [], attachmentRows: [],
    encryptedPrivateKey: null, accountSignatures: null,
    oldKey, newKey,
  });
  const data = JSON.parse(payload.ciphers[0].data);
  assert.equal(data.key, undefined);
  assert.equal(data.name, undefined);
  assert.equal(data.notes, undefined);
  assert.equal(data.attachments, undefined);
  assert.ok(data.login.username);
  assert.notEqual(data.login.username, name);

  await assert.rejects(buildRotationPayload({
    ciphers: [{
      id: 'c2', name: '0.AAAA|BBBB', notes: null, key: null,
      data: JSON.stringify({ login: {} }),
    }],
    folders: [], sends: [], attachmentRows: [],
    encryptedPrivateKey: null, accountSignatures: null,
    oldKey, newKey,
  }), /legacy encryption format/);
});

test('closeout2: attachment sync chunks respect byte budget', () => {
  const items = [
    { sizeBytes: 40 * 1024 * 1024 },
    { sizeBytes: 40 * 1024 * 1024 },
    { sizeBytes: 1024 },
    { sizeBytes: 100 * 1024 * 1024 },
    { sizeBytes: 1024 },
  ];
  const chunks = chunkRemoteAttachmentSyncItems(items, 11);
  assert.deepEqual(chunks.map((chunk) => chunk.length), [1, 2, 1, 1]);
  const byCount = chunkRemoteAttachmentSyncItems(
    Array.from({ length: 25 }, () => ({ sizeBytes: 1 })), 11);
  assert.deepEqual(byCount.map((chunk) => chunk.length), [11, 11, 3]);
});

test('closeout2: canonical base64 table semantics unchanged', () => {
  assert.equal(isCanonicalBase64('AQID'), true);
  assert.equal(isCanonicalBase64('AQIDBA=='), true);
  assert.equal(isCanonicalBase64('AQIDBA'), false); // length % 4
  assert.equal(isCanonicalBase64('AQ-_'), false); // url alphabet
  assert.equal(isCanonicalBase64('AR=='), false); // trailing bits
  assert.equal(isCanonicalBase64('AQ=='), true);
  assert.equal(isCanonicalBase64('A==='), false);
  assert.equal(isCanonicalBase64(''), false);
});
