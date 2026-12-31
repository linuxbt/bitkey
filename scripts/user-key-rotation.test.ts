import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRotateUserKey, handleRotationSnapshot } from '../src/handlers/user-key-rotation';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  createXaesKey, decryptStr, encodeXaesKey, encryptBw, encryptStr, unwrapXaesKey,
} from '../webapp/src/lib/crypto';
import { buildRotationPayload } from '../webapp/src/lib/user-key-rotation';

const VALID_WRAPPED_KEY = `2.${'A'.repeat(22)}==|${'A'.repeat(107)}=|${'A'.repeat(43)}=`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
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
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const env: any = {
    DB: db,
    JWT_SECRET: Buffer.alloc(48, 7).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64'),
  };
  const auth = new AuthService(env);
  const storedHash = await auth.hashPasswordServer('correct-client-hash');
  sqlite.prepare(
    `INSERT INTO users(id,email,master_password_hash,key,private_key,kdf_type,
       kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,
       api_key,created_at,updated_at)
     VALUES('owner','owner@example.test',?,'old-wrapped-key',NULL,1,6,256,4,
       'stamp-1','admin','active','api-key-1','now','now')`,
  ).run(storedHash);
  return { sqlite, env };
}

test('user key rotation: old key cannot decrypt new data, sessions revoked', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const oldKey = createXaesKey();
  const newKey = createXaesKey();
  const itemKey = createXaesKey();
  const cipherKey = await encryptBw(encodeXaesKey(itemKey.enc, itemKey.kid, false), oldKey.enc, oldKey.kid, 'coseKey');
  const itemName = await encryptStr('item-secret-name', itemKey.enc, itemKey.kid);
  const directName = await encryptStr('direct-secret', oldKey.enc, oldKey.kid);
  const folderName = await encryptStr('folder-secret', oldKey.enc, oldKey.kid);
  const sendRaw = new Uint8Array(16).fill(3);
  const sendKey = await encryptBw(sendRaw, oldKey.enc, oldKey.kid, 'bytes');
  sqlite.prepare(
    `INSERT INTO ciphers(id,user_id,type,name,notes,data,key,created_at,updated_at)
     VALUES('c1','owner',1,?,NULL,?,?,'now','now')`,
  ).run(itemName, JSON.stringify({ login: { username: directName } }), cipherKey);
  sqlite.prepare(
    `INSERT INTO folders(id,user_id,name,created_at,updated_at)
     VALUES('f1','owner',?,'now','now')`,
  ).run(folderName);
  sqlite.prepare(
    `INSERT INTO sends(id,user_id,type,name,notes,data,key,deletion_date,created_at,updated_at)
     VALUES('s1','owner',0,?,NULL,'{}',?,'2999-01-01','now','now')`,
  ).run(await encryptStr('send-secret', oldKey.enc, oldKey.kid), sendKey);
  sqlite.prepare(
    `INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key)
     VALUES('a1','c1',?,1,'1 B',?)`,
  ).run(
    await encryptStr('file-secret.txt', itemKey.enc, itemKey.kid),
    await encryptBw(encodeXaesKey(itemKey.enc, itemKey.kid, false), itemKey.enc, itemKey.kid, 'coseKey'),
  );
  sqlite.prepare(
    `INSERT INTO refresh_tokens(token,user_id,device_identifier,expires_at,created_at)
     VALUES('rt1','owner','dev',4102444800000,0)`,
  ).run();
  sqlite.prepare(
    `INSERT INTO devices(user_id,device_identifier,name,type,encrypted_user_key,created_at,updated_at)
     VALUES('owner','dev','phone',1,'old-device-wrap','now','now')`,
  ).run();

  const snapshotResponse = await handleRotationSnapshot(
    new Request('https://example.test/snapshot'), env, 'owner');
  assert.equal(snapshotResponse.status, 200);
  const snapshot = await snapshotResponse.json() as any;
  const payload = await buildRotationPayload({
    ciphers: snapshot.ciphers,
    folders: snapshot.folders,
    sends: snapshot.sends,
    attachmentRows: snapshot.attachments,
    encryptedPrivateKey: snapshot.encryptedPrivateKey,
    accountSignatures: snapshot.accountSignatures,
    oldKey,
    newKey,
  });
  const body = {
    masterPasswordHash: 'correct-client-hash',
    expectedRevision: snapshot.revision,
    newKey: VALID_WRAPPED_KEY,
    ciphers: payload.ciphers,
    folders: payload.folders,
    sends: payload.sends,
    attachments: payload.attachments,
  };
  const response = await handleRotateUserKey(new Request(
    'https://example.test/rotate',
    { method: 'POST', body: JSON.stringify(body) },
  ), env, 'owner');
  assert.equal(response.status, 200, await response.clone().text());

  const cipher = sqlite.prepare('SELECT * FROM ciphers WHERE id = ?').get('c1') as any;
  // Item-key field untouched, item key rewrapped to the new user key.
  assert.equal(cipher.name, itemName);
  const unwrapped = await unwrapXaesKey(cipher.key, newKey.enc, newKey.kid);
  assert.deepEqual(Buffer.from(unwrapped.enc), Buffer.from(itemKey.enc));
  await assert.rejects(unwrapXaesKey(cipher.key, oldKey.enc, oldKey.kid));
  // Direct user-key field re-encrypted: new key reads, old cannot.
  const data = JSON.parse(cipher.data);
  assert.equal(await decryptStr(data.login.username, newKey.enc, newKey.kid), 'direct-secret');
  await assert.rejects(decryptStr(data.login.username, oldKey.enc, oldKey.kid));
  const folder = sqlite.prepare('SELECT * FROM folders WHERE id = ?').get('f1') as any;
  assert.equal(await decryptStr(folder.name, newKey.enc, newKey.kid), 'folder-secret');
  await assert.rejects(decryptStr(folder.name, oldKey.enc, oldKey.kid));
  const user = sqlite.prepare('SELECT * FROM users WHERE id = ?').get('owner') as any;
  assert.equal(user.key, VALID_WRAPPED_KEY);
  assert.notEqual(user.security_stamp, 'stamp-1');
  assert.equal(user.api_key, null);
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM refresh_tokens').get() as any).n, 0);
  const device = sqlite.prepare('SELECT * FROM devices WHERE user_id = ?').get('owner') as any;
  assert.equal(device.encrypted_user_key, null);
});

test('user key rotation: partial set and stale revision are refused atomically', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  sqlite.prepare(
    `INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at)
     VALUES('c1','owner',1,'n','{}','now','now')`,
  ).run();
  const snapshot = await (await handleRotationSnapshot(
    new Request('https://example.test/snapshot'), env, 'owner')).json() as any;
  const partial = await handleRotateUserKey(new Request(
    'https://example.test/rotate',
    {
      method: 'POST',
      body: JSON.stringify({
        masterPasswordHash: 'correct-client-hash',
        expectedRevision: snapshot.revision,
        newKey: VALID_WRAPPED_KEY,
        ciphers: [], folders: [], sends: [], attachments: [],
      }),
    },
  ), env, 'owner');
  assert.equal(partial.status, 409);
  const stale = await handleRotateUserKey(new Request(
    'https://example.test/rotate',
    {
      method: 'POST',
      body: JSON.stringify({
        masterPasswordHash: 'correct-client-hash',
        expectedRevision: '2000-01-01T00:00:00.000Z',
        newKey: VALID_WRAPPED_KEY,
        ciphers: [{ id: 'c1', name: 'n2', notes: null, data: '{}', key: null }],
        folders: [], sends: [], attachments: [],
      }),
    },
  ), env, 'owner');
  assert.equal(stale.status, 409);
  const user = sqlite.prepare('SELECT key FROM users WHERE id = ?').get('owner') as any;
  assert.equal(user.key, 'old-wrapped-key');
  const cipher = sqlite.prepare('SELECT name FROM ciphers WHERE id = ?').get('c1') as any;
  assert.equal(cipher.name, 'n');
});
