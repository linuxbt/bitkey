import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { saveCipher } from '../src/services/storage-cipher-repo';
import { updateDeviceKeys } from '../src/services/storage-device-repo';
import {
  handleDeleteCipherCompat,
  handlePermanentDeleteCipher,
  purgeExpiredTrash,
  validateCipherEncryptedFieldsForCompatibility,
} from '../src/handlers/ciphers';
import { AuthService } from '../src/services/auth';
import type { Cipher, Env } from '../src/types';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at) VALUES('owner','owner@example.test','verifier','key',1,6,256,4,'stamp','now','now')").run();
  const safeBind = (stmt: D1PreparedStatement, ...values: any[]) => stmt.bind(...values.map((v) => v === undefined ? null : v));
  const env = { DB: db, JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''), ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join('') } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  return { sqlite, db, safeBind, env };
}

const cipher = (over: Partial<Cipher> = {}): Cipher => ({
  id: 'cipher-1', userId: 'owner', type: 1, folderId: null, name: '2.AAAA|BBBB|CCCC', notes: null,
  favorite: false, reprompt: 0, key: null, createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z', archivedAt: null, deletedAt: null,
  login: { username: '2.AAAA|BBBB|CCCC' }, ...over,
} as Cipher);

const req = () => new Request('https://vault.example.test/api/ciphers/cipher-1', { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ masterPasswordHash: 'proof-hash' }) });

test('DELETE retry never escalates soft delete to permanent delete', async (ctx) => {
  const f = await fixture(ctx);
  await saveCipher(f.db, f.safeBind, cipher());
  const first = await handleDeleteCipherCompat(req(), f.env, 'owner', 'cipher-1');
  assert.equal(first.status, 200);
  assert.ok(f.sqlite.prepare("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").get().deleted_at);
  const retry = await handleDeleteCipherCompat(req(), f.env, 'owner', 'cipher-1');
  assert.equal(retry.status, 200);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n, 1);
});

test('permanent delete requires trash first', async (ctx) => {
  const f = await fixture(ctx);
  await saveCipher(f.db, f.safeBind, cipher());
  const active = await handlePermanentDeleteCipher(req(), f.env, 'owner', 'cipher-1');
  assert.equal(active.status, 400);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n, 1);
  await handleDeleteCipherCompat(req(), f.env, 'owner', 'cipher-1');
  const trashed = await handlePermanentDeleteCipher(
    new Request('https://vault.example.test/api/ciphers/cipher-1/delete', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'proof-hash' }),
    }), f.env, 'owner', 'cipher-1');
  assert.equal(trashed.status, 204);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n, 0);
});

test('trash purge removes only items older than 30 days', async (ctx) => {
  const f = await fixture(ctx);
  await saveCipher(f.db, f.safeBind, cipher({ id: 'old', deletedAt: '2026-01-01T00:00:00.000Z' }));
  await saveCipher(f.db, f.safeBind, cipher({ id: 'fresh', deletedAt: '2026-02-20T00:00:00.000Z' }));
  await saveCipher(f.db, f.safeBind, cipher({ id: 'active' }));
  const purged = await purgeExpiredTrash(f.env, new Date('2026-02-25T00:00:00.000Z'));
  assert.equal(purged, 1);
  const ids = f.sqlite.prepare('SELECT id FROM ciphers ORDER BY id').all().map((r: any) => r.id);
  assert.deepEqual(ids, ['active', 'fresh']);
});

test('PascalCase card/identity plaintext is rejected', async () => {
  const bad = cipher({ type: 3, login: null, card: { Number: '4111111111111111', Code: '123' } } as any);
  assert.match(validateCipherEncryptedFieldsForCompatibility(bad) ?? '', /Card number/);
  const badIdentity = cipher({ type: 4, login: null, identity: { Ssn: '123-45-6789' } } as any);
  assert.match(validateCipherEncryptedFieldsForCompatibility(badIdentity) ?? '', /Identity ssn/);
});

test('device trust CAS prevents resurrecting cleared material', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO devices(user_id,device_identifier,name,type,session_stamp,encrypted_user_key,encrypted_public_key,encrypted_private_key,created_at,updated_at) VALUES('owner','dev-1','d',1,'stamp','old-user','old-pub','old-priv','now','now')"
  ).run();
  const expected = { encryptedUserKey: 'old-user', encryptedPublicKey: 'old-pub', encryptedPrivateKey: 'old-priv' };
  // Concurrent clear wins first.
  assert.equal(await updateDeviceKeys(f.db, 'owner', 'dev-1',
    { encryptedUserKey: null, encryptedPublicKey: null, encryptedPrivateKey: null }, expected), true);
  // Stale write-back with the old expected snapshot must fail.
  assert.equal(await updateDeviceKeys(f.db, 'owner', 'dev-1',
    { encryptedUserKey: 'old-user', encryptedPublicKey: 'old-pub', encryptedPrivateKey: 'old-priv' }, expected), false);
  const row = f.sqlite.prepare("SELECT encrypted_user_key FROM devices WHERE device_identifier='dev-1'").get();
  assert.equal(row.encrypted_user_key, null);
});
