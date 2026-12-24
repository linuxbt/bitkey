import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync } from 'fflate';
import { handleCiphersImport } from '../src/handlers/import';
import { handleGetFolders } from '../src/handlers/folders';
import { handleUpdateSend } from '../src/handlers/sends-private';
import { parseMaxAccessCount, parseSendType } from '../src/handlers/sends-shared';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildAuditLog } from '../src/services/audit-events';
import { notifyMobilePush } from '../src/services/push-relay';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import { buildBitwardenZipBytes } from '../webapp/src/lib/export-formats';
// @ts-expect-error plain-JS validator, exported for tests
import { validateNpmrc, compareWranglerConfigs } from './validate-supply-chain.mjs';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

// D1 harness: meta.changes models D1 (total_changes delta, trigger
// writes included), per the editfix3 lesson.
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
  const accountKey = Buffer.alloc(32, 7).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'x'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, db, env, storage: new StorageService(db, accountKey) };
}

const seedCipher = (sqlite: DatabaseSync, id: string, folderId: string | null,
  data: unknown, updatedAt: string) => {
  sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
    'VALUES(?,?,?,?,?,?,0,?,0,NULL,?,?,NULL,NULL)'
  ).run(id, 'u1', 1, folderId, enc(1), enc(3),
    typeof data === 'string' ? data : JSON.stringify(data),
    '2026-01-01T00:00:00.000Z', updatedAt);
};

test('deep2520 M1: PascalCase non-array and dual-spelling import are 400', async (ctx) => {
  const { env } = await fixture(ctx);
  const post = (body: unknown) => handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }), env, 'u1');
  assert.equal((await post({ Ciphers: 'nope' })).status, 400);
  assert.equal((await post({ Folders: {} })).status, 400);
  assert.equal((await post({ ciphers: [], Ciphers: [{ type: 1 }] })).status, 400);
  assert.equal((await post({ folders: [], Folders: [] })).status, 400);
});

test('deep2520 M2: bulk move to null clears legacy JSON folder reference', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  seedCipher(sqlite, 'c1', null, { folderId: 'legacy-folder', login: null },
    '2026-01-02T00:00:00.000Z');
  const revision = await storage.bulkMoveCiphers(['c1'], null, 'u1');
  assert.ok(revision, 'move must report a change');
  const row = sqlite.prepare('SELECT folder_id, data FROM ciphers WHERE id = ?')
    .get('c1') as any;
  assert.equal(row.folder_id, null);
  assert.equal(JSON.parse(row.data).folderId, undefined);
  const cipher = await storage.getCipherForUser('c1', 'u1');
  assert.equal(cipher?.folderId ?? null, null);
  // A true no-op still does not bump.
  assert.equal(await storage.bulkMoveCiphers(['c1'], null, 'u1'), null);
});

test('deep2520 M3: targeted logout skips mobile push', async () => {
  // Relay entry point refuses targeted updates outright (no DB hit).
  await notifyMobilePush({} as Env, {
    userId: 'u1', updateType: 11, revisionDate: 'now', contextId: null,
    payload: null, targetDeviceIdentifier: 'device-1',
  });
  assert.match(read('src/durable/notifications-hub.ts'),
    /if \(!targetDeviceIdentifier && !entityUpdate\) \{\s*await notifyMobilePush/);
});

test('deep2520 M4: backup lease acquire is transactional', async () => {
  const store = new Map<string, any>();
  let chain: Promise<unknown> = Promise.resolve();
  const storage: any = {
    get: async (key: string) => {
      await new Promise((r) => setTimeout(r, 5));
      return store.get(key);
    },
    put: async (key: string, value: any) => { store.set(key, value); },
    delete: async (key: string) => { store.delete(key); },
  };
  // Model DO storage.transaction serialization.
  storage.transaction = (fn: any) => {
    const run = chain.then(() => fn(storage));
    chain = run.catch(() => undefined);
    return run;
  };
  const runner: any = new BackupTransferRunner({ storage } as any, {} as Env);
  const [a, b] = await Promise.all([
    runner.acquireJob('manual:u1'), runner.acquireJob('manual:u1'),
  ]);
  assert.equal([a, b].filter(Boolean).length, 1, 'exactly one acquire wins');
  assert.match(read('src/durable/backup-transfer-runner.ts'),
    /storage\.transaction\(async \(txn\)/);
});

test('deep2520: pagination scans past corrupt rows with exact cursor', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  seedCipher(sqlite, 'c3', null, { login: null }, '2026-01-04T00:00:00.000Z');
  seedCipher(sqlite, 'bad', null, '{corrupt', '2026-01-03T00:00:00.000Z');
  seedCipher(sqlite, 'c2', null, { login: null }, '2026-01-02T00:00:00.000Z');
  seedCipher(sqlite, 'c1', null, { login: null }, '2026-01-01T00:00:00.000Z');
  const page1 = await storage.getCiphersPageCursor('u1', false, 2, 0);
  assert.deepEqual(page1.ciphers.map((c) => c.id), ['c3', 'c2']);
  assert.notEqual(page1.nextOffset, null);
  const page2 = await storage.getCiphersPageCursor('u1', false, 2, page1.nextOffset!);
  assert.deepEqual(page2.ciphers.map((c) => c.id), ['c1']);
  assert.equal(page2.nextOffset, null);
});

test('deep2520: folder list drops legacy bad-name folders', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  sqlite.prepare('INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)')
    .run('f-good', 'u1', enc(5), 'now', '2026-01-02T00:00:00.000Z');
  sqlite.prepare('INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)')
    .run('f-bad', 'u1', 'plaintext-name', 'now', '2026-01-03T00:00:00.000Z');
  const res = await handleGetFolders(
    new Request('https://vault.test/api/folders'), env, 'u1');
  const body = await res.json() as any;
  assert.deepEqual(body.data.map((f: any) => f.id), ['f-good']);
});

test('deep2520: Send integers must be JSON numbers', () => {
  assert.equal(parseSendType('1'), null);
  assert.equal(parseSendType(1), 1);
  assert.equal(parseMaxAccessCount('5').ok, false);
  assert.equal(parseMaxAccessCount(5).ok, true);
});

test('deep2520: Send no-op update writes nothing', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const deletion = new Date(Date.now() + 7 * 86400_000).toISOString();
  const created = '2026-01-01T00:00:00.000Z';
  sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
    'VALUES(?,?,?,?,?,?,?,NULL,NULL,NULL,2,NULL,NULL,0,0,0,?,?,NULL,?)'
  ).run('s1', 'u1', 0, enc(1), enc(2),
    JSON.stringify({ text: enc(3), hidden: false }), enc(4),
    created, created, deletion);
  const res = await handleUpdateSend(new Request(
    'https://vault.test/api/sends/s1', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: 0, name: enc(1), notes: enc(2), key: enc(4),
        deletionDate: deletion, disabled: false,
        text: { text: enc(3), hidden: false },
      }),
    }), env, 'u1', 's1');
  assert.equal(res.status, 200);
  const row = sqlite.prepare('SELECT updated_at FROM sends WHERE id = ?').get('s1') as any;
  assert.equal(row.updated_at, created, 'no-op must not rewrite the row');
});

test('deep2520: audit metadata inviteId/boolean/used handling', () => {
  const inviteId = 'a'.repeat(64);
  const log = buildAuditLog({
    actorUserId: 'u1', action: 'admin.invite.create', category: 'security',
    metadata: {
      inviteId, used: true, success: 'false' as any,
      count: Number.NaN, webSession: true,
    },
  });
  const metadata = JSON.parse(log.metadata);
  assert.equal(metadata.inviteId, inviteId);
  assert.equal(metadata.used, true);
  assert.equal(metadata.success, undefined, 'string boolean dropped');
  assert.equal(metadata.count, undefined, 'NaN dropped');
  assert.equal(metadata.webSession, true);
});

test('deep2520: export zip names collide case-insensitively', () => {
  const zip = buildBitwardenZipBytes('{}', [
    { cipherId: 'c1', fileName: 'A.txt', bytes: new Uint8Array([1]) },
    { cipherId: 'c1', fileName: 'a.txt', bytes: new Uint8Array([2]) },
  ]);
  const names = Object.keys(unzipSync(zip)).sort();
  assert.deepEqual(names, ['attachments/c1/A.txt', 'attachments/c1/a (1).txt', 'data.json']);
});

test('deep2520: .npmrc values and wrangler multi-line arrays rejected', () => {
  assert.ok(validateNpmrc('audit=https://evil.example/\n').length > 0);
  assert.ok(validateNpmrc('loglevel=../../x\n').length > 0);
  assert.equal(validateNpmrc('legacy-peer-deps=true\nloglevel=warn\n').length, 0);
  const template = 'name = "x"\n[triggers]\ncrons = [ "*/5 * * * *" ]\n';
  const local = 'name = "y"\n[triggers]\ncrons = [\n  "0 * * * *",\n]\n';
  const problems = compareWranglerConfigs(template, local);
  assert.ok(problems.some((p: string) => /multi-line/.test(p)), problems.join('; '));
});

test('deep2520: frontend/SW/passkey source guards', () => {
  assert.match(read('webapp/vite.config.ts'), /shellFallback && response\.status >= 500/);
  for (const f of ['webapp/src/components/AuthViews.tsx',
    'webapp/src/components/RecoverTwoFactorPage.tsx',
    'webapp/src/components/SendsPage.tsx']) {
    assert.match(read(f), /spellcheck=\{false\}/, f);
  }
  const editor = read('webapp/src/components/vault/VaultEditor.tsx');
  assert.ok((editor.match(/autoComplete="off"/g) || []).length >= 40);
  assert.match(read('src/handlers/account-passkeys.ts'),
    /user\.apiKey = null;\n  user\.updatedAt = new Date\(\)\.toISOString\(\);\n  await storage\.saveUser\(user\);\n  await storage\.deleteAccountPasskeyCredential\(userId, credentialId\);/);
  assert.match(read('src/services/two-factor-step-up.ts'), /user\.securityStamp \|\| ''/);
  assert.match(read('scripts/bitkey-recovery.ts'), /unexpected file/);
  assert.match(read('src/services/backup-import.ts'), /liveKeyShapeOk/);
  assert.match(read('src/services/push-relay.ts'), /retried401/);
  assert.match(read('.gitignore'), /wrangler\*\.toml\.bak/);
});
