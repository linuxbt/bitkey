import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { handlePublicRoute } from '../src/router-public';
import { handleDeleteAccountPasskeyCredential } from '../src/handlers/account-passkeys';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { verifyExistingTwoFactorStepUp } from '../src/services/two-factor-step-up';
import type { Env, User } from '../src/types';

function database(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  const db: any = { prepare(sql: string) {
    let values: any[] = [];
    const stmt = {
      bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() {
        if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          return { success: true, results, meta: { changes: results.length } };
        }
        return { success: true, results: [], meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
      },
    };
    return stmt;
  },
  _batchQueue: Promise.resolve(),
  async batch(statements: any[]) {
    const runBatch = async () => {
    sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      sqlite.exec('COMMIT');
      return results;
    } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    };
    const queued = this._batchQueue.then(runBatch, runBatch);
    this._batchQueue = queued.catch(() => undefined);
    return queued;
  } };
  return { sqlite, db };
}

const throwingLimiter = async (): Promise<Response | null> => {
  throw new Error('rate limiter must not be consulted');
};

test('disabled icon proxy answers locally without consuming a D1 rate bucket', async () => {
  const env = { DISABLE_ICON_DOWNLOAD: '1' } as Env;
  const fallback = await handlePublicRoute(
    new Request('https://vault.test/icons/example.com/icon.png'),
    env, '/icons/example.com/icon.png', 'GET', throwingLimiter);
  assert.equal(fallback?.status, 200);
  const missing = await handlePublicRoute(
    new Request('https://vault.test/icons/example.com/icon.png?fallback=404'),
    env, '/icons/example.com/icon.png', 'GET', throwingLimiter);
  assert.equal(missing?.status, 404);
  // Proxy enabled: the bucket is consulted (and may block).
  let consulted = false;
  const blocked = await handlePublicRoute(
    new Request('https://vault.test/icons/example.com/icon.png'),
    { DISABLE_ICON_DOWNLOAD: '0' } as Env, '/icons/example.com/icon.png', 'GET',
    async () => { consulted = true; return new Response('slow down', { status: 429 }); });
  assert.equal(consulted, true);
  assert.equal(blocked?.status, 429);
});

test('cheap static public reads do not write D1 rate buckets', async () => {
  for (const path of [
    '/config', '/api/config', '/api/version',
    '/fill-assist/manifest.json', '/fill-assist/forms.v1.json',
    '/v1/assetlinks:check',
  ]) {
    const response = await handlePublicRoute(
      new Request('https://vault.test' + path), {} as Env, path, 'GET', throwingLimiter);
    assert.equal(response?.status, 200, path);
    assert.match(response?.headers.get('Cache-Control') || '', /public/, path);
  }
  // web-bootstrap reads account state from D1, so it keeps its bucket.
  const blocked = await handlePublicRoute(
    new Request('https://vault.test/api/web-bootstrap'), {} as Env,
    '/api/web-bootstrap', 'GET',
    async () => new Response('slow down', { status: 429 }));
  assert.equal(blocked?.status, 429);
});

test('.gitignore covers recovery private keys and backup packages', () => {
  const lines = readFileSync(new URL('../.gitignore', import.meta.url), 'utf8')
    .split('\n').map((line) => line.trim());
  for (const pattern of [
    '*.key', '*.pem', '*.bitkey', 'backup-private*.json',
    'bitkey_backup*.zip', 'nodewarden_backup*.zip', '*_backup_*.zip',
  ]) {
    assert.ok(lines.includes(pattern), pattern);
  }
});

test('deleting a login passkey rotates the stamp and clears sessions', async ctx => {
  const user = {
    id: 'owner', email: 'owner@example.test', status: 'active',
    securityStamp: 'old-stamp', masterPasswordHash: 'stored',
  } as User;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialById', async () => ({ purpose: 'login' }));
  ctx.mock.method(StorageService.prototype, 'deleteAccountPasskeyCredential', async () => true);
  const save = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  const refresh = ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 2);
  const trusted = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  const response = await handleDeleteAccountPasskeyCredential(
    new Request('https://vault.test/api/webauthn/cred-1', {
      method: 'DELETE', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'proof' }),
    }), {} as Env, user.id, 'cred-1', user);
  assert.equal(response.status, 200);
  assert.notEqual(user.securityStamp, 'old-stamp');
  assert.equal(save.mock.callCount(), 1);
  assert.equal(refresh.mock.callCount(), 1);
  assert.equal(trusted.mock.callCount(), 1);
});

test('deleting a missing login passkey is idempotent and does not revoke sessions', async ctx => {
  const user = {
    id: 'owner', email: 'owner@example.test', status: 'active',
    securityStamp: 'old-stamp', masterPasswordHash: 'stored',
  } as User;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialById', async () => null);
  ctx.mock.method(StorageService.prototype, 'deleteAccountPasskeyCredential', async () => false);
  const refresh = ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const response = await handleDeleteAccountPasskeyCredential(
    new Request('https://vault.test/api/webauthn/nope', {
      method: 'DELETE', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'proof' }),
    }), {} as Env, user.id, 'nope', user);
  assert.equal(response.status, 200);
  assert.equal(user.securityStamp, 'old-stamp');
  assert.equal(refresh.mock.callCount(), 0);
});

test('authenticated master-password checks use the separated 5/hour account budget row (deep360 #33)', async ctx => {
  const { sqlite, db } = database(ctx);
  const env = { DB: db } as Env;
  const auth = new AuthService(env);
  const storedHash = await auth.hashPasswordServer('correct-client-hash');
  const email = 'owner@example.test';
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`password:${email}`));
  const key = 'account:login:password:' +
    [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('') + ':auth';
  const attempts = () => Number(
    (sqlite.prepare('SELECT attempts FROM login_attempts_ip WHERE ip = ?').get(key) as any)?.attempts ?? 0);

  // One retained failure, then a success refunds only its own reservation.
  sqlite.prepare('INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 1, NULL, ?)').run(key, Date.now());
  assert.equal(await auth.verifyPassword('correct-client-hash', storedHash, email, 'owner'), true);
  assert.equal(attempts(), 1);
  // A failure is retained against the authenticated budget.
  assert.equal(await auth.verifyPassword('wrong-hash', storedHash, email, 'owner'), false);
  assert.equal(attempts(), 2);
  // Budget exhausted (5 retained): even the correct password is refused,
  // and no separate master-password bucket is written.
  sqlite.prepare('UPDATE login_attempts_ip SET attempts = 5, updated_at = ? WHERE ip = ?')
    .run(Date.now(), key);
  assert.equal(await auth.verifyPassword('correct-client-hash', storedHash, email, 'owner'), false);
  const buckets = sqlite.prepare(
    "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key LIKE 'master-password:%'").all();
  assert.deepEqual(buckets, []);
});

test('schema version is bumped and migration adds factor_state to existing installs', async ctx => {
  const storageSource = readFileSync(new URL('../src/services/storage.ts', import.meta.url), 'utf8');
  assert.match(storageSource, /STORAGE_SCHEMA_VERSION = '2026-12-27-deep115440'/);
  const { sqlite, db } = database(ctx);
  // Pre-bump install: webauthn_challenges without factor_state.
  sqlite.exec(`CREATE TABLE webauthn_challenges (
    challenge_hash TEXT PRIMARY KEY, scope TEXT NOT NULL, user_id TEXT,
    expires_at INTEGER NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL)`);
  await ensureStorageSchema(db);
  const columns = (sqlite.prepare('PRAGMA table_info(webauthn_challenges)').all() as any[])
    .map((row) => row.name);
  assert.ok(columns.includes('factor_state'));
  // Idempotent: a second run (fresh isolate after upgrade) must not throw.
  await ensureStorageSchema(db);
});

test('failed step-up proof writes an audit event, success does not', async ctx => {
  const { db } = database(ctx);
  const env = { DB: db } as Env;
  const user = {
    id: 'owner', email: 'owner@example.test', status: 'active',
    totpSecret: 'JBSWY3DPEHPK3PXP',
    totpRecoveryCode: 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567',
  } as User;
  const audits: any[] = [];
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async (entry: any) => { audits.push(entry); });
  const storage = new StorageService(db);
  assert.equal(await verifyExistingTwoFactorStepUp(env, storage, user, { recoveryCode: 'wrong' }), false);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].action, 'account.two_factor.step_up.failed');
  assert.equal(audits[0].actorUserId, 'owner');
  assert.equal(await verifyExistingTwoFactorStepUp(
    env, storage, user, { recoveryCode: user.totpRecoveryCode }), true);
  assert.equal(audits.length, 1);
});
