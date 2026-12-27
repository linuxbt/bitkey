import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';

import { ACCOUNT_KDF } from '../shared/kdf';
import worker from '../src/index';
import { handleSetKeys } from '../src/handlers/accounts';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

// Regression tests for deep360 group 5 (config / CI / auth residue):
// MH1 scheduled deletion work gated on secrets + completed setup;
// 29  dual KV+R2 binding allowed (warning) by the config-drift gate;
// 30  workers_dev/preview_urls compared, pinned IDs enforced locally;
// 31  recovery-rehearsal trust-anchor order documented;
// 35  signed key-pair rotation with fresh signatures + stale wrapping
//     invalidation (trusted devices, passkey PRF);
// 36  lockfile peer edges version-bound (peer-only packages cannot
//     enter the graph at an arbitrary version);
// 37  2FA failures and recovery-code factor stripping audit-logged
//     without recording secret material.

// @ts-expect-error plain .mjs validator, imported for its exported checks
const validator = await import('./validate-supply-chain.mjs');
const { compareWranglerConfigs, validateLockfilePackages } = validator as {
  compareWranglerConfigs: (
    template: string,
    local: string,
    label?: string,
    options?: { requirePinnedIds?: boolean; warnings?: string[] }
  ) => string[];
  validateLockfilePackages: (packages: unknown, overrides?: unknown) => string[];
};

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

function makeDb(sqlite: DatabaseSync) {
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*SELECT\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: results.length } };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  return {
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
  } as any;
}

const count = (sqlite: DatabaseSync, sql: string, ...args: any[]) =>
  Number((sqlite.prepare(sql).get(...args) as any).n);

/* ---------------- MH1: scheduled gate ---------------- */

test('MH1: scheduled purges skip until secrets are set and setup is complete', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = makeDb(sqlite);
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const past = new Date(Date.now() - 40 * 86_400_000).toISOString();
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at,deleted_at) VALUES('trashed','u1',1,'n','{}',?,?,?)"
  ).run(past, past, past);
  sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('expired','u1',0,'n','{}','k',?,?,?)"
  ).run(past, past, past);

  const doStub = {
    idFromName: (name: string) => name,
    get: () => ({ fetch: async () => Response.json({ token: 'test-lease' }) }),
  };
  const baseEnv = {
    DB: db,
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    NOTIFICATIONS_HUB: doStub,
    BACKUP_TRANSFER_RUNNER: doStub,
  } as unknown as Env;
  const runScheduled = async (env: Env) => {
    const pending: Promise<unknown>[] = [];
    await worker.scheduled({ scheduledTime: Math.floor(Date.now() / 3_600_000) * 3_600_000 } as any, env, { waitUntil: (p: Promise<unknown>) => pending.push(p) } as any);
    await Promise.all(pending);
    return pending.length;
  };
  const rowsLeft = () =>
    count(sqlite, "SELECT COUNT(*) AS n FROM ciphers WHERE id='trashed'") +
    count(sqlite, "SELECT COUNT(*) AS n FROM sends WHERE id='expired'");

  // Cron is live from the first deploy: no JWT_SECRET yet -> no deletes.
  assert.equal(await runScheduled({ ...baseEnv, JWT_SECRET: '' } as Env), 0);
  assert.equal(rowsLeft(), 2, 'missing JWT_SECRET: nothing purged');
  // Weak secret: the router would refuse to serve; cron must not delete.
  assert.equal(await runScheduled({ ...baseEnv, JWT_SECRET: 'short' } as Env), 0);
  assert.equal(rowsLeft(), 2, 'weak JWT_SECRET: nothing purged');
  // Secrets fine but first-administrator setup not completed.
  const readyEnv = { ...baseEnv, JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join('') } as Env;
  assert.equal(await runScheduled(readyEnv), 0);
  assert.equal(rowsLeft(), 2, 'setup incomplete: nothing purged');

  // Setup completed (first administrator registered): the next tick
  // drains the backlog.
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','o@example.test','x','k',1,6,256,4,'stamp','admin','active',?,?)"
  ).run(past, past);
  sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  assert.ok(await runScheduled(readyEnv) > 0, 'scheduled work runs after setup');
  assert.equal(rowsLeft(), 0, 'expired trash/Send purged once setup is complete');
});

/* ---------------- 29/30: config drift ---------------- */

const templateToml = read('wrangler.kv.toml');
const pinnedLocal = (extra = '') => templateToml
  .replace('# database_id = "REPLACE_WITH_YOUR_EXISTING_DATABASE_ID"',
    'database_id = "11111111-2222-3333-4444-555555555555"')
  .replace('# id = "REPLACE_WITH_YOUR_EXISTING_KV_NAMESPACE_ID"',
    'id = "0123456789abcdef0123456789abcdef"') + extra;
const r2Block = '\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "bitkey-files"\n';

test('29: dual KV+R2 binding passes config drift with a migration warning', () => {
  const warnings: string[] = [];
  const problems = compareWranglerConfigs(templateToml, pinnedLocal(r2Block), 'wrangler.my.toml', {
    requirePinnedIds: true,
    warnings,
  });
  assert.deepEqual(problems, [], 'dual-bound local config must not block deploy:local');
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /migration state/);

  // Binding neither still fails.
  const neither = pinnedLocal().replace(/\[\[kv_namespaces\]\][\s\S]*?(?=\n\[\[migrations\]\])/, '');
  const neitherProblems = compareWranglerConfigs(templateToml, neither, 'wrangler.my.toml', {
    requirePinnedIds: true,
    warnings: [],
  });
  assert.ok(neitherProblems.some((p) => /must bind ATTACHMENTS_KV/.test(p)), neitherProblems.join('; '));

  // Dropping a binding the template still has is drift, not migration.
  const dualTemplate = templateToml + r2Block;
  const dropped = compareWranglerConfigs(dualTemplate, pinnedLocal(), 'wrangler.my.toml', {
    requirePinnedIds: true,
    warnings: [],
  });
  assert.ok(dropped.some((p) => /dual KV\+R2/.test(p)), dropped.join('; '));
});

test('30: workers_dev/preview_urls drift and unpinned local IDs fail', () => {
  const drifted = pinnedLocal().replace('workers_dev = false', 'workers_dev = true');
  const problems = compareWranglerConfigs(templateToml, drifted, 'wrangler.my.toml', {
    requirePinnedIds: true,
    warnings: [],
  });
  assert.ok(problems.some((p) => /workers_dev/.test(p)), problems.join('; '));

  const previewDrift = pinnedLocal().replace('preview_urls = false', 'preview_urls = true');
  assert.ok(
    compareWranglerConfigs(templateToml, previewDrift, 'wrangler.my.toml', { requirePinnedIds: true })
      .some((p) => /preview_urls/.test(p))
  );

  // Unpinned local copy (template copied verbatim): both IDs missing.
  const unpinned = compareWranglerConfigs(templateToml, templateToml, 'wrangler.my.toml', {
    requirePinnedIds: true,
    warnings: [],
  });
  assert.ok(unpinned.some((p) => /database_id/.test(p)), unpinned.join('; '));
  assert.ok(unpinned.some((p) => /kv_namespaces.*no pinned id/.test(p)), unpinned.join('; '));

  // Placeholder IDs do not count as pinned.
  const placeholder = templateToml
    .replace('# database_id =', 'database_id =')
    .replace('# id =', 'id =');
  const placeholderProblems = compareWranglerConfigs(templateToml, placeholder, 'wrangler.my.toml', {
    requirePinnedIds: true,
    warnings: [],
  });
  assert.ok(placeholderProblems.some((p) => /database_id/.test(p)), placeholderProblems.join('; '));

  // Templates themselves carry no IDs and must still compare clean.
  assert.deepEqual(compareWranglerConfigs(templateToml, read('wrangler.toml'), 'wrangler.toml', { warnings: [] }), []);
  // A correctly pinned local copy is clean.
  assert.deepEqual(
    compareWranglerConfigs(templateToml, pinnedLocal(), 'wrangler.my.toml', { requirePinnedIds: true, warnings: [] }),
    []
  );
});

/* ---------------- 36: peer graph binding ---------------- */

const integrity = 'sha512-' + Buffer.alloc(64, 9).toString('base64');
const pkgEntry = (name: string, version: string, extra: Record<string, unknown> = {}) => ({
  version,
  resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`,
  integrity: 'sha512-' + Buffer.from(name + version).toString('base64').padEnd(88, 'A').slice(0, 86) + '==',
  ...extra,
});

test('36: peer-only package is bound to the declared peer range', () => {
  const graph = (peerVersion: string, meta?: unknown) => ({
    '': { name: 'root', version: '1.0.0', dependencies: { host: '^1.0.0' } },
    'node_modules/host': pkgEntry('host', '1.0.0', {
      peerDependencies: { plugin: '^2.0.0' },
      ...(meta ? { peerDependenciesMeta: meta } : {}),
    }),
    'node_modules/plugin': pkgEntry('plugin', peerVersion),
  });
  // In-range peer: clean (integrity differs per package above).
  const ok = validateLockfilePackages(graph('2.3.0'));
  assert.deepEqual(ok.filter((p: string) => /peerDependencies|outside the dependency graph/.test(p)), [], ok.join('; '));
  // Out-of-range peer-only entry: previously entered the graph unchecked.
  const bad = validateLockfilePackages(graph('9.9.9'));
  assert.ok(
    bad.some((p: string) => /peerDependencies\.plugin@\^2\.0\.0 is bound to node_modules\/plugin@9\.9\.9/.test(p)),
    bad.join('; ')
  );
  // Missing non-optional peer: incomplete graph.
  const missing = graph('2.0.0') as Record<string, unknown>;
  delete missing['node_modules/plugin'];
  assert.ok(
    validateLockfilePackages(missing).some((p: string) => /peerDependencies\.plugin.*no lockfile entry/.test(p))
  );
  // Missing optional peer: tolerated; present-but-out-of-range optional: not.
  const optionalMissing = graph('2.0.0', { plugin: { optional: true } }) as Record<string, unknown>;
  delete optionalMissing['node_modules/plugin'];
  assert.deepEqual(
    validateLockfilePackages(optionalMissing).filter((p: string) => /peerDependencies/.test(p)),
    []
  );
  const optionalBad = validateLockfilePackages(graph('9.9.9', { plugin: { optional: true } }));
  assert.ok(optionalBad.some((p: string) => /peerDependencies\.plugin/.test(p)), optionalBad.join('; '));
  void integrity;
});

/* ---------------- 35: key rotation residue ---------------- */

const encoded = (byte: number, length = 1800) => Buffer.alloc(length, byte).toString('base64');
const signatures = (byte: number) => ({
  wrappedSigningKey: '7.' + encoded(byte),
  verifyingKey: encoded(byte + 1),
  signedPublicKey: encoded(byte + 2),
  securityState: encoded(byte + 3),
});

async function accountsFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = makeDb(sqlite);
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
  } as unknown as Env;
  const clientHash = Buffer.alloc(32, 7).toString('base64');
  const verifier = await new AuthService(env).hashPasswordServer(clientHash);
  const oldPrivate = '7.' + Buffer.alloc(80, 3).toString('base64');
  const oldPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
  const oldPublic = Buffer.from(await crypto.subtle.exportKey('spki', oldPair.publicKey)).toString('base64');
  sqlite.prepare(
    'INSERT INTO users(id,email,master_password_hash,key,private_key,public_key,account_signatures,' +
    'kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,api_key,created_at,updated_at) ' +
    "VALUES('owner','owner@example.test',?, 'wrapped-old', ?, ?, ?, 1,6,256,4,'stamp-owner','admin','active','api-old'," +
    "'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
  ).run(verifier, oldPrivate, oldPublic, JSON.stringify(signatures(10)));
  // Stale wrappings of the old user key: trusted device + passkey PRF.
  sqlite.prepare(
    'INSERT INTO devices(user_id,device_identifier,name,type,encrypted_user_key,encrypted_public_key,encrypted_private_key,created_at,updated_at) ' +
    "VALUES('owner','dev-a','A',1,'old-uk','old-pub','old-priv','2026-01-01','2026-01-01')"
  ).run();
  sqlite.prepare(
    'INSERT INTO webauthn_credentials(id,user_id,purpose,name,public_key,credential_id,encrypted_user_key,' +
    'encrypted_public_key,encrypted_private_key,encrypted_direct_user_key,mlkem_public_key,' +
    'mlkem_encrypted_private_key,mlkem_encrypted_user_key,supports_prf,created_at,updated_at) ' +
    "VALUES('cred-1','owner','login','Key','pk','cred-id-1','old-uk','old-pub','old-priv','7.old-direct'," +
    "'mlkem-pub','mlkem-priv','mlkem-uk',1,'2026-01-01','2026-01-01')"
  ).run();
  const post = (body: Record<string, unknown>) => handleSetKeys(new Request('https://vault.example.test/api/accounts/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: clientHash, ...body }),
  }), env, 'owner');
  return { sqlite, env, post, oldPrivate, oldPublic };
}

test('35: signed pair rotates atomically with fresh signatures; stale wrappings cleared', async (ctx) => {
  const f = await accountsFixture(ctx);
  const newPrivate = '7.' + Buffer.alloc(80, 5).toString('base64');
  const newPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
  const newPublic = Buffer.from(await crypto.subtle.exportKey('spki', newPair.publicKey)).toString('base64');

  // Pair change keeping old signatures: refused, nothing changes.
  assert.equal((await f.post({ encryptedPrivateKey: newPrivate, publicKey: newPublic })).status, 400);
  // Re-submitting the old signatures with a new pair: refused.
  assert.equal((await f.post({
    encryptedPrivateKey: newPrivate, publicKey: newPublic, signatures: signatures(10),
  })).status, 400);
  let row = f.sqlite.prepare('SELECT private_key, public_key FROM users WHERE id=?').get('owner') as any;
  assert.equal(row.private_key, f.oldPrivate);

  // Atomic rotation with fresh signatures: accepted.
  const fresh = signatures(40);
  const resp = await f.post({ encryptedPrivateKey: newPrivate, publicKey: newPublic, signatures: fresh });
  assert.equal(resp.status, 200, await resp.clone().text().catch(() => ''));
  row = f.sqlite.prepare(
    'SELECT private_key, public_key, account_signatures, security_stamp, api_key FROM users WHERE id=?'
  ).get('owner') as any;
  assert.equal(row.private_key, newPrivate);
  assert.equal(row.public_key, newPublic);
  assert.deepEqual(JSON.parse(row.account_signatures), fresh);
  assert.notEqual(row.security_stamp, 'stamp-owner');
  assert.equal(row.api_key, null);

  // Old wrappings are gone: trusted device and passkey PRF copies.
  const device = f.sqlite.prepare('SELECT * FROM devices WHERE user_id=?').get('owner') as any;
  assert.equal(device.encrypted_user_key, null);
  assert.equal(device.encrypted_public_key, null);
  assert.equal(device.encrypted_private_key, null);
  const cred = f.sqlite.prepare('SELECT * FROM webauthn_credentials WHERE id=?').get('cred-1') as any;
  for (const col of ['encrypted_user_key', 'encrypted_public_key', 'encrypted_private_key',
    'encrypted_direct_user_key', 'mlkem_public_key', 'mlkem_encrypted_private_key', 'mlkem_encrypted_user_key']) {
    assert.equal(cred[col], null, `${col} cleared`);
  }
  // The passkey credential itself survives for login/2FA.
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM webauthn_credentials'), 1);
});

test('35: wrapped-key change on a signed account without fresh signatures is refused', async (ctx) => {
  const f = await accountsFixture(ctx);
  const wrapped = '2.' + 'A'.repeat(22) + '==|' + 'B'.repeat(107) + '=|' + 'C'.repeat(43) + '=';
  assert.equal((await f.post({ key: wrapped })).status, 400);
  const row = f.sqlite.prepare('SELECT key FROM users WHERE id=?').get('owner') as any;
  assert.equal(row.key, 'wrapped-old');
});

/* ---------------- 37: 2FA audit ---------------- */

test('37: bad 2FA and recovery-code stripping are audit-logged without secrets', async (ctx) => {
  resetAuditSamplingForTests();
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(`
    CREATE TABLE users(id TEXT PRIMARY KEY, security_stamp TEXT, status TEXT, totp_secret TEXT,
      totp_recovery_code TEXT, yubikey_key1 TEXT, yubikey_key2 TEXT, yubikey_key3 TEXT,
      yubikey_key4 TEXT, yubikey_key5 TEXT, yubikey_nfc INTEGER, api_key TEXT, updated_at TEXT);
    INSERT INTO users VALUES('owner','stamp-1','active','sealed','sealed',NULL,NULL,NULL,NULL,NULL,0,'api','before');
    CREATE TABLE webauthn_credentials(id TEXT PRIMARY KEY, user_id TEXT, purpose TEXT, credential_id TEXT, created_at TEXT);
    CREATE TABLE refresh_tokens(token TEXT, user_id TEXT, security_stamp TEXT);
    CREATE TABLE devices(user_id TEXT, device_identifier TEXT, push_token TEXT, push_uuid TEXT);
    CREATE TABLE trusted_two_factor_device_tokens(token TEXT, user_id TEXT, device_identifier TEXT, expires_at INTEGER);
  `);
  const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
  const env = {
    DB: makeDb(sqlite),
    JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const user = {
    ...ACCOUNT_KDF,
    id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'stamp-1',
    masterPasswordHash: 'verifier', totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: recoveryCode,
    key: 'wrapped', privateKey: '7.priv', publicKey: 'pub',
  } as unknown as User;
  const audits: any[] = [];
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(StorageService.prototype, 'getLoginLookup', async () => ({
    user, twoFactorCredentials: [],
    device: { deviceIdentifier: 'dev-a', sessionStamp: 's' }, deviceCount: 1,
  }));
  ctx.mock.method(StorageService.prototype, 'deviceUpsertStatement',
    () => ({ run: async () => ({ meta: { changes: 1 } }) }));
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async (entry: any) => { audits.push(entry); });
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'getDevice', async () => ({ deviceIdentifier: 'dev-a', sessionStamp: 's' }));
  ctx.mock.method(StorageService.prototype, 'upsertDevice', async () => true);
  ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
  ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true, delayMs: 0 }));
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'refundLoginReservation', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'reserveLoginBudgets', async () => ({
    login: { allowed: true, remainingAttempts: 9, reservationKey: 'login-attempt:test' },
    account: { allowed: true, delayMs: 0 },
  }));
  ctx.mock.method(RateLimitService.prototype, 'loginSuccessClearStatements', () => []);
  ctx.mock.method(RateLimitService.prototype, 'loginRefundStatements', () => []);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(AuthService.prototype, 'upgradePasswordVerifier', async () => {});
  ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access');
  ctx.mock.method(AuthService.prototype, 'generateRefreshToken', async () => 'refresh');
  ctx.mock.method(AuthService.prototype, 'prepareRefreshToken', async () => ({
    token: 'refresh',
    statement: { run: async () => ({ meta: { changes: 1 } }) },
  }));

  const submit = (provider: string, token: string) => handleToken(new Request('https://vault.example.test/identity/connect/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
    body: JSON.stringify({
      grant_type: 'password', username: user.email, password: 'verifier',
      twoFactorProvider: provider, twoFactorToken: token, deviceIdentifier: 'dev-a',
    }),
  }), env);

  // Bad TOTP after a correct password: audited, token not recorded.
  assert.equal((await submit('0', '000000')).status, 400);
  const badTotp = audits.filter((a) => a.action === 'auth.login.failed.bad_two_factor');
  assert.equal(badTotp.length, 1);
  assert.match(badTotp[0].metadata, /totp_invalid/);
  assert.doesNotMatch(JSON.stringify(audits), /000000/);

  // Bad recovery code: audited with its own reason (sampled per provider).
  assert.equal((await submit('8', 'WRONG-CODE')).status, 400);
  assert.ok(audits.some((a) => a.action === 'auth.login.failed.bad_two_factor' && /recovery_code_invalid/.test(a.metadata)));
  assert.doesNotMatch(JSON.stringify(audits), /WRONG-CODE/);

  // Successful recovery code: factor stripping is a security event.
  assert.equal((await submit('8', recoveryCode)).status, 200);
  const recovery = audits.filter((a) => a.action === 'auth.two_factor.recovery_code.used');
  assert.equal(recovery.length, 1);
  assert.equal(recovery[0].level, 'security');
  assert.match(recovery[0].metadata, /all_factors_stripped/);
  assert.doesNotMatch(JSON.stringify(audits), /ABCD EFGH/);
});

/* ---------------- 31 + docs sync ---------------- */

test('31/docs: rehearsal isolation, cron gate, dual-bind and peer binding documented', () => {
  const guide = read('Bitkey-Beginners-Guide.md');
  const guideZh = read('Bitkey-新手部署教程.md');
  const readme = read('README.md');
  const readmeZh = read('README_ZH.md');
  // 31: isolated rehearsal or redo trust anchors afterwards.
  assert.match(readme, /isolated instance/);
  assert.match(readmeZh, /隔离实例/);
  assert.match(guide, /rehearsal.*isolated|isolated.*rehearsal/is);
  assert.match(guideZh, /隔离实例/);
  // MH1: cron live at first deploy, gated until setup completes.
  assert.match(guide, /cron trigger goes live with the first deployment/i);
  assert.match(guideZh, /cron.*首次部署/);
  // 29/30: dual binding allowed with warning; pinned IDs enforced.
  assert.match(guide, /dual binding is allowed/i);
  assert.match(guideZh, /双绑.*允许|允许.*双绑/);
  // 35/37 behavior notes in section 12.
  assert.match(guide, /fresh account signatures/);
  assert.match(guideZh, /新的 account signatures|新签名/);
  assert.match(guide, /bad second factor/i);
  assert.match(guideZh, /二步验证失败/);
});
