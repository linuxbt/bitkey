import assert from 'node:assert/strict';
import test from 'node:test';
import { createHmac, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { handleChangePassword, handleDisableTwoFactorProvider, handleRecoverTwoFactor } from '../src/handlers/accounts';
import { handleDeleteTwoFactorWebAuthn } from '../src/handlers/account-passkeys';
import { handleAdminSetUserStatus } from '../src/handlers/admin';
import { handleUpdateAuthRequest } from '../src/handlers/auth-requests';
import { handleTrustDevicePermanently, handleDeleteDevice } from '../src/handlers/devices';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { deleteDevice, deleteTrustedTwoFactorTokensByDevice, updateTrustedTwoFactorTokensExpiryByDevice } from '../src/services/storage-device-repo';
import { deleteRefreshTokensByDevice } from '../src/services/storage-refresh-token-repo';
import * as jwt from '../src/utils/jwt';
import type { Env, User } from '../src/types';

const secret = randomBytes(32).toString('base64url');
const verifiers = [jwt.verifyJWT, jwt.verifyFileDownloadToken, jwt.verifyAttachmentUploadToken,
  jwt.verifySendFileDownloadToken, jwt.verifySendFileUploadToken, jwt.verifySendAccessToken];

function sign(payload: unknown, header: unknown = { alg: 'HS256', typ: 'JWT' }): string {
  const data = Buffer.from(JSON.stringify(header)).toString('base64url') + '.' + Buffer.from(JSON.stringify(payload)).toString('base64url');
  return data + '.' + createHmac('sha256', secret).update(data).digest('base64url');
}

test('all six signed-token verifiers enforce issuer, audience, purpose, lifetime and HS256', async () => {
  const now = Math.floor(Date.now() / 1000);
  const tokens = await Promise.all([
    jwt.createJWT({ sub: 'owner', email: 'owner@example.test', name: null, sstamp: 'stamp' }, secret),
    jwt.createFileDownloadToken('cipher', 'attachment', secret, 'stamp'),
    jwt.createAttachmentUploadToken('owner', 'cipher', 'attachment', secret, 'stamp'),
    jwt.createSendFileDownloadToken('send', 'file', secret),
    jwt.createSendFileUploadToken('owner', 'send', 'file', secret, 'stamp'),
    jwt.createSendAccessToken('send', secret),
  ]);
  for (const [index, verify] of verifiers.entries()) {
    const claims = JSON.parse(Buffer.from(tokens[index].split('.')[1], 'base64url').toString());
    assert.ok(await verify(tokens[index], secret), verify.name);
    for (const [other, token] of tokens.entries()) {
      if (other !== index) assert.equal(await verify(token, secret), null, verify.name);
    }
    for (const invalid of [
      { exp: undefined }, { exp: null }, { exp: '999999999999' }, { exp: now }, { exp: now - 1 }, { exp: now + 86400 },
      { iat: undefined }, { iat: now + 60 }, { iat: now - 0.5 }, { iss: undefined }, { iss: 'other' },
      { aud: undefined }, { aud: [claims.aud] }, { aud: 'other' }, { typ: undefined }, { typ: 'other' },
      ...(claims.sub ? [{ sub: '' }, { sub: ' ' }, { sub: 123 }] : []),
      ...(claims.jti ? [{ jti: '' }] : []),
    ]) {
      assert.equal(await verify(sign({ ...claims, ...invalid }), secret), null, verify.name + JSON.stringify(invalid));
    }
    assert.equal(await verify(sign(null), secret), null);
    assert.equal(await verify(sign(claims, { alg: 'none', typ: 'JWT' }), secret), null);
    assert.equal(await verify(sign(claims, { alg: 'HS256', typ: 'unrelated' }), secret), null);
    assert.equal(await verify(sign(claims), 'different-secret'), null);
  }
});

test('access tokens require a security stamp and paired device claims', async () => {
  const input = { sub: 'owner', email: 'owner@example.test', name: null, sstamp: 'stamp' };
  for (const invalid of [{ sstamp: '' }, { did: 'device' }, { dstamp: 'device-stamp' }]) {
    assert.equal(await jwt.verifyJWT(await jwt.createJWT({ ...input, ...invalid }, secret), secret), null);
  }
});

test('anonymous recovery guessing cannot consume the authenticated master-password budget', async ctx => {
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
  const env = { DB: db } as Env;
  const auth = new AuthService(env);
  const storedHash = await auth.hashPasswordServer('correct-client-hash');
  const user = { id: 'owner', email: 'owner@example.test', status: 'active', masterPasswordHash: storedHash } as User;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  const submit = () => handleRecoverTwoFactor(new Request('https://localhost/api/two-factor/recover', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: user.email, masterPasswordHash: 'wrong-hash', recoveryCode: 'wrong-code' }),
  }), env);
  // Cross-IP recover account budget is 5/hour now.
  for (let attempt = 0; attempt < 5; attempt++) assert.equal((await submit()).status, 400);
  assert.equal((await submit()).status, 429);
  const accountRows = sqlite.prepare("SELECT ip FROM login_attempts_ip WHERE ip LIKE 'account:login:%'").all();
  assert.deepEqual(accountRows, []);
  assert.equal(await auth.verifyPassword('correct-client-hash', storedHash, user.email, user.id), true);
});

test('login approval auth requests are deleted and always refused', async () => {
  const submit = (approved: boolean, proof?: string) => handleUpdateAuthRequest(new Request('https://localhost/api/auth-requests/request', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestApproved: approved, key: '2.a|b|c', masterPasswordHash: proof }),
  }), {} as Env, 'owner', 'request');
  assert.equal((await submit(true, 'correct')).status, 403);
  assert.equal((await submit(false)).status, 403);
});

test('device permanent trust and single-device deletion require fresh password proof', async ctx => {
  const user = { id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'stamp', masterPasswordHash: 'stored' } as User;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'correct');
  const trust = ctx.mock.method(StorageService.prototype, 'updateTrustedTwoFactorTokensExpiryByDevice', async () => 1);
  const remove = ctx.mock.method(StorageService.prototype, 'deleteDevice', async () => false);
  ctx.mock.method(StorageService.prototype, 'getDevice', async () => null);
  ctx.mock.method(StorageService.prototype, 'hasExtendableTrustedTwoFactorTokenByDevice', async () => true);
  // Delete precheck sees targets on each submit; the residue check
  // after the bound-row deletes sees none left.
  let deleteTargetChecks = 0;
  ctx.mock.method(StorageService.prototype, 'hasDeviceDeleteTargets', async () => ++deleteTargetChecks <= 3);
  let boundDeletes = 0;
  const fakeDb: any = { prepare(sql: string) {
    const stmt: any = { bind: () => stmt,
      async first() { return null; },
      async all() { return { results: [] }; },
      async run() { if (/^DELETE/i.test(sql)) boundDeletes += 1; return { success: true, results: [], meta: { changes: 1 } }; } };
    return stmt;
  }, async batch(statements: any[]) { const out = []; for (const st of statements) out.push(await st.run()); return out; } };
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByDevice', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByDevice', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  // No second factor enrolled: permanent trust's step-up check passes on
  // the master password alone (with a factor it also needs proof of it).
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  for (const handler of [handleTrustDevicePermanently, handleDeleteDevice]) {
    const submit = (masterPasswordHash?: string) => handler(new Request('https://localhost/api/devices/device', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ masterPasswordHash }),
    }), { DB: fakeDb } as Env, user.id, 'device');
    assert.equal((await submit()).status, 400);
    assert.equal((await submit('wrong')).status, 400);
    assert.equal((await submit('correct')).status, 200);
  }
  assert.equal(trust.mock.callCount(), 1);
  assert.ok(boundDeletes >= 2, 'bound trust/session rows deleted via DB');
});

for (const change of ['password', 'disable 2FA', 'delete WebAuthn 2FA'] as const) {
  test(change + ' invalidates the API key, access stamp and remembered/refresh sessions', async ctx => {
    const user = { id: 'owner', email: 'owner@example.test', status: 'active', masterPasswordHash: 'stored',
      securityStamp: 'old-stamp', apiKey: 'sha256:old-key', key: '2.old|key|value', kdfType: 0, kdfIterations: 600000 } as User;
    if (change === 'password') Object.assign(user, { kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 });
    ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
    ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
    ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
    const refresh = ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 1);
    const trust = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
    ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => [{ id: 'key-one' }, { id: 'key-two' }]);
    ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
    ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 2);
    user.totpSecret = 'JBSWY3DPEHPK3PXP';
    user.totpRecoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
    ctx.mock.method(StorageService.prototype, 'deleteAccountPasskeyCredential', async () => true);
    ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
    ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => '$s2$new-verifier');
    const req = new Request('https://localhost/api/accounts/security', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ masterPasswordHash: 'correct', recoveryCode: 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567',
        newMasterPasswordHash: 'Wf1qcxmWemU188F71/YhS3mDUt8VG8Wc06HVlasRaY0=', type: 0, id: 1,
        key: `2.${Buffer.alloc(16).toString('base64')}|${Buffer.alloc(80).toString('base64')}|${Buffer.alloc(32).toString('base64')}` }),
    });
    const env = { DB: {} } as Env;
    const response = change === 'password' ? await handleChangePassword(req, env, user.id)
      : change === 'disable 2FA' ? await handleDisableTwoFactorProvider(req, env, user.id)
      : await handleDeleteTwoFactorWebAuthn(req, env, user.id, user);
    assert.equal(response.status, 200);
    assert.equal(user.apiKey, null);
    assert.notEqual(user.securityStamp, 'old-stamp');
    assert.equal(refresh.mock.callCount(), 1);
    assert.equal(trust.mock.callCount(), 1);
  });
}

test('an administrator ban revokes the target API key permanently', async ctx => {
  const target = { id: 'target', email: 'target@example.test', status: 'active', securityStamp: 'old-stamp', apiKey: 'sha256:old-key' } as User;
  const actor = { id: 'admin', email: 'admin@example.test', status: 'active', role: 'admin', securityStamp: 'admin-stamp', masterPasswordHash: 'stored' } as User;
  ctx.mock.method(StorageService.prototype, 'getUserById', async (id: string) => id === 'admin' ? actor : target);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 1);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const response = await handleAdminSetUserStatus(new Request('https://localhost/api/admin/users/target/status', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: 'banned', masterPasswordHash: 'correct' }),
  }), { DB: { prepare: () => ({ bind: () => ({ first: async () => null }) }) },
    NOTIFICATIONS_HUB: { idFromName: () => 'target', get: () => ({ fetch: async () => new Response() }) } } as unknown as Env, actor, target.id);
  assert.equal(response.status, 200);
  assert.equal(target.apiKey, null);
  assert.notEqual(target.securityStamp, 'old-stamp');
});

test('a password change or ban between proof verification and persistence blocks approval and device mutations', async ctx => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(
    "CREATE TABLE users(id TEXT PRIMARY KEY, status TEXT, security_stamp TEXT); INSERT INTO users VALUES('owner', 'active', 'new-stamp');" +
    "CREATE TABLE auth_requests(id TEXT, user_id TEXT, approved INTEGER, response_device_identifier TEXT, key TEXT, master_password_hash TEXT, response_date TEXT, authentication_date TEXT);" +
    "INSERT INTO auth_requests(id, user_id) VALUES('request', 'owner');" +
    "CREATE TABLE devices(user_id TEXT, device_identifier TEXT); INSERT INTO devices VALUES('owner', 'device');" +
    "CREATE TABLE refresh_tokens(user_id TEXT, device_identifier TEXT); INSERT INTO refresh_tokens VALUES('owner', 'device');" +
    "CREATE TABLE trusted_two_factor_device_tokens(user_id TEXT, device_identifier TEXT, expires_at INTEGER, token TEXT);"
  );
  sqlite.prepare('INSERT INTO trusted_two_factor_device_tokens VALUES(?, ?, ?, ?)').run('owner', 'device', Date.now() + 60000, 'client:sha256:test');
  const db: any = { prepare(sql: string) {
    let values: any[] = [];
    const stmt = { bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() {
        if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          return { success: true, results, meta: { changes: results.length } };
        }
        return { success: true, results: [], meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
      } };
    return stmt;
  } };
  for (const status of ['active', 'banned']) {
    sqlite.prepare('UPDATE users SET status = ?').run(status);
    assert.equal(await updateTrustedTwoFactorTokensExpiryByDevice(db, 'owner', 'device', Date.now() + 120000, 'old-stamp'), 0);
    assert.equal(await deleteTrustedTwoFactorTokensByDevice(db, 'owner', 'device', 'old-stamp'), 0);
    assert.equal(await deleteRefreshTokensByDevice(db, 'owner', 'device', 'old-stamp'), 0);
    assert.equal(await deleteDevice(db, 'owner', 'device', 'old-stamp'), false);
  }
  assert.equal(sqlite.prepare('SELECT key FROM auth_requests').get()!.key, null);
  sqlite.exec("UPDATE users SET status = 'active'");
  assert.equal(await updateTrustedTwoFactorTokensExpiryByDevice(db, 'owner', 'device', Date.now() + 120000, 'new-stamp'), 1);
  assert.equal(await deleteTrustedTwoFactorTokensByDevice(db, 'owner', 'device', 'new-stamp'), 1);
  assert.equal(await deleteRefreshTokensByDevice(db, 'owner', 'device', 'new-stamp'), 1);
  assert.equal(await deleteDevice(db, 'owner', 'device', 'new-stamp'), true);
});
