import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { deriveMasterKey } from '../webapp/src/lib/kdf';
import { validateKdfConfig, type KdfConfig } from '../shared/kdf';
import { deriveLoginHashLocally, changeKdf, changeMasterPassword, unlockVaultKey } from '../webapp/src/lib/api/auth';
import { performPasswordLogin, performUnlock, completePasskeyPasswordLogin } from '../webapp/src/lib/app-auth';
import { saveOfflineUnlockRecord, unlockOfflineVault } from '../webapp/src/lib/offline-auth';
import { bytesToBase64, encryptBw, decryptStr, hkdfExpand } from '../webapp/src/lib/crypto';
import { handleChangeKdf } from '../src/handlers/accounts';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

const pbkdf: KdfConfig = { kdfType: 0, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null };
const argon: KdfConfig = { kdfType: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 };
const email = 'kdf@example.test';
const password = 'test master password 密码';

async function fixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise(resolve => setImmediate(resolve)); sqlite.close(); });
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { const result = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(result.changes) } }; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try { const results = []; for (const statement of statements) results.push(await statement.run()); sqlite.exec('COMMIT'); return results; }
      catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const env = { DB: db, JWT_SECRET: 'kdf-regression-test-secret-with-more-than-32-chars' } as Env;
  const storage = new StorageService(db);
  const auth = new AuthService(env);
  const derived = await deriveLoginHashLocally(email, password, pbkdf);
  const sym = crypto.getRandomValues(new Uint8Array(64));
  const key = await encryptBw(sym, await hkdfExpand(derived.masterKey, 'enc', 32), await hkdfExpand(derived.masterKey, 'mac', 32));
  const user = { id: crypto.randomUUID(), email, name: 'KDF user', masterPasswordHash: await auth.hashPasswordServer(derived.hash),
    key, privateKey: null, publicKey: null, kdfType: 0, kdfIterations: 600000, securityStamp: crypto.randomUUID(),
    role: 'admin', status: 'active', verifyDevices: false, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() } as User;
  await storage.saveUser(user);
  const local = new Map<string, string>();
  const oldStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  ctx.after(() => { if (oldStorage) Object.defineProperty(globalThis, 'localStorage', oldStorage); else delete (globalThis as any).localStorage; });
  Object.defineProperty(globalThis, 'localStorage', { value: {
    getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => local.set(key, value), removeItem: (key: string) => local.delete(key),
  }, configurable: true });
  const route = async (input: any, init?: RequestInit) => {
    const path = String(input);
    const request = new Request('https://vault.example.test' + path, init);
    request.headers.set('CF-Connecting-IP', '203.0.113.9');
    if (path === '/identity/accounts/prelogin') {
      const current = (await storage.getUserById(user.id))!;
      return Response.json({ kdf: current.kdfType, kdfIterations: current.kdfIterations, kdfMemory: current.kdfMemory, kdfParallelism: current.kdfParallelism });
    }
    if (path === '/identity/connect/token') return handleToken(request, env);
    const response = await handleAuthenticatedRoute(request, env, user.id, (await storage.getUserById(user.id))!, path, request.method);
    assert.ok(response, path + ' must be routed');
    return response;
  };
  ctx.mock.method(globalThis, 'fetch', route);
  const body = { masterPasswordHash: derived.hash, newMasterPasswordHash: derived.hash, key, kdf: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 };
  const request = (value: unknown) => new Request('https://vault.example.test/api/accounts/kdf', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value) });
  return { sqlite, db, env, storage, auth, user, sym, route, body, request, derived, local };
}

test('Argon2id matches the official Bitwarden SDK fixed vector', async () => {
  // bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/kdf.rs test_master_key_derive_argon2
  const key = await deriveMasterKey('test_key', '67t9b5g67$%Dh89n', { kdfType: 1, kdfIterations: 4, kdfMemory: 32, kdfParallelism: 2 });
  assert.deepEqual([...key], [207,240,225,177,162,19,163,76,98,106,179,175,224,9,17,240,20,147,237,47,246,150,141,184,62,225,131,242,51,53,225,242]);
});

test('PBKDF2 to Argon2id and back preserves vault entries, supports login, passkey password and offline unlock', async ctx => {
  const f = await fixture(ctx);
  const entry = await encryptBw(new TextEncoder().encode('existing secret'), f.sym.slice(0,32), f.sym.slice(32));
  for (const config of [argon, { ...argon, kdfIterations: 3 }, { ...pbkdf, kdfIterations: 650000 }]) {
    const current = (await f.storage.getUserById(f.user.id))!;
    const oldToken = await f.auth.generateAccessToken(current);
    assert.ok(await f.auth.verifyAccessToken('Bearer ' + oldToken));
    f.sqlite.prepare('INSERT INTO refresh_tokens(token, user_id, expires_at) VALUES (?, ?, ?)').run('old-refresh', current.id, Date.now()+60000);
    f.sqlite.prepare('INSERT INTO trusted_two_factor_device_tokens(token, user_id, device_identifier, expires_at) VALUES (?, ?, ?, ?)').run('old-trust', current.id, 'test-device', Date.now()+60000);
    await changeKdf(f.route as any, { email, password, profileKey: current.key, kdf: config });
    const changed = (await f.storage.getUserById(current.id))!;
    assert.equal(changed.kdfType, config.kdfType);
    assert.equal(changed.kdfIterations, config.kdfIterations);
    assert.notEqual(changed.key, current.key);
    assert.equal(changed.privateKey, current.privateKey);
    assert.notEqual(changed.securityStamp, current.securityStamp);
    assert.equal(f.sqlite.prepare('SELECT count(*) AS n FROM refresh_tokens').get()!.n, 0);
    assert.equal(f.sqlite.prepare('SELECT count(*) AS n FROM trusted_two_factor_device_tokens').get()!.n, 0);
    assert.equal(await f.auth.verifyAccessToken('Bearer ' + oldToken), null);
    const result = await performPasswordLogin(email, password, 600000);
    assert.equal(result.kind, 'success', JSON.stringify(result));
    if (result.kind !== 'success') throw new Error('Login failed');
    await result.login.profilePromise;
    assert.equal(await decryptStr(entry, f.sym.slice(0,32), f.sym.slice(32)), 'existing secret');
    assert.equal(result.login.session.symEncKey, bytesToBase64(f.sym.slice(0,32)));
    const offline = await unlockOfflineVault(result.login.session, result.login.profile, password);
    assert.equal(offline.session.symEncKey, result.login.session.symEncKey);
    const unlocked = await performUnlock(result.login.session, result.login.profile, password, 600000);
    assert.equal(unlocked.kind, 'success');
    const token = { access_token: oldToken, Key: changed.key, Kdf: changed.kdfType, KdfIterations: changed.kdfIterations,
      KdfMemory: changed.kdfMemory, KdfParallelism: changed.kdfParallelism };
    const passkey = await completePasskeyPasswordLogin({ email, kdfIterations: changed.kdfIterations, token: token as any }, password);
    await passkey.profilePromise;
    assert.equal(passkey.session.symEncKey, result.login.session.symEncKey);
  }
});

test('changing the master password after Argon2id preserves keys and the chosen KDF', async ctx => {
  const f = await fixture(ctx);
  await changeKdf(f.route as any, { email, password, profileKey: f.user.key, kdf: argon });
  const current = (await f.storage.getUserById(f.user.id))!;
  await changeMasterPassword(f.route as any, { email, currentPassword: password, newPassword: 'new master password 123', currentIterations: 600000, profileKey: current.key });
  const updated = (await f.storage.getUserById(f.user.id))!;
  assert.equal(updated.kdfType, 1);
  const derived = await deriveLoginHashLocally(email, 'new master password 123', argon);
  assert.equal(await f.auth.verifyPassword(derived.hash, updated.masterPasswordHash, email), true);
  const keys = await unlockVaultKey(updated.key, derived.masterKey);
  assert.equal(keys.symEncKey, bytesToBase64(f.sym.slice(0,32)));
});

test('invalid, missing, fractional or excessive KDF parameters cannot change the account', async ctx => {
  const f = await fixture(ctx);
  for (const extra of [{ kdf: 9 }, { kdfIterations: null }, { kdfIterations: 2.5 }, { kdfIterations: 11 },
    { kdfMemory: null }, { kdfMemory: 1025 }, { kdfParallelism: 0 }, { kdfParallelism: 17 },
    { kdf: 0, kdfIterations: 99999 }, { kdf: 0, kdfIterations: 2000001 }, { key: '2.bad|bad' }, { newMasterPasswordHash: 'bad' }]) {
    const response = await handleChangeKdf(f.request({ ...f.body, ...extra }), f.env, f.user.id);
    assert.equal(response.status, 400, JSON.stringify(extra));
  }
  assert.equal((await handleChangeKdf(f.request(null), f.env, f.user.id)).status, 400);
  assert.equal((await f.storage.getUserById(f.user.id))!.key, f.user.key);
  assert.equal(validateKdfConfig(pbkdf), null);
  assert.equal(validateKdfConfig(argon), null);
});

test('wrong master password and mismatched nested KDF/salt/key ID cannot update the account', async ctx => {
  const f = await fixture(ctx);
  assert.equal((await handleChangeKdf(f.request({ ...f.body, masterPasswordHash: 'wrong' }), f.env, f.user.id)).status, 400);
  const kdf = { kdfType: 1, iterations: 2, memory: 16, parallelism: 1 };
  const authenticationData = { kdf, salt: email, masterPasswordAuthenticationHash: f.derived.hash };
  const unlockData = { kdf, salt: email, masterKeyWrappedUserKey: f.user.key };
  for (const body of [
    { masterPasswordHash: f.derived.hash, authenticationData },
    { masterPasswordHash: f.derived.hash, authenticationData, unlockData: { ...unlockData, kdf: { ...kdf, iterations: 3 } } },
    { masterPasswordHash: f.derived.hash, authenticationData, unlockData: { ...unlockData, salt: 'other@example.test' } },
  ]) assert.equal((await handleChangeKdf(f.request(body), f.env, f.user.id)).status, 400);
  f.sqlite.prepare('UPDATE users SET user_key_id = ? WHERE id = ?').run('current-key-id', f.user.id);
  assert.equal((await handleChangeKdf(f.request({ masterPasswordHash: f.derived.hash, authenticationData,
    unlockData: { ...unlockData, containedKeyId: 'different-key-id' } }), f.env, f.user.id)).status, 400);
  assert.equal((await f.storage.getUserById(f.user.id))!.securityStamp, f.user.securityStamp);
});

test('stale KDF updates return 409 and leave new account state intact', async ctx => {
  const f = await fixture(ctx);
  const originalBatch = f.db.batch.bind(f.db);
  f.db.batch = async (statements: any[]) => {
    f.sqlite.prepare('UPDATE users SET security_stamp = ? WHERE id = ?').run('concurrent-stamp', f.user.id);
    return originalBatch(statements);
  };
  const response = await handleChangeKdf(f.request(f.body), f.env, f.user.id);
  assert.equal(response.status, 409);
  const user = (await f.storage.getUserById(f.user.id))!;
  assert.equal(user.securityStamp, 'concurrent-stamp');
  assert.equal(user.kdfType, 0);
  assert.equal(user.key, f.user.key);
});

test('failure inside the transaction rolls back the KDF and wrapped key together', async ctx => {
  const f = await fixture(ctx);
  f.sqlite.exec('DROP TABLE trusted_two_factor_device_tokens');
  await assert.rejects(handleChangeKdf(f.request(f.body), f.env, f.user.id));
  const user = (await f.storage.getUserById(f.user.id))!;
  assert.equal(user.securityStamp, f.user.securityStamp);
  assert.equal(user.kdfType, 0);
  assert.equal(user.key, f.user.key);
});

test('legacy PBKDF2 offline records remain usable without a KDF type', async ctx => {
  const f = await fixture(ctx);
  const profile = { id: f.user.id, email, name: 'KDF user', key: f.user.key, role: 'admin' as const };
  saveOfflineUnlockRecord({ email, profile, profileKey: f.user.key, kdfIterations: 600000 });
  const raw = JSON.parse(f.local.get('nodewarden.web.offline-unlock.v1')!);
  delete raw.kdfType; delete raw.kdfMemory; delete raw.kdfParallelism;
  f.local.set('nodewarden.web.offline-unlock.v1', JSON.stringify(raw));
  const result = await unlockOfflineVault({ email }, profile, password);
  assert.equal(result.session.symEncKey, bytesToBase64(f.sym.slice(0,32)));
});

