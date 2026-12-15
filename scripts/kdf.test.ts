import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { Decoder, Encoder } from 'cbor-x';
import { deriveMasterKey } from '../webapp/src/lib/kdf';
import { validateKdfConfig, type KdfConfig } from '../shared/kdf';
import { deriveLoginHashLocally, changeKdf, changeMasterPassword, unlockVaultKey, registerAccount, loadSession, loginWithPassword, revokeCurrentSession, clearRememberTwoFactorToken } from '../webapp/src/lib/api/auth';
import { performPasswordLogin, performUnlock, completePasskeyPasswordLogin, hydrateLockedSession } from '../webapp/src/lib/app-auth';
import { saveOfflineUnlockRecord, unlockOfflineVault, setOfflineUnlockEnabled } from '../webapp/src/lib/offline-auth';
import { base64ToBytes, bytesToBase64, calcTotpNow, createXaesKey, decryptBw, decryptLegacyStr, decryptStr, encryptLegacyBw, encryptStr, hkdfExpand, pbkdf2 } from '../webapp/src/lib/crypto';
import { buildBitwardenCsvString, buildPasswordProtectedBitwardenJsonString, hasBitwardenCsvFormulaRisk } from '../webapp/src/lib/export-formats';
import { decryptPasswordProtectedExport } from '../webapp/src/components/ImportPage';
import { handleChangeKdf, handleRegister } from '../src/handlers/accounts';
import { issueSetupKey } from './admin-setup.cjs';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handleRevocation, handleToken } from '../src/handlers/identity';
import { applyCors } from '../src/utils/response';
import { buildAccountKeys } from '../src/utils/user-decryption';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

const pbkdfFile: KdfConfig = { kdfType: 0, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null };
const argon: KdfConfig = { kdfType: 1, kdfIterations: 3, kdfMemory: 32, kdfParallelism: 3 };
const legacyArgon: KdfConfig = { kdfType: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 };
const email = 'kdf@example.test';
const password = 'test master password 密码';

test('account master-key derivation accepts Argon2id only', async () => {
  await assert.rejects(deriveMasterKey(email, password, pbkdfFile), /Argon2id/);
  await assert.rejects(deriveMasterKey(email, password, { ...argon, kdfType: 2 }), /Argon2id/);
});

test('PBKDF2 primitive supports single-iteration login hashes while master derivation enforces security bounds', async () => {
  const key = await pbkdf2('password', 'salt', 1, 32);
  assert.equal(Buffer.from(key).toString('hex'), '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
  assert.notEqual(validateKdfConfig({ ...pbkdfFile, kdfIterations: 1 }), null);
  await assert.rejects(deriveMasterKey(email, password, { ...pbkdfFile, kdfIterations: 1 }), /Argon2id/);
});

test('registration rejects invalid Argon2id iterations before making requests', async ctx => {
  let requests = 0;
  ctx.mock.method(globalThis, 'fetch', async () => { requests++; return Response.json({}); });
  for (const fallbackIterations of [2, 1.5, 0, -1, 99999, Infinity, 2000001]) {
    const result = await registerAccount({ email, name: 'KDF test', password, fallbackIterations });
    assert.deepEqual(result, { ok: false, message: 'Argon2id iterations must be an integer between 3 and 10' });
  }
  assert.equal(requests, 0);
});

test('password-protected exports reject invalid or excessive KDF parameters', async () => {
  for (const kdf of [
    { ...pbkdfFile, kdfIterations: 1.5 }, { ...pbkdfFile, kdfIterations: 0 }, { ...pbkdfFile, kdfIterations: -1 },
    { ...pbkdfFile, kdfIterations: 99999 },
    { ...pbkdfFile, kdfIterations: NaN }, { ...pbkdfFile, kdfIterations: Infinity }, { ...pbkdfFile, kdfIterations: 2000001 },
    { ...pbkdfFile, kdfIterations: '600000' as unknown as number }, { ...pbkdfFile, kdfType: 3 },
    { ...argon, kdfIterations: 1 }, { ...argon, kdfIterations: 1.5 }, { ...argon, kdfIterations: 11 }, { ...argon, kdfMemory: 257 },
    { ...argon, kdfMemory: Infinity }, { ...argon, kdfParallelism: 17 }, { ...argon, kdfParallelism: null },
  ]) {
    await assert.rejects(buildPasswordProtectedBitwardenJsonString({ plaintextJson: '{}', password, kdf }), /PBKDF2 iterations|Argon2id|KDF type/);
  }
});

test('password-protected exports use Bitwarden file salts and preserve password whitespace', async () => {
  const password = '  test file 密码  ';
  for (const kdf of [{ ...pbkdfFile, kdfIterations: 100000 }, argon]) {
    const plaintextJson = '{"items":[]}';
    const doc = JSON.parse(await buildPasswordProtectedBitwardenJsonString({ plaintextJson, password, kdf }));
    assert.equal(doc.kdfIterations, kdf.kdfIterations);
    assert.equal(doc.kdfType, kdf.kdfType);
    const { pbkdf2, base64ToBytes } = await import('../webapp/src/lib/crypto');
    const { argon2idAsync } = await import('@noble/hashes/argon2.js');
    const key = kdf.kdfType === 0
      ? await pbkdf2(password, doc.salt, doc.kdfIterations, 32)
      : await argon2idAsync(new TextEncoder().encode(password), createHash('sha256').update(doc.salt).digest(), {
        t: doc.kdfIterations, m: doc.kdfMemory * 1024, p: doc.kdfParallelism, dkLen: 32,
      });
    assert.equal(base64ToBytes(doc.salt).length, 16);
    assert.equal(await decryptLegacyStr(doc.data, await hkdfExpand(key, 'enc', 32), await hkdfExpand(key, 'mac', 32)), plaintextJson);
    assert.deepEqual(await decryptPasswordProtectedExport(doc, password), { items: [] });
  }
});

test('Bitwarden SDK encrypted JSON imports authenticate the validation string and the payload', async () => {
  // Synthetic vector from PureCrypto.derive_kdf_material and symmetric_encrypt_string.
  const doc = {
    encrypted: true, passwordProtected: true, ...legacyArgon, salt: 'CRV9hUnIq2y0QUqOHKyuVA==',
    encKeyValidation_DO_NOT_EDIT: '2.4v6tBoCMLRrurpg6FDeKZw==|NhhW3EoeGrTFQJYPRylksPeUCWrg3IqVq1u0Km1hEKjb52nLgtb58gOAShkNrbSb|fxC1aO0zpx7Mw2cT1mtyxfSb2nDOVE2bnMgOQIptauY=',
    data: '2.hIKD+z2V85hvXtpk3HLlCQ==|cEtOOSzw24tDonDQyo9R3evGz4yjGWBPaqbB46Wou6l4PrI/OodJ8p15gAH3PZkL8SQS5GGGvnZEh7Bxp6PSlZjUxY4CE9ZzQD5CoWG0z5ZNCltUXNY8JH44NQFXVDwO|FB0N5tqompp0op2q08GXVWm120UvK5eRp6GiATjSHZk=',
  } as const;
  const pass = '  demo test  ';
  assert.deepEqual(await decryptPasswordProtectedExport(doc, pass), { encrypted: false, items: [{ name: 'Example', type: 2, secureNote: { type: 0 } }] });
  await assert.rejects(decryptPasswordProtectedExport(doc, pass.trim()));
  await assert.rejects(decryptPasswordProtectedExport({ ...doc, data: doc.data.replace('2.h', '2.j') }, pass));
  await assert.rejects(decryptPasswordProtectedExport({ ...doc, encKeyValidation_DO_NOT_EDIT: '0.invalid' }, pass));
});

test('older Bitkey Argon2id exports still require authenticated decryption with their original salt', async () => {
  const salt = 'CRV9hUnIq2y0QUqOHKyuVA==';
  const { argon2idAsync } = await import('@noble/hashes/argon2.js');
  const material = await argon2idAsync(Buffer.from(password), Buffer.from(salt), { t: 2, m: 16384, p: 1, dkLen: 32 });
  const enc = await hkdfExpand(material, 'enc', 32);
  const mac = await hkdfExpand(material, 'mac', 32);
  const doc = {
    encrypted: true, passwordProtected: true, ...legacyArgon, salt,
    encKeyValidation_DO_NOT_EDIT: await encryptLegacyBw(Buffer.from('validation'), enc, mac),
    data: await encryptLegacyBw(Buffer.from('{"items":[]}'), enc, mac),
  } as const;
  assert.deepEqual(await decryptPasswordProtectedExport(doc, ` ${password} `), { items: [] });
  await assert.rejects(decryptPasswordProtectedExport(doc, 'wrong'));
});

async function fixture(ctx: TestContext, storedKdf = argon) {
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
  const derived = await deriveLoginHashLocally(email, password, storedKdf);
  const sym = createXaesKey();
  const key = await encryptLegacyBw(sym.encoded, await hkdfExpand(derived.masterKey, 'enc', 32), await hkdfExpand(derived.masterKey, 'mac', 32));
  const user = { id: crypto.randomUUID(), email, name: 'KDF user', masterPasswordHash: await auth.hashPasswordServer(derived.hash),
    key, privateKey: null, publicKey: null, ...storedKdf, securityStamp: crypto.randomUUID(),
    role: 'admin', status: 'active', verifyDevices: false, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() } as User;
  await storage.saveUser(user);
  const local = new Map<string, string>();
  const oldStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  ctx.after(() => { if (oldStorage) Object.defineProperty(globalThis, 'localStorage', oldStorage); else delete (globalThis as any).localStorage; });
  Object.defineProperty(globalThis, 'localStorage', { value: {
    getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => local.set(key, value), removeItem: (key: string) => local.delete(key),
  }, configurable: true });
  setOfflineUnlockEnabled(email, true);
  const route = async (input: any, init?: RequestInit) => {
    const path = String(input);
    const request = new Request('https://vault.example.test' + path, init);
    request.headers.set('CF-Connecting-IP', '203.0.113.9');
    if (path === '/api/accounts/register') return handleRegister(request, env);
    if (path === '/identity/accounts/prelogin') {
      const current = (await storage.getUser(email))!;
      return Response.json({ kdf: current.kdfType, kdfIterations: current.kdfIterations, kdfMemory: current.kdfMemory, kdfParallelism: current.kdfParallelism });
    }
    if (path === '/identity/connect/token') return handleToken(request, env);
    if (path === '/identity/connect/revocation') return handleRevocation(request, env);
    const active = (await storage.getUser(email))!;
    const response = await handleAuthenticatedRoute(request, env, active.id, active, path, request.method);
    assert.ok(response, path + ' must be routed');
    return response;
  };
  const fetchMock = ctx.mock.method(globalThis, 'fetch', route);
  const body = { masterPasswordHash: derived.hash, newMasterPasswordHash: derived.hash, key, kdf: 1, kdfIterations: 3, kdfMemory: 32, kdfParallelism: 3 };
  const request = (value: unknown) => new Request('https://vault.example.test/api/accounts/kdf', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value) });
  return { sqlite, db, env, storage, auth, user, sym, route, fetchMock, body, request, derived, local };
}

async function twoFactorFixture(ctx: TestContext) {
  const f = await fixture(ctx);
  f.env['ACCOUNT_ENCRYPTION_KEY'] = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
  const storage = new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY);
  const seed = Array.from(crypto.getRandomValues(new Uint8Array(32)), n => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[n % 32]).join('');
  Object.assign(f.user, { totpSecret: seed });
  await storage.saveUser(f.user);
  const code = (await calcTotpNow(seed))!.code;
  return { ...f, code, storage };
}

test('web trust uses a separate HttpOnly cookie and logout revokes it without leaking it to JS', async ctx => {
  const f = await twoFactorFixture(ctx);
  const legacy = 'nodewarden.web.totp.remember-token.v1';
  f.local.set(legacy, 'legacy-device-token');
  loadSession();
  assert.equal(f.local.has(legacy), false);
  let cookie = '';
  let cookies: string[] = [];
  let form = new URLSearchParams();
  f.fetchMock.mock.mockImplementation(async (path: string, init: RequestInit) => {
    form = new URLSearchParams(String(init.body));
    const headers = new Headers(init.headers);
    if (cookie) headers.set('Cookie', cookie);
    const response = await f.route(path, { ...init, headers });
    const result = applyCors(new Request('https://vault.example.test' + path), response, f.env);
    cookies = result.headers.getSetCookie();
    return result;
  });
  const first = await loginWithPassword(email, f.derived.hash, { totpCode: f.code, rememberDevice: true });
  assert.ok('access_token' in first);
  assert.equal(Object.hasOwn(first, 'TwoFactorToken'), false);
  assert.equal(cookies.length, 2);
  const trust = cookies.find(value => value.startsWith('__Secure-bitkey_2fa='))!;
  for (const attribute of ['Path=/identity/connect', 'Secure', 'HttpOnly', 'SameSite=Strict', 'Max-Age=2592000']) {
    assert.ok(trust.split('; ').includes(attribute));
  }
  cookie = trust.split(';')[0];
  const value = cookie.split('=')[1];
  assert.ok(value && ![...f.local.values()].includes(value));
  const device = form.get('deviceIdentifier')!;
  assert.equal(await f.storage.getTrustedTwoFactorDeviceTokenUserId(value, device, true), f.user.id);
  assert.equal(await f.storage.getTrustedTwoFactorDeviceTokenUserId(value, device, false), null);
  assert.equal((await f.storage.getTrustedDeviceTokenSummariesByUserId(f.user.id))[0].canTrustPermanently, false);
  assert.equal(await f.storage.updateTrustedTwoFactorTokensExpiryByDevice(f.user.id, device, Date.UTC(2099, 11, 31), f.user.securityStamp), 0);
  assert.equal(f.local.has(legacy), false);
  await ensureStorageSchema(f.db);
  loadSession();
  const again = await loginWithPassword(email, f.derived.hash, { useRememberToken: true });
  assert.ok('access_token' in again);
  assert.equal(form.has('twoFactorToken'), false);
  assert.equal(Object.hasOwn(again, 'TwoFactorToken'), false);
  assert.equal(cookies.length, 1);
  await revokeCurrentSession({ authMode: 'web-cookie', email });
  assert.equal(cookies.filter(line => line.includes('Max-Age=0')).length, 2);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) n FROM trusted_two_factor_device_tokens').get()?.n, 0);
  const afterLogout = await loginWithPassword(email, f.derived.hash, { useRememberToken: true });
  assert.ok('TwoFactorProviders' in afterLogout);
  assert.equal(form.get('twoFactorProvider'), '5');
  assert.ok(cookies.some(line => line.startsWith('__Secure-bitkey_2fa=;') && line.includes('Max-Age=0')));
  clearRememberTwoFactorToken();
  const offlineLogout = await loginWithPassword(email, f.derived.hash, { useRememberToken: true });
  assert.ok('TwoFactorProviders' in offlineLogout);
  assert.equal(form.has('twoFactorProvider'), false);
});

test('native clients keep the remember-provider protocol and web clients reject body-based trust', async ctx => {
  const f = await twoFactorFixture(ctx);
  const issue = async (values: Record<string, string>, web = false) => f.route('/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...(web ? { 'X-NodeWarden-Web-Session': '1' } : {}) },
    body: JSON.stringify({ grant_type: 'password', username: email, ['password']: f.derived.hash, deviceIdentifier: 'test-device', ...values }),
  });
  const response = await issue({ twoFactorProvider: '0', twoFactorToken: f.code, twoFactorRemember: '1' });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Set-Cookie'), null);
  const data = await response.json() as { TwoFactorToken: string };
  assert.ok(data.TwoFactorToken);
  assert.equal((await f.storage.getTrustedDeviceTokenSummariesByUserId(f.user.id))[0].canTrustPermanently, true);
  assert.equal(await f.storage.updateTrustedTwoFactorTokensExpiryByDevice(f.user.id, 'test-device', Date.UTC(2099, 11, 31), f.user.securityStamp), 1);
  const remembered = { twoFactorProvider: '5', twoFactorToken: data.TwoFactorToken };
  assert.equal((await issue(remembered)).status, 200);
  assert.equal((await issue(remembered, true)).status, 400);
  assert.equal((await issue({ ...remembered, deviceIdentifier: 'other-device' })).status, 400);
});

test('web two-factor verification without consent issues no trust and old trust expires on upgrade', async ctx => {
  const f = await twoFactorFixture(ctx);
  f.sqlite.prepare('INSERT INTO trusted_two_factor_device_tokens VALUES (?, ?, ?, ?)').run('sha256:old', f.user.id, 'old', Date.now() + 60000);
  await ensureStorageSchema(f.db);
  const result = await loginWithPassword(email, f.derived.hash, { totpCode: f.code });
  assert.ok('access_token' in result);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) n FROM trusted_two_factor_device_tokens').get()?.n, 0);
});

async function registerAdmin(ctx: TestContext) {
  const f = await fixture(ctx);
  await f.storage.deleteUserById(f.user.id);
  const adminSetupKey = issueSetupKey((sql: string) => f.sqlite.prepare(sql).all());
  const registered = await registerAccount({ email, name: 'Admin', password, fallbackIterations: 6, adminSetupKey });
  assert.deepEqual(registered, { ok: true });
  const user = (await f.storage.getUser(email))!;
  return { f, user };
}

test('web registration creates a decryptable private key and valid Bitwarden V2 account signatures', async ctx => {
  const { user } = await registerAdmin(ctx);
  const { kdfType, kdfIterations, kdfMemory, kdfParallelism } = user;
  assert.deepEqual([kdfType, kdfIterations, kdfMemory, kdfParallelism], [1, 6, 32, 4]);
  const master = await deriveMasterKey(email, password, { kdfType, kdfIterations, kdfMemory: kdfMemory!, kdfParallelism: kdfParallelism! });
  const keys = await unlockVaultKey(user.key, master);
  const privateKey = await decryptBw(user.privateKey!, base64ToBytes(keys.symEncKey), base64ToBytes(keys.symMacKey), 'pkcs8');
  assert.ok(privateKey.length > 1024);
  const account = buildAccountKeys(user)!;
  const signing = account.signatureKeyPair;
  assert.ok(signing?.wrappedSigningKey.startsWith('7.'), 'XAES requires a V2 signing key');
  assert.ok(account.publicKeyEncryptionKeyPair.signedPublicKey);
  assert.equal(account.securityState?.securityVersion, 2);
  const decoder = new Decoder({ mapsAsObjects: false });
  const encoder = new Encoder({ useRecords: false, tagUint8Array: false });
  const verifying = decoder.decode(base64ToBytes(signing!.verifyingKey));
  const signingMaterial = decoder.decode(await decryptBw(signing!.wrappedSigningKey, base64ToBytes(keys.symEncKey), base64ToBytes(keys.symMacKey), 'coseKey'));
  const { publicKey } = ml_dsa44.keygen(signingMaterial.get(-2));
  assert.deepEqual(verifying.get(-1), publicKey);
  for (const [namespace, encoded] of [[1, account.publicKeyEncryptionKeyPair.signedPublicKey], [2, account.securityState!.securityState]] as const) {
    const [protectedBytes, , payload, signature] = decoder.decode(base64ToBytes(encoded));
    const headers = decoder.decode(protectedBytes);
    assert.equal(headers.get(1), -48);
    assert.equal(headers.get(-80000), namespace);
    assert.deepEqual(headers.get(4), verifying.get(2));
    const input = encoder.encode(['Signature1', protectedBytes, new Uint8Array(), payload]);
    assert.equal(ml_dsa44.verify(signature, input, publicKey), true);
    const content = decoder.decode(payload);
    if (namespace === 1) assert.equal(bytesToBase64(content.get('publicKey')), user.publicKey);
    else assert.equal(content.get('version'), 2);
  }
});

test('a password login completes an unsigned 2.0 account exactly once and keeps the original vault keys', async ctx => {
  const { f, user } = await registerAdmin(ctx);
  f.sqlite.exec('ALTER TABLE users DROP COLUMN account_signatures');
  await ensureStorageSchema(f.db);
  await ensureStorageSchema(f.db);
  const submit = (masterPasswordHash: string, publicKey = user.publicKey) => f.route('/api/accounts/keys', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, publicKey, encryptedPrivateKey: user.privateKey, signatures: user.accountSignatures }),
  });
  assert.equal((await submit('invalid')).status, 400);
  assert.equal((await f.storage.getUser(email))!.accountSignatures, null);
  const warn = ctx.mock.method(console, 'warn', () => {});
  f.fetchMock.mock.mockImplementation(async (path, init) => {
    if (path === '/api/accounts/keys') return new Response(null, { status: 408 });
    return f.route(path, init);
  });
  const interrupted = await performPasswordLogin(email, password, 6);
  assert.ok(interrupted.kind === 'success');
  await interrupted.login.profilePromise;
  assert.equal(warn.mock.callCount(), 1);
  assert.equal((await f.storage.getUser(email))!.accountSignatures, null);
  f.fetchMock.mock.mockImplementation(f.route);
  const result = await performPasswordLogin(email, password, 6);
  assert.ok(result.kind === 'success');
  await result.login.profilePromise;
  const upgraded = (await f.storage.getUser(email))!;
  assert.ok(upgraded.accountSignatures);
  assert.equal(upgraded.key, user.key);
  assert.equal(upgraded.privateKey, user.privateKey);
  assert.equal(upgraded.publicKey, user.publicKey);
  const proof = result.login.freshMasterPasswordHash!;
  assert.equal((await submit(proof, 'different')).status, 400);
  assert.equal((await submit(proof)).status, 409);
  assert.deepEqual((await f.storage.getUser(email))!.accountSignatures, upgraded.accountSignatures);
});

test('a disconnected browser can unlock a synced entry without requesting new tokens', async ctx => {
  const f = await fixture(ctx);
  const entry = await encryptStr('synced password', f.sym.enc, f.sym.kid);
  const profile = { id: f.user.id, email, role: 'admin' as const, name: 'Admin', key: f.user.key, privateKey: null };
  await saveOfflineUnlockRecord({ email, profile, profileKey: f.user.key, ...argon }, {
    symEncKey: bytesToBase64(f.sym.enc), symMacKey: bytesToBase64(f.sym.kid),
  });
  const old = Object.getOwnPropertyDescriptor(navigator, 'onLine');
  Object.defineProperty(navigator, 'onLine', { configurable: true, value: false });
  ctx.after(() => { if (old) Object.defineProperty(navigator, 'onLine', old); else Reflect.deleteProperty(navigator, 'onLine'); });
  const fetch = ctx.mock.method(globalThis, 'fetch', async () => { throw new Error('Offline'); });
  const session = { email, authMode: 'web-cookie' as const };
  const locked = await hydrateLockedSession(session);
  assert.equal(locked.kind, 'ready');
  assert.equal(locked.profile, null);
  assert.equal((await performUnlock(session, null, 'wrong', 6)).kind, 'error');
  const unlocked = await performUnlock(session, null, password, 6);
  assert.ok(unlocked.kind === 'success');
  assert.deepEqual(unlocked.login.profile, profile);
  const keys = unlocked.login.session;
  assert.equal(await decryptStr(entry, base64ToBytes(keys.symEncKey!), base64ToBytes(keys.symMacKey!)), 'synced password');
  assert.equal(fetch.mock.callCount(), 0);
});

test('Argon2id matches the official Bitwarden SDK fixed vector', async () => {
  // bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/kdf.rs test_master_key_derive_argon2
  const key = await deriveMasterKey('test_key', '67t9b5g67$%Dh89n', { kdfType: 1, kdfIterations: 4, kdfMemory: 32, kdfParallelism: 2 });
  assert.deepEqual([...key], [207,240,225,177,162,19,163,76,98,106,179,175,224,9,17,240,20,147,237,47,246,150,141,184,62,225,131,242,51,53,225,242]);
});

test('Argon2id KDF changes preserve vault entries, password login and offline unlock', async ctx => {
  const f = await fixture(ctx, legacyArgon);
  const initial = await performPasswordLogin(email, password, 6);
  assert.ok(initial.kind === 'success');
  await initial.login.profilePromise;
  const offline = await unlockOfflineVault(initial.login.session, initial.login.profile, password);
  assert.equal(offline.session.symEncKey, bytesToBase64(f.sym.enc));
  const entry = await encryptStr('existing secret', f.sym.enc, f.sym.kid);
  for (const config of [{ ...argon, kdfIterations: 4 }, { ...argon, kdfMemory: 64 }, { ...argon, kdfParallelism: 4 }]) {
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
    const result = await performPasswordLogin(email, password, 6);
    assert.equal(result.kind, 'success', JSON.stringify(result));
    if (result.kind !== 'success') throw new Error('Login failed');
    await result.login.profilePromise;
    assert.equal(await decryptStr(entry, f.sym.enc, f.sym.kid), 'existing secret');
    assert.equal(result.login.session.symEncKey, bytesToBase64(f.sym.enc));
    const offline = await unlockOfflineVault(result.login.session, result.login.profile, password);
    assert.equal(offline.session.symEncKey, result.login.session.symEncKey);
    const unlocked = await performUnlock(result.login.session, result.login.profile, password, 6);
    assert.equal(unlocked.kind, 'success');
    const token = { access_token: oldToken, Key: changed.key, Kdf: changed.kdfType, KdfIterations: changed.kdfIterations,
      KdfMemory: changed.kdfMemory, KdfParallelism: changed.kdfParallelism };
    const passkey = await completePasskeyPasswordLogin({ email, kdfIterations: changed.kdfIterations, token: token as any }, password);
    await passkey.profilePromise;
    assert.equal(passkey.session.symEncKey, result.login.session.symEncKey);
  }
});

test('legacy Argon2id users must upgrade their KDF before changing their password', async ctx => {
  const f = await fixture(ctx, legacyArgon);
  const response = await f.route('/api/accounts/password', { method: 'POST', body: JSON.stringify({
    masterPasswordHash: f.derived.hash, newMasterPasswordHash: f.derived.hash, key: f.user.key,
  }) });
  assert.equal(response.status, 400);
  assert.match(await response.text(), /upgrade.*KDF/i);
  await assert.rejects(changeMasterPassword(f.route as any, { email, currentPassword: password,
    newPassword: 'new master password 123', currentIterations: 6, profileKey: f.user.key }), /upgrade.*KDF/i);
  assert.equal((await f.storage.getUserById(f.user.id))!.securityStamp, f.user.securityStamp);
});

test('changing the master password after Argon2id preserves keys and the chosen KDF', async ctx => {
  const f = await fixture(ctx);
  await changeKdf(f.route as any, { email, password, profileKey: f.user.key, kdf: argon });
  const current = (await f.storage.getUserById(f.user.id))!;
  await changeMasterPassword(f.route as any, { email, currentPassword: password, newPassword: 'new master password 123', currentIterations: 6, profileKey: current.key });
  const updated = (await f.storage.getUserById(f.user.id))!;
  assert.equal(updated.kdfType, 1);
  const derived = await deriveLoginHashLocally(email, 'new master password 123', argon);
  assert.equal(await f.auth.verifyPassword(derived.hash, updated.masterPasswordHash, email), true);
  const keys = await unlockVaultKey(updated.key, derived.masterKey);
  assert.equal(keys.symEncKey, bytesToBase64(f.sym.enc));
});

test('invalid, missing, fractional or excessive KDF parameters cannot change the account', async ctx => {
  const f = await fixture(ctx);
  for (const extra of [{ kdf: 9 }, { kdfIterations: null }, { kdfIterations: 2.5 }, { kdfIterations: 11 },
    { kdfIterations: 2 }, { kdfMemory: 31 }, { kdfParallelism: 2 },
    { kdfMemory: null }, { kdfMemory: 1025 }, { kdfParallelism: 0 }, { kdfParallelism: 17 },
    { kdf: 0, kdfIterations: 600000 }, { kdf: 2 }, { key: '2.bad|bad' }, { newMasterPasswordHash: 'bad' }]) {
    const response = await handleChangeKdf(f.request({ ...f.body, ...extra }), f.env, f.user.id);
    assert.equal(response.status, 400, JSON.stringify(extra));
  }
  assert.equal((await handleChangeKdf(f.request(null), f.env, f.user.id)).status, 400);
  assert.equal((await f.storage.getUserById(f.user.id))!.key, f.user.key);
  assert.notEqual(validateKdfConfig(pbkdfFile), null);
  assert.equal(validateKdfConfig(argon), null);
});

test('wrong master password and mismatched nested KDF/salt/key ID cannot update the account', async ctx => {
  const f = await fixture(ctx);
  assert.equal((await handleChangeKdf(f.request({ ...f.body, masterPasswordHash: 'wrong' }), f.env, f.user.id)).status, 400);
  const kdf = { kdfType: 1, iterations: 3, memory: 32, parallelism: 3 };
  const authenticationData = { kdf, salt: email, masterPasswordAuthenticationHash: f.derived.hash };
  const unlockData = { kdf, salt: email, masterKeyWrappedUserKey: f.user.key };
  for (const body of [
    { masterPasswordHash: f.derived.hash, authenticationData },
    { masterPasswordHash: f.derived.hash, authenticationData, unlockData: { ...unlockData, kdf: { ...kdf, iterations: 4 } } },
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
  assert.equal(user.kdfType, 1);
  assert.equal(user.key, f.user.key);
});

test('failure inside the transaction rolls back the KDF and wrapped key together', async ctx => {
  const f = await fixture(ctx);
  f.sqlite.exec('DROP TABLE trusted_two_factor_device_tokens');
  await assert.rejects(handleChangeKdf(f.request(f.body), f.env, f.user.id));
  const user = (await f.storage.getUserById(f.user.id))!;
  assert.equal(user.securityStamp, f.user.securityStamp);
  assert.equal(user.kdfType, 1);
  assert.equal(user.key, f.user.key);
});

test('CSV export blocks formula-like vault cells until explicitly acknowledged without changing values', () => {
  const doc = { items: [{ type: 1, name: 'Safe title', login: { username: 'user', password: '\t =1+1' } }] };
  assert.equal(hasBitwardenCsvFormulaRisk(doc), true);
  assert.throws(() => buildBitwardenCsvString(doc), /explicit confirmation/);
  const csv = buildBitwardenCsvString(doc, true);
  assert.match(csv, /\t =1\+1/);
  assert.equal(hasBitwardenCsvFormulaRisk({ items: [{ type: 1, name: 'Safe title', login: { password: 'plain-value' } }] }), false);
});
