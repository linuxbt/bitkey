import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { Decoder, Encoder } from 'cbor-x';
import { deriveMasterKey } from '../webapp/src/lib/kdf';
import { validateKdfConfig, type KdfConfig } from '../shared/kdf';
import { deriveLoginHashLocally, changeMasterPassword, unlockVaultKey, registerAccount, loadSession, loginWithPassword, revokeCurrentSession, clearRememberTwoFactorToken, saveSession } from '../webapp/src/lib/api/auth';
import { performPasswordLogin, performUnlock, completePasskeyPasswordLogin, hydrateLockedSession, flushLoginBackground } from '../webapp/src/lib/app-auth';
import { saveOfflineUnlockRecord, unlockOfflineVault, setOfflineUnlockEnabled } from '../webapp/src/lib/offline-auth';
import { base64ToBytes, bytesToBase64, calcTotpNow, createXaesKey, decryptBw, decryptLegacyStr, decryptStr, encryptLegacyBw, encryptStr, hkdfExpand, pbkdf2 } from '../webapp/src/lib/crypto';
import { buildBitwardenCsvString, buildPasswordProtectedBitwardenJsonString, derivePasswordProtectedKey, hasBitwardenCsvFormulaRisk } from '../webapp/src/lib/export-formats';
import { decryptPasswordProtectedExport } from '../webapp/src/components/ImportPage';
import { handleRegister } from '../src/handlers/accounts';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handlePrelogin, handleRevocation, handleToken } from '../src/handlers/identity';
import { applyCors } from '../src/utils/response';
import { buildAccountKeys } from '../src/utils/user-decryption';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

const pbkdfFile: KdfConfig = { kdfType: 0, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null };
const argon: KdfConfig = { kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 };
const accountArgon: KdfConfig = { kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 };
const legacyArgon: KdfConfig = { kdfType: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 };
const legacyPbkdf: KdfConfig = { kdfType: 0, kdfIterations: 100000, kdfMemory: null, kdfParallelism: null };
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
  for (const fallbackIterations of [2, 3, 7, 1.5, 0, -1, 99999, Infinity, 2000001]) {
    const result = await registerAccount({ email, name: 'KDF test', password, fallbackIterations });
    assert.equal(result.ok, false);
    if (!result.ok) assert.match(result.message, /Argon2id/);
  }
  assert.equal(requests, 0);
});

test('password-protected exports reject invalid or excessive KDF parameters', async () => {
  for (const kdf of [
    legacyArgon, { ...argon, kdfIterations: 5 }, { ...argon, kdfMemory: 31 }, { ...argon, kdfParallelism: 3 },
    { ...pbkdfFile, kdfIterations: 1.5 }, { ...pbkdfFile, kdfIterations: 0 }, { ...pbkdfFile, kdfIterations: -1 },
    { ...pbkdfFile, kdfIterations: 99999 },
    legacyPbkdf,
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
  for (const kdf of [pbkdfFile, argon]) {
    const plaintextJson = '{"items":[]}';
    const doc = JSON.parse(await buildPasswordProtectedBitwardenJsonString({ plaintextJson, password, kdf }));
    assert.equal(doc.kdfIterations, kdf.kdfIterations);
    assert.equal(doc.kdfType, kdf.kdfType);
    const { base64ToBytes } = await import('../webapp/src/lib/crypto');
    // The test re-derives the key to prove the file uses Bitwarden-compatible
    // parameters. It is the production KDF path, not a password store: the
    // document (and password) only exist in this process. Rebuild the
    // validated config explicitly so the derivation goes through the same
    // guarded entry point as the app instead of an ad-hoc hash here.
    const fileKdf: KdfConfig = kdf.kdfType === 0
      ? { kdfType: 0, kdfIterations: doc.kdfIterations, kdfMemory: null, kdfParallelism: null }
      : { kdfType: 1, kdfIterations: doc.kdfIterations, kdfMemory: doc.kdfMemory, kdfParallelism: doc.kdfParallelism };
    const derived = await derivePasswordProtectedKey(fileKdf, password, doc.salt);
    assert.equal(base64ToBytes(doc.salt).length, 16);
    assert.equal(await decryptLegacyStr(doc.data, derived.enc, derived.mac), plaintextJson);
    assert.deepEqual(await decryptPasswordProtectedExport(doc, password), { items: [] });
    await assert.rejects(decryptPasswordProtectedExport(doc, password.trim()));
    const alteredData = `2.${doc.data[2] === 'A' ? 'B' : 'A'}${doc.data.slice(3)}`;
    await assert.rejects(decryptPasswordProtectedExport({ ...doc, data: alteredData }, password));
    await assert.rejects(decryptPasswordProtectedExport({ ...doc, encKeyValidation_DO_NOT_EDIT: '0.invalid' }, password));
  }
});

test('encrypted JSON imports reject weak Argon2id parameters even with the correct password', async () => {
  // Synthetic vector from PureCrypto.derive_kdf_material and symmetric_encrypt_string.
  const doc = {
    encrypted: true, passwordProtected: true, ...legacyArgon, salt: 'CRV9hUnIq2y0QUqOHKyuVA==',
    encKeyValidation_DO_NOT_EDIT: '2.4v6tBoCMLRrurpg6FDeKZw==|NhhW3EoeGrTFQJYPRylksPeUCWrg3IqVq1u0Km1hEKjb52nLgtb58gOAShkNrbSb|fxC1aO0zpx7Mw2cT1mtyxfSb2nDOVE2bnMgOQIptauY=',
    data: '2.hIKD+z2V85hvXtpk3HLlCQ==|cEtOOSzw24tDonDQyo9R3evGz4yjGWBPaqbB46Wou6l4PrI/OodJ8p15gAH3PZkL8SQS5GGGvnZEh7Bxp6PSlZjUxY4CE9ZzQD5CoWG0z5ZNCltUXNY8JH44NQFXVDwO|FB0N5tqompp0op2q08GXVWm120UvK5eRp6GiATjSHZk=',
  } as const;
  const pass = '  demo test  ';
  for (const kdf of [legacyArgon, { ...argon, kdfIterations: 5 }, { ...argon, kdfMemory: 31 }, { ...argon, kdfParallelism: 3 }]) {
    await assert.rejects(decryptPasswordProtectedExport({ ...doc, ...kdf }, pass), /Argon2id/);
  }
});

test('encrypted JSON imports do not retry with the old Bitkey salt or a trimmed password', async () => {
  const salt = 'CRV9hUnIq2y0QUqOHKyuVA==';
  const { argon2idAsync } = await import('@noble/hashes/argon2.js');
  const material = await argon2idAsync(Buffer.from(password), Buffer.from(salt), { t: 6, m: 32768, p: 4, dkLen: 32 });
  const enc = await hkdfExpand(material, 'enc', 32);
  const mac = await hkdfExpand(material, 'mac', 32);
  const doc = {
    encrypted: true, passwordProtected: true, ...argon, salt,
    encKeyValidation_DO_NOT_EDIT: await encryptLegacyBw(Buffer.from('validation'), enc, mac),
    data: await encryptLegacyBw(Buffer.from('{"items":[]}'), enc, mac),
  } as const;
  await assert.rejects(decryptPasswordProtectedExport(doc, ` ${password} `));
  await assert.rejects(decryptPasswordProtectedExport(doc, password));
});

let fixtureDerived: Awaited<ReturnType<typeof deriveLoginHashLocally>> | undefined;

async function fixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise(resolve => setImmediate(resolve)); sqlite.close(); });
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...bound: any[]) { values = bound; return statement; },
        // D1-faithful: run()/batch() surface RETURNING/SELECT rows and
        // meta.changes counts trigger writes (total_changes delta).
        async run() {
          const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
          if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            return { success: true, meta: { changes: after - before }, results };
          }
          const result = sqlite.prepare(sql).run(...values);
          const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
          return { success: true, meta: { changes: after - before, last_row_id: Number(result.lastInsertRowid) }, results: [] };
        },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first(column?: string) {
          const row = sqlite.prepare(sql).get(...values) as any;
          if (!row) return null;
          return column ? row[column] ?? null : row;
        },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try { const results = []; for (const statement of statements) results.push(await statement.run()); if (!nested) sqlite.exec('COMMIT'); return results; }
      catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return db; },
  };
  await ensureStorageSchema(db);
  // D1 does not carry the schema-ensure session's foreign_keys pragma
  // into later requests; invite registration marks used_by before the
  // user row exists by design.
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const env = { DB: db, JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(), ADMIN_SETUP_KEY: crypto.randomUUID() + crypto.randomUUID(), ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64') } as Env;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  // Fixture setup only: the derivation is deterministic for the fixed
  // email/password/profile, so cache it across fixtures instead of
  // re-running Argon2id 6/256/4 for every test's seed user. Every
  // login/unlock path under test still derives for real.
  fixtureDerived ??= await deriveLoginHashLocally(email, password, accountArgon);
  const derived = { masterKey: fixtureDerived.masterKey.slice(), hash: fixtureDerived.hash };
  const sym = createXaesKey();
  const key = await encryptLegacyBw(sym.encoded, await hkdfExpand(derived.masterKey, 'enc', 32), await hkdfExpand(derived.masterKey, 'mac', 32));
  const user = { id: crypto.randomUUID(), email, name: 'KDF user', masterPasswordHash: await auth.hashPasswordServer(derived.hash),
    key, privateKey: null, publicKey: null, ...accountArgon, securityStamp: crypto.randomUUID(),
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
    if (path === '/identity/accounts/prelogin') return handlePrelogin(request);
    if (path === '/identity/connect/token') return handleToken(request, env);
    if (path === '/identity/connect/revocation') return handleRevocation(request, env);
    const active = (await storage.getUser(email))!;
    const response = await handleAuthenticatedRoute(request, env, active.id, active, path, request.method);
    assert.ok(response, path + ' must be routed');
    return response;
  };
  const fetchMock = ctx.mock.method(globalThis, 'fetch', route);
  return { sqlite, db, env, storage, auth, user, sym, route, fetchMock, derived, local };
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

test('saveSession persists only email and authMode, never tokens or keys', async ctx => {
  const f = await fixture(ctx);
  const fullSession = {
    email: 'persist@example.com',
    authMode: 'web-cookie' as const,
    accessToken: '[REDACTED:secret]',
    refreshToken: '[REDACTED:secret]',
    symEncKey: 'test-enc-key',
    symMacKey: 'test-mac-key',
    password: '[REDACTED:secret]',
    passkeyToken: 'test-passkey-token',
    totpSecret: 'TESTSECRET',
  };
  saveSession(fullSession);
  const stored = JSON.parse(f.local.get('nodewarden.web.session.v4') || '{}');
  assert.deepEqual(Object.keys(stored).sort(), ['authMode', 'email']);
  assert.equal(stored.email, 'persist@example.com');
  assert.equal(stored.authMode, 'web-cookie');
  for (const field of ['accessToken', 'refreshToken', 'symEncKey', 'symMacKey', 'password', 'passkeyToken', 'totpSecret']) {
    assert.ok(!(field in stored), `localStorage must not contain ${field}`);
  }
});

test('loadSession migrates old records with token fields to the safe whitelist', async ctx => {
  const f = await fixture(ctx);
  f.local.set('nodewarden.web.session.v4', JSON.stringify({
    email: 'legacy@example.com',
    authMode: 'token',
    accessToken: '[REDACTED:secret]',
    refreshToken: '[REDACTED:secret]',
    symEncKey: 'legacy-enc',
  }));
  const loaded = loadSession();
  assert.equal(loaded?.email, 'legacy@example.com');
  assert.equal(loaded?.authMode, 'token');
  const after = JSON.parse(f.local.get('nodewarden.web.session.v4') || '{}');
  assert.deepEqual(Object.keys(after).sort(), ['authMode', 'email']);
  assert.ok(!('accessToken' in after));
  assert.ok(!('refreshToken' in after));
  assert.ok(!('symEncKey' in after));
});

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
  const adminSetupKey = f.env.ADMIN_SETUP_KEY;
  const registered = await registerAccount({ email, name: 'Admin', password, fallbackIterations: 6, adminSetupKey });
  assert.deepEqual(registered, { ok: true });
  const user = (await f.storage.getUser(email))!;
  return { f, user };
}

test('web registration creates a decryptable private key and valid Bitwarden V2 account signatures', async ctx => {
  const { user } = await registerAdmin(ctx);
  const { kdfType, kdfIterations, kdfMemory, kdfParallelism } = user;
  assert.deepEqual([kdfType, kdfIterations, kdfMemory, kdfParallelism], [1, 6, 256, 4]);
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
  await flushLoginBackground();
  assert.ok(interrupted.kind === 'success');
  await interrupted.login.profilePromise;
  assert.equal(warn.mock.callCount(), 1);
  assert.equal((await f.storage.getUser(email))!.accountSignatures, null);
  f.fetchMock.mock.mockImplementation(f.route);
  const result = await performPasswordLogin(email, password, 6);
  await flushLoginBackground();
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
  await saveOfflineUnlockRecord({ email, profile, profileKey: f.user.key, ...accountArgon }, {
    symEncKey: bytesToBase64(f.sym.enc), symMacKey: bytesToBase64(f.sym.kid),
  });
  const old = Object.getOwnPropertyDescriptor(navigator, 'onLine');
  Object.defineProperty(navigator, 'onLine', { configurable: true, value: false });
  ctx.after(() => { if (old) Object.defineProperty(navigator, 'onLine', old); else Reflect.deleteProperty(navigator, 'onLine'); });
  // The offline decision now confirms with one reachability probe
  // (deep55440 F5); it must not request tokens or profile data.
  const fetched: string[] = [];
  const fetch = ctx.mock.method(globalThis, 'fetch', async (input: any) => {
    fetched.push(String(input?.url ?? input));
    throw new Error('Offline');
  });
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout },
  });
  ctx.after(() => {
    if (oldWindow) Object.defineProperty(globalThis, 'window', oldWindow);
    else Reflect.deleteProperty(globalThis, 'window');
  });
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
  assert.ok(fetched.length >= 1);
  assert.ok(fetched.every((url) => url.includes('/api/web-bootstrap')), fetched.join(','));
});

test('account Argon2id matches the node:crypto vector for the fixed profile', async () => {
  const key = await deriveMasterKey(' KDF@EXAMPLE.TEST ', 'local KDF test', accountArgon);
  assert.equal(Buffer.from(key).toString('hex'), '87dd314ffcd6531d1e0f85fbb52ca433e0ec4fe20c44dc856811122b58b5026b');
});

test('fixed KDF supports password login, offline unlock and passkey password completion', async ctx => {
  const f = await fixture(ctx);
  const initial = await performPasswordLogin(email, password, 6);
  await flushLoginBackground();
  assert.ok(initial.kind === 'success');
  await initial.login.profilePromise;
  const offline = await unlockOfflineVault(initial.login.session, initial.login.profile, password);
  assert.equal(offline.session.symEncKey, bytesToBase64(f.sym.enc));
  const entry = await encryptStr('existing secret', f.sym.enc, f.sym.kid);
  assert.equal(await decryptStr(entry, base64ToBytes(offline.session.symEncKey!), base64ToBytes(offline.session.symMacKey!)), 'existing secret');
  const unlocked = await performUnlock(initial.login.session, initial.login.profile, password, 6);
  assert.equal(unlocked.kind, 'success');
  const token = { access_token: await f.auth.generateAccessToken(f.user), Key: f.user.key, Kdf: 1, KdfIterations: 6,
    KdfMemory: 256, KdfParallelism: 4 };
  const passkey = await completePasskeyPasswordLogin({ email, kdfIterations: 6, token: token as any }, password);
  await passkey.profilePromise;
  assert.equal(passkey.session.symEncKey, initial.login.session.symEncKey);
});

test('nonstandard stored KDFs cannot authenticate, refresh or rewrite a wrapped key', async ctx => {
  const f = await fixture(ctx);
  const access = await f.auth.generateAccessToken(f.user);
  const refresh = await f.auth.generateRefreshToken(f.user);
  f.sqlite.exec('UPDATE users SET kdf_iterations=2, kdf_memory=16, kdf_parallelism=1');
  assert.equal(await f.auth.verifyAccessToken('Bearer ' + access), null);
  assert.equal((await f.auth.refreshAccessTokenDetailed(refresh)).ok, false);
  assert.ok(!('access_token' in await loginWithPassword(email, f.derived.hash)));
  const response = await f.route('/api/accounts/password', { method: 'POST', body: JSON.stringify({
    masterPasswordHash: f.derived.hash, newMasterPasswordHash: f.derived.hash, key: f.user.key,
  }) });
  assert.equal(response.status, 400);
  assert.match(await response.text(), /KDF/i);
  assert.equal((await f.storage.getUserById(f.user.id))!.securityStamp, f.user.securityStamp);
});

test('changing the master password preserves vault keys and the fixed KDF', async ctx => {
  const f = await fixture(ctx);
  const current = (await f.storage.getUserById(f.user.id))!;
  await changeMasterPassword(f.route as any, { email, currentPassword: password, newPassword: 'new master password 123', currentIterations: 6, profileKey: current.key });
  const updated = (await f.storage.getUserById(f.user.id))!;
  assert.equal(updated.kdfType, 1);
  const derived = await deriveLoginHashLocally(email, 'new master password 123', accountArgon);
  assert.equal(await f.auth.verifyPassword(derived.hash, updated.masterPasswordHash, email), true);
  const keys = await unlockVaultKey(updated.key, derived.masterKey);
  assert.equal(keys.symEncKey, bytesToBase64(f.sym.enc));
});

test('account key derivation rejects weak, incomplete and custom profiles', async () => {
  for (const extra of [legacyArgon, pbkdfFile, { kdfIterations: 3 }, { kdfIterations: 7 }, { kdfIterations: 6.5 },
    { kdfMemory: null }, { kdfMemory: 64 }, { kdfParallelism: 3 }, { kdfParallelism: 5 }]) {
    const config = { ...accountArgon, ...extra };
    assert.notEqual(validateKdfConfig(config), null);
    await assert.rejects(deriveMasterKey(email, password, config), /Argon2id/);
  }
  assert.equal(validateKdfConfig(accountArgon), null);
});

test('API key creation and rotation require a build opt-in for all route aliases', async ctx => {
  const f = await fixture(ctx);
  const request = (path: string) => f.route('/api/accounts/' + path, {
    method: 'POST', body: JSON.stringify({ masterPasswordHash: f.derived.hash }),
  });
  for (const path of ['api-key', 'api_key', 'rotate-api-key', 'rotate_api_key']) {
    assert.equal((await request(path)).status, 404);
  }
  assert.equal((await f.storage.getUser(email))!.apiKey, null);
  (globalThis as any).__BITKEY_ENABLE_API_KEY__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_API_KEY__; });
  assert.equal((await request('api-key')).status, 200);
  assert.equal((await request('rotate_api_key')).status, 200);
  const stored = (await f.storage.getUser(email))!.apiKey;
  assert.ok(stored);
  (globalThis as any).__BITKEY_ENABLE_API_KEY__ = false;
  assert.equal((await request('rotate-api-key')).status, 404);
  assert.equal((await f.storage.getUser(email))!.apiKey, stored);
});

test('both KDF update routes reject flat and nested changes without changing account state', async ctx => {
  const f = await fixture(ctx);
  const before = await f.storage.getUser(email);
  const kdf = { kdfType: 1, iterations: 6, memory: 64, parallelism: 4 };
  const flat = { masterPasswordHash: f.derived.hash, newMasterPasswordHash: f.derived.hash, key: f.user.key,
    kdf: 1, kdfIterations: 6, kdfMemory: 64, kdfParallelism: 4 };
  const nested = { masterPasswordHash: f.derived.hash,
    authenticationData: { kdf, salt: email, masterPasswordAuthenticationHash: f.derived.hash },
    unlockData: { kdf, salt: email, masterKeyWrappedUserKey: f.user.key } };
  for (const path of ['/api/accounts/kdf', '/accounts/kdf']) {
    for (const method of ['POST', 'PUT']) {
      for (const body of [flat, nested]) {
        const response = await f.route(path, { method, body: JSON.stringify(body) });
        assert.equal(response.status, 400);
        assert.match(await response.text(), /KDF/);
      }
    }
  }
  for (const body of [flat, nested]) {
    assert.equal((await f.route('/api/accounts/password', { method: 'POST', body: JSON.stringify(body) })).status, 400);
  }
  assert.deepEqual(await f.storage.getUser(email), before);
});

test('custom Argon2id parameters are rejected even above the old minimum', async ctx => {
  const f = await fixture(ctx);
  f.sqlite.exec('UPDATE users SET kdf_memory=64');
  assert.ok(!('access_token' in await loginWithPassword(email, f.derived.hash)));
  assert.equal((await f.storage.getUser(email))!.kdfMemory, 64);
});

test('CSV export neutralizes formula-like non-secret cells and preserves passwords verbatim', () => {
  const doc = { items: [{ type: 1, name: '=1+1', login: { username: 'user', password: '\t =1+1' } }] };
  assert.equal(hasBitwardenCsvFormulaRisk(doc), true);
  const csv = buildBitwardenCsvString(doc);
  // Non-secret cells get a tab prefix; the password cell stays byte-identical.
  assert.match(csv, /\t=1\+1/);
  assert.match(csv, /\t =1\+1/);
  assert.ok(!csv.includes('\t\t =1+1'));
  // No cell may start directly with a formula character after an optional quote.
  assert.ok(!csv.split('\r\n').some((line) =>
    line.split(',').some((cell) => /^"?[=+\-@＝＋－＠]/u.test(cell))))
  assert.equal(hasBitwardenCsvFormulaRisk({ items: [{ type: 1, name: 'Safe title', login: { password: 'plain-value' } }] }), false);
});
