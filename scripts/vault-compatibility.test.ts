import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handlePublicUploadAttachment, handleUploadAttachment } from '../src/handlers/attachments';
import { handleUploadSendFile } from '../src/handlers/sends-private';
import { LIMITS } from '../src/config/limits';
import { enforceInstanceDailyLimit } from '../src/services/ratelimit';
import { cipherToResponse, isCipherResponseSyncCompatible } from '../src/handlers/ciphers';
import { buildAccountEncryptedBitwardenJsonString, buildPlainBitwardenJsonDocument } from '../webapp/src/lib/export-formats';
import { bytesToBase64, encodeXaesKey, encryptBw, encryptStr, decryptStr } from '../webapp/src/lib/crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { updateCipher, buildCipherImportPayload, repairCipherKeyMismatches, uploadCipherAttachment, downloadCipherAttachmentDecrypted } from '../webapp/src/lib/api/vault';
import { createSend, buildSendShareKey, decryptPublicSend } from '../webapp/src/lib/api/send';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { draftFromCipher } from '../webapp/src/components/vault/vault-page-helpers';

const owner = '00000000-0000-4000-8000-000000000001';
const otherOwner = '00000000-0000-4000-8000-000000000002';
const id = '00000000-0000-4000-8000-000000000003';
const otherId = '00000000-0000-4000-8000-000000000004';
const attachmentId = '00000000-0000-4000-8000-000000000005';
const revision = '2026-10-04T00:00:00.000Z';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(16).fill(2);
const session: any = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
const encrypt = (value: string) => encryptStr(value, enc, mac);

test('the web client can download its own XAES attachment with a wrapped file key', async ctx => {
  let metadata: any;
  let blob: ArrayBuffer;
  const url = '/test-attachment';
  const api = async (_path: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      metadata = JSON.parse(String(init.body));
      return Response.json({ attachmentId, url, fileUploadType: 1 });
    }
    return Response.json({ ...metadata, url, id: attachmentId });
  };
  ctx.mock.method(globalThis, 'fetch', async (input: string, init?: RequestInit) => {
    assert.equal(input, url);
    if (init?.method === 'PUT') { blob = init.body as ArrayBuffer; return new Response(); }
    return new Response(blob);
  });
  const file = new File(['file content'], 'test.txt');
  const cipher = { id, key: null } as any;
  const active = { ...session, accessToken: 'test' };
  await uploadCipherAttachment(api, active, id, file, cipher);
  assert.match(metadata.key, /^7\./);
  assert.match(metadata.fileName, /^7\./);
  assert.equal(new Uint8Array(blob!)[0], 7);
  const result = await downloadCipherAttachmentDecrypted(api, active, cipher, attachmentId);
  assert.equal(result.fileName, file.name);
  assert.equal(new TextDecoder().decode(result.bytes), 'file content');
});

test('a new text Send opens with the shared key and rejects a different key', async () => {
  const send = await createSend(async (_path, init) => Response.json({ id, ...JSON.parse(String(init?.body)) }), session, {
    type: 'text', name: 'Private', notes: '', text: 'test text', file: null, deletionDays: '1',
    expirationDays: '', maxAccessCount: '', password: '', disabled: false,
  });
  const key = await buildSendShareKey(send.key!, session.symEncKey, session.symMacKey);
  const result = await decryptPublicSend(send, key) as any;
  assert.equal(result.decName, 'Private');
  assert.equal(result.decText, 'test text');
  await assert.rejects(decryptPublicSend(send, Buffer.alloc(16).toString('base64url')));
});

async function fixture(ctx: TestContext) {
  // Execute production SQL in a fresh in-memory SQLite database. Only the D1
  // result wrapper and unrelated audit/notification integrations are substituted.
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  sqlite.exec(`
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, type INTEGER,
      folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER, data TEXT,
      reprompt INTEGER, key TEXT, created_at TEXT, updated_at TEXT,
      archived_at TEXT, deleted_at TEXT);
    CREATE TABLE attachments(id TEXT PRIMARY KEY, cipher_id TEXT,
      file_name TEXT, size INTEGER, size_name TEXT, key TEXT, upload_pending INTEGER NOT NULL DEFAULT 0, upload_pending_since INTEGER);
    CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT,
      created_at TEXT, updated_at TEXT);
    CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT, type INTEGER, name TEXT, notes TEXT, data TEXT, key TEXT,
      password_hash TEXT, password_salt TEXT, password_iterations INTEGER, auth_type INTEGER, emails TEXT,
      max_access_count INTEGER, access_count INTEGER, disabled INTEGER, hide_email INTEGER,
      created_at TEXT, updated_at TEXT, expiration_date TEXT, deletion_date TEXT,
      file_upload_pending INTEGER NOT NULL DEFAULT 0, file_upload_pending_since INTEGER);
    CREATE TABLE domain_settings(user_id TEXT PRIMARY KEY, equivalent_domains TEXT, custom_equivalent_domains TEXT, excluded_global_equivalent_domains TEXT);
    CREATE TABLE devices(user_id TEXT, push_token TEXT);
    CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER);
    CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT, revision_stamp INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE users(id TEXT PRIMARY KEY, email TEXT, status TEXT, role TEXT, name TEXT,
      master_password_hash TEXT, master_password_hint TEXT, key TEXT, private_key TEXT, public_key TEXT,
      kdf_type INTEGER, kdf_iterations INTEGER, kdf_memory INTEGER, kdf_parallelism INTEGER,
      security_stamp TEXT, totp_secret TEXT, totp_recovery_code TEXT, verify_devices INTEGER,
      yubikey_key1 TEXT, yubikey_key2 TEXT, yubikey_key3 TEXT, yubikey_key4 TEXT, yubikey_key5 TEXT,
      yubikey_nfc INTEGER, api_key TEXT, account_signatures TEXT, user_key_id TEXT, created_at TEXT, updated_at TEXT);
    CREATE TABLE audit_logs(id TEXT PRIMARY KEY, actor_user_id TEXT, action TEXT, category TEXT, level TEXT, target_type TEXT, target_id TEXT, metadata TEXT, created_at TEXT);
    CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT);
    INSERT INTO users(id, email, status, role, security_stamp) VALUES
      ('00000000-0000-4000-8000-000000000001', 'owner@example.test', 'active', 'user', 'stamp'),
      ('00000000-0000-4000-8000-000000000002', 'other@example.test', 'active', 'user', 'stamp');
  `);
  const db: any = {
    async batch(statements: { run(): Promise<unknown> }[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return db; },
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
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
  };
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => revision);
  // Permanent delete takes master-password + step-up proof (no 2FA here).
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => ({
    id: owner, email: 'owner@example.test', status: 'active', masterPasswordHash: 'verifier', securityStamp: 'stamp',
  } as any));
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  const deletedBlobs: string[] = [];
  const notifications: any[] = [];
  const env: any = {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'),
    ATTACHMENTS: { delete: async (key: string) => { deletedBlobs.push(key); } },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async (_url: string, init: RequestInit) => { notifications.push(JSON.parse(init.body as string)); return new Response(null, { status: 204 }); } }),
    },
  };
  const storage = new StorageService(db);
  const base: any = {
    id, userId: owner, type: 1, name: await encrypt('Initial title'),
    notes: await encrypt('Notes'), favorite: false, folderId: null, key: null,
    login: { username: await encrypt('Username'), password: await encrypt('Password') },
    createdAt: revision, updatedAt: revision, deletedAt: null,
  };
  await storage.saveCipher(base);
  await storage.saveCipher({ ...base, id: otherId, userId: otherOwner });
  const route = async (path: string, method: string, body?: unknown, headers: Record<string, string> = {}) => {
    const request = new Request(`https://vault.example.test${path}`, {
      method, headers: { 'Content-Type': 'application/json', ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const response = await handleAuthenticatedRoute(request, env, owner, { id: owner } as any, path, method);
    assert.ok(response, `${method} ${path} must be handled`);
    return response;
  };
  const attachment = { id: attachmentId, cipherId: id, fileName: await encrypt('file.txt'), key: null, size: 7, sizeName: '7 B' };
  return { storage, base, env, sqlite, route, deletedBlobs, notifications, attachment };
}

// Generated by Bitwarden SDK CiphersClient.encrypt with a synthetic login, wrapped for the test session.
const sdkItem = {
  type: 1, name: null, notes: null,
  key: '7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUAICAgICAgICAgICAgICAgKhBVgYv0Nrko2amiRGV+TzKpzC4h7OgW2U27gDWFABJn5IyMgF4g07To71X/N35+0fzL0w4Vt8YAOe5A/b6A3UdQ8gFD/GAduSsoU4zzKb3h5FNnk9CkDsPnX03f0fT+IzXE+mRHUYkrxsHUs1pw==',
  data: JSON.stringify({
    format_version: 1,
    wrapped_cek: '2.CyickrjPKoZ3gSJsvOeAvw==|ng1CQjZpRTHk5MSSE8qCJmp78+OiyYJaafHE7wwjnXrZ5NRKvofGltEx6KPU15D7P1kuEQ0j7JaxrUzHVh3KGJIO2Qw0IOsy4T9jcJKV7E8=|xdjXmdk3YtUVBWKULPyT9FOsXjLw/0oD0QOemcS9e6Y=',
    envelope: 'g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUAYNydVaJ4pYFc9RNbkrx6o6AAE4gQI6AAE4gAGhBUzYmptB4v7IVoa/K7lY8FE8fe+d5rETSVkg6dqwoYZBH8Vv0zvtuGo0hms4KAZZrGgLFGjdjST2VQGYikEjF6vs1yr35FrEq5YA2J7uuFf+mRid2ETKsQGRnw9BcIUniZ2Ijht0/n50BoqI0pb2B5UEK4QpWSdPcirAa6ztlwWwCOLMPDd/sFxNFc6wBwQi7P0czpe2v4eMH+/CRbnhW7cG2W14kJHc24cvW9EEC4Tm2arz+z+cg4YGnWF9m64rVbKFFvpOEz6VCsBnTwgDaW+Bzq280h/+GwOMRKwhOKobDr0LVJpO/Qx6k7tBEHWZ9LE9YVEX8QAyLt4ZsN8PuA==',
  }),
};

test('SDK import retains the sealed item through sync, web decryption, export and edit', async ctx => {
  const f = await fixture(ctx);
  const imported = await f.route('/api/ciphers/import', 'POST', {
    folders: [{ name: await encrypt('Group') }], folderRelationships: [{ key: 0, value: 0 }], ciphers: [sdkItem],
  });
  assert.equal(imported.status, 200, await imported.text());
  const saved = (await f.storage.getAllCiphers(owner)).find(c => c.id !== id)!;
  const synced = cipherToResponse(saved);
  assert.ok(isCipherResponseSyncCompatible(synced));
  assert.equal(synced.folderId, (await f.storage.getAllFolders(owner))[0].id);
  assert.equal(synced.data, sdkItem.data);
  assert.equal(synced.name, null);
  const opened = await decryptSingleCipher(synced, enc, mac);
  assert.equal(opened.decName, 'Bitkey regression');
  assert.equal(opened.login?.decPassword, 'synthetic');
  assert.equal(opened.login?.uris?.[0].decUri, 'https://example.test');
  const exportArgs = { ciphers: [synced], folders: [], userEncB64: session.symEncKey, userMacB64: session.symMacKey };
  const doc = await buildPlainBitwardenJsonDocument(exportArgs);
  assert.equal((doc.items as any[])[0].login.username, 'web-test');
  const accountExport = JSON.parse(await buildAccountEncryptedBitwardenJsonString(exportArgs));
  assert.equal(accountExport.items[0].data, sdkItem.data);
  assert.equal(accountExport.items[0].key, sdkItem.key);
  assert.equal((await decryptSingleCipher(accountExport.items[0], enc, mac)).decName, 'Bitkey regression');
  assert.equal((await decryptSingleCipher(synced, enc, new Uint8Array(16))).unresolved, true);
  assert.equal((await decryptSingleCipher({ ...synced, type: 2 }, enc, mac)).unresolved, true);
  const draft = draftFromCipher(opened);
  draft.name = 'Edited';
  // Expanding the sealed legacy item generated a fresh per-item key,
  // so the first Web Vault save rewrites the stored key and carries
  // master-password proof (no 2FA in this fixture).
  assert.equal(opened.expandedKeyReplaced, true);
  const updated = await updateCipher(async (path, init) => {
    assert.doesNotMatch(String(init?.body), /synthetic|web-test|Edited/);
    return f.route(path, 'PUT', JSON.parse(String(init?.body)));
  }, session, opened, draft, undefined, { proof: { masterPasswordHash: 'proof-hash' } });
  assert.equal(updated.data, null);
  const again = await decryptSingleCipher(updated, enc, mac);
  assert.equal(again.decName, 'Edited');
  assert.equal(again.login?.decPassword, 'synthetic');
});

test('invalid nameless imports fail before writing folders and unauthentic blobs never export blank items', async ctx => {
  const f = await fixture(ctx);
  const blob = JSON.parse(sdkItem.data);
  for (const invalid of [
    { data: null }, { data: '{}' }, { key: null }, { key: '7.AAAA' }, { name: 'plaintext' },
    { data: JSON.stringify({ ...blob, format_version: 2 }) }, { data: JSON.stringify({ ...blob, envelope: 'AAAA' }) },
    { data: JSON.stringify({ ...blob, wrapped_cek: '7.AAAA' }) },
  ]) {
    const response = await f.route('/api/ciphers/import', 'POST', { ciphers: [{ ...sdkItem, ...invalid }], folders: [{ name: await encrypt('Group') }] });
    assert.equal(response.status, 400);
  }
  assert.equal((await f.storage.getAllFolders(owner)).length, 0);
  for (const changed of ['g1hHpQ', 'Cyickr', 'xdjXmd']) {
    const damaged = { id, ...sdkItem, data: sdkItem.data.replace(changed, 'AAAAAA') };
    assert.equal((await decryptSingleCipher(damaged, enc, mac)).unresolved, true);
    await assert.rejects(buildPlainBitwardenJsonDocument({ ciphers: [damaged], folders: [], userEncB64: session.symEncKey, userMacB64: session.symMacKey }));
  }
});

test('SDK saves accept any lastKnownRevisionDate (editfix2: no stale guard)', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:00.456Z' });
  const path = `/api/ciphers/${id}`;
  const name = await encrypt('Changed');
  for (const lastKnownRevisionDate of ['2026-10-03T23:59:59Z', revision, '2026-10-04T00:00:00Z']) {
    const r = await f.route(path, 'PUT', { name, lastKnownRevisionDate }); assert.equal(r.status, 200, await r.text());
  }
});

test('cipher writes normalize blank optional passkey metadata without accepting plaintext', async (ctx) => {
  const f = await fixture(ctx);
  const credential = { creationDate: revision } as Record<string, unknown>;
  for (const key of ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'counter', 'discoverable']) {
    credential[key] = await encrypt(key);
  }
  const body = { name: f.base.name, type: 1, login: { fido2Credentials: [{
    ...credential, userHandle: '', userName: ' ', rpName: '', userDisplayName: await encrypt('Display name'),
  }] } };
  const response = await f.route(`/api/ciphers/${id}`, 'PUT', body);
  assert.equal(response.status, 200);
  const expected = { ...body.login.fido2Credentials[0], userHandle: null, userName: null, rpName: null };
  assert.deepEqual((await response.json() as any).login.fido2Credentials, [expected]);
  assert.deepEqual((await f.storage.getCipherForUser(id, owner))?.login?.fido2Credentials, [expected]);

  const created = await f.route('/api/ciphers', 'POST', body);
  assert.equal(created.status, 200);
  assert.deepEqual((await created.json() as any).login.fido2Credentials, [expected]);
  const imported = await f.route('/api/ciphers/import', 'POST', { ciphers: [body] });
  assert.equal(imported.status, 200);
  const ciphers = await f.storage.getAllCiphers(owner);
  assert.equal(ciphers.length, 3);
  assert.ok(ciphers.every((cipher) => cipher.login?.fido2Credentials?.[0].rpName === null));

  for (const [key, value] of [['rpName', 'example.test'], ['discoverable', true], ['keyValue', '']] as const) {
    const rejected = await f.route(`/api/ciphers/${id}`, 'PUT', {
      ...body, login: { fido2Credentials: [{ ...credential, [key]: value }] },
    });
    assert.equal(rejected.status, 400);
    assert.match(await rejected.text(), key === 'keyValue'
      ? /FIDO2 credential is missing required field keyValue/
      : new RegExp(`FIDO2 credential ${key} must be an encrypted string`));
  }
});

test('sync canonicalizes stored login aliases and reports passkey-only two-step verification across cache hits', async (ctx) => {
  const f = await fixture(ctx);
  const uri = await encrypt('https://example.test');
  const checksum = await encrypt('checksum');
  const login = { Username: f.base.login.username, Uris: [{ Uri: uri, UriChecksum: checksum, Match: 3, extra: 1 }] };
  await f.storage.saveCipher({ ...f.base, Login: login, login: { ...login, username: null } as any });

  const user = { id: owner, email: 'owner@example.test', status: 'active' } as any;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getRevisionDate', async () => revision);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  let count = 0;
  const countPasskeys: StorageService['countAccountPasskeyCredentialsByUserId'] = async (userId, purpose) => {
    assert.equal(userId, owner);
    assert.equal(purpose, 'twoFactor');
    return count;
  };
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', countPasskeys);
  const cache = new Map<string, Response>();
  const previousCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: {
    match: async (request: Request) => cache.get(request.url)?.clone(),
    put: async (request: Request, response: Response) => { cache.set(request.url, response); },
  } } });
  ctx.after(() => {
    if (previousCaches) Object.defineProperty(globalThis, 'caches', previousCaches);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const sync = async (excludeSends = true) => {
    const request = new Request(`https://vault.example.test/api/sync?excludeDomains=true&excludeSends=${excludeSends}`);
    const response = await handleAuthenticatedRoute(request, f.env, owner, user, '/api/sync', 'GET');
    assert.equal(response?.status, 200);
    return await response!.json() as any;
  };

  const initial = await sync();
  assert.equal(initial.profile.twoFactorEnabled, false);
  assert.equal(Object.hasOwn(initial.ciphers[0], 'Login'), false);
  assert.deepEqual(initial.ciphers[0].login, {
    username: null, uris: [{ uri, uriChecksum: checksum, match: 3, extra: 1 }], fido2Credentials: null,
  });
  count = 1;
  // Sync reads passkeys from the same snapshot batch, not the count
  // helper: enrol a twoFactor credential row to flip the profile.
  f.sqlite.prepare(
    "INSERT INTO webauthn_credentials(id, user_id, purpose, name, public_key, credential_id, created_at, updated_at) VALUES('cred-1', ?, 'twoFactor', 'key', 'pk', 'cred', ?, ?)"
  ).run(owner, revision, revision);
  assert.equal((await sync()).profile.twoFactorEnabled, true);
  assert.equal((await (await f.route('/api/accounts/profile', 'GET')).json() as any).twoFactorEnabled, true);
  count = 0;
  f.sqlite.prepare("DELETE FROM webauthn_credentials WHERE id = 'cred-1'").run();
  assert.equal((await sync()).profile.twoFactorEnabled, false);
  // No CF edge cache for sync (2026-12-25 decision): nothing is stored.
  assert.equal(cache.size, 0);
  await f.storage.saveSend({
    id: '00000000-0000-4000-8000-000000000006', userId: owner, type: 0,
    name: await encrypt('Send'), data: JSON.stringify({ text: await encrypt('hi'), hidden: false }),
    key: await encrypt('key'), authType: 0, disabled: false, accessCount: 0,
    createdAt: revision, updatedAt: revision,
    deletionDate: new Date(Date.now() + 86400000).toISOString(),
  } as any);
  (globalThis as any).__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_SEND__; });
  assert.equal((await sync(false)).sends.length, 1);
  assert.equal((await sync()).sends.length, 0);
  (globalThis as any).__BITKEY_ENABLE_SEND__ = false;
  assert.deepEqual((await sync(false)).sends, []);
  cache.clear();
  assert.deepEqual((await sync(false)).sends, []);
  
});

test('changing the Send build flag refreshes the vault cache without losing offline items', async ctx => {
  const { loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot } = await import('../webapp/src/lib/vault-cache');
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  const flags = globalThis as any;
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'indexedDB', previous);
    else delete flags.indexedDB;
    delete flags.__BITKEY_ENABLE_SEND__;
  });
  function complete(result: unknown) {
    const request = { result, onsuccess: () => {} };
    queueMicrotask(() => request.onsuccess());
    return request;
  }
  let record: any;
  const store = { get: () => complete(record), put: (value: unknown) => complete(record = value) };
  const database = { transaction: () => ({ objectStore: () => store }) };
  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, value: { open: () => complete(database) } });

  const snapshot = { ciphers: [{ id }], folders: [], sends: [{ id: otherId }] } as any;
  const secret = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'); // deep480: keyed snapshots only
  flags.__BITKEY_ENABLE_SEND__ = true;
  await saveCachedVaultCoreSnapshot(owner, 123, snapshot, true, Date.now(), secret);
  assert.equal((await loadCachedVaultCoreSnapshot(owner, secret))?.revisionStamp, 123);
  assert.deepEqual(record.snapshot.sends, [{ id: otherId, password: null }]);
  flags.__BITKEY_ENABLE_SEND__ = false;
  const disabled = await loadCachedVaultCoreSnapshot(owner, secret);
  assert.equal(disabled?.revisionStamp, 0);
  assert.deepEqual(disabled?.snapshot.ciphers, snapshot.ciphers);
  assert.deepEqual(disabled?.snapshot.sends, []);
  await saveCachedVaultCoreSnapshot(owner, 123, snapshot, true, Date.now(), secret);
  assert.deepEqual(record.snapshot.sends, []);
  assert.equal((await loadCachedVaultCoreSnapshot(owner, secret))?.revisionStamp, 123);
  flags.__BITKEY_ENABLE_SEND__ = true;
  assert.equal((await loadCachedVaultCoreSnapshot(owner, secret))?.revisionStamp, 0);
});

test('direct attachment upload preserves the revision from metadata creation for a subsequent cipher save', async (ctx) => {
  const f = await fixture(ctx);
  f.env.JWT_SECRET = crypto.randomUUID() + crypto.randomUUID();
  f.env.ATTACHMENTS.get = async () => null;
  let uploaded = '';
  f.env.ATTACHMENTS.put = async (_path: string, body: ReadableStream) => { uploaded = await new Response(body).text(); };
  const path = `/api/ciphers/${id}`;
  const created = await f.route(`${path}/attachment/v2`, 'POST', { fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7 });
  assert.equal(created.status, 200, await created.clone().text());
  const metadata = await created.json() as any;
  const lastKnownRevisionDate = metadata.cipherResponse.revisionDate;
  await new Promise((resolve) => setTimeout(resolve, 10));
  const upload = await handlePublicUploadAttachment(new Request(metadata.url, {
    method: 'PUT', body: 'payload', headers: { 'Content-Length': '7' },
  }), f.env, id, metadata.attachmentId);
  assert.equal(upload.status, 201);
  assert.equal(uploaded, 'payload');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.updatedAt, lastKnownRevisionDate);
  assert.equal((await f.route(path, 'PUT', { name: await encrypt('Changed'), lastKnownRevisionDate })).status, 200);
  assert.equal((await f.route(path, 'PUT', { name: await encrypt('Stale'), lastKnownRevisionDate })).status, 200);
});

for (const backend of ['R2', 'KV']) {
  test(`${backend} shares one upload permit across signed and authenticated requests, including stale blob reads`, async ctx => {
    const f = await fixture(ctx);
    f.env['JWT_SECRET'] = crypto.randomUUID() + crypto.randomUUID();
    const created = await f.route(`/api/ciphers/${id}/attachment/v2`, 'POST', {
      fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7,
    });
    const metadata = await created.json() as { url: string; attachmentId: string };
    const writes: string[] = [];
    const put = async (_key: string, body: ReadableStream) => {
      writes.push(await new Response(body).text());
    };
    if (backend === 'R2') {
      f.env.ATTACHMENTS = { get: async () => null, put };
    } else {
      delete f.env.ATTACHMENTS;
      f.env.ATTACHMENTS_KV = { getWithMetadata: async () => ({ value: null }), put };
    }
    const request = () => new Request(metadata.url, { method: 'PUT', body: 'payload', headers: { 'Content-Length': '7' } });
    const signed = () => handlePublicUploadAttachment(request(), f.env, id, metadata.attachmentId);
    const direct = () => handleUploadAttachment(request(), f.env, owner, id, metadata.attachmentId);
    const results = await Promise.all([signed(), direct(), signed()]);
    assert.deepEqual(results.map(r => r.status).sort(), [201, 409, 409]);
    const attachment = await f.storage.getAttachment(metadata.attachmentId);
    await f.storage.saveAttachment({ ...attachment!, fileName: await encrypt('renamed') });
    assert.equal((await direct()).status, 409);
    assert.deepEqual(writes, ['payload']);
  });
}

test('attachment and Send share the daily upload limit and a denied upload remains pending', async ctx => {
  const f = await fixture(ctx);
  f.env['JWT_SECRET'] = crypto.randomUUID() + crypto.randomUUID();
  ctx.mock.method(console, 'warn', () => {});
  const created = await f.route(`/api/ciphers/${id}/attachment/v2`, 'POST', {
    fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7,
  });
  const metadata = await created.json() as { url: string; attachmentId: string };
  const writes: string[] = [];
  f.env.ATTACHMENTS.get = async () => null;
  f.env.ATTACHMENTS.put = async (_key: string, body: ReadableStream) => writes.push(await new Response(body).text());
  const request = () => new Request(metadata.url, { method: 'PUT', body: 'payload', headers: { 'Content-Length': '7' } });
  // A real pending file Send row: the upload must win its D1 claim.
  f.sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,data,key,file_upload_pending) VALUES(?,?,1,?,?,?,1)'
  ).run(id, otherOwner, 'enc', JSON.stringify({ id, size: 7 }), 'enc');
  await enforceInstanceDailyLimit(f.env.DB, 'fileUploads', LIMITS.instanceDaily.fileUploads - 1);
  assert.equal((await handleUploadSendFile(request(), f.env, otherOwner, id, id)).status, 201);
  assert.equal((await handlePublicUploadAttachment(request(), f.env, id, metadata.attachmentId)).status, 429);
  assert.deepEqual(writes, ['payload']);
  f.sqlite.exec("DELETE FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:fileUploads:%'");
  assert.equal((await handleUploadAttachment(request(), f.env, owner, id, metadata.attachmentId)).status, 201);
  assert.deepEqual(writes, ['payload', 'payload']);
});

test('an unconfirmed KV cleanup does not reopen an upload permit', async ctx => {
  const f = await fixture(ctx);
  f.env['JWT_SECRET'] = crypto.randomUUID() + crypto.randomUUID();
  delete f.env.ATTACHMENTS;
  f.env.ATTACHMENTS_KV = {
    getWithMetadata: async () => ({ value: null }),
    put: async () => { throw new Error('Storage unavailable'); },
    delete: async () => { throw new Error('Cleanup unavailable'); },
  };
  const created = await f.route(`/api/ciphers/${id}/attachment/v2`, 'POST', {
    fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7,
  });
  const metadata = await created.json() as { url: string; attachmentId: string };
  const upload = () => handleUploadAttachment(new Request(metadata.url, {
    method: 'PUT', body: 'payload', headers: { 'Content-Length': '7' },
  }), f.env, owner, id, metadata.attachmentId);
  assert.equal((await upload()).status, 500);
  assert.equal((await upload()).status, 409);
});

test('only new uploads are writable, and a failed storage write allows a retry', async ctx => {
  const f = await fixture(ctx);
  f.env['JWT_SECRET'] = crypto.randomUUID() + crypto.randomUUID();
  f.env.ATTACHMENTS.get = async () => null;
  let attempts = 0;
  f.env.ATTACHMENTS.put = async (_key: string, body: ReadableStream) => {
    await new Response(body).text();
    if (++attempts === 1) throw new Error('Storage unavailable');
  };
  const upload = (target: string, user = owner) => handleUploadAttachment(
    new Request('https://vault.example.test/', { method: 'POST', body: 'payload', headers: { 'Content-Length': '7' } }),
    f.env, user, id, target
  );
  await f.storage.saveAttachment(f.attachment);
  assert.equal((await upload(attachmentId)).status, 409);
  const created = await f.route(`/api/ciphers/${id}/attachment/v2`, 'POST', {
    fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7,
  });
  const target = (await created.json() as { attachmentId: string }).attachmentId;
  assert.equal((await upload(target, otherOwner)).status, 404);
  assert.equal((await upload(target)).status, 500);
  assert.equal((await upload(target)).status, 201);
  assert.equal((await upload(target)).status, 409);
  assert.equal(attempts, 2);
});

for (const method of ['PUT', 'POST']) {
  test(`${method} bulk soft delete and restore retain ownership and return restored items`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.saveAttachment(f.attachment);
    const ids = [id, otherId, id, '00000000-0000-4000-8000-000000000099'];
    assert.equal((await f.route('/api/ciphers/delete', method, { ids })).status, 204);
    assert.ok((await f.storage.getCipherForUser(id, owner))?.deletedAt);
    assert.equal((await f.storage.getCipherForUser(otherId, otherOwner))?.deletedAt, null);
    const response = await f.route('/api/ciphers/restore', method, { ids });
    assert.equal(response.status, 200);
    const body: any = await response.json();
    assert.equal(body.object, 'list');
    assert.equal(body.continuationToken, null);
    assert.equal(body.data.length, 1);
    assert.equal(body.data[0].id, id);
    assert.equal(body.data[0].deletedDate, null);
    assert.equal(body.data[0].attachments[0].id, attachmentId);
    assert.deepEqual(f.deletedBlobs, []);
    const empty: any = await (await f.route('/api/ciphers/restore', method, { ids: [] })).json();
    assert.deepEqual(empty.data, []);
  });
}

for (const [path, method] of [['/api/ciphers', 'DELETE'], ['/api/ciphers/delete-permanent', 'POST']]) {
  test(`${method} ${path} permanently deletes only owned items and their attachments`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.saveAttachment(f.attachment);
    await f.storage.saveAttachment({ ...f.attachment, id: otherId, cipherId: otherId });
    // Permanent delete only applies to items already in the trash.
    assert.equal((await f.route('/api/ciphers/delete', 'POST', { ids: [id] })).status, 204);
    assert.equal((await f.route(path, method, { ids: [id, otherId, id], masterPasswordHash: 'proof-hash' })).status, 204);
    assert.equal(await f.storage.getCipherForUser(id, owner), null);
    assert.ok(await f.storage.getCipherForUser(otherId, otherOwner));
    assert.equal(await f.storage.getAttachment(attachmentId), null);
    assert.ok(await f.storage.getAttachment(otherId));
    assert.deepEqual(f.deletedBlobs, [`${id}/${attachmentId}`]);
  });
}

test('single POST delete alias is permanent; existing root DELETE still moves an active item to trash', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'DELETE')).status, 200);
  assert.ok((await f.storage.getCipherForUser(id, owner))?.deletedAt);
  assert.equal((await f.route(`/api/ciphers/${id}/delete`, 'POST', { masterPasswordHash: 'proof-hash' })).status, 204);
  assert.equal(await f.storage.getCipherForUser(id, owner), null);
  assert.equal((await f.route(`/api/ciphers/${otherId}/delete`, 'POST')).status, 404);
});

test('invalid bulk requests are rejected without changing vault items', async (ctx) => {
  const f = await fixture(ctx);
  for (const [path, method] of [['/api/ciphers', 'DELETE'], ['/api/ciphers/delete', 'PUT'], ['/api/ciphers/restore', 'PUT']]) {
    assert.equal((await f.route(path, method, {})).status, 400);
    assert.equal((await f.route(path, method, { ids: 'invalid' })).status, 400);
  }
  assert.deepEqual(await f.storage.getCipherForUser(id, owner), await f.storage.getCipher(id));
  assert.equal((await f.storage.getCipherForUser(id, owner))?.deletedAt, null);
});

test('stale updates less than a second apart cannot bypass checks with attachment metadata', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:00.001Z' });
  const response = await f.route(`/api/ciphers/${id}`, 'PUT', {
    name: await encrypt('Stale title'), lastKnownRevisionDate: revision,
    attachments2: { [attachmentId]: { fileName: await encrypt('Stale file') } },
  });
  assert.equal(response.status, 400);
  assert.equal((await f.storage.getCipherForUser(id, owner))?.name, f.base.name);
  assert.equal((await f.storage.getAttachment(attachmentId))?.fileName, f.attachment.fileName);
  assert.equal(f.notifications.length, 0);
});

test('a write conflict detected after reading leaves attachment metadata untouched', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  const update = StorageService.prototype.updateCipherIfUnchanged;
  ctx.mock.method(StorageService.prototype, 'updateCipherIfUnchanged', async function (this: StorageService, cipher: any, expected: string) {
    await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:01.000Z' });
    return update.call(this, cipher, expected);
  });
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', {
    name: await encrypt('Stale title'), lastKnownRevisionDate: revision,
    attachments2: { [attachmentId]: { fileName: await encrypt('Stale file') } },
  })).status, 400);
  assert.equal((await f.storage.getAttachment(attachmentId))?.fileName, f.attachment.fileName);
  assert.equal(f.notifications.length, 0);
});

test('concurrent saves from the same revision accept only one, even in the same millisecond', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Date, 'now', () => Date.parse(revision));
  // Hold the first CAS until the second save reaches its own CAS, so
  // both writes race from the same server-read revision (editfix2
  // removed the lastKnownRevisionDate guard; the write-time CAS is
  // what still prevents the lost update).
  const cas = StorageService.prototype.updateCipherIfUnchanged;
  let casCalls = 0;
  let releaseFirst!: () => void;
  const secondArrived = new Promise<void>((resolve) => { releaseFirst = resolve; });
  ctx.mock.method(StorageService.prototype, 'updateCipherIfUnchanged', async function (this: StorageService, cipher: any, expected: string) {
    casCalls += 1;
    if (casCalls === 1) await secondArrived;
    else releaseFirst();
    return cas.call(this, cipher, expected);
  });
  const response = await Promise.all(['First title', 'Second title'].map(async (title) =>
    f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt(title), lastKnownRevisionDate: revision })
  ));
  assert.deepEqual(response.map((r) => r.status).sort(), [200, 400]);
  assert.equal((await f.storage.getCipherForUser(id, owner))?.updatedAt, '2026-10-04T00:00:00.001Z');
});

test('a competing deletion cannot be resurrected by a delayed update', async (ctx) => {
  const f = await fixture(ctx);
  const get = StorageService.prototype.getCipherForUser;
  ctx.mock.method(StorageService.prototype, 'getCipherForUser', async function (this: StorageService, ...args: [string, string]) {
    const result = await get.apply(this, args);
    await f.storage.deleteCipher(id, owner);
    return result;
  });
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt('Delayed title') })).status, 400);
  assert.equal(await f.storage.getCipher(id), null);
});

test('normal legacy saves without a revision still work and nullable fields can be cleared', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt('Legacy title'), notes: null, fields: [] })).status, 200);
  const saved = await f.storage.getCipherForUser(id, owner);
  assert.equal(saved?.notes, null);
  assert.equal(saved?.fields, null); // empty fields normalize to null at rest
});

test('storage conditional updates cannot change another owner or recreate missing items', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await f.storage.updateCipherIfUnchanged({ ...f.base, userId: otherOwner }, revision), false);
  await f.storage.deleteCipher(id, owner);
  assert.equal(await f.storage.updateCipherIfUnchanged(f.base, revision), false);
  assert.equal(await f.storage.getCipher(id), null);
});

test('Web editing preserves linked IDs and field metadata through reorder, removal, encryption, storage and response', async (ctx) => {
  const f = await fixture(ctx);
  const extra = await encrypt('Future encrypted field');
  const cipher = {
    ...f.base,
    fields: [
      { type: 3, name: await encrypt('Linked username'), value: null, linkedId: 100, futureValue: extra },
      { type: 0, name: await encrypt('Remove me'), value: await encrypt('Remove value') },
      { type: 1, name: await encrypt('Keep me'), value: await encrypt('Secret'), futureValue: extra },
    ],
  };
  await f.storage.saveCipher(cipher);
  const decrypted = await decryptSingleCipher(cipherToResponse(cipher) as any, enc, mac);
  const draft = draftFromCipher(decrypted);
  draft.customFields = [draft.customFields[2], draft.customFields[0]];
  draft.name = 'Edited title';
  const updated = await updateCipher((path, init) => f.route(path, init!.method!, JSON.parse(init!.body as string)), session, decrypted, draft);
  assert.equal(updated.fields?.length, 2);
  assert.equal('lastKnownRevisionDate' in updated, false);
  assert.equal(updated.fields?.[1].linkedId, 100);
  for (const field of updated.fields || []) {
    assert.equal((field as any).futureValue, extra);
    assert.equal('decName' in field, false);
    assert.equal('decValue' in field, false);
  }
  const roundtrip = await decryptSingleCipher(updated, enc, mac);
  assert.equal(roundtrip.decName, 'Edited title');
  assert.equal(roundtrip.fields?.[0].decValue, 'Secret');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.fields?.[1].linkedId, 100);
});

for (const [type, property] of [[3, 'card'], [4, 'identity'], [2, 'secureNote']] as const) {
  test(`Web editing ${property} keeps unknown encrypted values without sending decoded properties`, async (ctx) => {
    const f = await fixture(ctx);
    const extra = await encrypt('Future secret');
    const source = { ...f.base, type, login: null, [property]: { futureEncrypted: extra, decFutureEncrypted: 'Decoded secret', type: 0 } };
    await f.storage.saveCipher(source);
    const decrypted = await decryptSingleCipher(cipherToResponse(source) as any, enc, mac);
    const draft = draftFromCipher(decrypted);
    draft.name = 'Changed';
    let payload: any;
    const updated = await updateCipher((path, init) => { payload = JSON.parse(init!.body as string); return f.route(path, init!.method!, payload); }, session, decrypted, draft);
    assert.equal(payload[property].futureEncrypted, extra);
    assert.equal('decFutureEncrypted' in payload[property], false);
    assert.equal((updated as any)[property].futureEncrypted, extra);
  });
}

test('Web sends the revision captured at edit start; editfix2 accepts the save without a stale guard', async (ctx) => {
  const f = await fixture(ctx);
  const initial = await decryptSingleCipher(cipherToResponse(f.base) as any, enc, mac);
  const draft = draftFromCipher(initial);
  draft.name = 'Unsaved edit';
  const newer = { ...f.base, name: await encrypt('New remote title'), updatedAt: '2026-10-04T00:00:00.500Z' };
  await f.storage.saveCipher(newer);
  const synced = await decryptSingleCipher(cipherToResponse(newer) as any, enc, mac);
  let submitted: any;
  const updated = await updateCipher((path, init) => {
    submitted = JSON.parse(init!.body as string);
    return f.route(path, init!.method!, submitted);
  }, session, synced, draft);
  assert.equal(submitted.lastKnownRevisionDate, revision);
  assert.equal(draft.name, 'Unsaved edit');
  assert.equal((await decryptSingleCipher(updated, enc, mac)).decName, 'Unsaved edit');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.name, updated.name);
});

test('plaintext import keeps linked field IDs attached to the encrypted field', async () => {
  const draft = importCipherToDraft({ type: 1, name: 'Imported', fields: [{ type: 3, name: 'Linked', value: null, linkedId: 100 }] }, '');
  assert.equal(draft.customFields[0].linkedId, 100);
  const payload: any = await buildCipherImportPayload(session, draft);
  assert.equal(payload.fields[0].linkedId, 100);
  assert.equal(await decryptStr(payload.fields[0].name, enc, mac), 'Linked');
  assert.equal('lastKnownRevisionDate' in payload, false);
});

test('a draft cannot be saved into a different item after the selection changes', async (ctx) => {
  const f = await fixture(ctx);
  const cipher = await decryptSingleCipher(cipherToResponse(f.base) as any, enc, mac);
  const draft = draftFromCipher(cipher);
  let requested = false;
  await assert.rejects(updateCipher(async () => { requested = true; return new Response(); }, session, { ...cipher, id: otherId }, draft));
  assert.equal(requested, false);
});

test('automatic item-key repair preserves linked metadata and the intentional revision-date behavior', async (ctx) => {
  const f = await fixture(ctx);
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(16).fill(4);
  const itemKey = encodeXaesKey(itemEnc, itemMac, false);
  const extra = await encryptStr('Future secret', itemEnc, itemMac);
  const mixed = { ...f.base, key: await encryptBw(itemKey, enc, mac, 'coseKey'), fields: [
    { type: 3, name: await encrypt('Linked username'), value: null, linkedId: 100, futureEncrypted: extra },
  ] };
  await f.storage.saveCipher(mixed);
  const decrypted = await decryptSingleCipher(cipherToResponse(mixed) as any, enc, mac);
  const repaired = await repairCipherKeyMismatches((path, init) =>
    f.route(path, init!.method!, JSON.parse(init!.body as string), init!.headers as Record<string, string>), session, [decrypted]);
  assert.equal(repaired, 1);
  const saved = (await f.storage.getCipherForUser(id, owner))!;
  assert.ok(saved.updatedAt > revision, 'repair advances the revision date');
  assert.equal(saved.fields?.[0].linkedId, 100);
  assert.equal((saved.fields?.[0] as any).futureEncrypted, extra);
  assert.equal(await decryptStr(saved.name, itemEnc, itemMac), 'Initial title');
  assert.equal(await decryptStr(saved.fields![0].name!, itemEnc, itemMac), 'Linked username');
  assert.equal('lastKnownRevisionDate' in saved, false);
});
