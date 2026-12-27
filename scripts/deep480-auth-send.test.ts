import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import {
  handleAccessSend,
  handleAccessSendFile,
  handleAccessSendFileV2,
  handleAccessSendV2,
  issueSendAccessToken,
} from '../src/handlers/sends-public';
import { sendToResponse } from '../src/handlers/sends-shared';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import {
  ensurePushInstallationCredentials,
  registerMobilePushDevice,
} from '../src/services/push-relay';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, Send } from '../src/types';
import { createAccountSignatures } from '../webapp/src/lib/account-signatures';
import { getProfile } from '../webapp/src/lib/api/auth';
import { bytesToBase64, createXaesKey } from '../webapp/src/lib/crypto';

// deep480 group F regressions:
// 1) Archiving through the cipher full update (PUT archivedAt) draws on
//    the same 20/hour bulk budget as the dedicated archive endpoints.
// 2) Web Vault pins the first account-signature anchor locally; a
//    replaced anchor needs user confirmation, a stripped one is refused.
// 3) Pending/claimed file Sends are publicly inaccessible and never burn
//    maxAccessCount before the bytes are deliverable.
// 4) Push installation credentials are stored atomically as one sealed
//    row, and a mismatched pair self-heals via invalid_client reinstall.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const ACCOUNT_KEY = 'xPJzDgHTI0xOmkPP0bXtDMuHotCw3HeKTu00cu8a9QY=';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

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
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', ACCOUNT_KEY, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, ACCOUNT_KEY, OWNER, 'totp_recovery_code')
  );
  sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    // deep23040: a ready file Send's blob must exist before access
    // counting, so the fixture carries the uploaded bytes.
    ATTACHMENTS_KV: {
      get: async (key: string) => blobs.get(key) ?? null,
      getWithMetadata: async (key: string) => ({
        value: blobs.get(key)?.buffer ?? null, metadata: null,
      }),
      put: async (key: string, value: Uint8Array) => { blobs.set(key, value); },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [...blobs.keys()].filter((key) => key.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true, cursor: '',
      }),
    },
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ACCOUNT_KEY,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const seedCipher = (id: string) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,0,?,0,NULL,?,?,NULL,NULL)'
    ).run(
      id, OWNER, enc(1),
      JSON.stringify({ login: { username: enc(2), password: enc(4) } }),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
    );
  };
  const seedFileSend = (id: string, fileId: string, pendingState: number) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,1,?,NULL,?,?,NULL,NULL,NULL,2,NULL,1,0,0,NULL,?,?,NULL,?,?,?)'
    ).run(
      id, OWNER, enc(1),
      JSON.stringify({ id: fileId, fileName: enc(5), size: 3 }),
      enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', inDays(30),
      pendingState, pendingState ? Date.now() : null
    );
    blobs.set(`sends/${id}/${fileId}`, new Uint8Array([1, 2, 3]));
    return sendToResponse({ id } as Send).accessId;
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const configValue = (key: string) =>
    (sqlite.prepare('SELECT value FROM config WHERE key = ?').get(key) as any)?.value ?? null;
  const setConfig = (key: string, value: string) =>
    sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  return { sqlite, db, env, req, seedCipher, seedFileSend, one, configValue, setConfig };
}

test('1: full-update archive counts toward the 20/hour bulk budget', async (ctx) => {
  const f = await fixture(ctx);
  for (let i = 0; i < 21; i++) f.seedCipher(`c${i}`);
  const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(4) } };
  const archive = (id: string, extra: Record<string, unknown> = {}) =>
    handleUpdateCipher(
      f.req({ ...base, archivedDate: new Date().toISOString(), ...extra }, 'PUT'),
      f.env, OWNER, id
    );

  for (let i = 0; i < 20; i++) {
    assert.equal((await archive(`c${i}`)).status, 200, `archive ${i} within allowance`);
  }
  const denied = await archive('c20');
  assert.equal(denied.status, 400, '21st full-update archive needs step-up proof');
  assert.match((await denied.json() as any).message, /archiv/i);
  assert.equal(f.one("SELECT archived_at FROM ciphers WHERE id='c20'").archived_at, null,
    'denied archive did not land');

  // Already-archived echo (new timestamp) and unarchive stay free.
  assert.equal((await archive('c0')).status, 200, 'already-archived echo is a no-op for the budget');
  const unarchive = await handleUpdateCipher(
    f.req({ ...base, archivedDate: null }, 'PUT'), f.env, OWNER, 'c0');
  assert.equal(unarchive.status, 200, 'unarchive (undo) stays session-only');
  assert.equal((await archive('c0')).status, 400, 're-archive draws on the exhausted budget');

  // One proof archives and resets the allowance for the next block.
  const proven = await archive('c20', { masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY });
  assert.equal(proven.status, 200);
  assert.ok(proven.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal((await archive('c0')).status, 200, 'proof reset the bulk allowance');
});

test('2: account-signature anchor is pinned; replacement needs confirmation, stripping is refused', async (ctx) => {
  const local = new Map<string, string>();
  const oldStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const oldConfirm = Object.getOwnPropertyDescriptor(globalThis, 'confirm');
  ctx.after(() => {
    if (oldStorage) Object.defineProperty(globalThis, 'localStorage', oldStorage);
    else delete (globalThis as any).localStorage;
    if (oldConfirm) Object.defineProperty(globalThis, 'confirm', oldConfirm);
    else delete (globalThis as any).confirm;
  });
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => local.get(key) ?? null,
      setItem: (key: string, value: string) => local.set(key, value),
      removeItem: (key: string) => local.delete(key),
    },
  });
  let confirmAnswer = false;
  let confirmCalls = 0;
  Object.defineProperty(globalThis, 'confirm', {
    configurable: true,
    value: () => { confirmCalls += 1; return confirmAnswer; },
  });

  const anchorProfile = async (seed: number, email = 'pin@example.test') => {
    const publicKeyBytes = new Uint8Array(64).fill(seed);
    const signatures = await createAccountSignatures(publicKeyBytes, createXaesKey());
    return {
      id: 'user-1', email, name: 'Pin', key: 'key', role: 'admin',
      accountKeys: {
        publicKeyEncryptionKeyPair: {
          publicKey: bytesToBase64(publicKeyBytes),
          signedPublicKey: signatures.signedPublicKey,
        },
        signatureKeyPair: { verifyingKey: signatures.verifyingKey },
        securityState: { securityState: signatures.securityState },
      },
    };
  };
  const fetchProfile = (profile: unknown) => getProfile(async () => Response.json(profile));

  const original = await anchorProfile(1);
  await fetchProfile(original);
  assert.ok([...local.keys()].some((key) => key.includes('account-anchor-pin')), 'first anchor pinned');
  await fetchProfile(original);
  assert.equal(confirmCalls, 0, 'same anchor never prompts');

  // Stripped signatures after pinning: downgrade, refused outright.
  await assert.rejects(
    fetchProfile({ ...original, accountKeys: null }),
    /downgrade/i
  );
  await assert.rejects(
    fetchProfile({
      ...original,
      accountKeys: {
        ...original.accountKeys,
        signatureKeyPair: null,
      },
    }),
    /downgrade/i
  );

  // Whole set replaced with a self-consistent attacker set: prompt, and
  // refusal keeps the original pin.
  const replaced = await anchorProfile(2);
  confirmAnswer = false;
  await assert.rejects(fetchProfile(replaced), /not confirmed/i);
  assert.equal(confirmCalls, 1);
  await fetchProfile(original);

  // Explicit confirmation accepts and re-pins; the old set now prompts.
  confirmAnswer = true;
  await fetchProfile(replaced);
  confirmAnswer = false;
  await assert.rejects(fetchProfile(original), /not confirmed/i);

  // A legacy account that never presented an anchor is left alone.
  await fetchProfile({
    id: 'user-2', email: 'legacy@example.test', name: 'Legacy', key: 'key', role: 'user',
    accountKeys: null,
  });
});

test('3: pending/claimed file Sends are inaccessible and burn no access count', async (ctx) => {
  const f = await fixture(ctx);
  const pendingId = crypto.randomUUID();
  const claimedId = crypto.randomUUID();
  const readyId = crypto.randomUUID();
  const pendingAccess = f.seedFileSend(pendingId, 'file-pending', 1);
  const claimedAccess = f.seedFileSend(claimedId, 'file-claimed', 2);
  const readyAccess = f.seedFileSend(readyId, 'file-ready', 0);

  for (const [id, accessId, fileId] of [
    [pendingId, pendingAccess, 'file-pending'],
    [claimedId, claimedAccess, 'file-claimed'],
  ] as const) {
    assert.equal((await handleAccessSend(f.req({}), f.env, accessId)).status, 404, 'metadata hidden');
    assert.equal((await handleAccessSendFile(f.req({}), f.env, accessId, fileId)).status, 404, 'no download token');
    const issued = await issueSendAccessToken(f.env, accessId);
    assert.ok('error' in issued, 'no access token issued');
    assert.equal(f.one('SELECT access_count FROM sends WHERE id = ?', id).access_count, 0,
      'maxAccessCount untouched while not ready');
  }

  // Once the upload completes, the single allowed access still works.
  f.sqlite.prepare('UPDATE sends SET file_upload_pending = 0, file_upload_pending_since = NULL WHERE id = ?')
    .run(pendingId);
  const access = await handleAccessSendFile(f.req({}), f.env, pendingAccess, 'file-pending');
  assert.equal(access.status, 200);
  assert.equal(f.one('SELECT access_count FROM sends WHERE id = ?', pendingId).access_count, 1);

  // Completed Sends behave as before on both API generations.
  const issued = await issueSendAccessToken(f.env, readyAccess);
  assert.ok('token' in issued);
  const authed = () => new Request('https://vault.test/api/sends/access', {
    headers: { Authorization: `Bearer ${(issued as { token: string }).token}` },
  });
  assert.equal((await handleAccessSendV2(authed(), f.env)).status, 200);
  assert.equal((await handleAccessSendFileV2(authed(), f.env, 'file-ready')).status, 200);
  assert.equal(f.one('SELECT access_count FROM sends WHERE id = ?', readyId).access_count, 1);
});

test('4: push credentials are one atomic sealed row; mismatched pair reinstalls on invalid_client', async (ctx) => {
  const f = await fixture(ctx);
  const env = { ...f.env, ENABLE_PUSH_RELAY: '1' } as Env;
  const calls: Array<{ url: string; body: string }> = [];
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: any) => {
    calls.push({ url: String(url), body: String(init?.body || '') });
    if (String(url).includes('/installations')) {
      return Response.json({ id: 'inst-new-480', key: 'key-new-480' });
    }
    if (String(url).includes('/connect/token')) {
      const params = new URLSearchParams(String(init?.body || ''));
      if (params.get('client_id') === 'installation.inst-new-480'
        && params.get('client_secret') === 'key-new-480') {
        return Response.json({ access_token: 'push-token-480', expires_in: 3600 });
      }
      return Response.json({ error: 'invalid_client' }, { status: 400 });
    }
    return Response.json({});
  });
  ctx.mock.method(console, 'error', () => {});

  // Legacy mismatched pair (id from one registration, key from another),
  // as left by the old two-statement write.
  f.setConfig('push.installation.id', 'inst-old-480');
  f.setConfig('push.installation.key', 'key-WRONG-480');

  const registered = await registerMobilePushDevice(env, {
    userId: OWNER, deviceIdentifier: 'device-a', type: 1,
    pushUuid: 'push-a', pushToken: 'tok-a',
  });
  assert.equal(registered, true, 'self-heal reinstalls and registers');
  const registerCall = calls.find((call) => call.url.endsWith('/push/register'));
  assert.ok(registerCall);
  assert.equal(JSON.parse(registerCall.body).installationId, 'inst-new-480',
    'device bound to the reinstalled installation, not the dead pair');
  assert.equal(calls.filter((call) => call.url.includes('/installations')).length, 1,
    'exactly one reinstall');

  // The pair now lives in one sealed combined row (legacy rows synced).
  const combined = f.configValue('push.installation.credentials');
  assert.ok(combined?.startsWith('aesgcm:v1:'), 'combined row sealed');
  assert.ok(!combined.includes('inst-new-480') && !combined.includes('key-new-480'),
    'no plaintext in combined row');
  for (const key of ['push.installation.id', 'push.installation.key']) {
    assert.ok(f.configValue(key)?.startsWith('aesgcm:v1:'), `${key} sealed`);
  }
  assert.deepEqual(await ensurePushInstallationCredentials(env),
    { id: 'inst-new-480', key: 'key-new-480' });
  assert.equal(calls.filter((call) => call.url.includes('/installations')).length, 1,
    'stored pair reused, no further registration');

  // A corrupt combined row does not wedge the relay: it is dropped and
  // the readable legacy pair takes over without re-registering.
  f.setConfig('push.installation.credentials', 'aesgcm:v1:corrupt');
  assert.deepEqual(await ensurePushInstallationCredentials(env),
    { id: 'inst-new-480', key: 'key-new-480' });
  assert.equal(calls.filter((call) => call.url.includes('/installations')).length, 1);
  assert.ok(f.configValue('push.installation.credentials')?.startsWith('aesgcm:v1:'),
    'combined row rewritten from legacy pair');
});
