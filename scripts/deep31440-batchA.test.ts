import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateAccountPasskeyEncryption } from '../src/handlers/account-passkeys';
import { handleRevocation } from '../src/handlers/identity';
import { handleUpdateSend } from '../src/handlers/sends-private';
import {
  sendToAccessResponse,
  sendToResponse,
  validatePublicSendAccess,
} from '../src/handlers/sends-shared';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { incrementSendAccessCount } from '../src/services/storage-send-repo';
import {
  isYubiKeyEnabled,
  userYubiKeyPublicIds,
  validationUrls,
} from '../src/utils/yubico-otp';
import type { Env, Send, User } from '../src/types';

// deep31440 batch A (auth / Send / Passkey):
// 1 YubiKey slots: garbage values are not enrolled factors.
// 2 Yubico URLs: filter + dedupe before the 5-cap; all-invalid
//   configured list fails closed instead of using the default.
// 3 Main connector: a real cross-origin https ancestor forces
//   click-only execution whatever parent= claims.
// 4 All three connectors strip extensions.prf in and out, appid kept.
// 5 UpdateKeySet assertion failures share one message.
// 6 Public Send surface notifications carry contextId null.
// 7 Send response sizeName is always recomputed from size.
// 8 Increment SQL normalizes legacy access/max/disabled scalars.
// 9 Replacing a legacy NaN deletionDate takes moved-earlier proof.
// 10 Overlong Send password candidates are password_missing (refund).
// 11 Revocation delete failures write a sampled audit event.

const read = (path: string) =>
  readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

test('deep31440 A1: YubiKey garbage slots do not count as enrolled', () => {
  const user = {
    yubikeyKey1: 'garbage!!',
    yubikeyKey2: '  CCCCCCBBBBBB  ',
    yubikeyKey3: 'ccccccbbbbbbddddddccccccbbbbbbdd',
    yubikeyKey4: '',
    yubikeyKey5: null,
  } as unknown as User;
  assert.deepEqual(userYubiKeyPublicIds(user), ['ccccccbbbbbb']);
  assert.equal(isYubiKeyEnabled(user), true);
  const garbageOnly = {
    yubikeyKey1: 'not-a-key',
    yubikeyKey2: 'zzzzzzzzzzzz',
    yubikeyKey3: 'short',
  } as unknown as User;
  assert.deepEqual(userYubiKeyPublicIds(garbageOnly), []);
  assert.equal(isYubiKeyEnabled(garbageOnly), false);
});

test('deep31440 A2: Yubico URLs filter and dedupe before the cap', () => {
  const hrefs = (value: string) =>
    validationUrls({ YUBICO_VALIDATION_URLS: value } as Env).map((url) => url.href);
  // Invalid + duplicate entries ahead of usable mirrors must not
  // eat the five slots.
  const mixed = [
    'http://insecure.example.test/verify',
    'https://127.0.0.1/verify',
    'not a url',
    'https://m1.example.test/verify',
    'https://m1.example.test/verify',
    'https://m2.example.test/verify',
    'https://m3.example.test/verify',
    'https://m4.example.test/verify',
    'https://m5.example.test/verify',
    'https://m6.example.test/verify',
  ].join(',');
  assert.deepEqual(hrefs(mixed), [
    'https://m1.example.test/verify',
    'https://m2.example.test/verify',
    'https://m3.example.test/verify',
    'https://m4.example.test/verify',
    'https://m5.example.test/verify',
  ]);
  // Configured but nothing usable: fail closed, no default mirror.
  assert.deepEqual(hrefs('http://insecure.example.test/verify,https://localhost/verify'), []);
  assert.deepEqual(hrefs(`https://example.test/${'a'.repeat(3000)}`), []);
  // Nothing configured: the default mirror still applies.
  assert.deepEqual(
    validationUrls({} as Env).map((url) => url.href),
    ['https://api.yubico.com/wsapi/2.0/verify'],
  );
});

test('deep31440 A3/A4: connector ancestor click rule and prf stripping', async () => {
  const main: any = await import('../webapp/public/webauthn-connector.js');
  const mobile: any = await import('../webapp/public/webauthn-mobile-connector.js');
  const origin = 'https://vault.example.test';
  // Forged claims behind a real cross-origin https ancestor.
  assert.equal(main.ancestorRequiresClick(['https://evil.example.test'], origin), true);
  assert.equal(
    main.ancestorRequiresClick([origin, 'https://evil.example.test'], origin), true);
  // Desktop / official extension / same-origin / top-level unchanged.
  for (const ancestors of [
    [],
    [origin],
    ['chrome-extension://nngceckbapebfimnlniiiahkandclblb'],
    undefined,
  ]) {
    assert.equal(main.ancestorRequiresClick(ancestors, origin), false,
      JSON.stringify(ancestors));
  }
  // deep125040: opaque/unknown ancestors (sandboxed "null", file:,
  // non-official extension) are click-only.
  for (const ancestors of [
    ['moz-extension://abc'],
    ['file://'],
    ['null'],
  ]) {
    assert.equal(main.ancestorRequiresClick(ancestors, origin), true,
      JSON.stringify(ancestors));
  }
  // The click rule is wired into both auto-execute and 'start'.
  const mainSource = read('webapp/public/webauthn-connector.js');
  assert.match(mainSource, /ancestorRequiresClick\(window\.location\.ancestorOrigins/);
  assert.match(mainSource, /if \(clickOnly\) \{/);
  assert.match(mainSource, /if \(!isSafari && !clickOnly\) void executeWebAuthn\(\);/);

  const options = JSON.stringify({
    challenge: 'AQID',
    rpId: 'vault.example.test',
    extensions: { prf: { eval: { first: 'AA' } }, appid: 'https://vault.example.test' },
  });
  for (const connector of [main, mobile]) {
    const normalized = connector.normalizePublicKeyOptions(options, 'vault.example.test');
    assert.deepEqual(normalized.extensions, {});
    const data = JSON.parse(connector.buildCredentialData({
      id: 'cred',
      rawId: Uint8Array.from([1, 2, 3]).buffer,
      type: 'public-key',
      getClientExtensionResults: () => ({ prf: { results: { first: 'AA' } }, appid: false }),
      response: {
        authenticatorData: Uint8Array.from([4]).buffer,
        clientDataJSON: Uint8Array.from([5]).buffer,
        signature: Uint8Array.from([6]).buffer,
      },
    }));
    assert.deepEqual(data.extensions, {});
  }
  // Fallback connector is an IIFE: pin both allowlist sites in source
  // (deep115440 batch11: appid-only, superseding the prf delete).
  const fallback = read('webapp/public/webauthn-fallback-connector.js');
  assert.doesNotMatch(fallback, /"appid" in/);
});

test('deep31440 A5: UpdateKeySet failures share one message', async () => {
  const enc7 = `7.${Buffer.alloc(96, 7).toString('base64')}`;
  for (const body of [
    { encryptedDirectUserKey: enc7 },
    { encryptedDirectUserKey: enc7, token: 'bogus', deviceResponse: { id: 'x' } },
    { encryptedDirectUserKey: enc7, token: 'bogus', deviceResponse: null },
  ]) {
    const res = await handleUpdateAccountPasskeyEncryption(
      new Request('https://vault.example.test/api/webauthn', {
        method: 'PUT',
        body: JSON.stringify(body),
      }),
      {} as Env,
      'user',
    );
    assert.equal(res.status, 400);
    const payload = await res.json() as any;
    assert.equal(payload.message, 'Passkey assertion failed');
  }
});

test('deep31440 A6: public Send notifications carry contextId null', () => {
  const publicSource = read('src/handlers/sends-public.ts');
  assert.doesNotMatch(publicSource, /notifyVaultSyncForRequest/);
  assert.doesNotMatch(publicSource, /purgeExpiredSend\(env, storage, send, request\)/);
  assert.equal(
    publicSource.match(/notifyVaultSyncPublic\(env, send\.userId, revisionDate\)/g)?.length,
    4,
  );
  const shared = read('src/handlers/sends-shared.ts');
  assert.match(
    shared,
    /export function notifyVaultSyncPublic\([\s\S]*?notifyUserVaultSync\(env, userId, revisionDate, null\);/,
  );
});

function fileSend(data: Record<string, unknown>): Send {
  return {
    id: 'send-1',
    userId: OWNER,
    type: 1,
    name: enc(1),
    notes: null,
    data: JSON.stringify(data),
    key: enc(3),
    passwordHash: null,
    passwordSalt: null,
    passwordIterations: null,
    authType: 0,
    emails: null,
    maxAccessCount: null,
    accessCount: 0,
    disabled: false,
    hideEmail: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    expirationDate: null,
    deletionDate: inDays(7),
  } as Send;
}

test('deep31440 A7: response sizeName always recomputed from size', () => {
  const lying = fileSend({ fileName: enc(2), id: 'f1', size: 2048, sizeName: '1 Bytes' });
  assert.equal((sendToResponse(lying).file as any).sizeName, '2.00 KB');
  assert.equal((sendToAccessResponse(lying, null).file as any).sizeName, '2.00 KB');
  const garbage = fileSend({ fileName: enc(2), id: 'f1', size: 'junk', sizeName: 'huge!!' });
  assert.equal((sendToResponse(garbage).file as any).sizeName, '0 Bytes');
  const noSize = fileSend({ fileName: enc(2), id: 'f1', sizeName: '5 Bytes' });
  assert.equal((sendToResponse(noSize).file as any).sizeName, '0 Bytes');
});

test('deep31440 A8: increment normalizes legacy access/max/disabled', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(
    'CREATE TABLE sends(id TEXT PRIMARY KEY, access_count INTEGER, ' +
    'max_access_count INTEGER, disabled INTEGER, expiration_date TEXT, ' +
    'deletion_date TEXT, updated_at TEXT)',
  );
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({
      success: true,
      meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
    }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = { prepare };
  const seed = (id: string, access: unknown, max: unknown, disabled: unknown) => {
    sqlite.prepare('INSERT INTO sends VALUES(?,?,?,?,NULL,?,?)')
      .run(id, access as any, max as any, disabled as any,
        inDays(7), '2026-01-01T00:00:00.000Z');
  };
  const count = (id: string) =>
    (sqlite.prepare('SELECT access_count AS n FROM sends WHERE id=?').get(id) as any).n;

  // Text cap: raw SQL compared every integer below text (bypass).
  seed('text-cap', 0, '1', 0);
  assert.equal(await incrementSendAccessCount(db, 'text-cap'), true);
  assert.equal(count('text-cap'), 1);
  assert.equal(await incrementSendAccessCount(db, 'text-cap'), false, 'text cap of 1 reached');
  // Garbage cap reads 0 on the read side: inaccessible.
  seed('garbage-cap', 0, 'abc', 0);
  assert.equal(await incrementSendAccessCount(db, 'garbage-cap'), false);
  // Float cap truncates like the read side (2.9 -> 2).
  seed('float-cap', 2, 2.9, 0);
  assert.equal(await incrementSendAccessCount(db, 'float-cap'), false);
  // Negative access reads 0; it must not walk up through the cap.
  seed('negative-access', -5, 1, 0);
  assert.equal(await incrementSendAccessCount(db, 'negative-access'), true);
  assert.equal(count('negative-access'), 1);
  assert.equal(await incrementSendAccessCount(db, 'negative-access'), false);
  // Float / text access truncates and counts from the read value.
  seed('float-access', 1.9, 3, 0);
  assert.equal(await incrementSendAccessCount(db, 'float-access'), true);
  assert.equal(count('float-access'), 2);
  seed('text-access', '2', 3, 0);
  assert.equal(await incrementSendAccessCount(db, 'text-access'), true);
  assert.equal(count('text-access'), 3);
  assert.equal(await incrementSendAccessCount(db, 'text-access'), false);
  // Text disabled spellings read as storedBoolean does.
  seed('disabled-false-text', 0, null, 'false');
  assert.equal(await incrementSendAccessCount(db, 'disabled-false-text'), true);
  seed('disabled-zero-text', 0, null, '0');
  assert.equal(await incrementSendAccessCount(db, 'disabled-zero-text'), true);
  seed('disabled-true-text', 0, null, 'true');
  assert.equal(await incrementSendAccessCount(db, 'disabled-true-text'), false);
  seed('disabled-garbage', 0, null, 'yes');
  assert.equal(await incrementSendAccessCount(db, 'disabled-garbage'), false);
  seed('disabled-two', 0, null, 2);
  assert.equal(await incrementSendAccessCount(db, 'disabled-two'), false);
  // Empty-string cap is unlimited, as on the read side.
  seed('empty-cap', 5, '', 0);
  assert.equal(await incrementSendAccessCount(db, 'empty-cap'), true);
  assert.equal(count('empty-cap'), 6);
});

test('deep31440 A10: overlong candidates are password_missing', async () => {
  const salted = {
    ...fileSend({ text: enc(2), hidden: false }),
    type: 0,
    authType: 1,
    passwordHash: '$verifier',
    passwordSalt: 'salt',
    passwordIterations: 1000,
  } as unknown as Send;
  const overlongPlain = await validatePublicSendAccess(
    salted, { password: 'x'.repeat(1025) });
  assert.equal(overlongPlain.ok, false);
  assert.equal(!overlongPlain.ok && overlongPlain.reason, 'password_missing');

  const legacy = { ...salted, passwordSalt: null, passwordIterations: null } as Send;
  const overlongHash = await validatePublicSendAccess(
    legacy, { passwordHashB64: 'x'.repeat(257) });
  assert.equal(overlongHash.ok, false);
  assert.equal(!overlongHash.ok && overlongHash.reason, 'password_missing');

  // The token-issuance path classifies the same way.
  const publicSource = read('src/handlers/sends-public.ts');
  assert.match(
    publicSource,
    /candidate\.length > candidateCap[\s\S]*?send_access_error_type: 'password_missing'/,
  );
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return {
        success: true,
        meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
      };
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
  };
  await ensureStorageSchema(db);
  const accountKey = 'BP+3H39Tx197LLf0UdwgJXZ/uwmUbW5YDMXMQJ9wuw8=';
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'now','now')",
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(
      'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567', accountKey, OWNER, 'totp_recovery_code'),
  );
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-at-least-32-characters-long',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { sqlite, env, req };
}

test('deep31440 A9: replacing a NaN deletionDate takes proof, echo exempt', async (ctx) => {
  const f = await fixture(ctx);
  const stored = '2026-99-99T00:00:00.000Z';
  f.sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
    'VALUES(?,?,0,?,NULL,?,?,NULL,NULL,NULL,0,NULL,NULL,0,0,NULL,?,?,NULL,?)',
  ).run(
    's1', OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
    '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', stored,
  );
  // Any real replacement date needs moved-earlier proof.
  let res = await handleUpdateSend(
    f.req({ deletionDate: inDays(30) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /deletion date earlier/);
  const row = f.sqlite.prepare('SELECT deletion_date AS d FROM sends WHERE id=?')
    .get('s1') as any;
  assert.equal(row.d, stored);
  // Echoing the stored value verbatim stays a session-only no-op.
  res = await handleUpdateSend(
    f.req({ deletionDate: stored }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
});

test('deep31440 A11: revocation delete failure writes sampled audit', async (ctx) => {
  const f = await fixture(ctx);
  resetAuditSamplingForTests();
  ctx.mock.method(StorageService.prototype, 'getRefreshTokenRecord',
    async () => ({ userId: OWNER, deviceIdentifier: 'device-1' }));
  ctx.mock.method(StorageService.prototype, 'getSpentRefreshTokenRecord',
    async () => null);
  ctx.mock.method(StorageService.prototype, 'deleteRefreshToken',
    async () => { throw new Error('d1 down'); });
  ctx.mock.method(StorageService.prototype, 'rotateDeviceSessionStamp',
    async () => {});
  const res = await handleRevocation(
    f.req({ token: 'refresh-token-value' }), f.env);
  assert.equal(res.status, 200, 'RFC 7009 answer unchanged');
  const audit = f.sqlite.prepare(
    "SELECT actor_user_id, metadata FROM audit_logs WHERE action='auth.token.revocation_failed'",
  ).all() as any[];
  assert.equal(audit.length, 1);
  assert.equal(audit[0].actor_user_id, OWNER);
  assert.equal(JSON.parse(audit[0].metadata).reason, 'refresh_token_delete_failed');
});
