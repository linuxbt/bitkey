import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRequest } from '../src/router';
import {
  handleClearDeviceToken,
  handleDeleteAllDevices,
  handleRevokeAllTrustedDevices,
  handleRevokeTrustedDevice,
  handleUntrustDevices,
} from '../src/handlers/devices';
import { purgeExpiredTrash } from '../src/handlers/ciphers';
import { purgeAllExpiredSends } from '../src/handlers/sends-shared';
import { RESTORE_QUIESCE_CONFIG_KEY } from '../src/services/backup-import';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { openAccountSecret, sealAccountSecret } from '../src/services/account-secret-crypto';
import {
  deleteAllAuthorizedDevices,
  deleteAuthorizedDevices,
  revokeAllAuthorizedDeviceTrust,
  revokeAuthorizedDeviceTrust,
} from '../webapp/src/lib/api/auth';
import type { Env } from '../src/types';

// Loop-2 regressions:
// M1: restore quiesce is default-deny by method — every mutating request
//     (including the non-/api write aliases and unknown paths) is 503
//     while a restore lease is active, only POST to the two restore
//     endpoints is exempt, and the scheduled trash/expired-Send purges
//     pause instead of deleting against a half-swapped database.
// M2: device-trust revocation (one/all), bulk untrust, clear-token and
//     delete-all-devices require master-password proof plus existing-
//     factor step-up; the Web Vault collects and sends that proof, with
//     trust-only batch removal folded into one untrust call (step-up
//     codes are single-use and cannot be replayed per device).

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:loop2-quiesce-device-trust:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:loop2-quiesce-device-trust:jwt`).digest('hex');
const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const RESTORE_PATHS = ['/api/admin/backup/import', '/api/admin/backup/remote/restore'];

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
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
  const accountKey = fixtureKey('account');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const env = {
    DB: db,
    JWT_SECRET: fixtureJwt(),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;

  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true, delayMs: 0 }));
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});

  const setQuiesce = (active: boolean) => {
    if (active) {
      sqlite.prepare('INSERT OR REPLACE INTO config(key,value) VALUES(?,?)')
        .run(RESTORE_QUIESCE_CONFIG_KEY, `lease:${Date.now() + 60_000}`);
    } else {
      sqlite.prepare('DELETE FROM config WHERE key = ?').run(RESTORE_QUIESCE_CONFIG_KEY);
    }
  };
  const currentRecovery = async () => openAccountSecret(
    (sqlite.prepare('SELECT totp_recovery_code AS c FROM users WHERE id = ?').get(OWNER) as any).c,
    accountKey, OWNER, 'totp_recovery_code'
  ) as Promise<string>;
  const seedDevice = (id: string) => {
    sqlite.prepare(
      "INSERT OR REPLACE INTO devices(user_id,device_identifier,name,type,session_stamp,encrypted_user_key,encrypted_public_key,encrypted_private_key,push_uuid,push_token,created_at,updated_at) VALUES(?,?,?,1,'s','uk','pk','prk','push-uuid','push-token','now','now')"
    ).run(OWNER, id, id);
    sqlite.prepare(
      'INSERT OR REPLACE INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at) VALUES(?,?,?,?)'
    ).run(`client:sha256:${id}`, OWNER, id, Date.now() + 86_400_000);
  };
  const tokenCount = (id?: string) => id
    ? (sqlite.prepare('SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens WHERE device_identifier = ?').get(id) as any).n as number
    : (sqlite.prepare('SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens').get() as any).n as number;
  const deviceRow = (id: string) =>
    sqlite.prepare('SELECT * FROM devices WHERE device_identifier = ?').get(id) as any;
  const req = (path: string, method: string, body?: unknown, headers: Record<string, string> = {}) =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  return { sqlite, db, env, accountKey, setQuiesce, currentRecovery, seedDevice, tokenCount, deviceRow, req };
}

test('M1: quiesce default-denies every enumerated write route, exempting only restore POSTs', async (ctx) => {
  const f = await fixture(ctx);
  f.setQuiesce(true);

  // Enumerate every path literal the routers mention, so a future write
  // alias is covered automatically instead of relying on a hand list.
  const literals = new Set<string>();
  for (const name of readdirSync(new URL('../src', import.meta.url)).filter((n) => /^router.*\.ts$/.test(n))) {
    const source = readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8');
    for (const match of source.matchAll(/'(\/[^']*)'/g)) literals.add(match[1]);
  }
  // The old hole: write aliases outside /api/ and /identity/ must be in
  // the enumeration (and therefore blocked), not silently absent.
  for (const alias of [
    '/devices/untrust', '/devices/update-trust', '/devices/authorized', '/devices/lost-trust',
    '/accounts/kdf', '/auth-requests', '/notifications/hub/negotiate',
    '/webauthn/attestation-options', '/two-factor/email', '/settings/domains',
  ]) {
    assert.ok(literals.has(alias), `enumeration covers alias ${alias}`);
  }
  assert.ok(literals.size > 100, `enumerated ${literals.size} router path literals`);

  // Concrete instances of the regex route families.
  const regexInstances = [
    '/devices/authorized/dev-a', '/devices/authorized/dev-a/permanent', '/devices/dev-a',
    '/devices/dev-a/name', '/devices/dev-a/keys', '/devices/identifier/dev-a/keys',
    '/devices/identifier/dev-a/token', '/devices/identifier/dev-a/web-push-auth',
    '/devices/identifier/dev-a/clear-token', '/devices/dev-a/retrieve-keys',
    '/devices/dev-a/deactivate', '/api/devices/identifier/dev-a/clear-token',
    '/webauthn/cred-1/delete', '/auth-requests/00000000-0000-4000-8000-000000000001',
    '/api/ciphers/00000000-0000-4000-8000-000000000001/attachment/00000000-0000-4000-8000-000000000002',
    '/api/sends/send-1/file/file-1', '/api/sends/access/send-1',
    '/api/admin/invites/invite-1', '/api/admin/users/00000000-0000-4000-8000-000000000001/status',
    '/api/attachments/00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000002',
    '/fill-assist/form-1', '/icons/example.com/icon.png',
    '/', '/no-such-route', '/devices', '/accounts/register/finish',
  ];

  const failures: string[] = [];
  for (const path of [...literals, ...regexInstances]) {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      if (method === 'POST' && RESTORE_PATHS.includes(path)) continue;
      const response = await handleRequest(f.req(path, method, {}), f.env);
      if (response.status !== 503 || response.headers.get('Retry-After') !== '60') {
        failures.push(`${method} ${path} -> ${response.status}`);
      }
    }
  }
  assert.deepEqual(failures, []);

  // Restore endpoints themselves stay reachable (unauthenticated here, so
  // 401 — crucially not the quiesce 503), so a restore can be re-run.
  for (const path of RESTORE_PATHS) {
    const response = await handleRequest(f.req(path, 'POST', {}), f.env);
    assert.notEqual(response.status, 503, `restore endpoint ${path} exempt`);
  }
  // Reads and preflight stay available during the restore.
  assert.notEqual((await handleRequest(f.req('/api/config', 'GET'), f.env)).status, 503);
  assert.equal((await handleRequest(f.req('/api/devices/untrust', 'OPTIONS'), f.env)).status, 204);

  // Once the lease lifts, the same alias write is no longer quiesce-blocked
  // (the quiesce answer is cached per database for 1s, so wait it out).
  f.setQuiesce(false);
  await new Promise((resolve) => setTimeout(resolve, 1100));
  assert.notEqual((await handleRequest(f.req('/devices/untrust', 'POST', {}), f.env)).status, 503);
});

test('M1: scheduled trash and expired-Send purges pause during quiesce, then drain', async (ctx) => {
  const f = await fixture(ctx);
  const past = new Date(Date.now() - 40 * 86_400_000).toISOString();
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at,deleted_at) VALUES('trashed',?,1,'n','d','now','now',?)"
  ).run(OWNER, past);
  f.sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('expired',?,0,'n','{}','k','now','now',?)"
  ).run(OWNER, past);

  f.setQuiesce(true);
  assert.equal(await purgeExpiredTrash(f.env), 0);
  assert.equal(await purgeAllExpiredSends(f.env), 0);
  assert.equal((f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 1);
  assert.equal((f.sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get() as any).n, 1);

  f.setQuiesce(false);
  // Quiesce answer is cached per database for 1s; wait it out.
  await new Promise((resolve) => setTimeout(resolve, 1100));
  assert.equal(await purgeExpiredTrash(f.env), 1);
  assert.equal(await purgeAllExpiredSends(f.env), 1);
  assert.equal((f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 0);
  assert.equal((f.sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get() as any).n, 0);
});

test('M2: trust revocation, untrust, clear-token and delete-all require password + step-up', async (ctx) => {
  const f = await fixture(ctx);
  const proof = async () => ({ masterPasswordHash: 'proof-hash', recoveryCode: await f.currentRecovery() });
  const passwordOnly = { masterPasswordHash: 'proof-hash' };

  // Revoke one device's trust.
  f.seedDevice('dev-a'); f.seedDevice('dev-b');
  let res = await handleRevokeTrustedDevice(f.req('/api/devices/authorized/dev-a', 'DELETE', {}), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 400); assert.equal(f.tokenCount('dev-a'), 1);
  res = await handleRevokeTrustedDevice(f.req('/api/devices/authorized/dev-a', 'DELETE', passwordOnly), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 400); assert.match(await res.text(), /step-up/); assert.equal(f.tokenCount('dev-a'), 1);
  const consumed = await f.currentRecovery();
  res = await handleRevokeTrustedDevice(f.req('/api/devices/authorized/dev-a', 'DELETE', await proof()), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 200); assert.equal(f.tokenCount('dev-a'), 0); assert.equal(f.tokenCount('dev-b'), 1);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.notEqual(await f.currentRecovery(), consumed, 'recovery code rotated');

  // Revoke all trust.
  res = await handleRevokeAllTrustedDevices(f.req('/api/devices/authorized', 'DELETE', passwordOnly), f.env, OWNER);
  assert.equal(res.status, 400); assert.equal(f.tokenCount(), 1);
  res = await handleRevokeAllTrustedDevices(f.req('/api/devices/authorized', 'DELETE', await proof()), f.env, OWNER);
  assert.equal(res.status, 200); assert.equal(f.tokenCount(), 0);

  // Bulk untrust clears keys and tokens for the whole batch on one proof.
  f.seedDevice('dev-a'); f.seedDevice('dev-b');
  res = await handleUntrustDevices(f.req('/api/devices/untrust', 'POST', { devices: ['dev-a', 'dev-b'], ...passwordOnly }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.equal(f.deviceRow('dev-a').encrypted_user_key, 'uk'); assert.equal(f.tokenCount(), 2);
  res = await handleUntrustDevices(f.req('/api/devices/untrust', 'POST', { devices: ['dev-a', 'dev-b'], ...await proof() }), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.equal(f.deviceRow('dev-a').encrypted_user_key, null);
  assert.equal(f.deviceRow('dev-b').encrypted_private_key, null);
  assert.equal(f.tokenCount(), 0);

  // Clear-token.
  res = await handleClearDeviceToken(f.req('/api/devices/identifier/dev-a/clear-token', 'PUT', passwordOnly), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 400); assert.equal(f.deviceRow('dev-a').push_token, 'push-token');
  res = await handleClearDeviceToken(f.req('/api/devices/identifier/dev-a/clear-token', 'PUT', await proof()), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 200); assert.equal(f.deviceRow('dev-a').push_token, null);

  // Delete all devices: password-only no longer suffices.
  f.seedDevice('dev-a'); f.seedDevice('dev-b');
  res = await handleDeleteAllDevices(f.req('/api/devices', 'DELETE', passwordOnly), f.env, OWNER);
  assert.equal(res.status, 400); assert.match(await res.text(), /step-up/);
  assert.ok(f.deviceRow('dev-a')); assert.equal(f.tokenCount(), 2);
  const consumedForDeleteAll = await f.currentRecovery();
  res = await handleDeleteAllDevices(f.req('/api/devices', 'DELETE', await proof()), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.equal(f.deviceRow('dev-a'), undefined); assert.equal(f.tokenCount(), 0);
  const user = f.sqlite.prepare('SELECT security_stamp, totp_recovery_code FROM users WHERE id = ?').get(OWNER) as any;
  assert.notEqual(user.security_stamp, 'stamp-1', 'stamp rotated');
  // The consumed recovery code must not be resurrected by the stamp save.
  assert.equal(await f.currentRecovery(), res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.notEqual(await f.currentRecovery(), consumedForDeleteAll);
});

test('M2: clear-token is not a public stub — unauthenticated and proof-less calls are refused', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('dev-a');
  const path = '/api/devices/identifier/dev-a/clear-token';

  const unauthenticated = await handleRequest(f.req(path, 'PUT', {}), f.env);
  assert.equal(unauthenticated.status, 401);
  assert.equal(f.deviceRow('dev-a').push_token, 'push-token');

  const storage = new StorageService(f.db, f.accountKey);
  const token = await new AuthService(f.env).generateAccessToken((await storage.getUser('owner@example.test'))!);
  const proofLess = await handleRequest(
    f.req(path, 'PUT', {}, { Authorization: `Bearer ${token}` }), f.env
  );
  assert.equal(proofLess.status, 400);
  assert.equal(f.deviceRow('dev-a').push_token, 'push-token');
});

test('M2: Web Vault clients carry the proof; trust-only batch removal is one untrust call', async () => {
  const requests: Array<{ path: string; method: string; body: any }> = [];
  const fetcher = async (path: string, init?: RequestInit) => {
    requests.push({ path, method: init?.method || 'GET', body: JSON.parse(String(init?.body || '{}')) });
    return Response.json({});
  };
  await revokeAuthorizedDeviceTrust(fetcher as any, 'dev-a', 'proof-hash', '123456');
  await revokeAllAuthorizedDeviceTrust(fetcher as any, 'proof-hash', '123456');
  await deleteAllAuthorizedDevices(fetcher as any, 'proof-hash', '123456');
  await deleteAuthorizedDevices(fetcher as any, [
    { identifier: 'stored', hasStoredDevice: true },
    { identifier: 'trust-1', hasStoredDevice: false },
    { identifier: 'trust-2', hasStoredDevice: false },
  ], 'proof-hash', '123456');

  assert.deepEqual(requests.slice(0, 3).map((r) => `${r.method} ${r.path}`), [
    'DELETE /api/devices/authorized/dev-a',
    'DELETE /api/devices/authorized',
    'DELETE /api/devices',
  ]);
  for (const request of requests.slice(0, 3)) {
    assert.deepEqual(request.body, { masterPasswordHash: 'proof-hash', currentTotpToken: '123456' });
  }
  // One untrust call for both trust-only devices (single-use step-up
  // cannot be replayed per device), then the stored-device delete.
  assert.deepEqual(requests.slice(3).map((r) => `${r.method} ${r.path}`), [
    'POST /api/devices/untrust',
    'DELETE /api/devices/stored',
  ]);
  assert.deepEqual(requests[3].body, {
    devices: ['trust-1', 'trust-2'], masterPasswordHash: 'proof-hash', currentTotpToken: '123456',
  });

  // The confirm dialogs collect the proof for each gated action.
  const hook = readFileSync(new URL('../webapp/src/hooks/useAccountSecurityActions.ts', import.meta.url), 'utf8');
  for (const action of ['openRevokeDeviceTrust', 'openRevokeAllDeviceTrust', 'openRemoveAllDevices']) {
    const block = hook.slice(hook.indexOf(action), hook.indexOf(action) + 700);
    assert.match(block, /requireMasterPassword: true/);
    assert.match(block, /requireStepUpCode: true/);
  }
  // deep120 #24: single/selected stored-device deletion also needs
  // step-up now, so the selected-removal dialog always collects it.
  assert.match(hook, /openRemoveSelectedDevices[\s\S]{0,2000}requireStepUpCode: true/);
});
