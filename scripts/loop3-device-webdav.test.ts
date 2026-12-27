import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleDeactivateDevice,
  handleGetAuthorizedDevices,
  handleGetDevices,
  handleRegisterDevice,
  handleUntrustDevices,
  handleUpdateDeviceName,
  handleUpdateDeviceTrust,
} from '../src/handlers/devices';
import { handleBulkDeleteSends } from '../src/handlers/sends-private';
import { AuthService } from '../src/services/auth';
import { writeAuditEvent } from '../src/services/audit-events';
import { normalizeBackupSettingsInput, parseBackupSettings } from '../src/services/backup-config';
import { toBasicAuthHeader } from '../src/services/backup-uploader';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { isValidDeviceIdentifier, readAuthRequestDeviceInfo } from '../src/utils/device';
import type { Env } from '../src/types';

// Loop-3 regressions:
// M1: device registration bounds — identifier length/charset, 100 devices
//     per user (atomic, re-registration exempt), rename/re-type bound to
//     the acting device (Web Vault note rename of another device takes
//     master-password + step-up), device lists page-capped, audit
//     target/metadata strings truncated.
// M2: WebDAV Basic auth is UTF-8 base64 and colon usernames are rejected.
// ML: bulk id arrays all go through parseBulkIds; tutorial deactivate
//     wording matches the master-password-only gate.

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:loop3-device-webdav:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:loop3-device-webdav:jwt`).digest('hex');
const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const ACTING = 'X-NodeWarden-Acting-Device-Id';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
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

  const seedDevice = (id: string, name = id, type = 1) => {
    sqlite.prepare(
      "INSERT OR REPLACE INTO devices(user_id,device_identifier,name,type,session_stamp,created_at,updated_at,last_seen_at) VALUES(?,?,?,?, 's','now','now','now')"
    ).run(OWNER, id, name, type);
  };
  const deviceRow = (id: string) =>
    sqlite.prepare('SELECT * FROM devices WHERE user_id = ? AND device_identifier = ?').get(OWNER, id) as any;
  const deviceCount = () =>
    (sqlite.prepare('SELECT COUNT(*) AS n FROM devices WHERE user_id = ?').get(OWNER) as any).n as number;
  const req = (path: string, method: string, body?: unknown, headers: Record<string, string> = {}) =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  return { sqlite, db, env, seedDevice, deviceRow, deviceCount, req };
}

test('M1: identifier length and charset are enforced, never truncated', async (ctx) => {
  const f = await fixture(ctx);
  for (const bad of ['a'.repeat(129), 'has space', 'slash/id', 'uni-设备', '-leading', 'quote"id', '']) {
    const res = await handleRegisterDevice(
      f.req('/api/devices', 'POST', { identifier: bad, name: 'X', type: 1 }), f.env, OWNER
    );
    assert.equal(res.status, 400, `identifier ${JSON.stringify(bad)}`);
  }
  assert.equal(f.deviceCount(), 0);
  const good = '123e4567-e89b-12d3-a456-426614174000';
  const res = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: good, name: 'Phone', type: 1 }), f.env, OWNER
  );
  assert.equal(res.status, 200);
  assert.ok(f.deviceRow(good));
  assert.equal(isValidDeviceIdentifier('a'.repeat(128)), true);
  // Identity path: an over-long identifier is dropped, not truncated onto
  // another device sharing the 128-char prefix.
  const info = readAuthRequestDeviceInfo(
    { deviceIdentifier: `${'a'.repeat(128)}-extra` },
    new Request('https://vault.test/identity/connect/token', { method: 'POST' })
  );
  assert.equal(info.deviceIdentifier, null);
});

test('M1: 100-device cap is atomic; re-registration always works', async (ctx) => {
  const f = await fixture(ctx);
  for (let i = 0; i < 100; i++) f.seedDevice(`dev-${i}`);
  const blocked = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-new', name: 'New', type: 1 }), f.env, OWNER
  );
  assert.equal(blocked.status, 409);
  assert.equal(f.deviceRow('dev-new'), undefined);
  const again = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-0', name: 'dev-0', type: 1 }), f.env, OWNER
  );
  assert.equal(again.status, 200);
  assert.equal(f.deviceCount(), 100);
  // Storage layer enforces the same cap for the identity-login path.
  const storage = new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY);
  assert.equal(await storage.upsertDevice(OWNER, 'dev-login-new', 'N', 1, 'stamp'), false);
  // Re-registration carries the row's current session stamp; a
  // different stamp reads as a mid-login rotation/revocation.
  assert.equal(await storage.upsertDevice(OWNER, 'dev-1', 'dev-1', 1, 's'), true);
  // Trusted remember-token identifiers are capped the same way.
  for (let i = 0; i < 100; i++) {
    f.sqlite.prepare('INSERT INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at) VALUES(?,?,?,?)')
      .run(`client:sha256:t${i}`, OWNER, `trust-${i}`, Date.now() + 86_400_000);
  }
  assert.equal(await storage.saveTrustedTwoFactorDeviceToken('new-token', OWNER, 'trust-new'), false);
  assert.equal(await storage.saveTrustedTwoFactorDeviceToken('refresh-token', OWNER, 'trust-0'), true);
});

test('M1: rename/re-type via registration is bound to the acting device', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('dev-a', 'Phone', 1);
  f.seedDevice('dev-b', 'Laptop', 6);
  // Stolen session on dev-b relabels dev-a: refused, row unchanged.
  let res = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-a', name: 'My Phone', type: 1 }, { [ACTING]: 'dev-b' }),
    f.env, OWNER
  );
  assert.equal(res.status, 403);
  assert.equal(f.deviceRow('dev-a').name, 'Phone');
  res = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-a', name: 'Phone', type: 14 }, { [ACTING]: 'dev-b' }),
    f.env, OWNER
  );
  assert.equal(res.status, 403);
  assert.equal(f.deviceRow('dev-a').type, 1);
  // Byte-identical re-registration from any session stays allowed.
  res = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-a', name: 'Phone', type: 1 }, { [ACTING]: 'dev-b' }),
    f.env, OWNER
  );
  assert.equal(res.status, 200);
  // Omitting the name keeps the stored name and is not a rename.
  res = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-a', type: 1 }, { [ACTING]: 'dev-b' }),
    f.env, OWNER
  );
  assert.equal(res.status, 200);
  assert.equal(f.deviceRow('dev-a').name, 'Phone');
  // The device itself may rename/re-type.
  res = await handleRegisterDevice(
    f.req('/api/devices', 'POST', { identifier: 'dev-a', name: 'Pixel', type: 0 }, { [ACTING]: 'dev-a' }),
    f.env, OWNER
  );
  assert.equal(res.status, 200);
  assert.equal(f.deviceRow('dev-a').name, 'Pixel');
  assert.equal(f.deviceRow('dev-a').type, 0);
});

test('M1: note rename of another device needs master password + step-up', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('dev-a', 'Phone', 1);
  // Acting device renames itself session-only.
  let res = await handleUpdateDeviceName(
    f.req('/api/devices/dev-a/name', 'PUT', { name: 'Mine' }, { [ACTING]: 'dev-a' }), f.env, OWNER, 'dev-a'
  );
  assert.equal(res.status, 200);
  // Another session without proof: refused.
  res = await handleUpdateDeviceName(
    f.req('/api/devices/dev-a/name', 'PUT', { name: 'Hacked' }, { [ACTING]: 'dev-b' }), f.env, OWNER, 'dev-a'
  );
  assert.equal(res.status, 400);
  assert.equal(f.deviceRow('dev-a').device_note, 'Mine');
  // Master password alone is not enough while a factor is enrolled.
  res = await handleUpdateDeviceName(
    f.req('/api/devices/dev-a/name', 'PUT', { name: 'Hacked', masterPasswordHash: 'proof-hash' }, { [ACTING]: 'dev-b' }),
    f.env, OWNER, 'dev-a'
  );
  assert.equal(res.status, 400);
  assert.equal(f.deviceRow('dev-a').device_note, 'Mine');
  // Web Vault path: master password + recovery-code step-up succeeds and
  // the rotated recovery code is returned.
  res = await handleUpdateDeviceName(
    f.req('/api/devices/dev-a/name', 'PUT',
      { name: 'Work phone', masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY }, { [ACTING]: 'dev-b' }),
    f.env, OWNER, 'dev-a'
  );
  assert.equal(res.status, 200);
  assert.equal(f.deviceRow('dev-a').device_note, 'Work phone');
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  // Web Vault collects and sends that proof when renaming another device.
  const page = readFileSync(new URL('../webapp/src/components/SecurityDevicesPage.tsx', import.meta.url), 'utf8');
  const api = readFileSync(new URL('../webapp/src/lib/api/auth.ts', import.meta.url), 'utf8');
  assert.match(page, /editingDevice\.identifier !== currentDeviceIdentifier/);
  assert.match(page, /renamePassword/);
  assert.match(api, /updateAuthorizedDeviceName[\s\S]*?masterPasswordHash/);
});

test('M1: device lists are page-capped with continuation tokens', async (ctx) => {
  const f = await fixture(ctx);
  for (let i = 0; i < 501; i++) f.seedDevice(`dev-${String(i).padStart(3, '0')}`);
  // No pagination params: capped at the 500 page maximum, token for rest.
  let res = await handleGetDevices(f.req('/api/devices', 'GET'), f.env, OWNER);
  let body = await res.json() as any;
  assert.equal(body.data.length, 500);
  assert.ok(body.continuationToken);
  res = await handleGetDevices(
    f.req(`/api/devices?pageSize=500&continuationToken=${body.continuationToken}`, 'GET'), f.env, OWNER
  );
  body = await res.json() as any;
  assert.equal(body.data.length, 1);
  assert.equal(body.continuationToken, null);
  // Oversized pageSize is clamped to the same maximum.
  res = await handleGetDevices(f.req('/api/devices?pageSize=99999', 'GET'), f.env, OWNER);
  body = await res.json() as any;
  assert.equal(body.data.length, 500);
  // Explicit small pages work on both list endpoints.
  res = await handleGetDevices(f.req('/api/devices?pageSize=10', 'GET'), f.env, OWNER);
  body = await res.json() as any;
  assert.equal(body.data.length, 10);
  assert.ok(body.continuationToken);
  res = await handleGetAuthorizedDevices(f.req('/api/devices/authorized?pageSize=10', 'GET'), f.env, OWNER);
  body = await res.json() as any;
  assert.equal(body.data.length, 10);
  assert.ok(body.continuationToken);
  res = await handleGetAuthorizedDevices(f.req('/api/devices/authorized', 'GET'), f.env, OWNER);
  body = await res.json() as any;
  assert.equal(body.data.length, 500);
});

test('M1: audit target and metadata strings are truncated', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY);
  await writeAuditEvent(storage, {
    actorUserId: OWNER,
    action: 'device.register',
    category: 'device',
    targetType: 'device',
    targetId: 'x'.repeat(500),
    metadata: { deviceIdentifier: 'y'.repeat(500), userAgent: 'z'.repeat(500) },
  });
  const row = f.sqlite.prepare('SELECT target_id, metadata FROM audit_logs').get() as any;
  assert.equal(row.target_id.length, 128);
  const metadata = JSON.parse(row.metadata);
  assert.equal(metadata.deviceIdentifier.length, 256);
  assert.equal(metadata.userAgent.length, 256);
});

test('M2: WebDAV Basic auth is UTF-8 and colon usernames are rejected', async () => {
  const header = toBasicAuthHeader('用户@例子', 'päss🔑word');
  const expected = `Basic ${Buffer.from('用户@例子:päss🔑word', 'utf8').toString('base64')}`;
  assert.equal(header, expected);
  assert.throws(() => toBasicAuthHeader('user:name', 'pw'), /colon/);

  const destination = (username: string) => ({
    destinations: [{
      id: 'd1', name: 'DAV', type: 'webdav', includeAttachments: false,
      destination: { baseUrl: 'https://dav.example.test', username, password: 'pw', remotePath: 'bitkey' },
      schedule: { enabled: false, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
    }],
  });
  assert.throws(
    () => normalizeBackupSettingsInput(destination('user:name') as any, { destinations: [] } as any, 'dav.example.test'),
    /colon/
  );
  const ok = normalizeBackupSettingsInput(destination('用户') as any, { destinations: [] } as any, 'dav.example.test');
  assert.equal((ok.destinations[0].destination as any).username, '用户');
  // A stored legacy colon username still loads so the admin can fix it in
  // the panel; it is refused at use time (toBasicAuthHeader above).
  const stored = parseBackupSettings(JSON.stringify(destination('user:name')));
  assert.equal((stored.destinations[0].destination as any).username, 'user:name');
});

test('ML: bulk arrays go through parseBulkIds (sends, untrust, update-trust)', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('s1',?,0,'n','{}','k','now','now','2099-01-01T00:00:00.000Z')"
  ).run(OWNER);
  for (const bad of ['s1', [42], [''], ['x'.repeat(129)], Array.from({ length: 20001 }, (_, i) => `id-${i}`)]) {
    const res = await handleBulkDeleteSends(f.req('/api/sends/delete', 'POST', { ids: bad }), f.env, OWNER);
    assert.equal(res.status, 400, JSON.stringify(bad).slice(0, 40));
  }
  assert.ok(f.sqlite.prepare("SELECT id FROM sends WHERE id='s1'").get());
  // Loop-5: bulk Send delete now takes master-password + step-up proof.
  let res = await handleBulkDeleteSends(
    f.req('/api/sends/delete', 'POST', { ids: ['s1', 's1'] }), f.env, OWNER
  );
  assert.equal(res.status, 400);
  assert.ok(f.sqlite.prepare("SELECT id FROM sends WHERE id='s1'").get());
  res = await handleBulkDeleteSends(
    f.req('/api/sends/delete', 'POST', {
      ids: ['s1', 's1'], masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
    }), f.env, OWNER
  );
  assert.equal(res.status, 200);
  assert.equal(f.sqlite.prepare("SELECT id FROM sends WHERE id='s1'").get(), undefined);
  // The proof rotated the recovery code; re-seed it for the untrust
  // checks below.
  f.sqlite.prepare('UPDATE users SET totp_recovery_code = ? WHERE id = ?').run(
    await sealAccountSecret(RECOVERY, fixtureKey('account'), OWNER, 'totp_recovery_code'),
    OWNER
  );

  // Untrust validates before consuming the single-use step-up proof:
  // an invalid array must not burn the recovery code.
  f.seedDevice('dev-a', 'Phone', 1);
  res = await handleUntrustDevices(
    f.req('/api/devices/untrust', 'POST', {
      devices: Array.from({ length: 101 }, (_, i) => `dev-${i}`),
      masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
    }), f.env, OWNER
  );
  assert.equal(res.status, 400);
  res = await handleUntrustDevices(
    f.req('/api/devices/untrust', 'POST', {
      devices: ['bad/id'], masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
    }), f.env, OWNER
  );
  assert.equal(res.status, 400);
  res = await handleUntrustDevices(
    f.req('/api/devices/untrust', 'POST', {
      devices: ['dev-a'], masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
    }), f.env, OWNER
  );
  assert.equal(res.status, 200);

  res = await handleUpdateDeviceTrust(
    f.req('/api/devices/update-trust', 'POST', {
      otherDevices: Array.from({ length: 101 }, (_, i) => ({ deviceId: `dev-${i}` })),
    }), f.env, OWNER
  );
  assert.equal(res.status, 400);
});

test('ML: deactivate requires master password + step-up, and the tutorials say so', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('dev-a', 'Phone', 1);
  // TOTP is enrolled in the fixture; deactivate needs master password
  // plus step-up (deep120 #24), matching the tutorial wording.
  const denied = await handleDeactivateDevice(
    f.req('/api/devices/dev-a/deactivate', 'POST', { masterPasswordHash: 'proof-hash' }), f.env, OWNER, 'dev-a'
  );
  assert.equal(denied.status, 400, 'password alone no longer deactivates');
  const res = await handleDeactivateDevice(
    f.req('/api/devices/dev-a/deactivate', 'POST', { masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY }), f.env, OWNER, 'dev-a'
  );
  assert.equal(res.status, 200);
  assert.equal(f.deviceRow('dev-a'), undefined);
  const en = readFileSync(new URL('../Bitkey-Beginners-Guide.md', import.meta.url), 'utf8');
  const zh = readFileSync(new URL('../Bitkey-新手部署教程.md', import.meta.url), 'utf8');
  assert.match(en, /deactivating or deleting a single device requires the master password plus step-up/);
  assert.match(zh, /deactivate 或删除单个设备须主密码加 step-up/);
  assert.match(en, /at most 100 devices/);
  assert.match(zh, /最多 100 台设备/);
  assert.match(en, /WebDAV username must not contain a colon/);
  assert.match(zh, /WebDAV 用户名不得含冒号/);
});
