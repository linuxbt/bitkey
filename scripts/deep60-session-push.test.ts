import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  handleDeactivateDevice,
  handleRegisterDevice,
  handleUpdateDeviceKeys,
  handleUpdateDeviceToken,
  handleUpdateDeviceTrust,
} from '../src/handlers/devices';
import { AuthService } from '../src/services/auth';
import {
  ensurePushInstallationCredentials,
  isPushRelayEnabled,
  migratePushInstallationCredentials,
  notifyMobilePush,
  registerMobilePushDevice,
  unregisterMobilePushDevice,
} from '../src/services/push-relay';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Device, Env, User } from '../src/types';

// Regression tests for the session-only device-trust surface and the
// push relay: deactivate must not bypass the delete-device master
// password gate; trust-material changes via register / keys /
// update-trust require master password + step-up and bind to the acting
// device (idempotent no-change re-submission stays session-only so
// login/sync/autofill keep working); the Bitwarden push relay is opt-in
// (ENABLE_PUSH_RELAY=1, default off, zero network when off) and its
// installation credentials are sealed at rest, migrating plaintext rows.
// Run: tsx --import ./scripts/offline-workers-loader.mjs --test scripts/deep60-session-push.test.ts

const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const ACCOUNT_KEY = 'xPJzDgHTI0xOmkPP0bXtDMuHotCw3HeKTu00cu8a9QY=';
const ACTING = 'X-NodeWarden-Acting-Device-Id';

function baseUser(): User {
  return {
    id: 'owner',
    email: 'owner@example.test',
    name: 'Owner',
    masterPasswordHint: null,
    masterPasswordHash: 'stored-verifier',
    key: '7.AA==',
    privateKey: '7.AA==',
    publicKey: 'public',
    kdfType: 1,
    kdfIterations: 6,
    kdfMemory: 256,
    kdfParallelism: 4,
    securityStamp: 'stamp-1',
    role: 'admin',
    status: 'active',
    totpSecret: 'JBSWY3DPEHPK3PXP',
    totpRecoveryCode: recoveryCode,
    yubikeyKey1: null,
    yubikeyKey2: null,
    yubikeyKey3: null,
    yubikeyKey4: null,
    yubikeyKey5: null,
    yubikeyNfc: false,
    apiKey: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  } as User;
}

function deviceRow(deviceIdentifier: string, over: Partial<Device> = {}): Device {
  return {
    userId: 'owner',
    deviceIdentifier,
    name: 'Phone',
    deviceNote: null,
    type: 1,
    sessionStamp: 'device-session',
    encryptedUserKey: 'old-user-key',
    encryptedPublicKey: 'old-public-key',
    encryptedPrivateKey: 'old-private-key',
    pushUuid: `push-${deviceIdentifier}`,
    pushToken: null,
    devicePendingAuthRequest: null,
    lastSeenAt: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    ...over,
  };
}

function deviceFixture(ctx: test.TestContext) {
  const user = baseUser();
  const devices = new Map<string, Device>([
    ['device-a', deviceRow('device-a')],
    ['device-b', deviceRow('device-b')],
  ]);
  const deletedWithStamps: Array<string | undefined> = [];
  // Direct-SQL device deletes (bound to captured row + security stamp)
  // run against this fake: it mirrors the row removal into the Map
  // and records the stamp bind, like the storage mocks below.
  const fakeDb: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^DELETE FROM (trusted_two_factor_device_tokens|refresh_tokens)\b/.test(sql)) {
            deletedWithStamps.push(values[values.length - 1]);
            return { success: true, meta: { changes: 1 }, results: [] };
          }
          if (/^DELETE FROM devices\b/.test(sql)) {
            deletedWithStamps.push(values[values.length - 1]);
            return { success: true, meta: { changes: devices.delete(values[1]) ? 1 : 0 }, results: [] };
          }
          return { success: true, meta: { changes: 0 }, results: [] };
        },
        async first() { return null; },
        async all() { return { success: true, results: [] }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
  };
  const env = {
    DB: fakeDb,
    ACCOUNT_ENCRYPTION_KEY: ACCOUNT_KEY,
    NOTIFICATIONS_HUB: {
      idFromName: () => 'hub',
      get: () => ({ fetch: async () => new Response('{}', { status: 200 }) }),
    },
  } as unknown as Env;

  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true, delayMs: 0 }));
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'good-hash');
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  // Recovery-code step-up rotation persists through saveUser (the shared
  // user object already carries the rotated code).
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getDevice', async (_userId: string, id: string) => devices.get(id) ?? null);
  ctx.mock.method(StorageService.prototype, 'getDevicesByUserId', async () => [...devices.values()]);
  ctx.mock.method(StorageService.prototype, 'hasDeviceDeleteTargets', async (_userId: string, id: string) => devices.has(id));
  ctx.mock.method(RateLimitService.prototype, 'consumeStrictBudgetWithWindow', async () => ({ allowed: true, bucketKey: 'test-bucket', retryAfterSeconds: 0 }));
  ctx.mock.method(RateLimitService.prototype, 'refundBudgetWithWindow', async () => {});
  ctx.mock.method(StorageService.prototype, 'upsertDevice', async (
    _userId: string, id: string, name: string, type: number, _stamp: string | undefined,
    keys?: { encryptedUserKey?: string | null; encryptedPublicKey?: string | null; encryptedPrivateKey?: string | null }
  ) => {
    const existing = devices.get(id) ?? deviceRow(id, {
      encryptedUserKey: null, encryptedPublicKey: null, encryptedPrivateKey: null, pushUuid: null,
    });
    existing.name = name;
    existing.type = type;
    if (keys?.encryptedUserKey != null) existing.encryptedUserKey = keys.encryptedUserKey;
    if (keys?.encryptedPublicKey != null) existing.encryptedPublicKey = keys.encryptedPublicKey;
    if (keys?.encryptedPrivateKey != null) existing.encryptedPrivateKey = keys.encryptedPrivateKey;
    devices.set(id, existing);
  });
  ctx.mock.method(StorageService.prototype, 'updateDeviceKeys', async (
    _userId: string, id: string,
    keys: { encryptedUserKey?: string | null; encryptedPublicKey?: string | null; encryptedPrivateKey?: string | null }
  ) => {
    const existing = devices.get(id);
    if (!existing) return false;
    existing.encryptedUserKey = keys.encryptedUserKey ?? null;
    existing.encryptedPublicKey = keys.encryptedPublicKey ?? null;
    existing.encryptedPrivateKey = keys.encryptedPrivateKey ?? null;
    return true;
  });
  ctx.mock.method(StorageService.prototype, 'updateDevicePushToken', async (
    _userId: string, id: string, pushUuid: string, pushToken: string
  ) => {
    const existing = devices.get(id);
    if (!existing) return false;
    existing.pushUuid = pushUuid;
    existing.pushToken = pushToken;
    return true;
  });
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByDevice', async (
    _userId: string, _id: string, stamp?: string
  ) => { deletedWithStamps.push(stamp); return 1; });
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByDevice', async (
    _userId: string, _id: string, stamp?: string
  ) => { deletedWithStamps.push(stamp); return 1; });
  ctx.mock.method(StorageService.prototype, 'deleteDevice', async (
    _userId: string, id: string, stamp?: string
  ) => { deletedWithStamps.push(stamp); return devices.delete(id); });

  const request = (path: string, body: unknown, acting?: string, headers: Record<string, string> = {}) =>
    new Request(`https://localhost${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(acting ? { [ACTING]: acting } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

  return { user, devices, env, request, deletedWithStamps };
}

const proof = { masterPasswordHash: 'good-hash', recoveryCode };
const newKeys = {
  encryptedUserKey: 'new-user-key',
  encryptedPublicKey: 'new-public-key',
  encryptedPrivateKey: 'new-private-key',
};

test('deactivate takes the same master-password + step-up gate as delete-device', async (ctx) => {
  const f = deviceFixture(ctx);
  const deactivate = (body: unknown) =>
    handleDeactivateDevice(f.request('/api/devices/device-a/deactivate', body, 'device-a'), f.env, 'owner', 'device-a');

  assert.equal((await deactivate(undefined)).status, 400, 'session-only deactivate rejected');
  assert.equal((await deactivate({})).status, 400);
  assert.equal((await deactivate({ masterPasswordHash: 'wrong' })).status, 400);
  assert.ok(f.devices.has('device-a'), 'device survives rejected deactivations');
  assert.deepEqual(f.deletedWithStamps, [], 'nothing deleted without proof');

  assert.equal((await deactivate({ masterPasswordHash: 'good-hash' })).status, 400, 'password alone no longer deactivates');
  assert.ok(f.devices.has('device-a'), 'device survives password-only attempt');
  assert.equal((await deactivate(proof)).status, 200);
  assert.ok(!f.devices.has('device-a'));
  assert.deepEqual(f.deletedWithStamps, ['stamp-1', 'stamp-1', 'stamp-1'], 'security-stamp CAS like delete');
});

test('keys: trust change needs password + step-up on the acting device; no-op stays session-only', async (ctx) => {
  const f = deviceFixture(ctx);
  const keys = (id: string, body: unknown, acting?: string) =>
    handleUpdateDeviceKeys(f.request(`/api/devices/${id}/keys`, body, acting), f.env, 'owner', id);

  assert.equal((await keys('device-a', newKeys, 'device-a')).status, 400, 'session-only overwrite rejected');
  assert.equal(f.devices.get('device-a')?.encryptedUserKey, 'old-user-key');
  assert.equal(
    (await keys('device-a', { ...newKeys, masterPasswordHash: 'good-hash' }, 'device-a')).status,
    400,
    'password alone is below the permanent-trust water level when a factor is enrolled'
  );
  assert.equal(f.devices.get('device-a')?.encryptedUserKey, 'old-user-key');

  // Even with full proof, another device's material cannot be overwritten.
  assert.equal((await keys('device-b', { ...newKeys, ...proof }, 'device-a')).status, 403);
  assert.equal(f.devices.get('device-b')?.encryptedUserKey, 'old-user-key');
  // No acting device bound to the session: fail closed.
  assert.equal((await keys('device-a', { ...newKeys, ...proof })).status, 403);

  assert.equal((await keys('device-a', { ...newKeys, ...proof }, 'device-a')).status, 200);
  assert.equal(f.devices.get('device-a')?.encryptedUserKey, 'new-user-key');

  // Byte-identical re-submission (post-login re-sync) needs no proof.
  assert.equal((await keys('device-a', newKeys, 'device-a')).status, 200);
});

test('register: planting trust material is gated; plain re-register and own push token are not', async (ctx) => {
  const f = deviceFixture(ctx);
  const register = (body: unknown, acting?: string) =>
    handleRegisterDevice(f.request('/api/devices', body, acting), f.env, 'owner');
  const base = { identifier: 'device-c', name: 'Tablet', type: 1 };

  assert.equal((await register({ ...base, ...newKeys }, 'device-c')).status, 400, 'session-only trust plant rejected');
  assert.ok(!f.devices.has('device-c'));
  assert.equal((await register({ ...base, ...newKeys, ...proof }, 'device-a')).status, 403, 'cannot plant on another device');
  assert.ok(!f.devices.has('device-c'));
  assert.equal((await register({ ...base, ...newKeys, ...proof }, 'device-c')).status, 200);
  assert.equal(f.devices.get('device-c')?.encryptedUserKey, 'new-user-key');

  // Login-flow re-register without trust material, and with identical
  // material, stays session-only.
  assert.equal((await register({ identifier: 'device-a', name: 'Phone', type: 1 }, 'device-a')).status, 200);
  assert.equal((await register({
    identifier: 'device-a', name: 'Phone', type: 1,
    encryptedUserKey: 'old-user-key', encryptedPublicKey: 'old-public-key', encryptedPrivateKey: 'old-private-key',
  }, 'device-a')).status, 200);

  // Push token: own device session-only (relay off => no network), another
  // device's token cannot be repointed.
  const fetchMock = ctx.mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));
  assert.equal((await register({ identifier: 'device-a', name: 'Phone', type: 1, pushToken: 'tok-a' }, 'device-a')).status, 200);
  assert.equal(f.devices.get('device-a')?.pushToken, 'tok-a');
  assert.equal(fetchMock.mock.callCount(), 0, 'push relay off by default: no Bitwarden contact');
  assert.equal((await register({ identifier: 'device-b', name: 'Phone', type: 1, pushToken: 'tok-evil' }, 'device-a')).status, 403);
  assert.equal(f.devices.get('device-b')?.pushToken, null);
});

test('update-trust: other-device re-wrap needs proof; current device binds to acting, not client header', async (ctx) => {
  const f = deviceFixture(ctx);
  const updateTrust = (body: unknown, acting?: string, headers?: Record<string, string>) =>
    handleUpdateDeviceTrust(f.request('/api/devices/update-trust', body, acting, headers), f.env, 'owner');

  const otherChange = { otherDevices: [{ deviceId: 'device-b', ...newKeys }] };
  assert.equal((await updateTrust(otherChange, 'device-a')).status, 400, 'session-only other-device overwrite rejected');
  assert.equal(f.devices.get('device-b')?.encryptedUserKey, 'old-user-key');
  const rewrapped = await updateTrust({ ...otherChange, ...proof }, 'device-a');
  assert.equal(rewrapped.status, 200);
  assert.equal(f.devices.get('device-b')?.encryptedUserKey, 'new-user-key');
  // The presented recovery code rotated; the replacement rides the header.
  const rotated = rewrapped.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== recoveryCode);

  // Client-supplied Device-Identifier pointing at another device is a
  // spoof attempt, rejected even with proof.
  assert.equal((await updateTrust(
    { currentDevice: newKeys, ...proof }, 'device-a', { 'Device-Identifier': 'device-b' }
  )).status, 403);
  assert.equal(f.devices.get('device-a')?.encryptedUserKey, 'old-user-key');

  // Identical current-device material: session-only no-op.
  assert.equal((await updateTrust({
    currentDevice: {
      encryptedUserKey: 'old-user-key', encryptedPublicKey: 'old-public-key', encryptedPrivateKey: 'old-private-key',
    },
  }, 'device-a')).status, 200);

  assert.equal((await updateTrust(
    { currentDevice: newKeys, masterPasswordHash: 'good-hash', recoveryCode: rotated }, 'device-a'
  )).status, 200);
  assert.equal(f.devices.get('device-a')?.encryptedUserKey, 'new-user-key');
});

test('push token endpoint only accepts the acting device', async (ctx) => {
  const f = deviceFixture(ctx);
  const token = (id: string, acting?: string) =>
    handleUpdateDeviceToken(f.request(`/api/devices/identifier/${id}/token`, { pushToken: 'tok' }, acting), f.env, 'owner', id);

  assert.equal((await token('device-b', 'device-a')).status, 403);
  assert.equal((await token('device-a')).status, 403);
  assert.equal((await token('device-a', 'device-a')).status, 200);
  assert.equal(f.devices.get('device-a')?.pushToken, 'tok');
});

// --- Push relay ---

function configDb(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
  sqlite.exec('CREATE TABLE devices (user_id TEXT, device_identifier TEXT, push_uuid TEXT, push_token TEXT, banned INTEGER)');
  sqlite.exec("CREATE TABLE users (id TEXT PRIMARY KEY, status TEXT); INSERT INTO users(id, status) VALUES('owner', 'active')");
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
  const configValue = (key: string) =>
    (sqlite.prepare('SELECT value FROM config WHERE key = ?').get(key) as any)?.value ?? null;
  const setConfig = (key: string, value: string) =>
    sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  return { sqlite, db, configValue, setConfig };
}

function pushEnv(db: any, over: Partial<Env> = {}): Env {
  return { DB: db, ACCOUNT_ENCRYPTION_KEY: ACCOUNT_KEY, ...over } as Env;
}

test('push relay is opt-in: default off makes no network or DB contact', async (ctx) => {
  assert.equal(isPushRelayEnabled({}), false);
  assert.equal(isPushRelayEnabled({ ENABLE_PUSH_RELAY: '0' }), false);
  assert.equal(isPushRelayEnabled({ ENABLE_PUSH_RELAY: '1' }), true);

  const fetchMock = ctx.mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));
  const explodingDb: any = { prepare: () => { throw new Error('DB must not be touched while disabled'); } };
  for (const env of [pushEnv(explodingDb), pushEnv(explodingDb, { ENABLE_PUSH_RELAY: '0' })]) {
    assert.equal(await ensurePushInstallationCredentials(env), null);
    assert.equal(await registerMobilePushDevice(env, {
      userId: 'owner', deviceIdentifier: 'device-a', type: 1, pushUuid: 'push-a', pushToken: 'tok',
    }), false);
    assert.equal(await unregisterMobilePushDevice(env, 'push-a'), false);
    await notifyMobilePush(env, {
      userId: 'owner', updateType: 1, revisionDate: '2026-01-01T00:00:00.000Z', contextId: 'device-a', payload: null,
    });
  }
  assert.equal(fetchMock.mock.callCount(), 0, 'no Bitwarden registration or relay traffic while off');
});

test('enabled relay seals new installation credentials and never stores plaintext', async (ctx) => {
  const f = configDb(ctx);
  const urls: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (url: string) => {
    urls.push(String(url));
    return new Response(JSON.stringify({ id: 'inst-id-123', key: 'inst-key-secret' }), { status: 200 });
  });
  const env = pushEnv(f.db, { ENABLE_PUSH_RELAY: '1' });

  assert.deepEqual(await ensurePushInstallationCredentials(env), { id: 'inst-id-123', key: 'inst-key-secret' });
  assert.deepEqual(urls, ['https://api.bitwarden.com/installations']);
  for (const key of ['push.installation.id', 'push.installation.key']) {
    const stored = f.configValue(key);
    assert.ok(stored?.startsWith('aesgcm:v1:'), `${key} sealed`);
    assert.ok(!stored.includes('inst-'), `${key} holds no plaintext`);
  }
  // Second call opens the sealed rows without re-registering.
  assert.deepEqual(await ensurePushInstallationCredentials(env), { id: 'inst-id-123', key: 'inst-key-secret' });
  assert.equal(urls.length, 1);
});

test('plaintext installation rows migrate to sealed in place, without network', async (ctx) => {
  const f = configDb(ctx);
  f.setConfig('push.installation.id', 'legacy-id');
  f.setConfig('push.installation.key', 'legacy-key');
  const fetchMock = ctx.mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));

  // Startup migration runs regardless of the opt-in switch.
  await migratePushInstallationCredentials(f.db, ACCOUNT_KEY);
  assert.ok(f.configValue('push.installation.id')?.startsWith('aesgcm:v1:'));
  assert.ok(f.configValue('push.installation.key')?.startsWith('aesgcm:v1:'));
  assert.equal(fetchMock.mock.callCount(), 0);

  // Enabled use then opens the migrated rows, still without registering.
  const env = pushEnv(f.db, { ENABLE_PUSH_RELAY: '1' });
  assert.deepEqual(await ensurePushInstallationCredentials(env), { id: 'legacy-id', key: 'legacy-key' });
  assert.equal(fetchMock.mock.callCount(), 0);
});

test('relay fails closed when credentials cannot be sealed', async (ctx) => {
  const f = configDb(ctx);
  const fetchMock = ctx.mock.method(globalThis, 'fetch', async () =>
    new Response(JSON.stringify({ id: 'x', key: 'y' }), { status: 200 }));

  // No sealing key: do not register an installation we cannot store safely.
  const noKey = pushEnv(f.db, { ENABLE_PUSH_RELAY: '1', ACCOUNT_ENCRYPTION_KEY: undefined });
  assert.equal(await ensurePushInstallationCredentials(noKey), null);
  assert.equal(fetchMock.mock.callCount(), 0);
  assert.equal(f.configValue('push.installation.key'), null);

  // Legacy plaintext without a sealing key is not used either.
  f.setConfig('push.installation.id', 'legacy-id');
  f.setConfig('push.installation.key', 'legacy-key');
  assert.equal(await ensurePushInstallationCredentials(noKey), null);
  assert.equal(fetchMock.mock.callCount(), 0);
});

test('enabled relay registers, notifies and unregisters through Bitwarden', async (ctx) => {
  const f = configDb(ctx);
  f.setConfig('push.installation.id', 'inst-id');
  f.setConfig('push.installation.key', 'inst-key');
  f.sqlite.prepare('INSERT INTO devices(user_id, device_identifier, push_uuid, push_token) VALUES(?, ?, ?, ?)')
    .run('owner', 'device-a', 'push-a', 'tok-a');
  const calls: Array<{ url: string; body: string }> = [];
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: any) => {
    calls.push({ url: String(url), body: String(init?.body || '') });
    if (String(url).includes('/connect/token')) {
      return new Response(JSON.stringify({ access_token: 'relay-token', expires_in: 3600 }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  });
  const env = pushEnv(f.db, { ENABLE_PUSH_RELAY: '1' });

  assert.equal(await registerMobilePushDevice(env, {
    userId: 'owner', deviceIdentifier: 'device-a', type: 1, pushUuid: 'push-a', pushToken: 'tok-a',
  }), true);
  await notifyMobilePush(env, {
    userId: 'owner', updateType: 1, revisionDate: '2026-01-01T00:00:00.000Z', contextId: 'device-a', payload: null,
  });
  assert.equal(await unregisterMobilePushDevice(env, 'push-a'), true);

  const urls = calls.map((call) => call.url);
  assert.ok(urls.some((url) => url.endsWith('/push/register')));
  assert.ok(urls.some((url) => url.endsWith('/push/send')));
  assert.ok(urls.some((url) => url.endsWith('/push/delete')));
  assert.ok(!urls.some((url) => url.includes('installations')), 'existing credentials reused, no new registration');
  // Legacy plaintext was sealed on first enabled use.
  assert.ok(f.configValue('push.installation.key')?.startsWith('aesgcm:v1:'));
});
