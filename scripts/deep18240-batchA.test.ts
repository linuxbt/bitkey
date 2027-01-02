import assert from 'node:assert/strict';
import test from 'node:test';
import { handleSetUserKeyId } from '../src/handlers/accounts';
import { handleAdminDeleteInvite } from '../src/handlers/admin';
import { handleUpdateDeviceTrust } from '../src/handlers/devices';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import type { Device, Env, Invite, User } from '../src/types';
import { inviteId } from '../src/utils/invite-id';

// deep18240 batch A (server auth surface):
// 1. update-trust write loop skips unknown devices (!expected), so a
//    row created concurrently cannot receive trust material ungated.
// 2. admin invite-delete audit inviteId is not double-hashed when the
//    stored code already is SHA-256(code).
// 3. first userKeyId binding writes account.user_key_id.set audit
//    (same shape as replace); proof bar unchanged.

const ACTING = 'X-Bitkey-Acting-Device-Id';
const newKeys = {
  encryptedUserKey: 'new-user-key',
  encryptedPublicKey: 'new-public-key',
  encryptedPrivateKey: 'new-private-key',
};

function fixture(ctx: test.TestContext) {
  const user = {
    id: 'owner',
    email: 'owner@example.test',
    name: 'Owner',
    masterPasswordHash: 'stored-verifier',
    securityStamp: 'stamp-1',
    role: 'admin',
    status: 'active',
    totpSecret: null,
    totpRecoveryCode: null,
    yubikeyKey1: null,
    yubikeyKey2: null,
    yubikeyKey3: null,
    yubikeyKey4: null,
    yubikeyKey5: null,
    yubikeyNfc: false,
    userKeyId: null,
  } as unknown as User;
  const deviceRow = (deviceIdentifier: string, keys: Partial<Device> = {}): Device => ({
    userId: 'owner',
    deviceIdentifier,
    name: 'Phone',
    type: 1,
    encryptedUserKey: 'old-user-key',
    encryptedPublicKey: 'old-public-key',
    encryptedPrivateKey: 'old-private-key',
    ...keys,
  } as Device);
  const devices = new Map<string, Device>([['device-a', deviceRow('device-a')]]);
  const auditLogs: any[] = [];
  const updateCalls: string[] = [];
  const state: { invite: Invite | null; setUserKeyIdMode: 'ok' | 'fail-different' } = {
    invite: null,
    setUserKeyIdMode: 'ok',
  };
  const env = {
    DB: {
      // deep31440/117840: invite delete resolves via direct DB probe
      // + legacy scan, not listInvites.
      prepare: (sql: string) => ({
        first: async () => sql.includes('EXISTS')
          ? { present: state.invite ? 1 : 0 } : null,
        bind: (...args: any[]) => ({
          first: async () => {
            if (!state.invite) return null;
            if (sql.includes('WHERE code = ?')) {
              return args[0] === state.invite.code ? { code: state.invite.code } : null;
            }
            return { code: state.invite.code };
          },
          all: async () => ({ success: true, results: state.invite ? [{ code: state.invite.code }] : [] }),
          run: async () => ({ success: true, meta: { changes: 1 } }),
        }),
      }),
    },
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: () => 'hub',
      get: () => ({ fetch: async () => new Response('{}', { status: 200 }) }),
    },
  } as unknown as Env;

  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'good-hash');
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async (log: any) => { auditLogs.push(log); });
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMax', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'getDevice', async (_userId: string, id: string) => {
    const found = devices.get(id) ?? null;
    if (!found && id === 'unknown-device') {
      // Concurrent registration lands after collect, before the
      // write loop: the row now exists with no trust material.
      devices.set(id, deviceRow(id, {
        encryptedUserKey: null, encryptedPublicKey: null, encryptedPrivateKey: null,
      }));
    }
    return found;
  });
  ctx.mock.method(StorageService.prototype, 'updateDeviceKeys', async (
    _userId: string, id: string,
    keys: { encryptedUserKey?: string | null; encryptedPublicKey?: string | null; encryptedPrivateKey?: string | null }
  ) => {
    updateCalls.push(id);
    const existing = devices.get(id);
    if (!existing) return false;
    existing.encryptedUserKey = keys.encryptedUserKey ?? null;
    existing.encryptedPublicKey = keys.encryptedPublicKey ?? null;
    existing.encryptedPrivateKey = keys.encryptedPrivateKey ?? null;
    return true;
  });
  ctx.mock.method(StorageService.prototype, 'listInvites', async () => state.invite ? [state.invite] : []);
  ctx.mock.method(StorageService.prototype, 'deleteInvite', async () => true);
  ctx.mock.method(StorageService.prototype, 'setUserKeyId', async (_userId: string, id: string) => {
    if (state.setUserKeyIdMode === 'fail-different') {
      (user as any).userKeyId = 'f'.repeat(32);
      return false;
    }
    (user as any).userKeyId = id;
    return true;
  });
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => {});

  const request = (path: string, body: unknown, acting?: string) => new Request(`https://localhost${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'CF-Connecting-IP': '203.0.113.10',
      ...(acting ? { [ACTING]: acting } : {}),
    },
    body: JSON.stringify(body),
  });
  const auditByAction = (action: string) => auditLogs.filter((log) => log.action === action);
  return { user, devices, env, request, auditLogs, auditByAction, updateCalls, state };
}

test('deep18240-1: update-trust never writes unknown devices, known device still updates', async (ctx) => {
  const f = fixture(ctx);
  const updateTrust = (body: unknown) => handleUpdateDeviceTrust(
    f.request('/api/devices/update-trust', body, 'device-a'), f.env, 'owner');

  // Unknown-only, session-only: no gate (not a change), no write,
  // updated count unchanged at 0.
  const unknownOnly = await updateTrust({
    otherDevices: [{ deviceId: 'unknown-2', ...newKeys }],
  });
  assert.equal(unknownOnly.status, 200);
  assert.equal((await unknownOnly.json() as any).updated, 0);
  assert.deepEqual(f.updateCalls, [], 'unknown device not written');
  assert.ok(!f.devices.has('unknown-2'));

  // Mixed: known acting device re-wraps with proof; the unknown
  // entry's row appears concurrently (see getDevice mock) and must
  // not receive the supplied trust material.
  const mixed = await updateTrust({
    currentDevice: newKeys,
    otherDevices: [{ deviceId: 'unknown-device', ...newKeys }],
    masterPasswordHash: 'good-hash',
  });
  assert.equal(mixed.status, 200, await mixed.clone().text());
  assert.equal((await mixed.json() as any).updated, 1, 'only the known device counts');
  assert.deepEqual(f.updateCalls, ['device-a']);
  assert.equal(f.devices.get('device-a')?.encryptedUserKey, 'new-user-key', 'known device updated normally');
  const raced = f.devices.get('unknown-device');
  assert.ok(raced, 'concurrent row exists');
  assert.equal(raced.encryptedUserKey, null, 'no trust material planted on unknown device');
  assert.equal(raced.encryptedPublicKey, null);
  assert.equal(raced.encryptedPrivateKey, null);
});

test('deep18240-2: invite-delete audit inviteId is not double-hashed', async (ctx) => {
  const f = fixture(ctx);
  const deleteInvite = (id: string) => handleAdminDeleteInvite(
    f.request(`/api/admin/invites/${id}`, { masterPasswordHash: 'good-hash' }),
    f.env, f.user, id);
  const base = {
    status: 'active', createdBy: 'owner', usedBy: null,
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  } as unknown as Invite;

  // Stored-hash row: code already is SHA-256(real code) = the id.
  const storedHash = 'a'.repeat(64);
  f.state.invite = { ...base, code: storedHash };
  assert.equal((await deleteInvite(storedHash)).status, 204);
  let events = f.auditByAction('admin.invite.delete');
  assert.equal(events.length, 1);
  assert.equal(JSON.parse(events[0].metadata).inviteId, storedHash,
    'audit carries the stored hash itself, not its hash');

  // Legacy plaintext row: audit carries SHA-256(code), as before.
  const legacyCode = '0123456789abcdef0123456789abcdef01234567';
  f.state.invite = { ...base, code: legacyCode };
  assert.equal((await deleteInvite(await inviteId(legacyCode))).status, 204);
  events = f.auditByAction('admin.invite.delete');
  assert.equal(events.length, 2);
  assert.equal(JSON.parse(events[1].metadata).inviteId, await inviteId(legacyCode));
});

test('deep18240-3: first userKeyId binding audits account.user_key_id.set', async (ctx) => {
  const f = fixture(ctx);
  const setKeyId = (userKeyId: string) => handleSetUserKeyId(
    f.request('/api/accounts/key-management/user-key-id', { userKeyId }), f.env, 'owner');
  const keyId = '0123456789abcdef0123456789abcdef';

  // Session-only first binding (client login) still works, now audited.
  assert.equal((await setKeyId(keyId)).status, 200);
  assert.equal((f.user as any).userKeyId, keyId);
  let events = f.auditByAction('account.user_key_id.set');
  assert.equal(events.length, 1);
  assert.equal(events[0].category, 'security');
  assert.equal(events[0].level, 'security');
  assert.equal(events[0].targetType, 'user');
  assert.equal(events[0].targetId, 'owner');
  assert.equal(JSON.parse(events[0].metadata).changed, true);

  // Idempotent re-send: no second audit event.
  assert.equal((await setKeyId(keyId)).status, 200);
  assert.equal(f.auditByAction('account.user_key_id.set').length, 1);

  // Lost race to a different id: refused, no audit event.
  (f.user as any).userKeyId = null;
  f.state.setUserKeyIdMode = 'fail-different';
  assert.equal((await setKeyId(keyId)).status, 400);
  events = f.auditByAction('account.user_key_id.set');
  assert.equal(events.length, 1, 'failed first binding is not audited as set');
});
