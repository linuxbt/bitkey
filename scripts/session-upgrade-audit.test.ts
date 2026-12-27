import assert from 'node:assert/strict';
import test from 'node:test';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import type { Env, RefreshTokenRecord, User } from '../src/types';

test('legacy refresh sessions cannot acquire a new security stamp or an unlimited lifetime', async ctx => {
  const valid = { userId: 'owner', securityStamp: 'current', absoluteExpiresAt: Date.now() + 60000,
    expiresAt: Date.now() + 30000, deviceIdentifier: null, deviceSessionStamp: null } as RefreshTokenRecord;
  let record = valid;
  ctx.mock.method(StorageService.prototype, 'getRefreshTokenRecord', async () => record);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => ({ id: 'owner', status: 'active', securityStamp: 'current',
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 }) as User);
  const remove = ctx.mock.method(StorageService.prototype, 'deleteRefreshToken', async () => {});
  const rotate = ctx.mock.method(StorageService.prototype, 'rotateRefreshToken', async () => true);
  const bind = ctx.mock.method(StorageService.prototype, 'bindRefreshTokenSecurityStamp', async () => {});
  ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access');
  const auth = new AuthService({} as Env);
  for (const overrides of [{ securityStamp: null }, { securityStamp: '' }, { absoluteExpiresAt: null },
    { absoluteExpiresAt: Date.now() - 1 }, { deviceIdentifier: 'old-device', deviceSessionStamp: null }]) {
    record = { ...valid, ...overrides };
    assert.equal((await auth.refreshAccessTokenDetailed('legacy')).ok, false);
  }
  assert.equal(remove.mock.callCount(), 5);
  assert.equal(bind.mock.callCount(), 0);
  assert.equal(rotate.mock.callCount(), 0);
  record = valid;
  assert.equal((await auth.refreshAccessTokenDetailed('current')).ok, true);
  assert.equal(rotate.mock.calls[0].arguments[2], valid.absoluteExpiresAt);
});
