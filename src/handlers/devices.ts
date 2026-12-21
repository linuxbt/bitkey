import type { Device, DevicePendingAuthRequest, DeviceResponse, ProtectedDeviceResponse as ProtectedDeviceWireResponse } from '../types';
import { Env } from '../types';
import { getOnlineUserDevices, notifyUserLogout } from '../durable/notifications-hub';
import { AuthService } from '../services/auth';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { registerMobilePushDevice, unregisterMobilePushDevice } from '../services/push-relay';
import { StorageService } from '../services/storage';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { errorResponse, jsonResponse } from '../utils/response';
import { readAuthRequestDeviceInfo } from '../utils/device';
import { generateUUID } from '../utils/uuid';

const PERMANENT_TRUST_EXPIRES_AT_MS = Date.UTC(2099, 11, 31, 23, 59, 59);

// Internal header set by the router from the verified access token's `did`
// claim (client-supplied copies are stripped there). Keep in sync with
// ACTING_DEVICE_HEADER in src/router.ts. This — never a client-supplied
// Device-Identifier header — is the acting device trust changes bind to.
const ACTING_DEVICE_HEADER = 'X-NodeWarden-Acting-Device-Id';

function actingDeviceIdentifier(request: Request): string {
  return normalizeIdentifier(request.headers.get(ACTING_DEVICE_HEADER));
}

async function verifyDeviceSecurityChange(
  request: Request,
  env: Env,
  userId: string,
  requireStepUp = false,
  stepUpResult?: TwoFactorStepUpResult
): Promise<Response | string> {
  return verifyDeviceSecurityChangeBody(await readJsonBody(request), env, userId, requireStepUp, stepUpResult);
}

async function verifyDeviceSecurityChangeBody(
  body: any,
  env: Env,
  userId: string,
  requireStepUp = false,
  stepUpResult?: TwoFactorStepUpResult
): Promise<Response | string> {
  const rawMasterPasswordHash = body?.masterPasswordHash ?? body?.MasterPasswordHash;
  const masterPasswordHash = typeof rawMasterPasswordHash === 'string' ? rawMasterPasswordHash.trim() : '';
  if (!masterPasswordHash) return errorResponse('masterPasswordHash is required', 400);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user || user.status !== 'active') return errorResponse('User not found', 404);
  if (!await new AuthService(env).verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id)) {
    return errorResponse('Invalid password', 400);
  }
  // Permanent trust turns a 30-day remember token into a never-expiring
  // 2FA bypass for that device, so it takes the same step-up bar as factor
  // management: with a factor enrolled, the master password alone (e.g.
  // leaked hash + stolen session) must not be enough to mint it. The proof
  // rides in the same body (currentTotpToken / recoveryCode).
  if (requireStepUp && !await verifyExistingTwoFactorStepUp(env, storage, user, body ?? {}, stepUpResult)) {
    return errorResponse('Two-factor step-up verification failed.', 400);
  }
  return user.securityStamp;
}

function normalizeIdentifier(value: string | null | undefined): string {
  return String(value || '').trim();
}

function buildDevicePendingAuthRequest(value?: { id?: string | null; creationDate?: string | null } | null): DevicePendingAuthRequest | null {
  if (!value?.id || !value.creationDate) return null;
  return {
    id: String(value.id),
    creationDate: String(value.creationDate),
  };
}

function isTrustedDevice(device: Pick<Device, 'encryptedUserKey' | 'encryptedPublicKey'>): boolean {
  return !!(device.encryptedUserKey && device.encryptedPublicKey);
}

function buildDeviceResponse(device: Device): DeviceResponse {
  const displayName = String(device.deviceNote || '').trim() || device.name;
  const response = {
    Id: device.deviceIdentifier,
    id: device.deviceIdentifier,
    UserId: device.userId,
    userId: device.userId,
    Name: displayName,
    name: displayName,
    SystemName: device.name,
    systemName: device.name,
    DeviceNote: device.deviceNote,
    deviceNote: device.deviceNote,
    Identifier: device.deviceIdentifier,
    identifier: device.deviceIdentifier,
    Type: device.type,
    type: device.type,
    CreationDate: device.createdAt,
    creationDate: device.createdAt,
    RevisionDate: device.updatedAt,
    revisionDate: device.updatedAt,
    LastActivityDate: device.lastSeenAt,
    lastActivityDate: device.lastSeenAt,
    LastSeenAt: device.lastSeenAt,
    lastSeenAt: device.lastSeenAt,
    HasStoredDevice: true,
    hasStoredDevice: true,
    IsTrusted: isTrustedDevice(device),
    isTrusted: isTrustedDevice(device),
    EncryptedUserKey: device.encryptedUserKey,
    encryptedUserKey: device.encryptedUserKey,
    EncryptedPublicKey: device.encryptedPublicKey,
    encryptedPublicKey: device.encryptedPublicKey,
    DevicePendingAuthRequest: buildDevicePendingAuthRequest(device.devicePendingAuthRequest),
    devicePendingAuthRequest: buildDevicePendingAuthRequest(device.devicePendingAuthRequest),
    object: 'device',
  };
  return response as DeviceResponse;
}

function buildProtectedDeviceResponse(device: Device): ProtectedDeviceWireResponse {
  const response = {
    Id: device.deviceIdentifier,
    id: device.deviceIdentifier,
    Name: String(device.deviceNote || '').trim() || device.name,
    name: String(device.deviceNote || '').trim() || device.name,
    SystemName: device.name,
    systemName: device.name,
    DeviceNote: device.deviceNote,
    deviceNote: device.deviceNote,
    Identifier: device.deviceIdentifier,
    identifier: device.deviceIdentifier,
    Type: device.type,
    type: device.type,
    CreationDate: device.createdAt,
    creationDate: device.createdAt,
    EncryptedUserKey: device.encryptedUserKey,
    encryptedUserKey: device.encryptedUserKey,
    EncryptedPublicKey: device.encryptedPublicKey,
    encryptedPublicKey: device.encryptedPublicKey,
    object: 'protectedDevice',
  };
  return response as ProtectedDeviceWireResponse;
}

type DeviceTrustKeys = {
  encryptedUserKey?: string | null;
  encryptedPublicKey?: string | null;
  encryptedPrivateKey?: string | null;
};

const TRUST_KEY_FIELDS = ['encryptedUserKey', 'encryptedPublicKey', 'encryptedPrivateKey'] as const;

function normalizeTrustKeyValue(value: unknown): string | null {
  return typeof value === 'string' && value !== '' ? value : null;
}

function parseKeysBody(body: any, fallback?: Device): DeviceTrustKeys {
  const parsed: DeviceTrustKeys = {};
  for (const field of TRUST_KEY_FIELDS) {
    const pascalField = field[0].toUpperCase() + field.slice(1);
    if (Object.prototype.hasOwnProperty.call(body || {}, field)) {
      parsed[field] = normalizeTrustKeyValue(body?.[field]);
    } else if (Object.prototype.hasOwnProperty.call(body || {}, pascalField)) {
      parsed[field] = normalizeTrustKeyValue(body?.[pascalField]);
    } else {
      parsed[field] = fallback?.[field] ?? null;
    }
  }
  return parsed;
}

// A trust-material change is any field whose stored value would actually
// move. Byte-identical re-submission (the idempotent re-register / re-sync
// official clients do after login) is not a change and stays session-only,
// so login, sync and autofill are unaffected; minting, replacing or
// clearing trust material is a security change.
function trustKeysChanged(existing: Device | null | undefined, next: DeviceTrustKeys, nullKeepsExisting = false): boolean {
  return TRUST_KEY_FIELDS.some((field) => {
    const nextValue = normalizeTrustKeyValue(next[field]);
    if (nullKeepsExisting && nextValue === null) return false;
    return nextValue !== normalizeTrustKeyValue(existing?.[field]);
  });
}

// Gate for trust-material changes: bound to the acting device (the device
// the access token was issued to) and, at the same water level as permanent
// trust, fresh master-password proof plus existing-factor step-up. A stolen
// session alone can therefore neither plant trust material on the acting
// device nor overwrite another device's. `selfTargets` must each be the
// acting device; `otherTargets` (update-trust re-wrap for other devices)
// may differ but still need the password + step-up proof and a session
// bound to some acting device. Returns an error Response, or null to allow.
async function gateTrustMaterialChange(
  request: Request,
  env: Env,
  userId: string,
  body: any,
  selfTargets: string[],
  otherTargets: string[] = [],
  stepUpResult?: TwoFactorStepUpResult
): Promise<Response | null> {
  const acting = actingDeviceIdentifier(request);
  if (!acting || selfTargets.some((target) => target !== acting)) {
    return errorResponse('Device trust changes must come from the acting device', 403);
  }
  void otherTargets;
  const verification = await verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult);
  return verification instanceof Response ? verification : null;
}

async function readJsonBody(request: Request): Promise<any> {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function parseDeviceName(value: unknown): string {
  return String(value || '').trim().slice(0, 128);
}

function parseDeviceType(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.max(0, Math.floor(value));
  const parsed = Number.parseInt(String(value ?? ''), 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

// POST /api/devices
export async function handleRegisterDevice(request: Request, env: Env, userId: string): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);

  const identifier = normalizeIdentifier(body.identifier ?? body.Identifier ?? body.deviceIdentifier ?? body.DeviceIdentifier);
  const name = parseDeviceName(body.name ?? body.Name ?? body.deviceName ?? body.DeviceName) || 'Unknown device';
  const type = parseDeviceType(body.type ?? body.Type ?? body.deviceType ?? body.DeviceType);
  if (!identifier || type == null) return errorResponse('Device identifier and type are required', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const existing = await storage.getDevice(userId, identifier);
  const keys = parseKeysBody(body);
  const pushToken = String(body.pushToken ?? body.PushToken ?? '').trim();
  // upsertDevice COALESCEs null key fields (keeps stored material), so only
  // a non-null differing field moves trust material here.
  const stepUpResult: TwoFactorStepUpResult = {};
  if (trustKeysChanged(existing, keys, true)) {
    const denied = await gateTrustMaterialChange(request, env, userId, body, [identifier], [], stepUpResult);
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  } else if (pushToken && pushToken !== String(existing?.pushToken || '') && actingDeviceIdentifier(request) !== identifier) {
    // A push token may only be (re)pointed by the device it belongs to;
    // a session must not redirect another device's push delivery.
    return attachRotatedRecoveryCode(errorResponse('Push token updates must come from the acting device', 403), stepUpResult);
  }
  await storage.upsertDevice(userId, identifier, name, type, undefined, keys);

  if (pushToken) {
    const device = await storage.getDevice(userId, identifier);
    const pushUuid = device?.pushUuid || generateUUID();
    const updated = await storage.updateDevicePushToken(userId, identifier, pushUuid, pushToken);
    if (updated) {
      await registerMobilePushDevice(env, {
        userId,
        deviceIdentifier: identifier,
        type,
        pushUuid,
        pushToken,
      });
    }
  }

  const device = await storage.getDevice(userId, identifier);
  if (!device) return attachRotatedRecoveryCode(errorResponse('Device registration failed', 500), stepUpResult);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.register',
    category: 'device',
    level: 'info',
    targetType: 'device',
    targetId: identifier,
    metadata: auditRequestMetadata(request),
  });
  return attachRotatedRecoveryCode(jsonResponse(buildDeviceResponse(device)), stepUpResult);
}

// POST /api/devices/lost-trust
export async function handleReportLostTrust(request: Request, env: Env, userId: string): Promise<Response> {
  const body = await readJsonBody(request) || {};
  const deviceInfo = readAuthRequestDeviceInfo(
    {
      deviceIdentifier: String(body.identifier ?? body.Identifier ?? body.deviceIdentifier ?? body.DeviceIdentifier ?? ''),
      deviceName: String(body.name ?? body.Name ?? body.deviceName ?? body.DeviceName ?? ''),
      deviceType: String(body.type ?? body.Type ?? body.deviceType ?? body.DeviceType ?? ''),
    },
    request
  );
  if (!deviceInfo.deviceIdentifier) return errorResponse('Please provide a device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.lost_trust',
    category: 'device',
    level: 'warn',
    targetType: 'device',
    targetId: deviceInfo.deviceIdentifier,
    metadata: {
      deviceIdentifier: deviceInfo.deviceIdentifier,
      deviceType: deviceInfo.deviceType,
      ...auditRequestMetadata(request),
    },
  });
  return new Response(null, { status: 200 });
}

// GET /api/devices
export async function handleGetDevices(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const devices = await storage.getDevicesByUserId(userId);

  return jsonResponse({
    data: devices.map((device) => buildDeviceResponse(device)),
    object: 'list',
    continuationToken: null,
  });
}

// GET /api/devices/identifier/:deviceIdentifier
export async function handleGetDeviceByIdentifier(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  void request;
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  if (!device) {
    return errorResponse('Device not found', 404);
  }

  return jsonResponse(buildDeviceResponse(device));
}

// GET /api/devices/:deviceIdentifier
export async function handleGetDevice(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  return handleGetDeviceByIdentifier(request, env, userId, deviceIdentifier);
}

// GET /api/devices/authorized
// Returns known devices together with active 2FA remember-token expiry.
export async function handleGetAuthorizedDevices(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const [devices, trusted, onlineDeviceIdentifiers] = await Promise.all([
    storage.getDevicesByUserId(userId),
    storage.getTrustedDeviceTokenSummariesByUserId(userId),
    getOnlineUserDevices(env, userId),
  ]);
  const onlineSet = new Set(onlineDeviceIdentifiers);

  const trustedByIdentifier = new Map(trusted.map(row => [row.deviceIdentifier, row]));

  const knownIdentifiers = new Set<string>();
  const data = devices.map(device => {
    knownIdentifiers.add(device.deviceIdentifier);
    const trustedInfo = trustedByIdentifier.get(device.deviceIdentifier);
    return {
      ...buildDeviceResponse(device),
      online: onlineSet.has(device.deviceIdentifier),
      trusted: !!trustedInfo,
      canTrustPermanently: trustedInfo?.canTrustPermanently ?? false,
      trustedTokenCount: trustedInfo?.tokenCount || 0,
      trustedUntil: trustedInfo?.expiresAt ? new Date(trustedInfo.expiresAt).toISOString() : null,
      object: 'device',
    };
  });

  for (const row of trusted) {
    if (knownIdentifiers.has(row.deviceIdentifier)) continue;
    const placeholderDevice: Device = {
      userId,
      deviceIdentifier: row.deviceIdentifier,
      name: 'Unknown device',
      type: 14,
      sessionStamp: '',
      encryptedUserKey: null,
      encryptedPublicKey: null,
      encryptedPrivateKey: null,
      pushUuid: null,
      pushToken: null,
      devicePendingAuthRequest: null,
      deviceNote: null,
      lastSeenAt: null,
      createdAt: '',
      updatedAt: '',
    };
    data.push({
      ...buildDeviceResponse(placeholderDevice),
      isTrusted: true,
      hasStoredDevice: false,
      online: onlineSet.has(row.deviceIdentifier),
      trusted: true,
      canTrustPermanently: row.canTrustPermanently,
      trustedTokenCount: row.tokenCount,
      trustedUntil: row.expiresAt ? new Date(row.expiresAt).toISOString() : null,
      object: 'device',
    });
  }

  return jsonResponse({
    data,
    object: 'list',
    continuationToken: null,
  });
}

// DELETE /api/devices/authorized
export async function handleRevokeAllTrustedDevices(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const removed = await storage.deleteTrustedTwoFactorTokensByUserId(userId);
  return jsonResponse({ success: true, removed });
}

// DELETE /api/devices/authorized/:deviceIdentifier
export async function handleRevokeTrustedDevice(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  void request;
  const normalized = String(deviceIdentifier || '').trim();
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const removed = await storage.deleteTrustedTwoFactorTokensByDevice(userId, normalized);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.trust.revoke',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { removed, ...auditRequestMetadata(request) },
  });
  return jsonResponse({ success: true, removed });
}

// POST /api/devices/authorized/:deviceIdentifier/permanent
// Upgrades an existing active 2FA remember-token record to permanent trust.
export async function handleTrustDevicePermanently(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = String(deviceIdentifier || '').trim();
  if (!normalized) return errorResponse('Invalid device identifier', 400);
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const updated = await storage.updateTrustedTwoFactorTokensExpiryByDevice(userId, normalized, PERMANENT_TRUST_EXPIRES_AT_MS, verification);
  if (!updated) return attachRotatedRecoveryCode(errorResponse('No active client trust eligible for extension', 409), stepUpResult);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.trust.permanent',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { updated, ...auditRequestMetadata(request) },
  });

  return attachRotatedRecoveryCode(jsonResponse({
    success: true,
    updated,
    trustedUntil: new Date(PERMANENT_TRUST_EXPIRES_AT_MS).toISOString(),
  }), stepUpResult);
}

// DELETE /api/devices/:deviceIdentifier
export async function handleDeleteDevice(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = String(deviceIdentifier || '').trim();
  if (!normalized) return errorResponse('Invalid device identifier', 400);
  const verification = await verifyDeviceSecurityChange(request, env, userId);
  if (verification instanceof Response) return verification;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  await storage.deleteTrustedTwoFactorTokensByDevice(userId, normalized, verification);
  await storage.deleteRefreshTokensByDevice(userId, normalized, verification);
  const deleted = await storage.deleteDevice(userId, normalized, verification);
  if (deleted) {
    await unregisterMobilePushDevice(env, device?.pushUuid);
    notifyUserLogout(env, userId, normalized);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.delete',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { deleted, ...auditRequestMetadata(request) },
  });
  return jsonResponse({ success: deleted });
}

// PUT /api/devices/:deviceIdentifier/name
export async function handleUpdateDeviceName(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = String(deviceIdentifier || '').trim();
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const body = await readJsonBody(request);
  const name = parseDeviceName(body?.name);
  if (!name) return errorResponse('Device name is required', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const updated = await storage.updateDeviceName(userId, normalized, name);
  if (!updated) return errorResponse('Device not found', 404);

  const device = await storage.getDevice(userId, normalized);
  if (!device) return errorResponse('Device not found', 404);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.name.update',
    category: 'device',
    level: 'info',
    targetType: 'device',
    targetId: normalized,
    metadata: { name, ...auditRequestMetadata(request) },
  });
  return jsonResponse(buildDeviceResponse(device));
}

// DELETE /api/devices
export async function handleDeleteAllDevices(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let masterPasswordHash = '';
  try {
    const body = await request.json() as { masterPasswordHash?: string };
    masterPasswordHash = String(body?.masterPasswordHash || '').trim();
  } catch {
    masterPasswordHash = '';
  }
  if (!masterPasswordHash) {
    return errorResponse('masterPasswordHash is required', 400);
  }
  const auth = new AuthService(env);
  const passwordValid = await auth.verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id);
  if (!passwordValid) {
    return errorResponse('Invalid password', 400);
  }

  const [removedTrusted, removedSessions, removedDevices] = await Promise.all([
    storage.deleteTrustedTwoFactorTokensByUserId(userId),
    storage.deleteRefreshTokensByUserId(userId),
    storage.deleteDevicesByUserId(userId),
  ]);
  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  notifyUserLogout(env, userId, null);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.delete_all',
    category: 'device',
    level: 'security',
    targetType: 'user',
    targetId: userId,
    metadata: { removedTrusted, removedSessions, removedDevices, ...auditRequestMetadata(request) },
  });
  return jsonResponse({ success: true, removedTrusted, removedSessions: removedSessions ?? 0, removedDevices });
}

// PUT/POST /api/devices/identifier/:deviceIdentifier/keys
export async function handleUpdateDeviceKeys(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const body = await readJsonBody(request);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  if (!device) {
    return errorResponse('Device not found', 404);
  }

  const keys = parseKeysBody(body, device);
  const changed = trustKeysChanged(device, keys);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (changed) {
    const denied = await gateTrustMaterialChange(request, env, userId, body, [normalized], [], stepUpResult);
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  const updated = await storage.updateDeviceKeys(userId, normalized, keys, device);
  if (!updated) {
    return attachRotatedRecoveryCode(errorResponse('Device trust material changed concurrently; retry', 409), stepUpResult);
  }
  if (changed) {
    await writeAuditEvent(storage, {
      actorUserId: userId,
      action: 'device.trust.keys.update',
      category: 'device',
      level: 'security',
      targetType: 'device',
      targetId: normalized,
      metadata: auditRequestMetadata(request),
    });
  }

  const nextDevice = await storage.getDevice(userId, normalized);
  return attachRotatedRecoveryCode(jsonResponse(buildDeviceResponse(nextDevice || device)), stepUpResult);
}

// POST /api/devices/update-trust
export async function handleUpdateDeviceTrust(
  request: Request,
  env: Env,
  userId: string
): Promise<Response> {
  const body = await readJsonBody(request);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // The current device is the acting device from the verified token, never
  // the client-supplied Device-Identifier header (which a stolen session
  // could point at any device). A mismatching client header is rejected
  // rather than silently retargeted.
  const acting = actingDeviceIdentifier(request);
  const claimedCurrent =
    normalizeIdentifier(request.headers.get('Device-Identifier')) ||
    normalizeIdentifier(request.headers.get('X-Device-Identifier'));
  if (body?.currentDevice && claimedCurrent && acting && claimedCurrent !== acting) {
    return errorResponse('Device trust changes must come from the acting device', 403);
  }

  const updates: Array<{
    deviceIdentifier: string;
    keys: DeviceTrustKeys;
    changed: boolean;
    self: boolean;
    expected?: { encryptedUserKey: string | null; encryptedPublicKey: string | null; encryptedPrivateKey: string | null };
  }> = [];

  const collect = async (deviceIdentifier: string, source: any, self: boolean) => {
    const existing = await storage.getDevice(userId, deviceIdentifier);
    const keys = parseKeysBody(source, existing || undefined);
    updates.push({
      deviceIdentifier,
      keys,
      expected: existing ?? undefined,
      // Unknown devices have no row to write; they neither count as a
      // change nor get material planted.
      changed: !!existing && trustKeysChanged(existing, keys),
      self,
    });
  };

  if (body?.currentDevice) {
    if (acting) {
      await collect(acting, body.currentDevice, true);
    } else if (TRUST_KEY_FIELDS.some((field) => normalizeTrustKeyValue(parseKeysBody(body.currentDevice)[field]))) {
      return errorResponse('Device trust changes must come from the acting device', 403);
    }
  }

  if (Array.isArray(body?.otherDevices)) {
    for (const item of body.otherDevices) {
      const deviceIdentifier = normalizeIdentifier(item?.deviceId ?? item?.DeviceId);
      if (!deviceIdentifier) continue;
      await collect(deviceIdentifier, item, deviceIdentifier === acting);
    }
  }

  const changedUpdates = updates.filter((update) => update.changed);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (changedUpdates.length) {
    const denied = await gateTrustMaterialChange(
      request,
      env,
      userId,
      body,
      changedUpdates.filter((update) => update.self).map((update) => update.deviceIdentifier),
      changedUpdates.filter((update) => !update.self).map((update) => update.deviceIdentifier),
      stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  let updatedCount = 0;
  for (const update of updates) {
    const ok = await storage.updateDeviceKeys(userId, update.deviceIdentifier, update.keys, update.expected);
    if (ok) updatedCount++;
  }
  if (changedUpdates.length) {
    await writeAuditEvent(storage, {
      actorUserId: userId,
      action: 'device.trust.update',
      category: 'device',
      level: 'security',
      targetType: 'user',
      targetId: userId,
      metadata: {
        changedDevices: changedUpdates.map((update) => update.deviceIdentifier),
        ...auditRequestMetadata(request),
      },
    });
  }

  return attachRotatedRecoveryCode(jsonResponse({ success: true, updated: updatedCount }), stepUpResult);
}

// POST /api/devices/untrust
export async function handleUntrustDevices(
  request: Request,
  env: Env,
  userId: string
): Promise<Response> {
  const body = await readJsonBody(request);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const devices = Array.isArray(body?.devices) ? body.devices.map((id: unknown) => normalizeIdentifier(String(id))) : [];
  const removed = await storage.clearDeviceKeys(userId, devices);
  for (const deviceIdentifier of devices) {
    if (!deviceIdentifier) continue;
    await storage.deleteTrustedTwoFactorTokensByDevice(userId, deviceIdentifier);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.trust.revoke_batch',
    category: 'device',
    level: 'security',
    targetType: 'user',
    targetId: userId,
    metadata: { requested: devices.length, removed, ...auditRequestMetadata(request) },
  });
  return jsonResponse({ success: true, removed });
}

// POST /api/devices/:deviceIdentifier/retrieve-keys
export async function handleRetrieveDeviceKeys(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  void request;
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  if (!device) {
    return errorResponse('Device not found', 404);
  }

  return jsonResponse(buildProtectedDeviceResponse(device));
}

// POST /api/devices/:id/deactivate
export async function handleDeactivateDevice(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);
  // Deactivate deletes the device row, its refresh tokens and its trusted
  // tokens — exactly what handleDeleteDevice does — so it takes the same
  // master-password gate (and security-stamp CAS) instead of being a
  // session-only bypass around it. Clients that omit the proof are
  // rejected; local logout is unaffected.
  const verification = await verifyDeviceSecurityChange(request, env, userId);
  if (verification instanceof Response) return verification;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  await storage.deleteTrustedTwoFactorTokensByDevice(userId, normalized, verification);
  await storage.deleteRefreshTokensByDevice(userId, normalized, verification);
  const deleted = await storage.deleteDevice(userId, normalized, verification);
  if (deleted) {
    await unregisterMobilePushDevice(env, device?.pushUuid);
    notifyUserLogout(env, userId, normalized);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.deactivate',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { deleted, ...auditRequestMetadata(request) },
  });
  return jsonResponse({ success: deleted });
}

// PUT /api/devices/identifier/{deviceIdentifier}/token
// Bitwarden mobile reports APNs/FCM push token updates to this endpoint.
export async function handleUpdateDeviceToken(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const body = await readJsonBody(request);
  const pushToken = String(body?.pushToken ?? body?.PushToken ?? '').trim();
  if (!pushToken) return errorResponse('Invalid push token', 400);
  // Only the device itself may (re)point its push token.
  if (actingDeviceIdentifier(request) !== normalized) {
    return errorResponse('Push token updates must come from the acting device', 403);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  if (!device) return errorResponse('Device not found', 404);

  const pushUuid = device.pushUuid || generateUUID();
  const updated = await storage.updateDevicePushToken(userId, normalized, pushUuid, pushToken);
  if (updated) {
    await registerMobilePushDevice(env, {
      userId,
      deviceIdentifier: normalized,
      type: device.type,
      pushUuid,
      pushToken,
    });
  }

  return new Response(null, { status: 200 });
}

// PUT/POST /api/devices/:deviceIdentifier/web-push-auth
export async function handleUpdateDeviceWebPushAuth(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  void request;
  void env;
  void userId;
  void deviceIdentifier;
  return new Response(null, { status: 200 });
}

// PUT/POST /api/devices/:deviceIdentifier/clear-token
export async function handleClearDeviceToken(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  void request;
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cleared = await storage.clearDevicePushToken(userId, normalized);
  if (cleared?.pushUuid) {
    await unregisterMobilePushDevice(env, cleared.pushUuid);
  }

  return new Response(null, { status: 200 });
}

