import type { Device, DevicePendingAuthRequest, DeviceResponse, ProtectedDeviceResponse as ProtectedDeviceWireResponse } from '../types';
import { Env } from '../types';
import { getOnlineUserDevices, notifyUserLogout } from '../durable/notifications-hub';
import { AuthService } from '../services/auth';
import { auditRequestMetadata, safeWriteAuditEventSampled, writeAuditEvent } from '../services/audit-events';
import {
  isPushRelayEnabled,
  persistPushTokenWithRelayRegistration,
  unregisterMobilePushDevice,
} from '../services/push-relay';
import { StorageService } from '../services/storage';
import { RateLimitService } from '../services/ratelimit';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { errorResponse, jsonResponse, unsupportedResponse } from '../utils/response';
import { isValidDeviceIdentifier, readAuthRequestDeviceInfo } from '../utils/device';
import { parseBulkIds } from '../utils/bulk-ids';
import { encodeContinuationToken, parsePagination } from '../utils/pagination';
import { LIMITS } from '../config/limits';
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

/**
 * deep31440: unregister a push relay registration with one retry;
 * a persistent failure is audited (sampled) instead of silently
 * leaving the relay delivering to a deleted/cleared device.
 * Relay-disabled / no-uuid is a clean no-op, never audited.
 */
export async function unregisterPushWithRetryAudit(
  env: Env,
  storage: StorageService,
  userId: string,
  deviceIdentifier: string | null,
  pushUuid: string | null | undefined
): Promise<boolean> {
  const normalized = String(pushUuid || '').trim();
  if (!normalized || !isPushRelayEnabled(env)) return true;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (await unregisterMobilePushDevice(env, normalized).catch(() => false)) {
      return true;
    }
  }
  console.warn('Push relay unregister failed after retry', { userId, deviceIdentifier });
  await safeWriteAuditEventSampled(env, {
    actorUserId: userId,
    action: 'device.push_unregister.failed',
    category: 'device',
    level: 'warn',
    targetType: 'device',
    targetId: deviceIdentifier,
    metadata: {},
  }, `device.push_unregister.failed:${userId}:${deviceIdentifier || ''}`).catch(() => undefined);
  void storage;
  return false;
}

/**
 * deep31440: persist + relay-register, then re-read the device:
 * if it was deleted/banned/re-pointed while registration ran, the
 * relay registration just made is unregistered again and the
 * stored token rolled back, so push never resurrects for a dead
 * device. Returns whether the token stands registered.
 */
export async function persistPushTokenAndVerify(
  env: Env,
  storage: StorageService,
  input: {
    userId: string;
    deviceIdentifier: string;
    type: number;
    pushUuid: string;
    pushToken: string;
    expectedCreatedAt: string | null;
    previousPushToken: string | null;
  }
): Promise<boolean> {
  const persisted = await persistPushTokenWithRelayRegistration(env, input,
    () => storage.updateDevicePushToken(
      input.userId, input.deviceIdentifier, input.pushUuid, input.pushToken,
      input.expectedCreatedAt),
    () => storage.restoreDevicePushTokenIfCurrent(
      input.userId, input.deviceIdentifier, input.pushUuid, input.pushToken,
      input.previousPushToken, input.expectedCreatedAt));
  if (!persisted) return false;
  const current = await storage.getDevice(input.userId, input.deviceIdentifier)
    .catch(() => null);
  if (current && !current.banned
    && current.createdAt === input.expectedCreatedAt
    && String(current.pushToken || '') === input.pushToken
    && String(current.pushUuid || '') === input.pushUuid) {
    return true;
  }
  await unregisterPushWithRetryAudit(
    env, storage, input.userId, input.deviceIdentifier, input.pushUuid);
  await storage.restoreDevicePushTokenIfCurrent(
    input.userId, input.deviceIdentifier, input.pushUuid, input.pushToken,
    input.previousPushToken, input.expectedCreatedAt).catch(() => undefined);
  return false;
}

// Step-up pre-checks (same pattern as permanent/delete/clear-token):
// a revoke/untrust/lost-trust request with nothing to act on is a
// no-op and must answer before a one-time step-up code is burned.
// A full summary page cannot prove absence, so it proceeds to proof.
async function hasTrustedTokenTargets(
  storage: StorageService,
  userId: string,
  deviceIdentifiers?: string[]
): Promise<boolean> {
  if (deviceIdentifiers && !deviceIdentifiers.length) return false;
  const summaries = await storage.getTrustedDeviceTokenSummariesByUserId(
    userId, LIMITS.pagination.maxPageSize
  );
  if (!deviceIdentifiers) return summaries.length > 0;
  if (summaries.some((row) => deviceIdentifiers.includes(row.deviceIdentifier))) return true;
  return summaries.length >= LIMITS.pagination.maxPageSize;
}

async function hasTrustMaterialTargets(
  storage: StorageService,
  userId: string,
  deviceIdentifiers: string[]
): Promise<boolean> {
  if (!deviceIdentifiers.length) return false;
  const devices = await Promise.all(
    deviceIdentifiers.map((identifier) => storage.getDevice(userId, identifier))
  );
  if (devices.some((device) => device
    && (device.encryptedUserKey || device.encryptedPublicKey || device.encryptedPrivateKey))) {
    return true;
  }
  return hasTrustedTokenTargets(storage, userId, deviceIdentifiers);
}

// deep5280: precise post-clear residue check for untrust/lost-trust.
// The bound clears are guarded on the row identity + security stamp
// captured before proof; when a guard refuses (row recreated, stamp
// rotated mid-proof) they clear 0 rows while trust keys/tokens
// remain, and answering success left the device trusted. Success
// now requires that no trust material actually remains for the
// named devices; residue is a 409 retry. A target that vanished
// concurrently has no residue and stays an idempotent success.
// Exported for regression tests (deep115440 bind-count check).
export async function hasRemainingTrustMaterial(
  env: Env,
  userId: string,
  deviceIdentifiers: string[]
): Promise<boolean> {
  if (!deviceIdentifiers.length) return false;
  // deep115440: identifiers ride one json_each bind — a 100-device
  // residue check binds userId + JSON only, never one D1 variable
  // per device.
  const identifiersJson = JSON.stringify(deviceIdentifiers);
  const keys = await env.DB
    .prepare(
      'SELECT 1 AS found FROM devices WHERE user_id = ? ' +
      'AND device_identifier IN (SELECT value FROM json_each(?)) ' +
      'AND (encrypted_user_key IS NOT NULL OR encrypted_public_key IS NOT NULL ' +
      'OR encrypted_private_key IS NOT NULL) LIMIT 1'
    )
    .bind(userId, identifiersJson)
    .first<{ found: number }>();
  if (keys) return true;
  const tokens = await env.DB
    .prepare(
      'SELECT 1 AS found FROM trusted_two_factor_device_tokens WHERE user_id = ? ' +
      'AND device_identifier IN (SELECT value FROM json_each(?)) LIMIT 1'
    )
    .bind(userId, identifiersJson)
    .first<{ found: number }>();
  return !!tokens;
}

// deep5520: precise remember-token residue check for the revoke
// paths (the summary-page precheck cannot prove absence for one
// device when the page is full, so it must not decide success).
// Exported for regression tests (deep115440 bind-count check).
export async function hasRemainingTrustedTokens(
  env: Env,
  userId: string,
  deviceIdentifiers?: string[]
): Promise<boolean> {
  if (deviceIdentifiers && !deviceIdentifiers.length) return false;
  // deep115440: json_each bind, as above — userId + JSON only.
  const row = deviceIdentifiers
    ? await env.DB
      .prepare(
        'SELECT 1 AS found FROM trusted_two_factor_device_tokens WHERE user_id = ?' +
        ' AND device_identifier IN (SELECT value FROM json_each(?)) LIMIT 1'
      )
      .bind(userId, JSON.stringify(deviceIdentifiers))
      .first<{ found: number }>()
    : await env.DB
      .prepare(
        'SELECT 1 AS found FROM trusted_two_factor_device_tokens WHERE user_id = ? LIMIT 1'
      )
      .bind(userId)
      .first<{ found: number }>();
  return !!row;
}

// deep3840: row-identity binding for destructive device actions.
// Proof (password + step-up) takes time; meanwhile the target row
// can be deleted and the identifier reused by a fresh login. The
// row's created_at is captured BEFORE proof and every destructive
// statement is predicated on it, so a reused identifier's new row,
// sessions and trust tokens are never the ones removed. A null
// capture means no device row existed at capture time (trusted-
// token/session-only target): the statements then require that no
// row has appeared since. The security-stamp guard mirrors the
// storage repo predicates these replace.
type CapturedDeviceRow = { createdAt: string; pushUuid: string | null } | null;

async function captureDeviceRow(
  storage: StorageService,
  userId: string,
  deviceIdentifier: string
): Promise<CapturedDeviceRow> {
  const device = await storage.getDevice(userId, deviceIdentifier);
  return device ? { createdAt: device.createdAt, pushUuid: device.pushUuid } : null;
}

function stampGuard(userId: string, expectedSecurityStamp?: string): { sql: string; binds: unknown[] } {
  return {
    sql: " AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))",
    binds: [expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null],
  };
}

function identityGuard(
  userId: string,
  deviceIdentifier: string,
  captured: CapturedDeviceRow
): { sql: string; binds: unknown[] } {
  return captured
    ? {
        sql: ' AND EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ? AND created_at = ?)',
        binds: [userId, deviceIdentifier, captured.createdAt],
      }
    : {
        sql: ' AND NOT EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ?)',
        binds: [userId, deviceIdentifier],
      };
}

async function deleteBoundDeviceRows(
  env: Env,
  table: 'trusted_two_factor_device_tokens' | 'refresh_tokens',
  userId: string,
  deviceIdentifier: string,
  captured: CapturedDeviceRow,
  expectedSecurityStamp?: string
): Promise<number> {
  const identity = identityGuard(userId, deviceIdentifier, captured);
  const stamp = stampGuard(userId, expectedSecurityStamp);
  const result = await env.DB
    .prepare(`DELETE FROM ${table} WHERE user_id = ? AND device_identifier = ?${identity.sql}${stamp.sql}`)
    .bind(userId, deviceIdentifier, ...identity.binds, ...stamp.binds)
    .run();
  return Number(result.meta.changes ?? 0);
}

async function clearBoundDeviceKeys(
  env: Env,
  userId: string,
  deviceIdentifier: string,
  captured: CapturedDeviceRow,
  expectedSecurityStamp?: string
): Promise<number> {
  if (!captured) return 0;
  const stamp = stampGuard(userId, expectedSecurityStamp);
  const result = await env.DB
    .prepare(
      'UPDATE devices SET encrypted_user_key = NULL, encrypted_public_key = NULL, ' +
      'encrypted_private_key = NULL, updated_at = ? ' +
      'WHERE user_id = ? AND device_identifier = ? AND created_at = ? ' +
      'AND (encrypted_user_key IS NOT NULL OR encrypted_public_key IS NOT NULL ' +
      `OR encrypted_private_key IS NOT NULL)${stamp.sql}`
    )
    .bind(new Date().toISOString(), userId, deviceIdentifier, captured.createdAt, ...stamp.binds)
    .run();
  return Number(result.meta.changes ?? 0);
}

async function deleteBoundDeviceRow(
  env: Env,
  userId: string,
  deviceIdentifier: string,
  captured: CapturedDeviceRow,
  expectedSecurityStamp?: string
): Promise<boolean> {
  if (!captured) return false;
  const stamp = stampGuard(userId, expectedSecurityStamp);
  const result = await env.DB
    .prepare(`DELETE FROM devices WHERE user_id = ? AND device_identifier = ? AND created_at = ?${stamp.sql}`)
    .bind(userId, deviceIdentifier, captured.createdAt, ...stamp.binds)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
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
  // deep1200: whitespace-only legacy values are not trust material.
  return !!(device.encryptedUserKey?.trim() && device.encryptedPublicKey?.trim());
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
  // deep1200: empty/whitespace-only is absence, never a valid
  // legacy trust value.
  return typeof value === 'string' && value.trim() !== '' ? value : null;
}

// deep1200: supplied trust fields are length-capped before any
// gate/write; stored fallback values are not re-judged, so echoing
// existing material can never brick re-registration.
function hasOversizedTrustKey(body: any): boolean {
  return TRUST_KEY_FIELDS.some((field) => {
    const pascalField = field[0].toUpperCase() + field.slice(1);
    return [body?.[field], body?.[pascalField]].some(
      (value) => typeof value === 'string' && value.length > LIMITS.device.maxTrustKeyLength
    );
  });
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
): Promise<Response | string> {
  const acting = actingDeviceIdentifier(request);
  if (!acting || selfTargets.some((target) => target !== acting)) {
    return errorResponse('Device trust changes must come from the acting device', 403);
  }
  void otherTargets;
  // deep6240: return the security stamp the proof verified against;
  // the trust-key write is predicated on it still being current, so
  // a stamp rotation during proof (recovery, delete-all) refuses
  // the write instead of planting trust under the new stamp.
  return verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult);
}

async function readJsonBody(request: Request): Promise<any> {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function parseDeviceName(value: unknown): string {
  // deep3000: a non-string name is absent, never String()-coerced
  // ("[object Object]" / "123" must not become a device label).
  if (typeof value !== 'string') return '';
  return Array.from(value.trim()).slice(0, 128).join('');
}

function parsePushToken(value: unknown): string {
  // deep3000: same rule for push tokens.
  return typeof value === 'string' ? value.trim() : '';
}

function parseDeviceType(value: unknown): number | null {
  // deep2880: same 0-64 range the identity side accepts
  // (utils/device parseDeviceType); an uncapped type stored here
  // would not round-trip through login device tracking.
  if (typeof value === 'number' && Number.isFinite(value)) {
    const floored = Math.floor(value);
    return floored >= 0 && floored <= 64 ? floored : null;
  }
  // deep3120: all-digits only — parseInt accepted "1abc" / "1.5".
  if (typeof value !== 'string' || !/^\d+$/.test(value.trim())) return null;
  const parsed = Number.parseInt(value.trim(), 10);
  return parsed >= 0 && parsed <= 64 ? parsed : null;
}

// POST /api/devices
export async function handleRegisterDevice(request: Request, env: Env, userId: string): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);

  // deep3120: a non-string identifier (123, true) is invalid, never
  // String()-coerced into a device row other clients cannot address.
  const rawIdentifier = body.identifier ?? body.Identifier ?? body.deviceIdentifier ?? body.DeviceIdentifier;
  if (rawIdentifier !== undefined && rawIdentifier !== null && typeof rawIdentifier !== 'string') {
    return errorResponse('Invalid device identifier', 400);
  }
  const identifier = normalizeIdentifier(rawIdentifier);
  const suppliedName = parseDeviceName(body.name ?? body.Name ?? body.deviceName ?? body.DeviceName);
  const type = parseDeviceType(body.type ?? body.Type ?? body.deviceType ?? body.DeviceType);
  if (!identifier || type == null) return errorResponse('Device identifier and type are required', 400);
  if (!isValidDeviceIdentifier(identifier)) return errorResponse('Invalid device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const existing = await storage.getDevice(userId, identifier);
  // deep4320: a banned device cannot re-register (which would also
  // re-point its push token below); unban is an admin action.
  if (existing?.banned) return errorResponse('Device is banned', 403);
  // An omitted name keeps the stored one instead of counting as a rename
  // to the placeholder.
  const name = suppliedName || existing?.name || 'Unknown device';
  if (hasOversizedTrustKey(body)) return errorResponse('Device trust key is too large', 400);
  const keys = parseKeysBody(body);
  const pushToken = parsePushToken(body.pushToken ?? body.PushToken);
  if (pushToken.length > LIMITS.device.maxPushTokenLength) {
    return errorResponse('Invalid push token', 400);
  }
  // upsertDevice COALESCEs null key fields (keeps stored material), so only
  // a non-null differing field moves trust material here.
  const stepUpResult: TwoFactorStepUpResult = {};
  // deep5040: deterministic refusals (push-token/rename binding,
  // device cap) run BEFORE the trust-material step-up gate and the
  // new-device daily budget, so a request that can never succeed
  // burns neither a one-time proof nor a budget unit.
  if (pushToken && pushToken !== String(existing?.pushToken || '') && actingDeviceIdentifier(request) !== identifier) {
    // A push token may only be (re)pointed by the device it belongs to;
    // a session must not redirect another device's push delivery.
    return attachRotatedRecoveryCode(errorResponse('Push token updates must come from the acting device', 403), stepUpResult);
  }
  // Renaming or re-typing an existing device is bound to that device: a
  // stolen session must not relabel another device (e.g. make an attacker
  // device look like the owner's phone, or flip its type so push/trust UI
  // misleads). Byte-identical re-registration stays session-only, and the
  // Web Vault note rename goes through the name endpoint's proof path.
  if (existing && (existing.name !== name || existing.type !== type)
    && actingDeviceIdentifier(request) !== identifier) {
    return attachRotatedRecoveryCode(errorResponse('Device name and type changes must come from the acting device', 403), stepUpResult);
  }
  if (!existing) {
    const deviceCount = (await storage.getDevicesByUserId(
      userId, LIMITS.device.maxDevicesPerUser)).length;
    if (deviceCount >= LIMITS.device.maxDevicesPerUser) {
      return attachRotatedRecoveryCode(
        errorResponse(
          `Device limit reached (${LIMITS.device.maxDevicesPerUser} per user); remove a device first`,
          409
        ),
        stepUpResult
      );
    }
  }
  // deep6000: the new-device daily budget is consumed BEFORE the
  // trust-material step-up gate (refunded if the gate refuses):
  // budget-exhausted used to burn a one-time TOTP/recovery proof
  // first and only then answer 429.
  // deep4800: minting a NEW device row is volume-budgeted (10/day).
  // A stolen session could otherwise fill the 100-row cap with fake
  // devices in seconds and lock the owner's real devices out of
  // registering. Re-registering an existing device is untouched.
  let newDeviceBudgetBucketKey: string | undefined;
  if (!existing) {
    const allowance = await new RateLimitService(env.DB).consumeStrictBudgetWithWindow(
      `${userId}:device-register-new`, 10, 24 * 60 * 60
    );
    if (!allowance.allowed) {
      // deep55440 J3: carry the budget window's Retry-After so
      // clients back off instead of hammering the daily cap.
      // (errorResponse optional headers land in batch7; setting it
      // on the built response is equivalent today.)
      const response = errorResponse(
        'Too many new devices registered; try again later', 429);
      response.headers.set(
        'Retry-After', String(allowance.retryAfterSeconds || 3600));
      return attachRotatedRecoveryCode(response, stepUpResult);
    }
    newDeviceBudgetBucketKey = allowance.bucketKey;
  }
  // deep5040: the daily budget counts NET new rows only — a failed
  // or concurrent-identical registration created nothing here, so
  // its unit goes back.
  const refundNewDeviceBudget = async (): Promise<void> => {
    if (!newDeviceBudgetBucketKey) return;
    const bucketKey = newDeviceBudgetBucketKey;
    newDeviceBudgetBucketKey = undefined;
    await new RateLimitService(env.DB).refundBudgetWithWindow(
      `${userId}:device-register-new`, 24 * 60 * 60, 1, bucketKey
    ).catch(() => undefined);
  };
  let proofSecurityStamp: string | undefined;
  if (trustKeysChanged(existing, keys, true)) {
    const gate = await gateTrustMaterialChange(request, env, userId, body, [identifier], [], stepUpResult);
    if (gate instanceof Response) {
      await refundNewDeviceBudget();
      return attachRotatedRecoveryCode(gate, stepUpResult);
    }
    proofSecurityStamp = gate;
  }
  // CAS the upsert against the row the gates above just read: a
  // concurrent untrust/delete/rename between that read and this write
  // must not let this (possibly proof-free echo) request resurrect
  // cleared trust material or the deleted row. The expectation rides
  // the keys object, which the storage wrapper forwards unchanged.
  const expected = existing
    ? {
        exists: true,
        name: existing.name,
        type: existing.type,
        createdAt: existing.createdAt,
        encryptedUserKey: existing.encryptedUserKey ?? null,
        encryptedPublicKey: existing.encryptedPublicKey ?? null,
        encryptedPrivateKey: existing.encryptedPrivateKey ?? null,
      }
    : { exists: false };
  const keysWithExpectation: typeof keys & { expected: typeof expected & { securityStamp?: string } } =
    { ...keys, expected: { ...expected, securityStamp: proofSecurityStamp } };
  const saved = await storage.upsertDevice(userId, identifier, name, type, undefined, keysWithExpectation);
  if (saved === false) {
    const current = await storage.getDevice(userId, identifier);
    // A concurrent registration that landed exactly this state is the
    // idempotent re-register official clients do; treat it as success.
    const concurrentIdentical = !existing && !!current
      && current.name === name && current.type === type
      && TRUST_KEY_FIELDS.every((field) => keys[field] == null || keys[field] === current[field]);
    if (concurrentIdentical) await refundNewDeviceBudget();
    if (!concurrentIdentical) {
      await refundNewDeviceBudget();
      const stampMoved = !!proofSecurityStamp
        && (await storage.getUserById(userId))?.securityStamp !== proofSecurityStamp;
      const stateMoved = stampMoved || !!existing !== !!current
        || (!!existing && !!current && (
          existing.name !== current.name || existing.type !== current.type
          || existing.createdAt !== current.createdAt
          || TRUST_KEY_FIELDS.some((field) => (existing[field] ?? null) !== (current[field] ?? null))
        ));
      return attachRotatedRecoveryCode(
        errorResponse(
          stateMoved
            ? 'Device changed concurrently; retry'
            : `Device limit reached (${LIMITS.device.maxDevicesPerUser} per user); remove a device first`,
          409
        ),
        stepUpResult
      );
    }
  }

  if (pushToken) {
    const device = await storage.getDevice(userId, identifier);
    const pushUuid = device?.pushUuid || generateUUID();
    const tokenChanged = pushToken !== String(device?.pushToken || '')
      || pushUuid !== String(device?.pushUuid || '');
    // deep5040: relay registration only when the token (or its
    // uuid) actually changed — byte-identical re-registration is
    // routine and must not hammer the push relay.
    // deep5280: a failed registration rolls the stored token back
    // so the next re-registration retries instead of the changed
    // token being stored-but-never-registered forever. Registration
    // failure never fails device registration itself.
    if (tokenChanged) {
      await persistPushTokenAndVerify(env, storage, {
        userId,
        deviceIdentifier: identifier,
        type,
        pushUuid,
        pushToken,
        expectedCreatedAt: device?.createdAt ?? null,
        previousPushToken: device?.pushToken ?? null,
      });
    } else {
      await storage.updateDevicePushToken(
        userId, identifier, pushUuid, pushToken, device?.createdAt ?? null);
    }
  }

  const device = await storage.getDevice(userId, identifier);
  if (!device) {
    await refundNewDeviceBudget();
    return attachRotatedRecoveryCode(errorResponse('Device registration failed', 500), stepUpResult);
  }
  // deep2040: audit only an actual change — byte-identical
  // re-registration (official clients do this routinely) is not an
  // event, and flooding the log with it buries real registrations.
  const registerChanged = saved !== false && (!existing
    || existing.name !== name || existing.type !== type
    || trustKeysChanged(existing, keys, true)
    || (!!pushToken && pushToken !== String(existing.pushToken || '')));
  if (registerChanged) {
    const registerAudit = {
      actorUserId: userId,
      action: 'device.register',
      category: 'device' as const,
      level: 'info' as const,
      targetType: 'device',
      targetId: identifier,
      metadata: auditRequestMetadata(request),
    };
    // deep5040: re-registering an EXISTING device with a toggled
    // name/type/push token is session-only for the acting device;
    // sample it so flip-flopping cannot flood the audit log. A
    // genuinely new device row stays unsampled.
    if (existing) {
      await safeWriteAuditEventSampled(env, registerAudit, `device.register:${userId}:${identifier}`);
    } else {
      await writeAuditEvent(storage, registerAudit);
    }
  }
  return attachRotatedRecoveryCode(jsonResponse(buildDeviceResponse(device)), stepUpResult);
}

// POST /api/devices/lost-trust
export async function handleReportLostTrust(request: Request, env: Env, userId: string): Promise<Response> {
  const body = await readJsonBody(request) || {};
  const rawLostTrustIdentifier = body.identifier ?? body.Identifier ?? body.deviceIdentifier ?? body.DeviceIdentifier;
  if (rawLostTrustIdentifier !== undefined && rawLostTrustIdentifier !== null
    && typeof rawLostTrustIdentifier !== 'string') {
    return errorResponse('Invalid device identifier', 400);
  }
  const deviceInfo = readAuthRequestDeviceInfo(
    {
      deviceIdentifier: typeof rawLostTrustIdentifier === 'string' ? rawLostTrustIdentifier : '',
      deviceName: parseDeviceName(body.name ?? body.Name ?? body.deviceName ?? body.DeviceName),
      deviceType: typeof (body.type ?? body.Type ?? body.deviceType ?? body.DeviceType) === 'number'
        || typeof (body.type ?? body.Type ?? body.deviceType ?? body.DeviceType) === 'string'
        ? String(body.type ?? body.Type ?? body.deviceType ?? body.DeviceType) : '',
    },
    request
  );
  if (!deviceInfo.deviceIdentifier) return errorResponse('Please provide a device identifier', 400);
  // deep1920: session-only only for the acting device itself;
  // clearing another device's trust needs MP + step-up, same as
  // revoke/untrust/delete.
  // deep2040: pass the step-up sink so a recovery code consumed as
  // proof is rotated and the replacement reaches the caller, like
  // every other device security change.
  const stepUpResult: TwoFactorStepUpResult = {};
  let lostTrustStamp: string | undefined;
  // deep3840: capture row identity before any proof.
  const capturedLostTrust = await captureDeviceRow(
    new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), userId, deviceInfo.deviceIdentifier);
  if (actingDeviceIdentifier(request) !== deviceInfo.deviceIdentifier) {
    // No trust material or remember token to clear: already the
    // reported state, answer 200 before step-up burns a code.
    const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    if (!await hasTrustMaterialTargets(precheckStorage, userId, [deviceInfo.deviceIdentifier])) {
      return new Response(null, { status: 200 });
    }
    const verified = await verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult);
    if (verified instanceof Response) return attachRotatedRecoveryCode(verified, stepUpResult);
    lostTrustStamp = verified;
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep840 A7: reporting lost trust actually clears that device's
  // trust material and 2FA remember tokens, not just an audit row.
  const clearedKeys = await clearBoundDeviceKeys(env, userId, deviceInfo.deviceIdentifier, capturedLostTrust, lostTrustStamp);
  const clearedTokens = await deleteBoundDeviceRows(env, 'trusted_two_factor_device_tokens', userId, deviceInfo.deviceIdentifier, capturedLostTrust, lostTrustStamp);
  // deep5280: a guard-refused clear that left trust material behind
  // is not success — the caller must retry against the current row.
  if (await hasRemainingTrustMaterial(env, userId, [deviceInfo.deviceIdentifier])) {
    return attachRotatedRecoveryCode(
      errorResponse('Device trust changed concurrently; retry', 409), stepUpResult);
  }
  // deep2040: audit only when something was actually cleared.
  if (clearedKeys > 0 || clearedTokens > 0) await writeAuditEvent(storage, {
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
  return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
}

// GET /api/devices
export async function handleGetDevices(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Even without pagination parameters the list is capped at the server
  // page-size maximum, with a continuation token for the rest; a legacy
  // account over the device cap must not get an unbounded response.
  const pagination = parsePagination(new URL(request.url))
    ?? { limit: LIMITS.pagination.maxPageSize, offset: 0 };
  const rows = await storage.getDevicesByUserId(userId, pagination.limit + 1, pagination.offset);
  const hasNext = rows.length > pagination.limit;
  const devices = hasNext ? rows.slice(0, pagination.limit) : rows;

  return jsonResponse({
    data: devices.map((device) => buildDeviceResponse(device)),
    object: 'list',
    continuationToken: hasNext ? encodeContinuationToken(pagination.offset + devices.length) : null,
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
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const pagination = parsePagination(new URL(request.url))
    ?? { limit: LIMITS.pagination.maxPageSize, offset: 0 };
  // deep49440 H3: one deterministic union page (stored devices +
  // trusted-only placeholders, device_identifier tiebreaker) —
  // paging the two sources separately skipped/repeated rows.
  const [rows, onlineDeviceIdentifiers] = await Promise.all([
    storage.getAuthorizedDevicePage(userId, pagination.limit + 1, pagination.offset),
    getOnlineUserDevices(env, userId),
  ]);
  const hasNext = rows.length > pagination.limit;
  const page = hasNext ? rows.slice(0, pagination.limit) : rows;
  const onlineSet = new Set(onlineDeviceIdentifiers);

  const data: Array<Record<string, unknown>> = page.map((row) => {
    const trustedInfo = row.trusted;
    if (row.device) {
      return {
        ...buildDeviceResponse(row.device),
        online: onlineSet.has(row.deviceIdentifier),
        trusted: !!trustedInfo,
        canTrustPermanently: trustedInfo?.canTrustPermanently ?? false,
        trustedTokenCount: trustedInfo?.tokenCount || 0,
        trustedUntil: trustedInfo?.expiresAt ? new Date(trustedInfo.expiresAt).toISOString() : null,
        object: 'device',
      };
    }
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
    return {
      ...buildDeviceResponse(placeholderDevice),
      // deep3240: PascalCase twin, like buildDeviceResponse emits.
      IsTrusted: true,
      isTrusted: true,
      // deep3840: both casings, like buildDeviceResponse emits.
      HasStoredDevice: false,
      hasStoredDevice: false,
      online: onlineSet.has(row.deviceIdentifier),
      trusted: true,
      canTrustPermanently: trustedInfo?.canTrustPermanently ?? false,
      trustedTokenCount: trustedInfo?.tokenCount || 0,
      trustedUntil: trustedInfo?.expiresAt ? new Date(trustedInfo.expiresAt).toISOString() : null,
      object: 'device',
    };
  });

  return jsonResponse({
    data,
    object: 'list',
    continuationToken: hasNext ? encodeContinuationToken(pagination.offset + pagination.limit) : null,
  });
}

// DELETE /api/devices/authorized
// Revoking device trust is a security change at the same water level as
// granting permanent trust: a stolen session alone must not be able to
// strip every device's 2FA remember token (lockout / forced re-2FA DoS),
// so it takes fresh master-password proof plus existing-factor step-up.
export async function handleRevokeAllTrustedDevices(request: Request, env: Env, userId: string): Promise<Response> {
  // No remember tokens at all: no-op, answer before step-up.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await hasTrustedTokenTargets(precheckStorage, userId)) {
    return jsonResponse({ success: true, removed: 0 });
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const removed = await storage.deleteTrustedTwoFactorTokensByUserId(userId, verification);
  // deep5520: a guard-refused delete (stamp moved after proof) must
  // not report every device untrusted while remember tokens remain.
  if (await hasRemainingTrustedTokens(env, userId)) {
    return attachRotatedRecoveryCode(
      errorResponse('Device trust changed concurrently; retry', 409), stepUpResult);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.trust.revoke_all',
    category: 'device',
    level: 'security',
    targetType: 'user',
    targetId: userId,
    metadata: { removed, ...auditRequestMetadata(request) },
  });
  return attachRotatedRecoveryCode(jsonResponse({ success: true, removed }), stepUpResult);
}

// DELETE /api/devices/authorized/:deviceIdentifier
export async function handleRevokeTrustedDevice(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = String(deviceIdentifier || '').trim();
  if (!normalized) return errorResponse('Invalid device identifier', 400);
  // No remember token for this device: no-op, answer before step-up.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await hasTrustedTokenTargets(precheckStorage, userId, [normalized])) {
    return jsonResponse({ success: true, removed: 0 });
  }
  // deep3840: capture row identity before proof.
  const captured = await captureDeviceRow(precheckStorage, userId, normalized);
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const removed = await deleteBoundDeviceRows(env, 'trusted_two_factor_device_tokens', userId, normalized, captured, verification);
  // deep5520: same residue rule as untrust/lost-trust — a bound
  // delete refused by a concurrent row/stamp change leaves the
  // remember token live; report 409, not a false revocation.
  if (await hasRemainingTrustedTokens(env, userId, [normalized])) {
    return attachRotatedRecoveryCode(
      errorResponse('Device trust changed concurrently; retry', 409), stepUpResult);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.trust.revoke',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { removed, ...auditRequestMetadata(request) },
  });
  return attachRotatedRecoveryCode(jsonResponse({ success: true, removed }), stepUpResult);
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
  // deep3120: no extendable remember token -> 409 before step-up,
  // so a doomed request never burns a one-time code. The guarded
  // update below still decides the race.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await precheckStorage.hasExtendableTrustedTwoFactorTokenByDevice(userId, normalized)) {
    return errorResponse('No active client trust eligible for extension', 409);
  }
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
  // deep3120: nothing to delete (no device row, trust token or
  // session) is the same {success:false} answer, before step-up
  // burns a one-time code on a no-op.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await precheckStorage.hasDeviceDeleteTargets(userId, normalized)) {
    return jsonResponse({ success: false });
  }
  // deep3840: capture row identity before proof.
  const captured = await captureDeviceRow(precheckStorage, userId, normalized);
  // Single-device delete strips that device's trust material, remember
  // tokens and sessions — the same security change as delete-all, so it
  // takes the same master-password + existing-factor step-up. Password
  // alone (leaked hash + stolen session) must not be enough to kick the
  // owner's device off the account one device at a time.
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const removedTrusted = await deleteBoundDeviceRows(env, 'trusted_two_factor_device_tokens', userId, normalized, captured, verification);
  const removedSessions = await deleteBoundDeviceRows(env, 'refresh_tokens', userId, normalized, captured, verification);
  const deleted = await deleteBoundDeviceRow(env, userId, normalized, captured, verification);
  // deep5040: token-rows-only target (no device row) still revoked
  // real sessions/trust — success and the logout push follow what
  // was actually removed, not only the device-row delete.
  // deep5760: partial landing is not success — residue check via the
  // same precheck query; token-only targets deleted clean still pass.
  const removedAny = deleted || removedTrusted > 0 || removedSessions > 0;
  const success = removedAny && !await storage.hasDeviceDeleteTargets(userId, normalized);
  if (deleted) {
    await unregisterPushWithRetryAudit(env, storage, userId, normalized, captured?.pushUuid);
  }
  if (success) {
    notifyUserLogout(env, userId, normalized);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.delete',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { deleted, removedTrusted, removedSessions, ...auditRequestMetadata(request) },
  });
  return attachRotatedRecoveryCode(jsonResponse({ success }), stepUpResult);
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
  const name = parseDeviceName(body?.name ?? body?.Name);
  if (!name) return errorResponse('Device name is required', 400);

  // Renaming the acting device itself is session-only; renaming any other
  // device (the Web Vault device-management case) takes the same
  // master-password + step-up proof as trust revocation, so a stolen
  // session cannot relabel devices to mislead the owner.
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const stepUpResult: TwoFactorStepUpResult = {};
  // deep11040: keep the stamp the proof verified against and bind
  // the rename to it; acting-device rename stays session-only.
  let proofSecurityStamp: string | undefined;
  if (actingDeviceIdentifier(request) !== normalized) {
    // deep3600: renaming a device that does not exist is a no-op
    // 404 — answer it before proof so it cannot burn a one-time
    // step-up code.
    if (!await storage.getDevice(userId, normalized)) {
      return errorResponse('Device not found', 404);
    }
    const verification = await verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult);
    if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);
    proofSecurityStamp = verification;
  }

  const before = await storage.getDevice(userId, normalized);
  const updated = await storage.updateDeviceName(userId, normalized, name, proofSecurityStamp);
  if (!updated) return attachRotatedRecoveryCode(errorResponse('Device not found', 404), stepUpResult);

  const device = await storage.getDevice(userId, normalized);
  if (!device) return attachRotatedRecoveryCode(errorResponse('Device not found', 404), stepUpResult);
  // deep2040: renaming to the same name is not an audit event
  // (D1 meta.changes counts the matched row either way).
  // deep2640: sampled — renaming the acting device is session-only,
  // so unsampled writes let a stolen session flood the audit log
  // by toggling names.
  if ((before?.deviceNote || '') !== name) await safeWriteAuditEventSampled(env, {
    actorUserId: userId,
    action: 'device.name.update',
    category: 'device',
    level: 'info',
    targetType: 'device',
    targetId: normalized,
    metadata: { name, ...auditRequestMetadata(request) },
  }, `device.name.update:${userId}:${normalized}`);
  return attachRotatedRecoveryCode(jsonResponse(buildDeviceResponse(device)), stepUpResult);
}

// DELETE /api/devices
// Wipes every device, session and trust token and rotates the security
// stamp: master password alone (e.g. leaked hash + stolen session) must
// not be enough, so existing-factor step-up is required on top, at the
// same water level as permanent trust.
export async function handleDeleteAllDevices(request: Request, env: Env, userId: string): Promise<Response> {
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Re-read after verification: a recovery-code step-up rotates the code
  // and persists it, and the stamp rotation below must not resurrect the
  // consumed code from a stale copy.
  const user = await storage.getUserById(userId);
  if (!user) return attachRotatedRecoveryCode(errorResponse('User not found', 404), stepUpResult);
  // deep6240: the proof verified against `verification`; if the
  // stamp rotated during proof, this wipe would also delete the
  // sessions/devices minted under the new stamp. Refuse and retry.
  if (user.securityStamp !== verification) {
    return attachRotatedRecoveryCode(
      errorResponse('Account changed concurrently; retry', 409), stepUpResult);
  }

  // deep1080: rotate the stamp (CAS) FIRST. Deleting sessions/devices
  // before the stamp moved left a window where a concurrent login
  // could mint fresh tokens under the old stamp that then survived.
  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  try {
    await storage.saveUser(user); // full-row CAS snapshot
  } catch {
    return attachRotatedRecoveryCode(
      errorResponse('Account changed concurrently; retry', 409), stepUpResult);
  }
  // deep2040: capture push registrations before the rows go, so the
  // relay stops delivering to devices that no longer exist (single
  // delete already unregisters; delete-all did not).
  const pushUuids = (await storage.getDevicesByUserId(
    userId, LIMITS.device.maxDevicesPerUser)).map((d) => d.pushUuid).filter(Boolean);
  const [removedTrusted, removedSessions, removedDevices] = await Promise.all([
    storage.deleteTrustedTwoFactorTokensByUserId(userId),
    storage.deleteRefreshTokensByUserId(userId),
    storage.deleteDevicesByUserId(userId),
  ]);
  await Promise.all(pushUuids.map((uuid) =>
    unregisterPushWithRetryAudit(env, storage, userId, null, uuid)));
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
  return attachRotatedRecoveryCode(jsonResponse({ success: true, removedTrusted, removedSessions: removedSessions ?? 0, removedDevices }), stepUpResult);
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

  if (hasOversizedTrustKey(body)) return errorResponse('Device trust key is too large', 400);
  const keys = parseKeysBody(body, device);
  const changed = trustKeysChanged(device, keys);
  const stepUpResult: TwoFactorStepUpResult = {};
  let proofSecurityStamp: string | undefined;
  if (changed) {
    const gate = await gateTrustMaterialChange(request, env, userId, body, [normalized], [], stepUpResult);
    if (gate instanceof Response) return attachRotatedRecoveryCode(gate, stepUpResult);
    proofSecurityStamp = gate;
  }

  const updated = await storage.updateDeviceKeys(
    userId, normalized, keys, { ...device, securityStamp: proofSecurityStamp } as typeof device);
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

  if (hasOversizedTrustKey(body?.currentDevice)
    || (Array.isArray(body?.otherDevices) && body.otherDevices.some((item: any) => hasOversizedTrustKey(item)))) {
    return errorResponse('Device trust key is too large', 400);
  }
  if (body?.currentDevice) {
    if (acting) {
      await collect(acting, body.currentDevice, true);
    } else if (TRUST_KEY_FIELDS.some((field) => normalizeTrustKeyValue(parseKeysBody(body.currentDevice)[field]))) {
      return errorResponse('Device trust changes must come from the acting device', 403);
    }
  }

  if (body?.otherDevices !== undefined) {
    if (!Array.isArray(body.otherDevices)) return errorResponse('Invalid otherDevices', 400);
    // Same bulk-id discipline as every other bulk endpoint, plus the
    // per-user device cap: each entry costs a device lookup, so an
    // unbounded array is a query-amplification vector.
    const otherIds = parseBulkIds(body.otherDevices.map(
      (item: any) => normalizeIdentifier(item?.deviceId ?? item?.DeviceId)
    ));
    if (!otherIds || otherIds.length > LIMITS.device.maxDevicesPerUser) {
      return errorResponse('Invalid otherDevices', 400);
    }
    const seen = new Set<string>();
    for (const item of body.otherDevices) {
      const deviceIdentifier = normalizeIdentifier(item?.deviceId ?? item?.DeviceId);
      if (!deviceIdentifier || seen.has(deviceIdentifier)) continue;
      seen.add(deviceIdentifier);
      // deep2160: the acting device already collected via
      // currentDevice must not be collected again from
      // otherDevices (double write / double count).
      if (body.currentDevice && acting && deviceIdentifier === acting) continue;
      await collect(deviceIdentifier, item, deviceIdentifier === acting);
    }
  }

  const changedUpdates = updates.filter((update) => update.changed);
  const stepUpResult: TwoFactorStepUpResult = {};
  let proofSecurityStamp: string | undefined;
  if (changedUpdates.length) {
    const gate = await gateTrustMaterialChange(
      request,
      env,
      userId,
      body,
      changedUpdates.filter((update) => update.self).map((update) => update.deviceIdentifier),
      changedUpdates.filter((update) => !update.self).map((update) => update.deviceIdentifier),
      stepUpResult
    );
    if (gate instanceof Response) return attachRotatedRecoveryCode(gate, stepUpResult);
    proofSecurityStamp = gate;
  }

  let updatedCount = 0;
  const actuallyChanged: string[] = [];
  let changedWriteFailed = false;
  for (const update of updates) {
    // deep18240: unknown devices (no row at collect time) are never
    // written — an unguarded write would plant trust material on a
    // row created concurrently, without the change gate above.
    if (!update.expected) continue;
    const ok = await storage.updateDeviceKeys(
      userId, update.deviceIdentifier, update.keys,
      update.changed && update.expected
        ? { ...update.expected, securityStamp: proofSecurityStamp } as typeof update.expected
        : update.expected);
    if (ok) {
      updatedCount++;
      if (update.changed) actuallyChanged.push(update.deviceIdentifier);
    } else if (update.changed) {
      changedWriteFailed = true;
    }
  }
  // deep2160: audit only an actual changed write, not a planned one
  // that lost its CAS.
  if (actuallyChanged.length > 0) {
    await writeAuditEvent(storage, {
      actorUserId: userId,
      action: 'device.trust.update',
      category: 'device',
      level: 'security',
      targetType: 'user',
      targetId: userId,
      metadata: {
        // deep3000: list only writes that actually landed, not
        // planned changes that lost their CAS.
        changedDevices: actuallyChanged,
        ...auditRequestMetadata(request),
      },
    });
  }

  // deep5520: a changed trust write that lost its CAS must not
  // report success — the client would believe the re-wrap landed
  // while the old material is still stored. Retry is idempotent:
  // writes that did land now read as unchanged.
  if (changedWriteFailed) {
    return attachRotatedRecoveryCode(
      errorResponse('Device trust changed concurrently; retry', 409), stepUpResult);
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
  // Untrust clears trust material and remember tokens in bulk — the same
  // security change as revoking trust device by device, so the same
  // master-password + step-up proof is required. One proof covers the
  // whole batch (step-up codes are single-use and cannot be replayed
  // per device).
  // Validate the bulk array before consuming the single-use step-up proof.
  const devices = parseBulkIds(body?.devices);
  if (!devices || devices.length > LIMITS.device.maxDevicesPerUser
    || devices.some((id) => !isValidDeviceIdentifier(id))) {
    return errorResponse('Invalid devices', 400);
  }
  // Nothing to clear on any listed device: no-op, answer before
  // step-up burns a one-time code.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await hasTrustMaterialTargets(precheckStorage, userId, devices)) {
    return jsonResponse({ success: true, removed: 0 });
  }
  // deep3840: capture each row's identity before proof.
  const capturedRows = new Map<string, CapturedDeviceRow>();
  for (const deviceIdentifier of devices) {
    capturedRows.set(deviceIdentifier, await captureDeviceRow(precheckStorage, userId, deviceIdentifier));
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  let removed = 0;
  for (const deviceIdentifier of devices) {
    const captured = capturedRows.get(deviceIdentifier) ?? null;
    removed += await clearBoundDeviceKeys(env, userId, deviceIdentifier, captured, verification);
    await deleteBoundDeviceRows(env, 'trusted_two_factor_device_tokens', userId, deviceIdentifier, captured, verification);
  }
  // deep5280: same residue rule as lost-trust — a guard-refused
  // clear (0 rows, keys/tokens still present) must not report the
  // batch untrusted; retry against the current rows/stamp.
  if (await hasRemainingTrustMaterial(env, userId, devices)) {
    return attachRotatedRecoveryCode(
      errorResponse('Device trust changed concurrently; retry', 409), stepUpResult);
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
  return attachRotatedRecoveryCode(jsonResponse({ success: true, removed }), stepUpResult);
}

// POST /api/devices/:deviceIdentifier/retrieve-keys
export async function handleRetrieveDeviceKeys(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  if (!device) {
    return errorResponse('Device not found', 404);
  }

  // deep55440 I3: returning the device's protected key material is
  // a sensitive read — sampled audit, request metadata only (never
  // key material or token values).
  await safeWriteAuditEventSampled(env, {
    actorUserId: userId,
    action: 'device.keys.retrieve',
    category: 'device',
    level: 'info',
    targetType: 'device',
    targetId: normalized,
    metadata: auditRequestMetadata(request),
  }, `device.keys.retrieve:${userId}:${normalized}`);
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
  // master-password + existing-factor step-up gate (and security-stamp
  // CAS) instead of being a password-only bypass around it. Clients that
  // omit the proof are rejected; local logout is unaffected.
  // deep3480: mirror delete's no-op precheck so a missing device
  // does not burn a one-time step-up code.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await precheckStorage.hasDeviceDeleteTargets(userId, normalized)) {
    return jsonResponse({ success: false });
  }
  // deep3840: capture row identity before proof.
  const captured = await captureDeviceRow(precheckStorage, userId, normalized);
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const removedTrusted = await deleteBoundDeviceRows(env, 'trusted_two_factor_device_tokens', userId, normalized, captured, verification);
  const removedSessions = await deleteBoundDeviceRows(env, 'refresh_tokens', userId, normalized, captured, verification);
  const deleted = await deleteBoundDeviceRow(env, userId, normalized, captured, verification);
  // deep5040: token-rows-only target (no device row) still revoked
  // real sessions/trust — success and the logout push follow what
  // was actually removed, not only the device-row delete.
  // deep5760: partial landing is not success — residue check via the
  // same precheck query; token-only targets deleted clean still pass.
  const removedAny = deleted || removedTrusted > 0 || removedSessions > 0;
  const success = removedAny && !await storage.hasDeviceDeleteTargets(userId, normalized);
  if (deleted) {
    await unregisterPushWithRetryAudit(env, storage, userId, normalized, captured?.pushUuid);
  }
  if (success) {
    notifyUserLogout(env, userId, normalized);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.deactivate',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    metadata: { deleted, removedTrusted, removedSessions, ...auditRequestMetadata(request) },
  });
  return attachRotatedRecoveryCode(jsonResponse({ success }), stepUpResult);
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
  const pushToken = parsePushToken(body?.pushToken ?? body?.PushToken);
  if (!pushToken || pushToken.length > LIMITS.device.maxPushTokenLength) {
    return errorResponse('Invalid push token', 400);
  }
  // Only the device itself may (re)point its push token.
  if (actingDeviceIdentifier(request) !== normalized) {
    return errorResponse('Push token updates must come from the acting device', 403);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const device = await storage.getDevice(userId, normalized);
  if (!device) return errorResponse('Device not found', 404);
  // deep4320: check banned before registering with the push relay.
  if (device.banned) return errorResponse('Device is banned', 403);

  const pushUuid = device.pushUuid || generateUUID();
  const tokenChanged = pushToken !== String(device.pushToken || '')
    || pushUuid !== String(device.pushUuid || '');
  // deep5280: same rollback-on-relay-failure as device registration;
  // the token update itself still answers 200 either way.
  if (tokenChanged) {
    const persisted = await persistPushTokenAndVerify(env, storage, {
      userId,
      deviceIdentifier: normalized,
      type: device.type,
      pushUuid,
      pushToken,
      expectedCreatedAt: device.createdAt ?? null,
      previousPushToken: device.pushToken ?? null,
    });
    // deep15840: a persisted push-token change leaves a sampled
    // audit trace (never the token value); a rolled-back change
    // stored nothing and is not audited. No new budget.
    if (persisted) {
      await safeWriteAuditEventSampled(env, {
        actorUserId: userId,
        action: 'device.push_token.update',
        category: 'device',
        level: 'info',
        targetType: 'device',
        targetId: normalized,
        metadata: auditRequestMetadata(request),
      }, `device.push_token.update:${userId}:${normalized}`);
    }
  } else {
    await storage.updateDevicePushToken(
      userId, normalized, pushUuid, pushToken, device.createdAt ?? null);
  }

  return new Response(null, { status: 200 });
}

// PUT/POST /api/devices/:deviceIdentifier/web-push-auth
// deep25440 H2: web push auth is not implemented; answer 501 instead
// of a false 200 that tells the client the subscription was stored.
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
  return unsupportedResponse('Web push authentication is not supported by this server.');
}

// PUT/POST /api/devices/:deviceIdentifier/clear-token
export async function handleClearDeviceToken(
  request: Request,
  env: Env,
  userId: string,
  deviceIdentifier: string
): Promise<Response> {
  const normalized = normalizeIdentifier(deviceIdentifier);
  if (!normalized) return errorResponse('Invalid device identifier', 400);
  // deep3120: no device / no push token is already the cleared
  // state — answer 200 before step-up burns a one-time code.
  const precheckStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const precheckDevice = await precheckStorage.getDevice(userId, normalized);
  if (!precheckDevice?.pushToken) {
    return new Response(null, { status: 200 });
  }
  // Clearing a device's push token silences its sync notifications; a
  // stolen session must not be able to do that to any device, so this
  // takes the same master-password + step-up proof as trust revocation.
  // Official clients that call this on logout without proof are refused
  // (local logout is unaffected; the token is cleared from the Web Vault
  // or by removing the device).
  const stepUpResult: TwoFactorStepUpResult = {};
  const verification = await verifyDeviceSecurityChange(request, env, userId, true, stepUpResult);
  if (verification instanceof Response) return attachRotatedRecoveryCode(verification, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep11040: bind the clear to the stamp the proof verified
  // against; a rotation since proof clears nothing (409 path).
  const cleared = await storage.clearDevicePushToken(userId, normalized, verification);
  if (cleared?.pushUuid) {
    await unregisterPushWithRetryAudit(env, storage, userId, normalized, cleared.pushUuid);
  }
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'device.push_token.clear',
    category: 'device',
    level: 'security',
    targetType: 'device',
    targetId: normalized,
    // deep6000: audit the actual outcome; a CAS miss (token
    // re-pointed concurrently) cleared nothing.
    metadata: { cleared: cleared?.cleared ?? false, ...auditRequestMetadata(request) },
  });
  if (cleared && !cleared.cleared) {
    return attachRotatedRecoveryCode(
      errorResponse('Device push token changed concurrently; retry', 409), stepUpResult);
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
}

