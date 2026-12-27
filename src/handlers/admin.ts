import { Env, User, Invite } from '../types';
import { generateUUID } from '../utils/uuid';
import { inviteId, isStoredInviteHash } from '../utils/invite-id';
import { AuthService } from '../services/auth';
import { StorageService } from '../services/storage';
import { jsonResponse, errorResponse } from '../utils/response';
import { deleteBlobObject, getAttachmentObjectKey, getSendFileObjectKey } from '../services/blob-store';
import { auditRequestMetadata, getAuditLogSettings, normalizeAuditLogSettings, safeWriteAuditEventSampled, saveAuditLogSettings, validateAuditLogSettingsInput, writeAuditEvent } from '../services/audit-events';
import { notifyUserLogout } from '../durable/notifications-hub';
import { clearAuditLogsWithStatus, findLegacyInviteStoredCode } from '../services/storage-admin-repo';
import { unregisterPushWithRetryAudit } from './devices';
import { LIMITS } from '../config/limits';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';

function isAdmin(user: User): boolean {
  return user.role === 'admin' && user.status === 'active';
}

async function requireMasterPasswordHash(
  env: Env,
  actorUser: User,
  masterPasswordHash: unknown,
  body: Record<string, unknown> = {},
  stepUpResult?: TwoFactorStepUpResult,
  request?: Request
): Promise<Response | null> {
  const normalized = String(masterPasswordHash || '').trim();
  if (!normalized) {
    return errorResponse('masterPasswordHash is required', 400);
  }
  const auth = new AuthService(env);
  const valid = await auth.verifyPassword(normalized, actorUser.masterPasswordHash, actorUser.email, actorUser.id);
  if (!valid) {
    // deep4320: a wrong master password on an admin action left no
    // audit trace. Sampled per actor like failed logins, reason
    // only — never the submitted hash.
    await safeWriteAuditEventSampled(env, {
      actorUserId: actorUser.id,
      action: 'admin.password.failed',
      category: 'security',
      level: 'warn',
      targetType: 'user',
      targetId: actorUser.id,
      metadata: {
        reason: 'invalid_password',
        ...(request ? auditRequestMetadata(request) : {}),
      },
    }, `admin.password.failed:${actorUser.id}`);
    return errorResponse('Invalid password', 400);
  }
  // Same step-up bar as factor management: admin user/invite/log actions
  // must not be reachable with session + master password alone.
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await verifyExistingTwoFactorStepUp(env, storage, actorUser, body, stepUpResult)) {
    return errorResponse('Two-factor step-up verification is required', 400);
  }
  // deep2760: proof was checked against the auth-time snapshot;
  // re-read the actor so a ban, demotion, password change or stamp
  // rotation landing during proof verification refuses the write
  // instead of riding the stale snapshot.
  // deep20640: primary-anchored like freshActorAfterProof — a lagging
  // replica would hand back the pre-proof row and defeat the check.
  const freshActor = await storage.getUserById(actorUser.id, { primaryConsistent: true });
  if (!freshActor || !isAdmin(freshActor)
    || freshActor.securityStamp !== actorUser.securityStamp
    || freshActor.masterPasswordHash !== actorUser.masterPasswordHash) {
    // deep4320: demoted/banned/rotated mid-proof 403, sampled like
    // the router's non-admin gate.
    await safeWriteAuditEventSampled(env, {
      actorUserId: actorUser.id,
      action: 'admin.access.forbidden',
      category: 'security',
      level: 'warn',
      targetType: 'user',
      targetId: actorUser.id,
      metadata: {
        reason: 'actor_changed',
        ...(request ? auditRequestMetadata(request) : {}),
      },
    }, `admin.access.forbidden:${actorUser.id}`);
    return errorResponse('Forbidden', 403);
  }
  return null;
}

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const body = await request.json();
    return body && typeof body === 'object' && !Array.isArray(body)
      ? body as Record<string, unknown>
      : {};
  } catch {
    return {};
  }
}

function randomHex(bytes: number): string {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data).map(v => v.toString(16).padStart(2, '0')).join('');
}

function buildInviteLink(request: Request, code: string): string {
  const url = new URL(request.url);
  // deep2040: hash form — the invite code never reaches the server
  // in a request line (logs/referrers); the Web Vault already parses
  // and scrubs hash-form invite links.
  return `${url.origin}/#/register?invite=${encodeURIComponent(code)}`;
}

async function writeAuditLog(
  storage: StorageService,
  actorUserId: string | null,
  action: string,
  targetType: string | null,
  targetId: string | null,
  metadata: Record<string, unknown> | null,
  request?: Request
): Promise<void> {
  await writeAuditEvent(storage, {
    actorUserId,
    action,
    targetType,
    targetId,
    category: action.startsWith('admin.') ? 'security' : 'system',
    level: action.startsWith('admin.') ? 'security' : 'info',
    metadata: {
      ...(metadata || {}),
      ...(request ? auditRequestMetadata(request) : {}),
    },
  });
}

// deep55440 I3: session-only admin reads expose user emails/roles,
// audit history, retention settings and invite state — a stolen
// session reading them left no trace. Sampled audit per actor +
// action, metadata is request metadata only (no filters, counts,
// emails or codes).
async function auditAdminSensitiveRead(
  env: Env,
  actorUser: User,
  action: string,
  targetType: string,
  request: Request
): Promise<void> {
  await safeWriteAuditEventSampled(env, {
    actorUserId: actorUser.id,
    action,
    category: 'security',
    level: 'info',
    targetType,
    targetId: null,
    metadata: auditRequestMetadata(request),
  }, `${action}:${actorUser.id}`);
}

// Invite list/delete use the opaque inviteId (SHA-256 of the code): the
// session-only list endpoint must not return the code or invite link; the
// code is revealed once, in the step-up-gated create response.

async function toInviteResponse(request: Request, invite: Invite, revealCode = false): Promise<Record<string, unknown>> {
  return {
    // Stored rows carry SHA-256(code) as code, which is the id;
    // reveal (plaintext in hand) and legacy plaintext rows hash here.
    id: !revealCode && isStoredInviteHash(invite.code) ? invite.code : await inviteId(invite.code),
    // deep120240: a stored hash may show its last 4 (it is already
    // the public id); a legacy plaintext row is fully masked — its
    // last 4 are part of the live invite code.
    code: revealCode
      ? invite.code
      : isStoredInviteHash(invite.code)
        ? `\u2022\u2022\u2022\u2022${invite.code.slice(-4)}`
        : '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022',
    status: invite.status,
    createdBy: invite.createdBy,
    usedBy: invite.usedBy,
    createdAt: invite.createdAt,
    updatedAt: invite.updatedAt,
    expiresAt: invite.expiresAt,
    inviteLink: revealCode ? buildInviteLink(request, invite.code) : null,
    object: 'invite',
  };
}

// GET /api/admin/users
export async function handleAdminListUsers(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const users = await storage.listAdminUserSummaries();
  await auditAdminSensitiveRead(env, actorUser, 'admin.users.list', 'user', request);
  const data = users.map(user => {
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      status: user.status,
      twoFactorEnabled: user.hasTotp || user.hasYubiKey || user.hasTwoFactorPasskey,
      creationDate: user.createdAt,
      revisionDate: user.updatedAt,
      object: 'user',
    };
  });
  return jsonResponse({
    data,
    object: 'list',
    continuationToken: null,
  });
}

// GET /api/admin/logs
export async function handleAdminListAuditLogs(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const url = new URL(request.url);
  // deep1080: strict parameter validation (NaN/fractional/oversized
  // values previously clamped silently or reached SQL as NaN).
  const limitRaw = url.searchParams.get('limit');
  const offsetRaw = url.searchParams.get('offset');
  const limit = limitRaw === null ? 50 : Number(limitRaw);
  const offset = offsetRaw === null ? 0 : Number(offsetRaw);
  if (!Number.isInteger(limit) || limit < 1 || limit > 200
    || !Number.isInteger(offset) || offset < 0 || offset > 1_000_000) {
    return errorResponse('limit must be 1-200 and offset a nonnegative integer', 400);
  }
  const category = String(url.searchParams.get('category') || '').trim() || null;
  const level = String(url.searchParams.get('level') || '').trim() || null;
  const q = String(url.searchParams.get('q') || '').trim().toLowerCase() || null;
  const fromRaw = String(url.searchParams.get('from') || '').trim() || null;
  const toRaw = String(url.searchParams.get('to') || '').trim() || null;
  // deep1320: normalize to ISO instants (created_at is ISO-Z); a
  // date-only `to` means end of that day, not its first instant.
  const normalizeAuditDate = (raw: string | null, endOfDay: boolean): string | null => {
    if (!raw) return null;
    const ms = Date.parse(raw);
    if (Number.isNaN(ms)) return raw;
    const extra = endOfDay && /^\d{4}-\d{2}-\d{2}$/.test(raw) ? 24 * 60 * 60 * 1000 - 1 : 0;
    return new Date(ms + extra).toISOString();
  };
  const from = normalizeAuditDate(fromRaw, false);
  const to = normalizeAuditDate(toRaw, true);
  if ((category && category.length > 64) || (level && level.length > 64)
    || (q && q.length > 400)
    || (from && Number.isNaN(Date.parse(from)))
    || (to && Number.isNaN(Date.parse(to)))
    || (from && to && Date.parse(from) > Date.parse(to))) {
    return errorResponse('Invalid audit log filter', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const result = await storage.listAuditLogs({ limit, offset, category, level, q, from, to });
  await auditAdminSensitiveRead(env, actorUser, 'admin.audit.list', 'auditLog', request);
  return jsonResponse({
    data: result.logs.map(log => ({
      id: log.id,
      actorUserId: log.actorUserId,
      actorEmail: log.actorEmail,
      action: log.action,
      category: log.category,
      level: log.level,
      targetType: log.targetType,
      targetId: log.targetId,
      targetUserEmail: log.targetUserEmail,
      metadata: log.metadata,
      createdAt: log.createdAt,
      object: 'auditLog',
    })),
    total: result.total,
    limit,
    offset,
    hasMore: result.hasMore,
    object: 'list',
    continuationToken: result.hasMore ? String(offset + result.logs.length) : null,
  });
}

// GET /api/admin/logs/settings
export async function handleAdminGetAuditLogSettings(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const settings = await getAuditLogSettings(storage);
  await auditAdminSensitiveRead(env, actorUser, 'admin.audit.settings.read', 'auditLog', request);
  return jsonResponse({
    object: 'auditLogSettings',
    ...settings,
  });
}

// PUT /api/admin/logs/settings
export async function handleAdminUpdateAuditLogSettings(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  // Retention changes prune immediately, so they carry the same
  // master-password + step-up bar as clearing the logs outright.
  const bodyRecord = body && typeof body === 'object' && !Array.isArray(body)
    ? body as Record<string, unknown>
    : {};
  // Reject invalid values before proof verification so a typo neither
  // burns a one-time step-up code nor silently falls back to the
  // 90-day default (which would prune logs immediately).
  const settingsError = validateAuditLogSettingsInput(bodyRecord);
  if (settingsError) return errorResponse(settingsError, 400);
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireMasterPasswordHash(env, actorUser, bodyRecord.masterPasswordHash, bodyRecord, stepUpResult, request);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep122640 H1: settings carries the immediate prune outcome
  // ({pruned, truncated}) into both the audit metadata and the
  // response — a batch-capped prune must not read as retention
  // fully applied.
  const settings = await saveAuditLogSettings(storage, normalizeAuditLogSettings(body));
  await writeAuditLog(storage, actorUser.id, 'admin.audit.settings.update', 'auditLog', null, { ...settings }, request);
  return attachRotatedRecoveryCode(jsonResponse({
    object: 'auditLogSettings',
    ...settings,
  }), stepUpResult);
}

// DELETE /api/admin/logs
export async function handleAdminClearAuditLogs(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  const body = await readJsonBody(request);
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash, body, stepUpResult, request);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep55440 I2: surface the batch-cap truncation flag — a capped
  // clear may leave rows behind and must not read as "log empty".
  const { deleted, truncated } = await clearAuditLogsWithStatus(env.DB);
  await writeAuditLog(storage, actorUser.id, 'admin.audit.clear', 'auditLog', null, {
    deleted,
    truncated,
  }, request);
  return attachRotatedRecoveryCode(
    jsonResponse({ object: 'auditLogClear', deleted, truncated }), stepUpResult);
}

// POST /api/admin/invites
export async function handleAdminCreateInvite(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const body = await readJsonBody(request);
  // Validate before password/step-up so a bad value neither burns a
  // one-time step-up code nor silently clamps/defaults to a different
  // expiry than the admin asked for.
  const expiresInHours = body.expiresInHours === undefined ? 24 * 7 : body.expiresInHours;
  if (typeof expiresInHours !== 'number' || !Number.isInteger(expiresInHours)
    || expiresInHours < 1 || expiresInHours > 24 * 30) {
    return errorResponse('expiresInHours must be an integer between 1 and 720', 400);
  }
  // deep3600: at the active-invite cap (100, enforced atomically
  // in createInvite) creation is a no-op 409 — answer it before
  // proof so it cannot burn a one-time step-up code. The capped
  // insert below stays authoritative for races.
  if ((await storage.listInvites(false, 100, 0)).length >= 100) {
    return errorResponse('Too many active invites; delete some before creating more', 409);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash, body, stepUpResult, request);
  if (passwordError) return attachRotatedRecoveryCode(passwordError, stepUpResult);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + expiresInHours * 60 * 60 * 1000);
  const invite: Invite = {
    code: randomHex(20),
    createdBy: actorUser.id,
    usedBy: null,
    expiresAt: expiresAt.toISOString(),
    status: 'active',
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
  };

  // deep3840: creating an invite only sweeps expired active codes;
  // used invites are history and must not vanish as a side effect
  // (the explicit delete-invalid endpoint keeps its wider sweep).
  await env.DB.prepare("DELETE FROM invites WHERE status = 'active' AND expires_at <= ?")
    .bind(now.toISOString()).run().catch(() => undefined);
  if (!await storage.createInvite(invite)) {
    return attachRotatedRecoveryCode(
      errorResponse('Too many active invites; delete some before creating more', 409), stepUpResult);
  }
  await writeAuditLog(storage, actorUser.id, 'admin.invite.create', 'invite', null, {
    // Hash only: the code is a bearer credential and must not land in
    // the audit log; the opaque id correlates create/register/delete.
    inviteId: await inviteId(invite.code),
    expiresInHours,
  }, request);

  return attachRotatedRecoveryCode(jsonResponse(await toInviteResponse(request, invite, true), 201), stepUpResult);
}

// GET /api/admin/invites
export async function handleAdminListInvites(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const url = new URL(request.url);
  const includeInactive = url.searchParams.get('includeInactive') === 'true';
  const limitRaw = url.searchParams.get('limit');
  const offsetRaw = url.searchParams.get('offset');
  const limit = limitRaw === null ? 500 : Number(limitRaw);
  const offset = offsetRaw === null ? 0 : Number(offsetRaw);
  if (!Number.isInteger(limit) || limit < 1 || limit > 500
    || !Number.isInteger(offset) || offset < 0 || offset > 1_000_000) {
    return errorResponse('limit must be 1-500 and offset a nonnegative integer', 400);
  }
  // deep125040 F4: fetch one extra row so hasMore/continuationToken
  // tell the truth — a full page previously read as the whole list
  // (continuationToken was always null) and older invites vanished.
  const rows = await storage.listInvites(includeInactive, limit + 1, offset);
  const hasMore = rows.length > limit;
  const invites = hasMore ? rows.slice(0, limit) : rows;
  await auditAdminSensitiveRead(env, actorUser, 'admin.invites.list', 'invite', request);
  return jsonResponse({
    data: await Promise.all(invites.map(invite => toInviteResponse(request, invite))),
    limit,
    offset,
    hasMore,
    object: 'list',
    continuationToken: hasMore ? String(offset + invites.length) : null,
  });
}

// DELETE /api/admin/invites/:code
export async function handleAdminDeleteInvite(
  request: Request,
  env: Env,
  actorUser: User,
  code: string
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  // deep31440: the opaque invite id is a SHA-256 hex digest;
  // anything else is refused before body/proof handling.
  if (!/^[0-9a-f]{64}$/.test(code)) {
    return errorResponse('Invite not found', 404);
  }

  const body = await readJsonBody(request);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep1440: only the opaque invite id is accepted here; the raw
  // bearer code no longer works as a delete handle (it would land
  // in URLs/logs). deep2520: resolve the target BEFORE proof, so a
  // stale/wrong id does not burn a one-time step-up code.
  // deep31440: stored-hash rows are keyed by that hash, so try the
  // primary key directly first; only legacy plaintext rows need a
  // hash scan. deep117840 H1: that scan selects non-hash rows in
  // SQL (EXISTS probe first, so no legacy rows means an immediate
  // 404) instead of paging the whole table through listInvites
  // before proof. Resolution stays before proof, so a stale/wrong
  // id still does not burn a one-time step-up code.
  let target: Invite | undefined;
  const direct = await env.DB
    .prepare('SELECT code FROM invites WHERE code = ? LIMIT 1')
    .bind(code)
    .first<{ code: string }>()
    .catch(() => null);
  if (direct) {
    target = { code: direct.code } as Invite;
  } else {
    const legacyCode = await findLegacyInviteStoredCode(env.DB, code);
    if (legacyCode !== null) target = { code: legacyCode } as Invite;
  }
  if (!target) {
    return errorResponse('Invite not found', 404);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash, body, stepUpResult, request);
  if (passwordError) return attachRotatedRecoveryCode(passwordError, stepUpResult);

  const deleted = await storage.deleteInvite(target.code);
  if (!deleted) {
    return attachRotatedRecoveryCode(errorResponse('Invite not found', 404), stepUpResult);
  }

  await writeAuditLog(storage, actorUser.id, 'admin.invite.delete', 'invite', null, {
    // deep18240: stored rows already carry SHA-256(code); hashing
    // again broke correlation with create/register audit entries.
    inviteId: isStoredInviteHash(target.code) ? target.code : await inviteId(target.code),
  }, request);
  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}

// DELETE /api/admin/invites
export async function handleAdminDeleteAllInvites(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  // Validate scope before password/step-up: only an absent scope
  // (delete all) or a single scope=invalid (delete invalid only) is
  // accepted. Any other value, duplicate, or extra query parameter is
  // a 400 — never silently fall through to deleting every invite, and
  // never burn a one-time step-up code on a malformed request.
  const queryEntries = [...new URL(request.url).searchParams.entries()];
  const scopeInvalidOnly = queryEntries.length === 1
    && queryEntries[0][0] === 'scope' && queryEntries[0][1] === 'invalid';
  if (queryEntries.length !== 0 && !scopeInvalidOnly) {
    return errorResponse('scope must be omitted or invalid, with no other query parameters', 400);
  }

  const body = await readJsonBody(request);
  const stepUpResult: TwoFactorStepUpResult = {};
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash, body, stepUpResult, request);
  if (passwordError) return attachRotatedRecoveryCode(passwordError, stepUpResult);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (scopeInvalidOnly) {
    const deleted = await storage.deleteInvalidInvites();
    await writeAuditLog(storage, actorUser.id, 'admin.invite.delete_invalid', 'invite', null, {
      deleted,
    }, request);

    return attachRotatedRecoveryCode(jsonResponse({ deleted }, 200), stepUpResult);
  }

  const deleted = await storage.deleteAllInvites();
  await writeAuditLog(storage, actorUser.id, 'admin.invite.delete_all', 'invite', null, {
    deleted,
  }, request);

  return attachRotatedRecoveryCode(jsonResponse({ deleted }, 200), stepUpResult);
}

// PUT /api/admin/users/:id/status
export async function handleAdminSetUserStatus(
  request: Request,
  env: Env,
  actorUser: User,
  targetUserId: string
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const body = await readJsonBody(request);
  // deep840: parameter validation before password/step-up.
  const nextStatus = body.status === 'banned' ? 'banned' : body.status === 'active' ? 'active' : null;
  if (!nextStatus) {
    return errorResponse('status must be active or banned', 400);
  }
  if (targetUserId === actorUser.id && nextStatus !== 'active') {
    return errorResponse('You cannot ban yourself', 400);
  }
  // deep1080: target existence before proof (admin-only surface).
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep127440 A5: target reads anchor to the primary like the
  // delete path — a lagging replica could miss a just-promoted
  // admin (ban guard) or a just-flipped status (no-op check).
  let target = await storage.getUserById(
    targetUserId, { primaryConsistent: true });
  if (!target) return errorResponse('User not found', 404);
  // deep1320: an admin cannot ban another admin.
  if (nextStatus === 'banned' && target.role === 'admin' && target.id !== actorUser.id) {
    return errorResponse('Administrators cannot ban another administrator', 409);
  }
  // Already in the requested state: a no-op must not burn a
  // one-time step-up code or rotate the stamp again.
  if (target.status === nextStatus) {
    return jsonResponse({
      id: target.id,
      email: target.email,
      role: target.role,
      status: target.status,
      object: 'user',
    });
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash, body, stepUpResult, request);
  if (passwordError) return attachRotatedRecoveryCode(passwordError, stepUpResult);

  // deep2520: re-read after proof and re-check the guards on the
  // fresh row (self-status included) — the pre-proof snapshot may
  // be stale by the time proof verification finishes, and saving
  // it would CAS-fail or resurrect superseded fields.
  const freshTarget = await storage.getUserById(
    targetUserId, { primaryConsistent: true });
  if (!freshTarget) {
    return attachRotatedRecoveryCode(errorResponse('User not found', 404), stepUpResult);
  }
  if (nextStatus === 'banned' && freshTarget.role === 'admin'
    && freshTarget.id !== actorUser.id) {
    return attachRotatedRecoveryCode(
      errorResponse('Administrators cannot ban another administrator', 409), stepUpResult);
  }
  target = freshTarget;
  // Status flipped to the requested state while proof ran: return
  // the current row instead of rotating the stamp a second time.
  if (target.status === nextStatus) {
    return attachRotatedRecoveryCode(jsonResponse({
      id: target.id,
      email: target.email,
      role: target.role,
      status: target.status,
      object: 'user',
    }), stepUpResult);
  }
  target.status = nextStatus;
  target.updatedAt = new Date().toISOString();
  if (nextStatus === 'banned') {
    // Rotate the security stamp so access tokens issued before the ban can never
    // become valid again if the account is re-activated later.
    target.securityStamp = generateUUID();
    target.apiKey = null;
  }
  await storage.saveUser(target);
  // deep31440: audit right after the status commit, before token
  // housekeeping — a housekeeping failure must not leave a ban
  // with no audit trail (or report it failed after it took effect;
  // the stamp rotation already invalidates live sessions).
  await writeAuditLog(storage, actorUser.id, 'admin.user.status', 'user', target.id, {
    status: nextStatus,
  }, request);
  if (nextStatus === 'banned') {
    await storage.deleteRefreshTokensByUserId(target.id).catch((error) => {
      console.warn('User banned but refresh-token cleanup failed', {
        targetUserId: target.id,
        error: error instanceof Error ? error.message : String(error),
      });
    });
    await storage.deleteTrustedTwoFactorTokensByUserId(target.id).catch((error) => {
      console.warn('User banned but trusted-token cleanup failed', {
        targetUserId: target.id,
        error: error instanceof Error ? error.message : String(error),
      });
    });
    notifyUserLogout(env, target.id);
  }

  return attachRotatedRecoveryCode(jsonResponse({
    id: target.id,
    email: target.email,
    role: target.role,
    status: target.status,
    object: 'user',
  }), stepUpResult);
}

// DELETE /api/admin/users/:id
// Deleting another user is the ordinary admin action. Deleting
// YOURSELF is the single-user escape hatch (wipe the instance / retire
// a compromised admin account) and carries a stronger bar on top of
// the master-password + step-up gate every admin action already has:
// an explicit confirmSelfDelete flag plus typing the account email.
// Lockout guard: a sole admin may not self-delete while other users
// remain (that would orphan the instance with no administrator);
// delete the other users first, or have another active admin in
// place. When the last account goes, first-admin setup reopens to
// whoever holds ADMIN_SETUP_KEY (accounts.ts) — delete that secret
// after initial registration.
export async function handleAdminDeleteUser(
  request: Request,
  env: Env,
  actorUser: User,
  targetUserId: string
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  const isSelfDelete = targetUserId === actorUser.id;

  const body = await readJsonBody(request);
  if (isSelfDelete) {
    const confirmEmail = typeof body.confirmEmail === 'string' ? body.confirmEmail.trim().toLowerCase() : '';
    if (body.confirmSelfDelete !== true || confirmEmail !== actorUser.email.trim().toLowerCase()) {
      return errorResponse(
        'Self-deletion requires confirmSelfDelete: true and confirmEmail matching your account email',
        400
      );
    }
  }
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep122640 H2: target reads anchor to the primary — a lagging
  // replica could miss a just-promoted admin (or a just-deleted
  // row) and let the delete act on stale role state.
  let target = await storage.getUserById(
    targetUserId, { primaryConsistent: true });
  if (!target) return errorResponse('User not found', 404);
  // deep1320: an admin cannot delete another admin (self-delete
  // keeps its existing continuity rules).
  if (!isSelfDelete && target.role === 'admin') {
    return errorResponse('Administrators cannot delete another administrator', 409);
  }
  // deep127440 A5: self-delete continuity precheck BEFORE proof —
  // the sole-admin-with-others refusal is knowable up front and
  // must not burn the one-time step-up code. Advisory only: the
  // DELETE itself re-checks atomically (requireAdminContinuity),
  // so a concurrent change during proof still cannot orphan the
  // instance.
  if (isSelfDelete) {
    const users = await storage.listAdminUserSummaries();
    const others = users.filter((user) => user.id !== actorUser.id);
    const otherActiveAdmin = others.some((user) => user.role === 'admin' && user.status === 'active');
    if (others.length > 0 && !otherActiveAdmin) {
      return errorResponse(
        'You are the only administrator: delete the other users first before deleting yourself',
        409
      );
    }
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash, body, stepUpResult, request);
  if (passwordError) return attachRotatedRecoveryCode(passwordError, stepUpResult);

  // deep2520: re-read the target after proof; blob capture and the
  // audit email must describe the row as it stands now, and a
  // concurrent delete/promotion must not be acted on stale.
  const freshTarget = await storage.getUserById(
    targetUserId, { primaryConsistent: true });
  if (!freshTarget) {
    return attachRotatedRecoveryCode(errorResponse('User not found', 404), stepUpResult);
  }
  if (!isSelfDelete && freshTarget.role === 'admin') {
    return attachRotatedRecoveryCode(
      errorResponse('Administrators cannot delete another administrator', 409), stepUpResult);
  }
  target = freshTarget;

  // Capture blob keys first, delete the user row, then remove blobs:
  // if the row delete is refused (continuity guard) or fails, the
  // account and its files are still fully intact and retryable. The
  // reverse order could strand a live account with its files gone.
  const blobKeys: string[] = [];
  const attachmentMap = await storage.getAttachmentsByUserId(target.id);
  for (const [cipherId, attachments] of attachmentMap) {
    for (const att of attachments) {
      // deep25440 E3: a legacy row with an illegal blob segment has
      // no reachable object; skip its key instead of failing the
      // whole user delete before it starts.
      try {
        blobKeys.push(getAttachmentObjectKey(cipherId, att.id));
      } catch { /* illegal segment: no blob key to clean up */ }
    }
  }
  const sends = await storage.getAllSends(target.id);
  for (const send of sends) {
    if (send.type === 1) { // SendType.File
      try {
        const parsed = JSON.parse(send.data) as Record<string, unknown>;
        const fileId = typeof parsed.id === 'string' ? parsed.id : null;
        if (fileId) {
          blobKeys.push(getSendFileObjectKey(send.id, fileId));
        }
      } catch { /* non-file send or bad data, skip */ }
    }
  }

  // deep2040: capture push registrations before the rows cascade
  // away, so the relay stops delivering to the deleted user's
  // devices (unregistered only after the delete succeeds).
  const pushUuids = (await storage.getDevicesByUserId(
    target.id, LIMITS.device.maxDevicesPerUser)).map((d) => d.pushUuid).filter(Boolean);
  // deep31440: audit BEFORE the delete, while the actor row still
  // exists: after a self-delete the actor is gone (FK), an emptied
  // instance clears the trail, and a post-delete audit failure
  // reported a completed delete as failed. Tradeoff: if the
  // continuity guard below refuses, this intent entry remains.
  await writeAuditLog(storage, actorUser.id, 'admin.user.delete', 'user', target.id, {
    targetEmail: target.email,
    selfDelete: isSelfDelete,
  }, request);
  // Refresh tokens cascade with the user row; deleting them first
  // would log the account out even if the guard below refuses.
  const deleted = await storage.deleteUserById(target.id, {
    requireAdminContinuity: isSelfDelete,
    // deep122640 H2: the role guard rides inside the delete
    // batch itself, so a promotion landing after the fresh
    // read above still cannot be deleted by another admin.
    forbidAdminTarget: !isSelfDelete,
  });
  if (!deleted) {
    if (!isSelfDelete) {
      const current = await storage.getUserById(
        target.id, { primaryConsistent: true });
      if (current?.role === 'admin') {
        return attachRotatedRecoveryCode(errorResponse(
          'Administrators cannot delete another administrator', 409
        ), stepUpResult);
      }
    }
    return attachRotatedRecoveryCode(errorResponse(
      isSelfDelete
        ? 'Self-deletion refused: the instance would be left without an administrator'
        : 'User not found',
      isSelfDelete ? 409 : 404
    ), stepUpResult);
  }
  // deep3240: bounded concurrency instead of one round trip per blob.
  for (let offset = 0; offset < blobKeys.length; offset += 8) {
    await Promise.all(blobKeys.slice(offset, offset + 8).map(async (key) => {
      try {
        await deleteBlobObject(env, key);
      } catch {
        // Row is gone; an orphaned blob is recoverable by storage
        // cleanup, failing now would only misreport the delete.
        console.warn('Admin user delete left an orphaned blob');
      }
    }));
  }
  // deep31440: retry + audit a persistent relay unregister failure.
  await Promise.all(pushUuids.map((uuid) =>
    unregisterPushWithRetryAudit(env, storage, actorUser.id, null, uuid)));
  notifyUserLogout(env, target.id);

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}
