import type { Env } from '../types';
import { AuthService } from '../services/auth';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { StorageService } from '../services/storage';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { freshActorAfterProof } from '../services/sensitive-operation';
import {
  buildDomainsResponse,
  customRulesToActiveEquivalentDomains,
  normalizeCustomEquivalentDomains,
  normalizeEquivalentDomains,
  normalizeExcludedGlobalTypes,
} from '../services/domain-rules';
import {
  exceedsVaultDataQuota,
  getUserVaultDataBytes,
  VAULT_DATA_QUOTA_ERROR,
  vaultDataRowBytes,
} from '../services/storage-quota';
import { errorResponse, jsonResponse } from '../utils/response';
import { notifyUserVaultSync } from '../durable/notifications-hub';
import { readActingDeviceIdentifier } from '../utils/device';

// CONTRACT:
// This route accepts both camelCase and PascalCase Bitwarden-compatible payloads.
// It stores custom rules, then derives equivalentDomains from the non-excluded
// custom rules. Keep this behavior aligned with backup import/export and
// src/services/storage-domain-rules-repo.ts.
function firstPresent(payload: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(payload, key)) return payload[key];
  }
  return undefined;
}

async function readPayload(request: Request): Promise<Record<string, unknown>> {
  try {
    const parsed = await request.json();
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : {};
  } catch {
    return {};
  }
}

export async function handleGetDomains(env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const settings = await storage.getUserDomainSettings(userId);
  return jsonResponse(buildDomainsResponse(
    settings.equivalentDomains,
    settings.customEquivalentDomains,
    settings.excludedGlobalEquivalentDomains
  ));
}

// Equivalent-domain rules decide which sites a credential autofills on, so
// rewriting them is a security-sensitive change: a stolen session alone
// (or session + leaked masterPasswordHash when a factor is enrolled) must
// not be able to point a bank login at an attacker domain. Writes require
// the master password plus, when a second factor exists, step-up proof of
// it (currentTotpToken / recoveryCode in the same body; with no factor
// enrolled step-up passes and the master password stands alone). Official
// Bitwarden clients have no input surface for this proof, so rejections
// point at the Web Vault. Reads (GET) stay session-only.
const DOMAIN_RULES_WEB_VAULT_GUIDANCE =
  'Use the Web Vault to change domain rules with your master password and, if enabled, your two-factor code or recovery code.';

export async function handleUpdateDomains(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const payload = await readPayload(request);

  // deep2040: shape validation before password/step-up — a
  // non-array domains field used to normalize to [] (silently
  // clearing every rule) after burning a one-time step-up code.
  const shapeFields: Array<[string, unknown]> = [
    ['equivalentDomains', firstPresent(payload, ['equivalentDomains', 'EquivalentDomains'])],
    ['customEquivalentDomains', firstPresent(payload, ['customEquivalentDomains', 'CustomEquivalentDomains'])],
    ['excludedGlobalEquivalentDomains', firstPresent(payload, [
      'excludedGlobalEquivalentDomains', 'ExcludedGlobalEquivalentDomains',
      'globalEquivalentDomains', 'GlobalEquivalentDomains',
    ])],
  ];
  for (const [field, value] of shapeFields) {
    if (value !== undefined && !Array.isArray(value)) {
      return errorResponse(`${field} must be an array`, 400);
    }
  }
  const equivalentRaw = shapeFields[0][1];
  if (Array.isArray(equivalentRaw) && equivalentRaw.some((group) => !Array.isArray(group))) {
    return errorResponse('equivalentDomains entries must be arrays', 400);
  }
  const customRaw = shapeFields[1][1];
  if (Array.isArray(customRaw) && customRaw.some((item) => {
    if (Array.isArray(item)) return false;
    if (!item || typeof item !== 'object') return true;
    const domains = firstPresent(item as Record<string, unknown>, ['domains', 'Domains']);
    return domains !== undefined && !Array.isArray(domains);
  })) {
    return errorResponse('customEquivalentDomains domains must be arrays', 400);
  }

  const user = await storage.getUserById(userId);
  if (!user || user.status !== 'active') return errorResponse('User not found', 404);
  const masterPasswordHashRaw = firstPresent(payload, ['masterPasswordHash', 'MasterPasswordHash']);
  const masterPasswordHash = typeof masterPasswordHashRaw === 'string' ? masterPasswordHashRaw.trim() : '';
  if (!masterPasswordHash) {
    return errorResponse(`masterPasswordHash is required. ${DOMAIN_RULES_WEB_VAULT_GUIDANCE}`, 400);
  }
  if (!await new AuthService(env).verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id)) {
    return errorResponse(`Invalid password. ${DOMAIN_RULES_WEB_VAULT_GUIDANCE}`, 400);
  }
  const current = await storage.getUserDomainSettings(userId);
  const equivalentDomainsRaw = firstPresent(payload, [
    'equivalentDomains',
    'EquivalentDomains',
  ]);
  const customEquivalentDomainsRaw = firstPresent(payload, [
    'customEquivalentDomains',
    'CustomEquivalentDomains',
  ]);
  const excludedGlobalEquivalentDomainsRaw = firstPresent(payload, [
    'excludedGlobalEquivalentDomains',
    'ExcludedGlobalEquivalentDomains',
    // Some older compatible clients send the excluded type list under this key.
    'globalEquivalentDomains',
    'GlobalEquivalentDomains',
  ]);
  const customEquivalentDomains = customEquivalentDomainsRaw === undefined
    ? (equivalentDomainsRaw === undefined
        ? current.customEquivalentDomains
        : normalizeCustomEquivalentDomains(normalizeEquivalentDomains(equivalentDomainsRaw)))
    : normalizeCustomEquivalentDomains(customEquivalentDomainsRaw);
  const equivalentDomains = customRulesToActiveEquivalentDomains(customEquivalentDomains);
  const excludedGlobalEquivalentDomains = excludedGlobalEquivalentDomainsRaw === undefined
    ? current.excludedGlobalEquivalentDomains
    : normalizeExcludedGlobalTypes(excludedGlobalEquivalentDomainsRaw);
  // deep2760: a normalized no-op saves nothing, bumps nothing,
  // audits nothing — and, compared before step-up, burns no
  // one-time code. (Password above still gates the route.)
  const sortedExcluded = (types: number[]) => [...types].sort((a, b) => a - b);
  if (JSON.stringify([equivalentDomains, customEquivalentDomains, sortedExcluded(excludedGlobalEquivalentDomains)])
    === JSON.stringify([current.equivalentDomains, current.customEquivalentDomains, sortedExcluded(current.excludedGlobalEquivalentDomains)])) {
    return jsonResponse(buildDomainsResponse(
      current.equivalentDomains,
      current.customEquivalentDomains,
      current.excludedGlobalEquivalentDomains
    ));
  }
  // Quota precheck before step-up, same measure as import: the
  // serialized row (equivalent + custom + excluded, as stored) is
  // measured against the single-row cap and the per-user total
  // with the current row's stored bytes swapped out, mirroring the
  // quota trigger. Without it an over-quota rule set burned the
  // one-time code and only then aborted at save.
  const newRowBytes = vaultDataRowBytes([
    JSON.stringify(equivalentDomains),
    JSON.stringify(customEquivalentDomains),
    JSON.stringify(excludedGlobalEquivalentDomains),
  ]);
  let existingBytes = 0;
  try {
    const [totalBytes, oldRow] = await Promise.all([
      getUserVaultDataBytes(env.DB, userId),
      env.DB.prepare(
        'SELECT length(CAST(COALESCE(equivalent_domains, \'\') AS BLOB))' +
        ' + length(CAST(COALESCE(custom_equivalent_domains, \'\') AS BLOB))' +
        ' + length(CAST(COALESCE(excluded_global_equivalent_domains, \'\') AS BLOB)) AS bytes' +
        ' FROM domain_settings WHERE user_id = ?'
      ).bind(userId).first<{ bytes: number }>(),
    ]);
    existingBytes = Math.max(0, totalBytes - Number(oldRow?.bytes ?? 0));
  } catch {
    // Usage unreadable: the single-row cap below still applies and
    // the save trigger remains the authority on the total.
    existingBytes = 0;
  }
  if (exceedsVaultDataQuota(existingBytes, [newRowBytes])) {
    return errorResponse(VAULT_DATA_QUOTA_ERROR, 413);
  }
  // Exact wording: errorResponse appends the Web Vault guidance for it.
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, payload, stepUpResult)) {
    return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }
  // deep5040: actor freshness re-check after proof, before the write.
  if (!await freshActorAfterProof(storage, user)) {
    return attachRotatedRecoveryCode(errorResponse('Account changed during verification; retry', 409), stepUpResult);
  }

  // Domain rules ride the sync payload, so a change (including revoking
  // an equivalent domain) must advance the revision and nudge connected
  // clients; otherwise iOS keeps autofilling under the old rules until
  // some unrelated vault change happens to bump the revision.
  // deep31440: upsert + revision bump commit in ONE batch (the old
  // save-then-bump sequence bumped twice — saveUserDomainSettings
  // bumps internally — and a crash between them could strand new
  // rules under a stale revision).
  const now = new Date().toISOString();
  const [, bumpResult] = await env.DB.batch([
    env.DB.prepare(
      'INSERT INTO domain_settings(user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at) ' +
      'VALUES(?, ?, ?, ?, ?) ' +
      'ON CONFLICT(user_id) DO UPDATE SET ' +
      'equivalent_domains = excluded.equivalent_domains, ' +
      'custom_equivalent_domains = excluded.custom_equivalent_domains, ' +
      'excluded_global_equivalent_domains = excluded.excluded_global_equivalent_domains, ' +
      'updated_at = excluded.updated_at'
    ).bind(
      userId,
      JSON.stringify(equivalentDomains),
      JSON.stringify(customEquivalentDomains),
      JSON.stringify(excludedGlobalEquivalentDomains),
      now
    ),
    env.DB.prepare(
      'INSERT INTO user_revisions(user_id, revision_date) VALUES(?, ?) ' +
      'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
      'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
      "THEN MAX(excluded.revision_date, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date)) " +
      'ELSE excluded.revision_date END ' +
      'RETURNING revision_date'
    ).bind(userId, now),
  ]);
  const revisionDate = (bumpResult?.results?.[0] as { revision_date?: string } | undefined)
    ?.revision_date ?? now;
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'account.domain_rules.update',
    category: 'security',
    level: 'info',
    targetType: 'user',
    targetId: userId,
    metadata: {
      count: customEquivalentDomains.length,
      changed: JSON.stringify([customEquivalentDomains, excludedGlobalEquivalentDomains])
        !== JSON.stringify([current.customEquivalentDomains, current.excludedGlobalEquivalentDomains]),
      ...auditRequestMetadata(request),
    },
  });

  const settings = await storage.getUserDomainSettings(userId);
  if (!settings) {
    return attachRotatedRecoveryCode(errorResponse('Domain settings unavailable', 500), stepUpResult);
  }
  return attachRotatedRecoveryCode(jsonResponse(buildDomainsResponse(
    settings.equivalentDomains,
    settings.customEquivalentDomains,
    settings.excludedGlobalEquivalentDomains
  )), stepUpResult);
}
