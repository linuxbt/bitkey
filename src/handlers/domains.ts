import type { Env } from '../types';
import { AuthService } from '../services/auth';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { StorageService, primaryConsistentDb } from '../services/storage';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { freshActorAfterProof } from '../services/sensitive-operation';
import {
  buildDomainsResponse,
  customEquivalentDomainsSemanticKey,
  customRulesToActiveEquivalentDomains,
  equivalentDomainGroupsSemanticKey,
  excludedGlobalTypesSemanticKey,
  hasCustomEquivalentDomainExcludedConflict,
  liveDomainSettingsError,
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

// deep37440 G-M1: canonical comparison of all three stored groups.
// Rule/group/domain order carries no autofill meaning, so a
// reorder-only resubmit is a no-op: it must not bump the revision,
// notify clients, write an audit row, or burn a step-up code.
function canonicalDomainSettings(settings: {
  equivalentDomains: string[][];
  customEquivalentDomains: Array<{ id: string; domains: string[]; excluded: boolean }>;
  excludedGlobalEquivalentDomains: number[];
}): string {
  const groups = settings.equivalentDomains
    .map((group) => [...group].sort())
    .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b), 'en'));
  const rules = settings.customEquivalentDomains
    .map((rule) => ({ id: rule.id, domains: [...rule.domains].sort(), excluded: rule.excluded }))
    .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b), 'en'));
  const excluded = [...settings.excludedGlobalEquivalentDomains].sort((a, b) => a - b);
  return JSON.stringify([groups, rules, excluded]);
}

// deep37440 B4: camelCase/PascalCase (and excluded/global) alias
// spellings of one field must agree SEMANTICALLY — compared after
// normalization, so order/casing/www noise that normalization
// erases passes, while a genuinely different second spelling is a
// 400 instead of being silently shadowed by firstPresent. Inner
// rule aliases (domains/Domains, id/Id, excluded/Excluded,
// type/Type) get the same rule.
function domainAliasConflict(payload: Record<string, unknown>): string | null {
  const present = (keys: string[]) => keys.filter(
    (key) => Object.prototype.hasOwnProperty.call(payload, key));
  const groups: Array<[string, string[], (value: unknown) => string]> = [
    ['equivalentDomains', ['equivalentDomains', 'EquivalentDomains'],
      equivalentDomainGroupsSemanticKey],
    ['customEquivalentDomains', ['customEquivalentDomains', 'CustomEquivalentDomains'],
      customEquivalentDomainsSemanticKey],
    ['excludedGlobalEquivalentDomains', [
      'excludedGlobalEquivalentDomains', 'ExcludedGlobalEquivalentDomains',
      'globalEquivalentDomains', 'GlobalEquivalentDomains',
    ], excludedGlobalTypesSemanticKey],
  ];
  for (const [field, keys, semanticKey] of groups) {
    const keysPresent = present(keys);
    if (keysPresent.length < 2) continue;
    const first = semanticKey(payload[keysPresent[0]]);
    if (keysPresent.slice(1).some((key) => semanticKey(payload[key]) !== first)) {
      return field;
    }
  }
  const passwordKeys = present(['masterPasswordHash', 'MasterPasswordHash']);
  if (passwordKeys.length > 1) {
    const values = passwordKeys.map((key) => {
      const value = payload[key];
      return typeof value === 'string' ? value.trim() : null;
    });
    if (values.some((value) => value !== values[0])) return 'masterPasswordHash';
  }
  // Inner aliases inside custom rules and global entries.
  for (const key of present(['customEquivalentDomains', 'CustomEquivalentDomains'])) {
    const rules = payload[key];
    if (!Array.isArray(rules)) continue;
    for (const item of rules) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const record = item as Record<string, unknown>;
      if ('domains' in record && 'Domains' in record
        && equivalentDomainGroupsSemanticKey([record.domains])
          !== equivalentDomainGroupsSemanticKey([record.Domains])) {
        return 'customEquivalentDomains.domains';
      }
      if ('id' in record && 'Id' in record
        && String(record.id ?? '').trim() !== String(record.Id ?? '').trim()) {
        return 'customEquivalentDomains.id';
      }
      if ('excluded' in record && 'Excluded' in record
        && (record.excluded === true) !== (record.Excluded === true)) {
        return 'customEquivalentDomains.excluded';
      }
    }
  }
  for (const key of present([
    'excludedGlobalEquivalentDomains', 'ExcludedGlobalEquivalentDomains',
    'globalEquivalentDomains', 'GlobalEquivalentDomains',
  ])) {
    const entries = payload[key];
    if (!Array.isArray(entries)) continue;
    for (const item of entries) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const record = item as Record<string, unknown>;
      if ('type' in record && 'Type' in record && record.type !== record.Type) {
        return 'globalEquivalentDomains.type';
      }
      if ('excluded' in record && 'Excluded' in record
        && (record.excluded === true) !== (record.Excluded === true)) {
        return 'globalEquivalentDomains.excluded';
      }
    }
  }
  return null;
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
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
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
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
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
  // deep37440 B4: every alias spelling present must be an array —
  // a non-array second spelling was silently shadowed.
  for (const key of [
    'equivalentDomains', 'EquivalentDomains',
    'customEquivalentDomains', 'CustomEquivalentDomains',
    'excludedGlobalEquivalentDomains', 'ExcludedGlobalEquivalentDomains',
    'globalEquivalentDomains', 'GlobalEquivalentDomains',
  ]) {
    if (Object.prototype.hasOwnProperty.call(payload, key)
      && payload[key] !== undefined && !Array.isArray(payload[key])) {
      return errorResponse(`${key} must be an array`, 400);
    }
  }
  // deep120240 batchB: live strictness (snake/variant keys,
  // non-boolean excluded, unnormalizable or under-two groups,
  // over-cap lists, unknown global types, equivalent/custom
  // active-group disagreement) before password/step-up.
  const liveError = liveDomainSettingsError(payload);
  if (liveError) return errorResponse(liveError, 400);
  const aliasConflict = domainAliasConflict(payload);
  if (aliasConflict) {
    return errorResponse(`Conflicting values for ${aliasConflict}`, 400);
  }
  // deep37440 B5: duplicate custom group with conflicting
  // excluded flags is refused here (normalizer resolves stored
  // copies excluded-wins).
  const customForConflict = firstPresent(payload, [
    'customEquivalentDomains', 'CustomEquivalentDomains']);
  if (hasCustomEquivalentDomainExcludedConflict(customForConflict)) {
    return errorResponse(
      'Conflicting excluded values for a custom equivalent domain group', 400);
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
  // deep115440: fields the payload omits are merged from the
  // LATEST stored settings after proof (below), not only from
  // this pre-proof snapshot — a concurrent update landing during
  // proof must not be silently reverted by a partial update.
  // Provided fields keep last-writer-wins.
  const customOmitted = customEquivalentDomainsRaw === undefined
    && equivalentDomainsRaw === undefined;
  const excludedOmitted = excludedGlobalEquivalentDomainsRaw === undefined;
  let customEquivalentDomains = customEquivalentDomainsRaw === undefined
    ? (equivalentDomainsRaw === undefined
        ? current.customEquivalentDomains
        : normalizeCustomEquivalentDomains(normalizeEquivalentDomains(equivalentDomainsRaw)))
    : normalizeCustomEquivalentDomains(customEquivalentDomainsRaw);
  let equivalentDomains = customRulesToActiveEquivalentDomains(customEquivalentDomains);
  let excludedGlobalEquivalentDomains = excludedGlobalEquivalentDomainsRaw === undefined
    ? current.excludedGlobalEquivalentDomains
    : normalizeExcludedGlobalTypes(excludedGlobalEquivalentDomainsRaw);
  // deep2760: a normalized no-op saves nothing, bumps nothing,
  // audits nothing — and, compared before step-up, burns no
  // one-time code. (Password above still gates the route.)
  // deep37440 G-M1: the comparison is canonical across all three
  // groups, so a reorder-only resubmit is also a no-op.
  if (canonicalDomainSettings({
    equivalentDomains, customEquivalentDomains, excludedGlobalEquivalentDomains,
  }) === canonicalDomainSettings(current)) {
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
  const domainQuotaExceeded = async (): Promise<boolean> => {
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
    return exceedsVaultDataQuota(existingBytes, [newRowBytes]);
  };
  if (await domainQuotaExceeded()) {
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
  // deep115440: merge omitted fields from the latest stored
  // settings and recompute the derived equivalentDomains, so a
  // concurrent change to an omitted field survives this partial
  // update instead of being reverted to the pre-proof snapshot.
  const latest = await storage.getUserDomainSettings(userId);
  if (customOmitted) customEquivalentDomains = latest.customEquivalentDomains;
  if (excludedOmitted) {
    excludedGlobalEquivalentDomains = latest.excludedGlobalEquivalentDomains;
  }
  equivalentDomains = customRulesToActiveEquivalentDomains(customEquivalentDomains);
  // deep37440 G-M1: a concurrent update during proof may have
  // already landed exactly these rules; writing again would bump,
  // notify and audit a change that is no longer a change.
  if (canonicalDomainSettings({
    equivalentDomains, customEquivalentDomains, excludedGlobalEquivalentDomains,
  }) === canonicalDomainSettings(latest)) {
    return attachRotatedRecoveryCode(jsonResponse(buildDomainsResponse(
      latest.equivalentDomains,
      latest.customEquivalentDomains,
      latest.excludedGlobalEquivalentDomains
    )), stepUpResult);
  }
  // deep115440: the merged row can be larger than the pre-proof
  // one (concurrent omitted field grew); re-check quota against
  // current usage before writing, same measure as above.
  if (await domainQuotaExceeded()) {
    return attachRotatedRecoveryCode(
      errorResponse(VAULT_DATA_QUOTA_ERROR, 413), stepUpResult);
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
  const [saveResult, bumpResult] = await env.DB.batch([
    env.DB.prepare(
      'INSERT INTO domain_settings(user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at) ' +
      // Stamp predicate bound to the proof-verified snapshot
      // (freshActorAfterProof above): this upsert has no CAS of
      // its own, so a rotation/password change committing
      // between the freshness check and this batch must refuse
      // the stale-proof write instead of landing it after the
      // stamp moved. The bump below is conditional on the write.
      // A null/empty stamp (legacy row) skips the predicate,
      // like import.
      (user.securityStamp
        ? 'SELECT ?, ?, ?, ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) '
        : 'VALUES(?, ?, ?, ?, ?) ') +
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
      now,
      ...(user.securityStamp ? [userId, user.securityStamp] : [])
    ),
    env.DB.prepare(
      'INSERT INTO user_revisions(user_id, revision_date) SELECT ?, ? WHERE changes() > 0 ' +
      'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
      'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
      "THEN MAX(excluded.revision_date, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date)) " +
      'ELSE excluded.revision_date END ' +
      'RETURNING revision_date'
    ).bind(userId, now),
  ]);
  if (Number(saveResult?.meta?.changes ?? 0) < 1) {
    return attachRotatedRecoveryCode(
      errorResponse('Account changed during verification; retry', 409), stepUpResult);
  }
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
        !== JSON.stringify([latest.customEquivalentDomains, latest.excludedGlobalEquivalentDomains]),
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
