import type { AuditLog, Env } from '../types';
import { generateUUID } from '../utils/uuid';
import { StorageService } from './storage';

export type AuditLogCategory = 'auth' | 'security' | 'device' | 'data' | 'system';
export type AuditLogLevel = 'info' | 'warn' | 'error' | 'security';

export interface AuditEventInput {
  actorUserId?: string | null;
  action: string;
  category: AuditLogCategory;
  level?: AuditLogLevel;
  targetType?: string | null;
  targetId?: string | null;
  metadata?: Record<string, unknown> | null;
}

const SENSITIVE_KEY_RE = /(token|secret|password|key|hash|code|private)/i;
const MAX_METADATA_BYTES = 2048;
// Audit rows are attacker-influencable (device identifiers, user agents,
// paths): cap every stored string so one event cannot bloat the log or
// smuggle a multi-KB targetId past the metadata byte cap.
const MAX_TARGET_ID_LENGTH = 128;
const MAX_TARGET_TYPE_LENGTH = 64;
const MAX_METADATA_VALUE_LENGTH = 256;

function truncateAuditString(value: string | null | undefined, maxLength: number): string | null {
  if (value == null) return null;
  const text = String(value);
  return text.length > maxLength ? text.slice(0, maxLength) : text;
}
const AUDIT_CLEANUP_INTERVAL_MS = 6 * 60 * 60 * 1000;
const AUDIT_CLEANUP_PROBABILITY = 0.02;
const AUDIT_LOG_SETTINGS_KEY = 'audit.logs.settings.v1';
const DEFAULT_AUDIT_LOG_SETTINGS: AuditLogSettings = {
  retentionDays: 90,
  maxEntries: null,
};
let lastAuditCleanupAt = 0;

export interface AuditLogSettings {
  retentionDays: number | null;
  maxEntries: number | null;
}

const ALLOWED_METADATA_KEYS = new Set([
  'method',
  'path',
  'ip',
  'userAgent',
  'email',
  'targetEmail',
  'grantType',
  'webSession',
  'deviceIdentifier',
  'deviceType',
  'reason',
  'status',
  'verifyDevices',
  'changed',
  'removed',
  'updated',
  'deleted',
  'removedTrusted',
  'removedSessions',
  'removedDevices',
  'requested',
  'count',
  'requestedCount',
  'type',
  'folderId',
  'cipherId',
  'size',
  'users',
  'ciphers',
  'attachments',
  'skippedAttachments',
  'skippedReason',
  'replaceExisting',
  'provider',
  'prfStatus',
  'fileName',
  'fileBytes',
  'bytes',
  'compressedBytes',
  'includesAttachments',
  'destinationName',
  'destinationId',
  'destinationType',
  'destinationCount',
  'scheduledDestinationCount',
  'retentionDays',
  'maxEntries',
  'remotePath',
  'trigger',
  'prunedFileCount',
  'pruneError',
  'uploadVerificationAttempts',
  'error',
  'expiresInHours',
  // SHA-256 of the invite code (never the code itself).
  'inviteId',
  'checksumMismatchAccepted',
  'selfDelete',
  // deep1320: backup operation metadata actually emitted by the
  // backup handlers (counts/flags only, no secrets).
  'uploadVerificationMethod',
  'prunedAttachmentBlobCount',
  'pruneFailedFileCount',
  'pruneFailedAttachmentBlobCount',
  'sizeWarnings',
  'disabledScheduleCount',
  'reactivated',
  'operation',
  'source',
  'success',
  'enabled',
  'formatVersion',
  'pinPreviousSigner',
  'externalAttachmentCount',
  'legacyExternalAttachmentsWithoutHash',
  // deep2160: device trust update/revoke metadata actually emitted.
  'changedDevices',
  'cleared',
  // deep2520: invite lifecycle flag actually emitted.
  'used',
  // deep3120: boolean flags + backup-key descriptors actually
  // emitted (accounts key update, backup-v4 key registration).
  'updatedKey',
  'updatedPrivateKey',
  'updatedPublicKey',
  'sessionsRevoked',
  'kem',
  'publicKeyBytes',
  // deep3240: backup key descriptors actually emitted.
  'keyId',
  'previousKeyId',
  'pinnedPreviousSigner',
  // deep3600: signer reset pin-failure marker actually emitted.
  'pinFailed',
  // deep5520: profile/device/restore metadata actually emitted but
  // previously swallowed by the whitelist (booleans + warning count;
  // the device label is truncated/redacted like every string).
  'updatedName',
  'updatedMasterPasswordHint',
  'name',
  'restoreWarnings',
  'userKeyPreserved',
  'runtimeAuthStateCleared',
  // deep14640: login-success second-factor outcome actually
  // emitted (provider id + boolean trust flags, no token material).
  'twoFactorProvider',
  'passedByRememberToken',
  'rememberTokenPending',
  // deep122640 H1: retention-save prune outcome actually
  // emitted (count + batch-cap truncation flag); 'truncated'
  // also covers the audit-clear metadata that already sent it.
  'pruned',
  'truncated',
  // deep122640 C1: manual remote-backup delete index outcome.
  'indexUnregistered',
  'indexWarning',
  'rotatedCiphers',
  'rotatedFolders',
  'rotatedSends',
  'rotatedAttachments',
]);

// deep2520: boolean metadata keys keep only real booleans. A
// string/number under one of these keys ("false", 1) read back as
// truthy in log viewers and misstates what happened.
const BOOLEAN_METADATA_KEYS = new Set([
  'webSession',
  'verifyDevices',
  'replaceExisting',
  'includesAttachments',
  'checksumMismatchAccepted',
  'selfDelete',
  'success',
  'enabled',
  'pinPreviousSigner',
  // deep37440 C-L1: legacyExternalAttachmentsWithoutHash is a
  // count, not a boolean — listing it here dropped it from audit.
  'reactivated',
  'used',
  'updatedKey',
  'updatedPrivateKey',
  'updatedPublicKey',
  'sessionsRevoked',
  'pinnedPreviousSigner',
  'pinFailed',
  'updatedName',
  'updatedMasterPasswordHint',
  'userKeyPreserved',
  'runtimeAuthStateCleared',
  // deep14640: boolean-enforced, so the 'token' substring in
  // these names does not trip the sensitive-key drop.
  'passedByRememberToken',
  'rememberTokenPending',
  // deep122640 H1/C1: boolean-enforced outcome flags.
  'truncated',
  'indexUnregistered',
]);

const AUDIT_RETENTION_DAY_OPTIONS = [7, 30, 90, 180, 365] as const;
const AUDIT_MAX_ENTRY_OPTIONS = [1_000, 5_000, 10_000, 50_000] as const;

function isUnlimitedAuditValue(value: unknown): boolean {
  return value === null || value === 0 || value === '0' || value === 'forever' || value === 'unlimited';
}

function normalizePositiveInteger(value: unknown, allowed: readonly number[]): number | null {
  if (value === null || value === 0 || value === '0' || value === 'forever' || value === 'unlimited') return null;
  const parsed = Math.floor(Number(value));
  return allowed.includes(parsed) ? parsed : null;
}

export function normalizeAuditLogSettings(value: unknown): AuditLogSettings {
  const input = value && typeof value === 'object' ? value as Record<string, unknown> : {};
  const retentionDays = normalizePositiveInteger(input.retentionDays, AUDIT_RETENTION_DAY_OPTIONS);
  const maxEntries = normalizePositiveInteger(input.maxEntries, AUDIT_MAX_ENTRY_OPTIONS);

  if (retentionDays) return { retentionDays, maxEntries: null };
  if (maxEntries) return { retentionDays: null, maxEntries };
  if (isUnlimitedAuditValue(input.retentionDays)) {
    return { retentionDays: null, maxEntries: null };
  }
  if (isUnlimitedAuditValue(input.maxEntries)) {
    return { retentionDays: null, maxEntries: null };
  }

  return {
    ...DEFAULT_AUDIT_LOG_SETTINGS,
  };
}

// Strict input check for the admin save endpoint: a present field must
// be one of the offered options (or an unlimited marker). Without this,
// an invalid value silently normalized to the 90-day default and pruned
// logs the admin never asked to prune. Returns an error message or null.
export function validateAuditLogSettingsInput(value: unknown): string | null {
  const input = value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
  if (!input) return 'Invalid audit log settings';
  const check = (field: string, allowed: readonly number[]): string | null => {
    if (!(field in input) || input[field] === undefined) return null;
    const raw = input[field];
    if (isUnlimitedAuditValue(raw)) return null;
    const parsed = typeof raw === 'number' || typeof raw === 'string' ? Number(raw) : NaN;
    return Number.isInteger(parsed) && allowed.includes(parsed)
      ? null
      : `Invalid ${field}: expected one of ${allowed.join(', ')} or unlimited`;
  };
  const retentionError = check('retentionDays', AUDIT_RETENTION_DAY_OPTIONS);
  if (retentionError) return retentionError;
  const maxEntriesError = check('maxEntries', AUDIT_MAX_ENTRY_OPTIONS);
  if (maxEntriesError) return maxEntriesError;
  // The two caps are alternatives, not a combination: normalize would
  // keep retentionDays and silently drop maxEntries, so a request
  // setting both positive values must be rejected, not half-applied.
  // (One positive value plus an unlimited marker for the other is
  // unambiguous and stays accepted.)
  const isPositiveOption = (field: string, allowed: readonly number[]): boolean => {
    const raw = input[field];
    const parsed = typeof raw === 'number' || typeof raw === 'string' ? Number(raw) : NaN;
    return Number.isInteger(parsed) && allowed.includes(parsed);
  };
  if (isPositiveOption('retentionDays', AUDIT_RETENTION_DAY_OPTIONS)
    && isPositiveOption('maxEntries', AUDIT_MAX_ENTRY_OPTIONS)) {
    return 'Invalid audit log settings: retentionDays and maxEntries cannot both be set';
  }
  if (!('retentionDays' in input) && !('maxEntries' in input)) {
    return 'Invalid audit log settings: retentionDays or maxEntries is required';
  }
  return null;
}

export function auditRequestMetadata(request: Request): Record<string, unknown> {
  const url = new URL(request.url);
  return {
    method: request.method,
    // deep1320: the invite code/id in the path is a bearer secret;
    // never land it in the audit log.
    path: url.pathname.replace(/^(\/api\/admin\/invites)\/[^/]+/, '$1/[redacted]'),
    // Only CF-Connecting-IP is trustworthy; X-Forwarded-For is
    // client-spoofable and must not land in the audit log as fact.
    ip: request.headers.get('CF-Connecting-IP') || null,
    userAgent: request.headers.get('User-Agent') || null,
  };
}

// deep1440: metadata values are attacker-influencable (paths, remote
// paths, error strings): strip URL userinfo/query/fragment and
// redact ID-looking path segments before anything is stored.
export function redactAuditMetadataValue(value: string): string {
  let out = value.replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^/@\s]+@/g, '$1[redacted]@');
  out = out.replace(/([?#])[^\s]*/g, '');
  out = out.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '[redacted]');
  out = out.replace(/\b[0-9a-f]{32,}\b/gi, '[redacted]');
  out = out.split('/').map((segment) => {
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)) return '[redacted]';
    if (/^[0-9a-f]{32,}$/i.test(segment)) return '[redacted]';
    if (/^[A-Za-z0-9_-]{40,}$/.test(segment) && /[0-9]/.test(segment) && /[A-Za-z]/.test(segment)) return '[redacted]';
    return segment;
  }).join('/');
  return out;
}

function sanitizeMetadata(
  metadata: Record<string, unknown>,
  truncation: { truncated: boolean }
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (!ALLOWED_METADATA_KEYS.has(key)) continue;
    if (value === undefined || value === null || value === '') continue;
    // deep3120: exact safe keys whose names merely contain a
    // sensitive substring — boolean-enforced flags, a byte count
    // and a KEM algorithm id, never key material.
    if (SENSITIVE_KEY_RE.test(key)
      && !BOOLEAN_METADATA_KEYS.has(key)
      && key !== 'kem' && key !== 'publicKeyBytes'
      // deep37440 C-L1: a count of hash-less blobs, not hash material.
      && key !== 'legacyExternalAttachmentsWithoutHash'
      && key !== 'keyId' && key !== 'previousKeyId') continue;
    if (Array.isArray(value)) {
      clean[key] = value.length;
      continue;
    }
    if (typeof value === 'object') continue;
    if (BOOLEAN_METADATA_KEYS.has(key)) {
      if (typeof value === 'boolean') clean[key] = value;
      continue;
    }
    if (typeof value === 'number') {
      if (Number.isFinite(value)) clean[key] = value;
      continue;
    }
    if (typeof value === 'boolean') {
      clean[key] = value;
      continue;
    }
    // deep2520: inviteId is already a SHA-256 of the code; the
    // generic 32+-hex redaction erased it entirely, breaking
    // create/register/delete correlation. Keep it only in its
    // exact 64-hex shape, redact anything else under the key.
    if (key === 'inviteId' && typeof value === 'string'
      && /^[0-9a-f]{64}$/i.test(value)) {
      clean[key] = value.toLowerCase();
      continue;
    }
    // deep3240: key ids are SHA-256 fingerprints, kept only in exact
    // 64-hex shape like inviteId; anything else is dropped.
    if ((key === 'keyId' || key === 'previousKeyId')
      && typeof value === 'string') {
      if (/^[0-9a-f]{64}$/i.test(value)) clean[key] = value.toLowerCase();
      continue;
    }
    // deep3240: truncate before redacting (bounded regex work on
    // attacker-sized strings; the kept prefix is half the cap, so a
    // secret split at the truncation boundary is never stored).
    // deep127440 A5: a value cut by the cap is flagged via
    // truncated:true on the row (buildAuditLog) instead of
    // reading back as the complete value.
    if (typeof value === 'string') {
      const redacted = redactAuditMetadataValue(
        value.slice(0, MAX_METADATA_VALUE_LENGTH * 2));
      if (value.length > MAX_METADATA_VALUE_LENGTH
        || redacted.length > MAX_METADATA_VALUE_LENGTH) {
        truncation.truncated = true;
      }
      clean[key] = redacted.slice(0, MAX_METADATA_VALUE_LENGTH);
    } else {
      clean[key] = value;
    }
  }
  return clean;
}

export async function getAuditLogSettings(storage: StorageService): Promise<AuditLogSettings> {
  return (await readAuditLogSettings(storage)).settings;
}

// Settings plus the exact stored config value they were derived
// from (null = no row stored), so a prune can bind its DELETEs to
// that value (deep4320).
async function readAuditLogSettings(
  storage: StorageService
): Promise<{ settings: AuditLogSettings; raw: string | null }> {
  const raw = await storage.getConfigValue(AUDIT_LOG_SETTINGS_KEY);
  // No setting stored yet: the 90-day default applies.
  if (raw === null) return { settings: { ...DEFAULT_AUDIT_LOG_SETTINGS }, raw };
  try {
    const parsed: unknown = JSON.parse(raw);
    // deep2880: a present but corrupt/illegal setting must not fall
    // back to the 90-day default and prune logs nobody asked to
    // prune. Report unlimited (no retention prune) until an admin
    // re-saves valid settings; the maintenance sweep's per-actor
    // 50,000-entry hard ceiling still applies either way.
    if (validateAuditLogSettingsInput(parsed) !== null) {
      return { settings: { retentionDays: null, maxEntries: null }, raw };
    }
    return { settings: normalizeAuditLogSettings(parsed), raw };
  } catch {
    return { settings: { retentionDays: null, maxEntries: null }, raw };
  }
}

export interface AuditRetentionPruneResult {
  pruned: number;
  truncated: boolean;
}

export interface SaveAuditLogSettingsResult extends AuditLogSettings {
  pruned: number;
  truncated: boolean;
}

export async function saveAuditLogSettings(
  storage: StorageService, settings: AuditLogSettings
): Promise<SaveAuditLogSettingsResult> {
  const normalized = normalizeAuditLogSettings(settings);
  const serialized = JSON.stringify(normalized);
  await storage.setConfigValue(AUDIT_LOG_SETTINGS_KEY, serialized);
  // deep1800/deep4320: a concurrent save may have replaced these
  // settings between our write and the prune; pruning with our
  // stale (maybe tighter) retention would delete rows the newer
  // settings keep. The prune DELETEs themselves re-check the
  // stored value is still exactly ours — the newer save prunes
  // with its own settings.
  // deep122640 H1: the prune outcome rides back to the caller —
  // a batch-capped (truncated) prune must not read as retention
  // fully applied.
  const { pruned, truncated } = await applyAuditLogRetention(
    storage, normalized, serialized);
  return { ...normalized, pruned, truncated };
}

export async function applyAuditLogRetention(
  storage: StorageService,
  settings?: AuditLogSettings,
  expectedConfigValue?: string | null
): Promise<AuditRetentionPruneResult> {
  // Sweep / after-write path: read settings and the raw value they
  // came from together, then guard every prune batch on it, so a
  // save landing mid-prune stops the remaining batches.
  const current = settings
    ? {
      settings,
      raw: expectedConfigValue === undefined
        ? await storage.getConfigValue(AUDIT_LOG_SETTINGS_KEY)
        : expectedConfigValue,
    }
    : await readAuditLogSettings(storage);
  const guard = { key: AUDIT_LOG_SETTINGS_KEY, value: current.raw };
  let pruned = 0;
  let truncated = false;
  if (current.settings.retentionDays) {
    const before = new Date(Date.now() - current.settings.retentionDays * 24 * 60 * 60 * 1000).toISOString();
    const result = await storage.pruneAuditLogsWithStatus(before, guard);
    pruned += result.pruned;
    truncated = truncated || result.truncated;
  }
  if (current.settings.maxEntries) {
    const result = await storage.pruneAuditLogsToMaxWithStatus(
      current.settings.maxEntries, guard);
    pruned += result.pruned;
    truncated = truncated || result.truncated;
  }
  return { pruned, truncated };
}

async function maybePruneAuditLogs(storage: StorageService): Promise<void> {
  const now = Date.now();
  if (now - lastAuditCleanupAt < AUDIT_CLEANUP_INTERVAL_MS) return;
  if (Math.random() > AUDIT_CLEANUP_PROBABILITY) return;
  lastAuditCleanupAt = now;
  await applyAuditLogRetention(storage);
}

// Build the audit row without writing it, so delete handlers can
// batch the insert with the cipher write + revision bump instead
// of paying a separate sequential round trip after them.
export function buildAuditLog(event: AuditEventInput): AuditLog {
  // deep127440 A5: any cap cut — a metadata string, targetId or
  // targetType — surfaces as truncated:true in the stored
  // metadata; previously only the whole-metadata byte cap did,
  // so a cut value read back as complete.
  const truncation = { truncated: false };
  const metadata = sanitizeMetadata(event.metadata || {}, truncation);
  const targetType = truncateAuditString(event.targetType, MAX_TARGET_TYPE_LENGTH);
  const targetId = truncateAuditString(event.targetId, MAX_TARGET_ID_LENGTH);
  if ((event.targetType != null
      && String(event.targetType).length > MAX_TARGET_TYPE_LENGTH)
    || (event.targetId != null
      && String(event.targetId).length > MAX_TARGET_ID_LENGTH)) {
    truncation.truncated = true;
  }
  if (truncation.truncated) metadata.truncated = true;
  let metadataJson = JSON.stringify(metadata);
  if (new TextEncoder().encode(metadataJson).byteLength > MAX_METADATA_BYTES) {
    // deep3240: drop keys (largest first) until it fits instead of
    // discarding the whole metadata object.
    const kept: Record<string, unknown> = { ...metadata, truncated: true };
    const keysBySize = Object.keys(metadata).sort((a, b) =>
      JSON.stringify(metadata[b]).length - JSON.stringify(metadata[a]).length);
    for (const key of keysBySize) {
      if (new TextEncoder().encode(JSON.stringify(kept)).byteLength <= MAX_METADATA_BYTES) break;
      delete kept[key];
    }
    metadataJson = JSON.stringify(kept);
  }
  // deep37440 G-ML3: an overlong actor id becomes null, never a
  // truncated prefix — a prefix can collide with (and be read as)
  // a different real actor.
  const actorUserId = event.actorUserId == null ? null : String(event.actorUserId);
  return {
    id: generateUUID(),
    actorUserId: actorUserId && actorUserId.length <= MAX_TARGET_ID_LENGTH
      ? actorUserId : null,
    action: event.action,
    category: event.category,
    level: event.level || 'info',
    targetType,
    targetId,
    metadata: metadataJson,
    createdAt: new Date().toISOString(),
  };
}

export async function maybePruneAuditLogsAfterWrite(storage: StorageService): Promise<void> {
  try {
    await maybePruneAuditLogs(storage);
  } catch (error) {
    console.error('audit log prune failed', error);
  }
}

// Returns false when the row itself did not land (the sampled
// writer rolls its window back then); the opportunistic prune
// after a landed row is best-effort and never flips the result.
async function insertAuditEvent(storage: StorageService, event: AuditEventInput): Promise<boolean> {
  try {
    await storage.createAuditLog(buildAuditLog(event));
  } catch (error) {
    console.error('audit log write failed', error);
    return false;
  }
  await maybePruneAuditLogsAfterWrite(storage);
  return true;
}

export async function writeAuditEvent(storage: StorageService, event: AuditEventInput): Promise<void> {
  await insertAuditEvent(storage, event);
}

export async function safeWriteAuditEvent(env: Env, event: AuditEventInput): Promise<void> {
  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), event);
}

// High-volume, attacker-triggerable events (failed logins and the like)
// are sampled per key: the first event in a window is written at once,
// repeats inside the window are coalesced into a count carried by the
// next written event, and a forced event (e.g. the failure that trips
// a lockout) is always written. Sampling state is per-isolate memory,
// so a coalesced count can be lost if the isolate dies before the next
// event for that key; the first event of every window is never lost.
// The key table is hard-capped so distinct keys cannot grow it without
// bound. Callers key by action + target account (or a shared bucket for
// unknown accounts), never by attacker-controlled free text.
const AUDIT_SAMPLE_INTERVAL_MS = 60 * 1000;
const AUDIT_SAMPLE_MAX_KEYS = 512;
const auditSampleState = new Map<string, { lastWrittenAt: number; suppressed: number }>();

export interface AuditSampleOptions {
  intervalMs?: number;
  nowMs?: number;
  force?: boolean;
}

function pruneAuditSampleState(nowMs: number, intervalMs: number, keepKey: string): void {
  if (auditSampleState.size <= AUDIT_SAMPLE_MAX_KEYS) return;
  for (const [key, state] of auditSampleState) {
    if (key !== keepKey && nowMs - state.lastWrittenAt >= intervalMs) {
      auditSampleState.delete(key);
    }
  }
  // Still over the cap: evict oldest first (Map keeps insertion order,
  // refreshed on every write below).
  for (const key of auditSampleState.keys()) {
    if (auditSampleState.size <= AUDIT_SAMPLE_MAX_KEYS) break;
    if (key !== keepKey) auditSampleState.delete(key);
  }
}

export async function safeWriteAuditEventSampled(
  env: Env,
  event: AuditEventInput,
  sampleKey: string,
  options: AuditSampleOptions = {}
): Promise<boolean> {
  const intervalMs = options.intervalMs ?? AUDIT_SAMPLE_INTERVAL_MS;
  const nowMs = options.nowMs ?? Date.now();
  const state = auditSampleState.get(sampleKey);
  if (!options.force && state && nowMs - state.lastWrittenAt < intervalMs) {
    state.suppressed += 1;
    return false;
  }

  const count = (state?.suppressed ?? 0) + 1;
  // Claim the window synchronously, before awaiting the write, so a
  // concurrent burst in this isolate coalesces instead of all writing.
  const claimed = { lastWrittenAt: nowMs, suppressed: 0 };
  auditSampleState.delete(sampleKey);
  auditSampleState.set(sampleKey, claimed);
  pruneAuditSampleState(nowMs, intervalMs, sampleKey);

  let written = false;
  try {
    written = await insertAuditEvent(
      new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY),
      count > 1
        ? { ...event, metadata: { ...(event.metadata || {}), count } }
        : event);
  } catch {
    written = false;
  }
  if (!written) {
    // deep37440 G-ML3: the row never landed, so the claimed window
    // must not suppress the next event for a full interval and the
    // coalesced count must not vanish: roll the window back to the
    // previous write (or already-expired when there was none) and
    // record the whole count back into suppressed, plus any
    // repeats coalesced while the failed write was in flight. A
    // newer claim that already replaced ours keeps its window and
    // inherits the count.
    const current = auditSampleState.get(sampleKey);
    if (current === claimed) {
      auditSampleState.set(sampleKey, {
        lastWrittenAt: state ? state.lastWrittenAt : nowMs - intervalMs,
        suppressed: count + claimed.suppressed,
      });
    } else if (current) {
      current.suppressed += count;
    } else {
      auditSampleState.set(sampleKey, {
        lastWrittenAt: nowMs - intervalMs,
        suppressed: count + claimed.suppressed,
      });
    }
    return false;
  }
  return true;
}

// Test-only: forget sampling windows between cases.
export function resetAuditSamplingForTests(): void {
  auditSampleState.clear();
}
