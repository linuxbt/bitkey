import type { Env } from '../types';
import { isBlockedIpLiteral } from '../utils/ip-address';
import { StorageService } from './storage';
import {
  BackupSettingsKeyError,
  backupSettingsKeyLowEntropy,
  backupSettingsKeyReusedAcrossEncoding,
  decryptBackupSettingsRuntime,
  encryptBackupSettingsEnvelope,
  parseBackupSettingsEnvelope,
} from './backup-settings-crypto';
import {
  BACKUP_DEFAULT_INTERVAL_HOURS,
  BACKUP_DEFAULT_START_TIME,
  BACKUP_DEFAULT_TIMEZONE,
  type BackupDestinationConfig,
  type BackupDestinationRecord,
  type BackupDestinationType,
  type BackupRuntimeState,
  type BackupScheduleConfig,
  type BackupSettings,
  type S3BackupAddressingStyle,
  type S3BackupDestination,
  type WebDavBackupDestination,
  createBackupRandomId,
  createDefaultBackupDestinationName,
  createDefaultBackupScheduleConfig,
  createDefaultBackupSettings as createSharedDefaultBackupSettings,
} from '../../shared/backup-schema';

export const BACKUP_SETTINGS_CONFIG_KEY = 'backup.settings.v1';

export function isBackupConfigKey(key: string): boolean {
  return key === 'registered' || key === 'audit.logs.settings.v1' || key === BACKUP_SETTINGS_CONFIG_KEY;
}
const BACKUP_RUNTIME_CONFIG_KEY = 'backup.runtime.v1';
export const REDACTED_BACKUP_SECRET = '********';
const MAX_BACKUP_DESTINATIONS = 24;
// deep18240: WebDAV attachment sync spends one MKCOL per remotePath
// segment (plus the shared attachments dir) out of the 50-subrequest
// budget with 6 reserved and at least 2 left for blob work:
// 50 - 6 - (segments + 1) >= 2  =>  segments <= 41. Deeper paths
// could be saved but could never run attachment sync; reject them
// at save time instead. S3 rootPath has no per-segment requests
// and is not capped here.
export const MAX_WEBDAV_REMOTE_PATH_SEGMENTS = 41;

export type {
  BackupDestinationConfig,
  BackupDestinationRecord,
  BackupDestinationType,
  BackupRuntimeState,
  BackupScheduleConfig,
  BackupSettings,
  S3BackupAddressingStyle,
  S3BackupDestination,
  WebDavBackupDestination,
} from '../../shared/backup-schema';

export interface BackupSettingsInput {
  destinations?: unknown;
}

/**
 * Stored settings exist but cannot be decrypted with the current
 * BACKUP_SETTINGS_ENCRYPTION_KEY (key lost/rotated, or a legacy portable-only
 * value). There is no recovery layer: an administrator re-enters the provider
 * credentials, which overwrites the unreadable value.
 */
export class BackupSettingsUnreadableError extends Error {}

function defaultScheduleConfig(timezone: string = 'UTC'): BackupScheduleConfig {
  return { ...createDefaultBackupScheduleConfig(assertValidTimeZone(timezone)) };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function asTrimmedString(value: unknown): string {
  return String(value ?? '').trim();
}

/**
 * A backup root path is joined onto the destination base URL / object key.
 * A '.' or '..' segment (raw or percent-encoded) lets URL normalization
 * collapse the joined path outside the configured prefix — for S3 that
 * escapes the intended rootPath prefix, for WebDAV it walks above the
 * configured remote directory — so reject it at configuration time
 * instead of silently normalizing it away.
 */
export function assertSafeBackupRootPath(value: string, label: string): void {
  for (const segment of String(value || '').replace(/\\/g, '/').split('/')) {
    if (!segment) continue;
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      throw new Error(`${label} contains an invalid path segment`);
    }
    if (decoded === '.' || decoded === '..' || decoded.includes('/') || decoded.includes('\\')
      || /[\u0000-\u001F\u007F]/.test(decoded)) {
      throw new Error(`${label} must not contain '.' or '..' path segments`);
    }
  }
}

// deep1320: input length caps (real values are far below these).
function assertBackupFieldLength(value: string, label: string, max: number): void {
  if (value.length > max) throw new Error(`${label} must be ${max} characters or fewer`);
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any slash run.
function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return value.slice(0, end);
}

function normalizePath(value: unknown, label: string): string {
  const slashed = asTrimmedString(value).replace(/\\/g, '/');
  let pathStart = 0;
  while (pathStart < slashed.length && slashed[pathStart] === '/') pathStart += 1;
  const normalized = stripTrailingSlashes(slashed.slice(pathStart));
  assertBackupFieldLength(normalized, label, 1024);
  assertSafeBackupRootPath(normalized, label);
  return normalized;
}

function normalizeHostnameForPolicy(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function parseIpv4Address(hostname: string): number[] | null {
  const parts = hostname.split('.');
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => {
    if (!/^\d{1,3}$/.test(part)) return -1;
    const value = Number(part);
    return Number.isInteger(value) && value >= 0 && value <= 255 ? value : -1;
  });
  return octets.every((value) => value >= 0) ? octets : null;
}

function assertBackupEndpointHostAllowed(hostname: string, label: string): void {
  const normalized = normalizeHostnameForPolicy(hostname);
  if (!normalized) throw new Error(`${label} host is required`);
  if (
    normalized === 'localhost' ||
    normalized === 'localhost.localdomain' ||
    normalized.endsWith('.localhost.localdomain') ||
    normalized.endsWith('.localhost') ||
    normalized.endsWith('.local') ||
    normalized.endsWith('.home.arpa') ||
    normalized.endsWith('.internal') ||
    normalized.endsWith('.lan') ||
    normalized === 'metadata.google.internal' ||
    normalized === 'localtest.me' ||
    normalized.endsWith('.localtest.me') ||
    normalized === 'lvh.me' ||
    normalized.endsWith('.lvh.me') ||
    normalized === 'vcap.me' ||
    normalized.endsWith('.vcap.me') ||
    normalized === 'nip.io' ||
    normalized.endsWith('.nip.io') ||
    normalized === 'sslip.io' ||
    normalized.endsWith('.sslip.io') ||
    normalized === 'xip.io' ||
    normalized.endsWith('.xip.io')
  ) {
    throw new Error(`${label} host is not allowed`);
  }
  // IP literals go through the shared fail-closed classifier
  // (special-purpose ranges, embedded-IPv4 forms, default-deny
  // outside global unicast); hostnames are judged above.
  if (isBlockedIpLiteral(normalized) === true) {
    throw new Error(`${label} host is not allowed`);
  }
}

export function normalizeBackupEndpointUrl(value: string, label: string, allowedHosts?: string): string {
  assertBackupFieldLength(String(value || ''), label, 2048);
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${label} must start with https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not include credentials`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`${label} must not include query or fragment`);
  }
  assertBackupEndpointHostAllowed(parsed.hostname, label);
  // The icon proxy and stored-settings parser use only the URL safety checks.
  if (allowedHosts !== undefined) {
    const host = parsed.hostname.toLowerCase();
    if (parsed.port || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(host) || parseIpv4Address(host) ||
        !allowedHosts.split(',').some(entry => entry.trim().toLowerCase() === host)) {
      throw new Error(`${label} requires an exact HTTPS host on port 443 in BACKUP_ALLOWED_HOSTS`);
    }
  }
  return stripTrailingSlashes(parsed.toString());
}

export function s3BucketBaseUrl(config: S3BackupDestination): URL {
  const endpoint = new URL(normalizeBackupEndpointUrl(config.endpoint, 'S3 endpoint'));
  const bucket = config.bucket.trim();
  // deep2040: '.'/'..' as a path-style bucket segment is collapsed
  // by URL normalization, escaping the endpoint path prefix.
  if (bucket === '.' || bucket === '..') throw new Error('Invalid S3 bucket');
  if (config.addressingStyle === 'virtual-hosted-style' && bucket) {
    const name = bucket.toLowerCase();
    if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/.test(name)) throw new Error('Invalid S3 bucket hostname');
    if (endpoint.hostname !== name && !endpoint.hostname.startsWith(`${name}.`)) {
      endpoint.hostname = `${name}.${endpoint.hostname}`;
    }
    return endpoint;
  }
  return new URL(`${stripTrailingSlashes(endpoint.toString())}/${encodeURIComponent(bucket)}`);
}

function backupTarget(config: BackupDestinationConfig): string {
  if ('endpoint' in config) return config.endpoint ? s3BucketBaseUrl(config).href : '';
  return config.baseUrl;
}

export function allowedBackupOrigin(record: BackupDestinationRecord, allowedHosts: string | undefined): string {
  const target = backupTarget(record.destination);
  return new URL(normalizeBackupEndpointUrl(target, 'Backup destination', allowedHosts ?? '')).origin;
}

function assertValidTimeZone(timezone: string): string {
  assertBackupFieldLength(timezone, 'Backup timezone', 64);
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: timezone }).format(new Date());
    return timezone;
  } catch {
    throw new Error('Invalid backup timezone');
  }
}

// deep3000: only a real number or a plain decimal string counts —
// Number(true)=1, Number([5])=5, Number('0x10')=16 and
// Number('1e1')=10 must not silently become schedule values.
function parseStrictScheduleInteger(value: unknown): number | null {
  if (typeof value === 'number') return Number.isInteger(value) ? value : null;
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    return Number(value.trim());
  }
  return null;
}

function normalizeRetentionCount(value: unknown, fallback: number | null = 30): number | null {
  if (value === undefined) return fallback;
  if (value === null || (typeof value === 'string' && value.trim() === '')) return null;
  const count = parseStrictScheduleInteger(value);
  if (count === null || count < 1 || count > 1000) {
    throw new Error('Backup retention count must be between 1 and 1000');
  }
  return count;
}

function normalizeIntervalHours(value: unknown, fallback: number = BACKUP_DEFAULT_INTERVAL_HOURS): number {
  const raw = value === undefined || value === null || value === ''
    ? fallback : parseStrictScheduleInteger(value);
  // deep1560: legacy weekly/monthly schedules are 168/720 hours and
  // must stay saveable; the cap matches the monthly legacy value.
  if (raw === null || raw < 1 || raw > 720) {
    throw new Error('Backup interval hours must be between 1 and 720');
  }
  return raw;
}

function normalizeStartTime(value: unknown, fallback: string = BACKUP_DEFAULT_START_TIME): string {
  const raw = asTrimmedString(value) || fallback;
  const match = raw.match(/^(\d{1,2})(?::(\d{1,2}))?$/);
  if (!match) {
    throw new Error('Backup start time must be in HH:mm format');
  }
  const hour = Number(match[1]);
  const minute = Number(match[2] ?? '0');
  if (!Number.isInteger(hour) || !Number.isInteger(minute) || hour < 0 || hour > 23 || minute < 0 || minute > 59) {
    throw new Error('Backup start time must be in HH:mm format');
  }
  return `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;
}

function normalizeS3Destination(value: unknown, allowIncomplete = false): S3BackupDestination {
  const source = isPlainObject(value) ? value : {};
  const endpoint = asTrimmedString(source.endpoint);
  const bucket = asTrimmedString(source.bucket);
  const addressingStyleRaw = asTrimmedString(source.addressingStyle);
  const addressingStyle: S3BackupAddressingStyle =
    addressingStyleRaw === 'virtual-hosted-style' ? 'virtual-hosted-style' : 'path-style';
  const accessKeyId = asTrimmedString(source.accessKeyId);
  // deep1080: secrets are opaque — never trim (a trailing space may be
  // part of the credential); emptiness is judged on the trimmed form.
  const secretAccessKey = typeof source.secretAccessKey === 'string'
    ? source.secretAccessKey : String(source.secretAccessKey ?? '');
  const region = asTrimmedString(source.region) || 'auto';
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/i.test(region)) {
    throw new Error('S3 region is invalid');
  }
  assertBackupFieldLength(bucket, 'S3 bucket', 255);
  assertBackupFieldLength(accessKeyId, 'S3 access key', 512);
  assertBackupFieldLength(secretAccessKey, 'S3 secret key', 4096);
  const rootPath = normalizePath(source.rootPath, 'S3 root path');

  if (!allowIncomplete || endpoint) {
    if (!endpoint) throw new Error('S3 endpoint is required');
    normalizeBackupEndpointUrl(endpoint, 'S3 endpoint');
  }
  if (!allowIncomplete || bucket) {
    if (!bucket) throw new Error('S3 bucket is required');
  }
  if (!allowIncomplete || accessKeyId) {
    if (!accessKeyId) throw new Error('S3 access key is required');
  }
  if (!allowIncomplete || secretAccessKey) {
    if (!secretAccessKey.trim()) throw new Error('S3 secret key is required');
  }

  return {
    endpoint: endpoint ? normalizeBackupEndpointUrl(endpoint, 'S3 endpoint') : '',
    bucket,
    addressingStyle,
    region,
    accessKeyId,
    secretAccessKey,
    rootPath,
  };
}

function normalizeWebDavDestination(value: unknown, allowIncomplete = false, userInput = false): WebDavBackupDestination {
  const source = isPlainObject(value) ? value : {};
  const baseUrl = asTrimmedString(source.baseUrl);
  const username = asTrimmedString(source.username);
  const password = String(source.password ?? '');
  assertBackupFieldLength(username, 'WebDAV username', 512);
  assertBackupFieldLength(password, 'WebDAV password', 4096);
  const remotePath = normalizePath(source.remotePath, 'WebDAV remote path');
  // Save-time only (like the colon-username rule below): a stored
  // legacy path deeper than the cap still loads so the admin can
  // open the panel and shorten it; re-saving it is refused.
  if (userInput) {
    const segments = remotePath.split('/').filter(Boolean).length;
    if (segments > MAX_WEBDAV_REMOTE_PATH_SEGMENTS) {
      throw new Error(
        `WebDAV remote path must have at most ${MAX_WEBDAV_REMOTE_PATH_SEGMENTS} segments ` +
        `(got ${segments}); shorten the remote path so attachment sync fits the request budget`);
    }
  }

  if (!allowIncomplete || baseUrl) {
    if (!baseUrl) throw new Error('WebDAV server URL is required');
    normalizeBackupEndpointUrl(baseUrl, 'WebDAV server URL');
  }
  if (!allowIncomplete || username) {
    if (!username) throw new Error('WebDAV username is required');
  }
  // RFC 7617 Basic auth splits on the first colon, so a colon in the
  // username can never authenticate. Reject it on user input; stored or
  // restored legacy values still load (so the admin can open the panel
  // and fix them) and are refused at use time instead.
  if (userInput && username.includes(':')) {
    throw new Error('WebDAV username must not contain a colon');
  }
  if (!allowIncomplete || password) {
    if (!password) throw new Error('WebDAV password is required');
  }

  return {
    baseUrl: baseUrl ? normalizeBackupEndpointUrl(baseUrl, 'WebDAV server URL') : '',
    username,
    password,
    remotePath,
  };
}

function normalizeDestination(
  destinationType: BackupDestinationType,
  destination: unknown,
  allowIncomplete = false,
  userInput = false
): BackupDestinationConfig {
  if (destinationType === 's3') return normalizeS3Destination(destination, allowIncomplete);
  return normalizeWebDavDestination(destination, allowIncomplete, userInput);
}

function shouldPreserveBackupSecret(value: unknown): boolean {
  if (value === undefined || value === null) return true;
  const raw = String(value);
  return raw === '' || raw === REDACTED_BACKUP_SECRET;
}

function withPreservedDestinationSecret(
  destinationType: BackupDestinationType,
  inputDestination: unknown,
  previous: BackupDestinationRecord | undefined
): unknown {
  const source = isPlainObject(inputDestination) ? { ...inputDestination } : {};
  if (destinationType === 's3') {
    const previousDestination = previous?.type === 's3' ? previous.destination as S3BackupDestination : null;
    if (shouldPreserveBackupSecret(source.secretAccessKey)) {
      source.secretAccessKey = previousDestination?.secretAccessKey || '';
    }
  } else {
    const previousDestination = previous?.type === 'webdav' ? previous.destination as WebDavBackupDestination : null;
    if (shouldPreserveBackupSecret(source.password)) {
      source.password = previousDestination?.password || '';
    }
  }
  return source;
}

function normalizeRuntime(value: unknown): BackupRuntimeState {
  const source = isPlainObject(value) ? value : {};
  const asIso = (input: unknown): string | null => {
    const raw = asTrimmedString(input);
    if (!raw) return null;
    const date = new Date(raw);
    if (!Number.isFinite(date.getTime())) return null;
    // deep1800: a future runtime stamp (clock skew / tampered row)
    // would suppress due backups until that date; clamp to now
    // (small skew tolerated as-is).
    const nowMs = Date.now();
    // deep2280: clamping a far-future stamp to now re-consumes every
    // new slot forever; treat it as no record instead.
    return date.getTime() > nowMs + 5 * 60 * 1000 ? null : date.toISOString();
  };
  const asMaybeNumber = (input: unknown): number | null => {
    if (input === null || input === undefined || input === '') return null;
    const n = Number(input);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
  };
  return {
    lastAttemptAt: asIso(source.lastAttemptAt),
    // deep3000: only a real YYYY-MM-DD calendar date is kept.
    lastAttemptLocalDate: (() => {
      const raw = asTrimmedString(source.lastAttemptLocalDate);
      const match = raw.match(/^(\d{4})-(\d{2})-(\d{2})$/);
      if (!match) return null;
      const parsed = new Date(Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
      return parsed.getUTCFullYear() === Number(match[1])
        && parsed.getUTCMonth() === Number(match[2]) - 1
        && parsed.getUTCDate() === Number(match[3]) ? raw : null;
    })(),
    lastSuccessAt: asIso(source.lastSuccessAt),
    lastErrorAt: asIso(source.lastErrorAt),
    // Runtime strings are truncated, never rejected (legacy rows).
    lastErrorMessage: asTrimmedString(source.lastErrorMessage).slice(0, 1024) || null,
    lastUploadedFileName: asTrimmedString(source.lastUploadedFileName).slice(0, 512) || null,
    lastUploadedSizeBytes: asMaybeNumber(source.lastUploadedSizeBytes),
    lastUploadedDestination: asTrimmedString(source.lastUploadedDestination).slice(0, 1024) || null,
  };
}

/**
 * deep23040: a destination id repointed at a different place
 * (type / target / account / path) must not inherit the old
 * place's runtime: lastAttemptAt/lastSuccessAt would consume the
 * new destination's schedule slot and lastUploaded* would describe
 * a file that is not there. Credential rotation alone (secret /
 * password change, same account and path) is not a repoint and
 * keeps the runtime.
 */
export function isBackupDestinationRepointed(
  previous: BackupDestinationRecord,
  next: Pick<BackupDestinationRecord, 'type' | 'destination'>
): boolean {
  if (previous.type !== next.type) return true;
  if (next.type === 's3') {
    const prev = previous.destination as S3BackupDestination;
    const dest = next.destination as S3BackupDestination;
    return prev.endpoint !== dest.endpoint
      || prev.bucket !== dest.bucket
      || prev.accessKeyId !== dest.accessKeyId
      || (prev.region || 'auto') !== (dest.region || 'auto')
      || (prev.addressingStyle || 'path-style') !== (dest.addressingStyle || 'path-style')
      || (prev.rootPath || '') !== (dest.rootPath || '');
  }
  const prev = previous.destination as WebDavBackupDestination;
  const dest = next.destination as WebDavBackupDestination;
  return prev.baseUrl !== dest.baseUrl
    || prev.username !== dest.username
    || (prev.remotePath || '') !== (dest.remotePath || '');
}

function defaultDestinationName(type: BackupDestinationType, index: number): string {
  return createDefaultBackupDestinationName(type, index);
}

function getDestinationType(raw: unknown): BackupDestinationType {
  const value = asTrimmedString(raw);
  if (value === 'e3') return 's3';
  if (value === 's3' || value === 'webdav') return value;
  throw new Error('Backup destination type is invalid');
}

function normalizeDestinationRecord(
  input: unknown,
  previousById: Map<string, BackupDestinationRecord>,
  index: number,
  fallbackTimezone: string,
  userInput = false,
  storedSettings = false
): BackupDestinationRecord {
  if (!isPlainObject(input)) {
    throw new Error('Backup destination is invalid');
  }

  const id = asTrimmedString(input.id) || createBackupRandomId();
  assertBackupFieldLength(id, 'Backup destination id', 128);
  const type = getDestinationType(input.type);
  const previous = previousById.get(id);
  let runtime = previous?.runtime ? normalizeRuntime(previous.runtime) : normalizeRuntime(input.runtime);
  const name = asTrimmedString(input.name) || previous?.name || defaultDestinationName(type, index + 1);
  assertBackupFieldLength(name, 'Backup destination name', 200);
  const scheduleSource = isPlainObject(input.schedule) ? input.schedule : {};
  const previousSchedule = previous?.schedule || defaultScheduleConfig(fallbackTimezone);
  const retentionSource = Object.prototype.hasOwnProperty.call(scheduleSource, 'retentionCount')
    ? scheduleSource.retentionCount
    : previousSchedule.retentionCount;
  const schedule: BackupScheduleConfig = {
    // Strict boolean: a non-boolean (e.g. the string "false") falls
    // back to the previous value instead of truthiness-enabling.
    enabled: typeof scheduleSource.enabled === 'boolean'
      ? scheduleSource.enabled
      : previousSchedule.enabled,
    intervalHours: normalizeIntervalHours(
      scheduleSource.intervalHours ?? previousSchedule.intervalHours,
      previousSchedule.intervalHours || BACKUP_DEFAULT_INTERVAL_HOURS
    ),
    startTime: normalizeStartTime(
      scheduleSource.startTime ?? previousSchedule.startTime,
      previousSchedule.startTime || BACKUP_DEFAULT_START_TIME
    ),
    timezone: assertValidTimeZone(asTrimmedString(scheduleSource.timezone ?? previousSchedule.timezone) || fallbackTimezone || BACKUP_DEFAULT_TIMEZONE),
    retentionCount: normalizeRetentionCount(retentionSource, previousSchedule.retentionCount),
  };

  const destination = normalizeDestination(
    type,
    withPreservedDestinationSecret(type, input.destination, previous),
    !schedule.enabled,
    userInput
  );
  // New S3 destinations default to a dedicated prefix so retention pruning
  // never scans a shared bucket root. Existing destinations keep their
  // stored rootPath (including empty) so old backups stay discoverable;
  // stored-settings parsing has no previous record to compare against,
  // so it must not apply the new-destination default either.
  if (!storedSettings && !previous && type === 's3' && 'rootPath' in destination && !destination.rootPath) {
    destination.rootPath = 'bitkey';
  }
  if (previous?.type === type) {
    const source = isPlainObject(input.destination) ? input.destination : {};
    const preserved = 'endpoint' in destination
      ? destination.secretAccessKey && shouldPreserveBackupSecret(source.secretAccessKey)
      : destination.password && shouldPreserveBackupSecret(source.password);
    if (preserved) {
      const from = backupTarget(previous.destination);
      const to = backupTarget(destination);
      if (!from || !to || new URL(from).origin !== new URL(to).origin) {
        throw new Error('Re-enter the backup credentials when changing hosts');
      }
      // deep840: a preserved secret also binds to the account and
      // path it was entered for, not just the host.
      const prev = previous.destination as S3BackupDestination & WebDavBackupDestination;
      const next = destination as S3BackupDestination & WebDavBackupDestination;
      const accountChanged = 'endpoint' in destination
        // deep2160: region/addressingStyle are part of where the
        // preserved secret gets sent/signed for; changing either
        // re-enters credentials like an account change.
        ? prev.accessKeyId !== next.accessKeyId || prev.bucket !== next.bucket
          || (prev.region || 'auto') !== (next.region || 'auto')
          || (prev.addressingStyle || 'path-style') !== (next.addressingStyle || 'path-style')
        : prev.username !== next.username;
      const pathChanged = 'endpoint' in destination
        // deep1440: the preserved S3 secret binds to the full
        // endpoint URL, not only its origin.
        ? (prev.rootPath || '') !== (next.rootPath || '') || prev.endpoint !== next.endpoint
        : (prev.remotePath || '') !== (next.remotePath || '')
          || prev.baseUrl !== next.baseUrl;
      if (accountChanged || pathChanged) {
        throw new Error('Re-enter the backup credentials when changing account or path');
      }
    }
  }
  // deep23040: repointing this id resets its runtime (see
  // isBackupDestinationRepointed); the CAS save drops the stored
  // runtime entry for the same ids so the reset persists.
  if (previous && isBackupDestinationRepointed(previous, { type, destination })) {
    runtime = normalizeRuntime(null);
  }

  return {
    id,
    name,
    type,
    includeAttachments: typeof input.includeAttachments === 'boolean'
      ? input.includeAttachments
      : previous?.includeAttachments ?? false,
    destination,
    schedule,
    runtime,
  };
}

function parseLegacyBackupSettings(rawValue: Record<string, unknown>, fallbackTimezone: string): BackupSettings {
  const legacyFrequency = asTrimmedString(rawValue.frequency).toLowerCase();
  const intervalHours = legacyFrequency === 'weekly'
    ? 24 * 7
    : legacyFrequency === 'monthly'
      ? 24 * 30
      : BACKUP_DEFAULT_INTERVAL_HOURS;
  const destinationTypeRaw = asTrimmedString(rawValue.destinationType);
  const destinationType: BackupDestinationType =
    destinationTypeRaw === 'e3' || destinationTypeRaw === 's3' || destinationTypeRaw === 'webdav'
      ? getDestinationType(destinationTypeRaw)
      : 'webdav';
  const destination = {
    id: createBackupRandomId(),
    name: defaultDestinationName(destinationType, 1),
    type: destinationType,
    includeAttachments: false,
    destination: normalizeDestination(destinationType, rawValue.destination),
    schedule: {
      enabled: rawValue.enabled === true,
      intervalHours,
      startTime: BACKUP_DEFAULT_START_TIME,
      timezone: assertValidTimeZone(asTrimmedString(rawValue.timezone) || fallbackTimezone || BACKUP_DEFAULT_TIMEZONE),
      retentionCount: 30,
    },
    runtime: normalizeRuntime(rawValue.runtime),
  } satisfies BackupDestinationRecord;

  return {
    destinations: [destination],
  };
}

function parseDestinations(
  rawDestinations: unknown,
  previousById: Map<string, BackupDestinationRecord>,
  fallbackTimezone: string,
  userInput = false,
  storedSettings = false
): BackupDestinationRecord[] {
  if (!Array.isArray(rawDestinations)) {
    throw new Error('Backup destinations are invalid');
  }
  if (rawDestinations.length > MAX_BACKUP_DESTINATIONS) {
    throw new Error(`You can save up to ${MAX_BACKUP_DESTINATIONS} backup destinations`);
  }

  const destinations = rawDestinations.map((entry, index) => normalizeDestinationRecord(entry, previousById, index, fallbackTimezone, userInput, storedSettings));
  const ids = new Set<string>();
  for (const destination of destinations) {
    if (ids.has(destination.id)) {
      throw new Error('Backup destination ids must be unique');
    }
    ids.add(destination.id);
  }
  return destinations;
}

function mapDestinationsById(destinations: BackupDestinationRecord[]): Map<string, BackupDestinationRecord> {
  return new Map(destinations.map((destination) => [destination.id, destination]));
}

function stripRuntimeFromSettings(settings: BackupSettings): BackupSettings {
  return {
    destinations: settings.destinations.map((destination) => ({
      ...destination,
      runtime: normalizeRuntime(null),
    })),
  };
}

function serializeRuntimeState(settings: BackupSettings): string {
  return JSON.stringify({
    version: 1,
    destinations: Object.fromEntries(
      settings.destinations.map((destination) => [destination.id, normalizeRuntime(destination.runtime)])
    ),
  });
}

async function loadBackupRuntimeStates(storage: StorageService): Promise<Map<string, BackupRuntimeState>> {
  const raw = await storage.getConfigValue(BACKUP_RUNTIME_CONFIG_KEY);
  if (!raw) return new Map();
  try {
    const parsed = JSON.parse(raw) as { destinations?: Record<string, unknown> };
    const entries = Object.entries(parsed.destinations || {})
      .filter(([id]) => !!asTrimmedString(id))
      .map(([id, runtime]) => [id, normalizeRuntime(runtime)] as const);
    return new Map(entries);
  } catch {
    return new Map();
  }
}

// deep3600: runtime rows only ever grew — deleting a destination
// left its runtime entry behind forever, and every later runtime
// update carried the dead ids along. Prune entries whose id is not
// a current destination. Surviving entries are kept byte-for-byte
// (not re-normalized), and the CAS retry re-reads before writing so
// a concurrent run's runtime update for a surviving destination is
// never clobbered. No stale ids means no write at all.
async function pruneStaleBackupRuntimeStates(
  storage: StorageService,
  currentDestinationIds: ReadonlySet<string>,
  // deep23040: ids repointed by this save — their stored runtime
  // describes the old destination and is dropped the same way.
  resetDestinationIds: ReadonlySet<string> = new Set()
): Promise<void> {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const raw = await storage.getConfigValue(BACKUP_RUNTIME_CONFIG_KEY);
    if (!raw) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return;
    }
    if (!isPlainObject(parsed) || !isPlainObject(parsed.destinations)) return;
    const staleIds = Object.keys(parsed.destinations)
      .filter((id) => !currentDestinationIds.has(id) || resetDestinationIds.has(id));
    if (!staleIds.length) return;
    const destinations = { ...parsed.destinations };
    for (const id of staleIds) delete destinations[id];
    const written = await storage.compareAndSwapConfigValue(
      BACKUP_RUNTIME_CONFIG_KEY,
      raw,
      JSON.stringify({ ...parsed, destinations })
    );
    if (written) return;
  }
}

function mergeRuntimeStates(settings: BackupSettings, runtimes: Map<string, BackupRuntimeState>): BackupSettings {
  return {
    destinations: settings.destinations.map((destination) => ({
      ...destination,
      runtime: runtimes.get(destination.id) || normalizeRuntime(destination.runtime),
    })),
  };
}

export function getDefaultBackupSettings(timezone: string = 'UTC'): BackupSettings {
  return createSharedDefaultBackupSettings(assertValidTimeZone(timezone));
}

export function parseBackupSettings(raw: string | null, fallbackTimezone: string = 'UTC'): BackupSettings {
  if (!raw) return getDefaultBackupSettings(fallbackTimezone);
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (Array.isArray(parsed.destinations)) {
      const globalTimezone = assertValidTimeZone(asTrimmedString(parsed.timezone) || fallbackTimezone || BACKUP_DEFAULT_TIMEZONE);
      const globalEnabled = parsed.enabled === true;
      const activeDestinationIdRaw = asTrimmedString(parsed.activeDestinationId);
      const globalFrequency = asTrimmedString(parsed.frequency).toLowerCase();
      const globalIntervalHours = globalFrequency === 'weekly'
        ? 24 * 7
        : globalFrequency === 'monthly'
          ? 24 * 30
          : BACKUP_DEFAULT_INTERVAL_HOURS;
      const previousById = new Map<string, BackupDestinationRecord>();
      const normalizedEntries = (parsed.destinations as unknown[]).map((entry) => {
        if (!isPlainObject(entry)) return entry;
        if (isPlainObject(entry.schedule)) return entry;
        const entryId = asTrimmedString(entry.id);
        const scheduleEnabled = globalEnabled && (!activeDestinationIdRaw || entryId === activeDestinationIdRaw);
        return {
          ...entry,
          schedule: {
            enabled: scheduleEnabled,
            intervalHours: globalIntervalHours,
            startTime: BACKUP_DEFAULT_START_TIME,
            timezone: globalTimezone,
            retentionCount: 30,
          },
        };
      });
      return {
        destinations: parseDestinations(normalizedEntries, previousById, fallbackTimezone, false, true),
      };
    }
    return parseLegacyBackupSettings(parsed, fallbackTimezone);
  } catch {
    throw new Error('Stored backup settings are invalid');
  }
}

export function normalizeBackupSettingsInput(
  input: BackupSettingsInput,
  previous: BackupSettings,
  allowedHosts: string | undefined
): BackupSettings {
  if (!isPlainObject(input)) {
    throw new Error('Backup settings payload is invalid');
  }

  const previousById = mapDestinationsById(previous.destinations);
  const rawDestinations = input.destinations ?? previous.destinations;
  const destinations = parseDestinations(rawDestinations, previousById, BACKUP_DEFAULT_TIMEZONE, true);
  for (const record of destinations) {
    const config = record.destination;
    if ('endpoint' in config ? config.endpoint : config.baseUrl) allowedBackupOrigin(record, allowedHosts);
  }

  return {
    destinations,
  };
}

export function serializeBackupSettings(settings: BackupSettings): string {
  return JSON.stringify(stripRuntimeFromSettings(settings));
}

export function redactBackupSettingsSecrets(settings: BackupSettings): BackupSettings {
  return {
    destinations: settings.destinations.map((destination) => {
      if (destination.type === 's3') {
        const config = destination.destination as S3BackupDestination;
        return {
          ...destination,
          destination: {
            ...config,
            secretAccessKey: config.secretAccessKey ? REDACTED_BACKUP_SECRET : '',
          },
        };
      }
      const config = destination.destination as WebDavBackupDestination;
      return {
        ...destination,
        destination: {
          ...config,
          password: config.password ? REDACTED_BACKUP_SECRET : '',
        },
      };
    }),
  };
}

async function replaceBackupSettings(db: D1Database, previous: string, encrypted: string): Promise<boolean> {
  const updated = await db.prepare('UPDATE config SET value = ? WHERE key = ? AND value = ?')
    .bind(encrypted, BACKUP_SETTINGS_CONFIG_KEY, previous).run();
  return !!updated.meta.changes;
}

/** A concurrent save/retire won the race; the caller should retry. */
export class BackupSettingsConflictError extends Error {
  constructor(message: string = 'Backup settings changed concurrently, retry') {
    super(message);
  }
}

export interface BackupSettingsSnapshot {
  settings: BackupSettings;
  /** Exact stored envelope the settings were read from (null when absent). */
  raw: string | null;
}

export const BACKUP_SETTINGS_LOCK_KEY = 'backup.settings.lock.v1';
const BACKUP_SETTINGS_LOCK_LEASE_MS = 30_000;
const BACKUP_SETTINGS_LOCK_WAIT_MS = 10_000;

/**
 * Serialize backup-settings saves against recovery-key retirement.
 *
 * The enable gate (\"no enabled schedule without an active hybrid key\") spans
 * two tables — the settings row in `config` and `backup_public_keys` — so a
 * compare-and-swap on the settings row alone cannot close the race where a
 * save passes the gate, retirement then disables schedules and retires the
 * key, and the save lands last re-enabling a schedule with no key. Holding
 * this D1-backed mutex across gate-check + save and across
 * validate + disable + retire makes the two operations atomic with respect
 * to each other. The lease only matters if a holder dies mid-operation;
 * normal holders finish in well under a second.
 */
export async function withBackupSettingsLock<T>(
  env: Env,
  fn: (assertLockHeld: () => Promise<void>) => Promise<T>
): Promise<T> {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL)').run();
  const token = crypto.randomUUID();
  const deadline = Date.now() + BACKUP_SETTINGS_LOCK_WAIT_MS;
  for (;;) {
    const value = JSON.stringify({ token, expiresAt: Date.now() + BACKUP_SETTINGS_LOCK_LEASE_MS });
    const inserted = await env.DB.prepare(
      'INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING'
    ).bind(BACKUP_SETTINGS_LOCK_KEY, value).run();
    if (inserted.meta.changes) break;
    const row = await env.DB.prepare('SELECT value FROM config WHERE key = ?')
      .bind(BACKUP_SETTINGS_LOCK_KEY).first<{ value: string }>();
    if (row) {
      let expiresAt = 0;
      try { expiresAt = Number(JSON.parse(row.value)?.expiresAt) || 0; } catch { /* steal malformed lock */ }
      if (expiresAt <= Date.now()) {
        const stolen = await env.DB.prepare('UPDATE config SET value = ? WHERE key = ? AND value = ?')
          .bind(value, BACKUP_SETTINGS_LOCK_KEY, row.value).run();
        if (stolen.meta.changes) break;
      }
    }
    if (Date.now() >= deadline) {
      throw new BackupSettingsConflictError('Backup settings are busy with a concurrent update, retry');
    }
    await new Promise((resolve) => setTimeout(resolve, 25 + Math.floor(Math.random() * 50)));
  }
  // The lease has no heartbeat: a holder running past it can be
  // stolen from, and the settings-row CAS alone does not close every
  // race (retirement that disables nothing leaves the envelope
  // unchanged). Callers re-check ownership right before saving.
  // deep127440 A6: the re-check also renews — CAS the row (exact
  // value match, token must still be ours) to a fresh full lease,
  // so the write that follows has the whole lease as margin
  // instead of whatever remained when the check ran. An expired
  // but unstolen row renews the same way: the steal path CASes on
  // the same exact value, so exactly one side wins and mutual
  // exclusion is preserved. A lost CAS (stolen/released row) or a
  // foreign token throws as before.
  const assertLockHeld = async (): Promise<void> => {
    const row = await env.DB.prepare('SELECT value FROM config WHERE key = ?')
      .bind(BACKUP_SETTINGS_LOCK_KEY).first<{ value: string }>();
    let held = false;
    try {
      held = !!row && JSON.parse(row.value)?.token === token;
    } catch { held = false; }
    if (!held || !row) {
      throw new BackupSettingsConflictError('Backup settings lock was lost during the update, retry');
    }
    const renewed = JSON.stringify({
      token,
      expiresAt: Date.now() + BACKUP_SETTINGS_LOCK_LEASE_MS,
    });
    const updated = await env.DB.prepare(
      'UPDATE config SET value = ? WHERE key = ? AND value = ?'
    ).bind(renewed, BACKUP_SETTINGS_LOCK_KEY, row.value).run();
    if (!updated.meta.changes) {
      throw new BackupSettingsConflictError('Backup settings lock was lost during the update, retry');
    }
  };
  try {
    return await fn(assertLockHeld);
  } finally {
    // Release only our own lease; if it expired and was stolen, the row now
    // carries another token and this delete matches nothing.
    const row = await env.DB.prepare('SELECT value FROM config WHERE key = ?')
      .bind(BACKUP_SETTINGS_LOCK_KEY).first<{ value: string }>().catch(() => null);
    if (row) {
      try {
        if (JSON.parse(row.value)?.token === token) {
          await env.DB.prepare('DELETE FROM config WHERE key = ? AND value = ?')
            .bind(BACKUP_SETTINGS_LOCK_KEY, row.value).run();
        }
      } catch { /* lease expiry cleans up */ }
    }
  }
}

async function readBackupSettingsSnapshot(
  storage: StorageService,
  env: Env,
  fallbackTimezone: string
): Promise<BackupSettingsSnapshot> {
  const raw = await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY);
  if (!raw) return { settings: getDefaultBackupSettings(fallbackTimezone), raw: null };

  const envelope = parseBackupSettingsEnvelope(raw);
  // deep1920: a plaintext (non-envelope) settings row is never
  // trusted on load. Accepting and auto-migrating it would let a
  // D1 write inject a backup destination past the envelope's
  // authentication. Signed-archive import has its own path.
  if (!envelope) {
    throw new BackupSettingsUnreadableError(
      'Backup settings are not in the encrypted envelope format; re-enter the provider credentials to overwrite them'
    );
  }
  let plaintext = raw;
  if (envelope) {
    try {
      plaintext = await decryptBackupSettingsRuntime(raw, env);
    } catch (error) {
      if (error instanceof BackupSettingsKeyError) throw error;
      throw new BackupSettingsUnreadableError(
        'Backup settings cannot be decrypted with the current BACKUP_SETTINGS_ENCRYPTION_KEY; re-enter the provider credentials to overwrite them'
      );
    }
  }
  const settings = parseBackupSettings(plaintext, fallbackTimezone);
  let currentRaw = raw;
  if (envelope.version === 2 || envelope.version === 3 || envelope.hasLegacyPortableField) {
    // Migrate plaintext/v2 settings and drop any legacy portable field.
    // The compare-and-swap write never overwrites a concurrent edit.
    // deep25440: the rewrite is a write path — a low-entropy (or
    // otherwise unusable) settings key refuses it, but that must not
    // make the already-decrypted settings unreadable. Keep the old
    // envelope; an explicit save still refuses until the key is fixed.
    try {
      const upgraded = await encryptBackupSettingsEnvelope(plaintext, env);
      if (await decryptBackupSettingsRuntime(upgraded, env) !== plaintext) throw new Error('Backup settings migration failed');
      if (await replaceBackupSettings(env.DB, raw, upgraded)) {
        currentRaw = upgraded;
      } else {
        // closeout P1-4: CAS lost — a concurrent reader already
        // migrated (or an admin saved). Re-read the stored
        // envelope; when it decrypts to the same plaintext this
        // read simply adopts it instead of failing the load.
        // A different plaintext is a real concurrent edit and
        // keeps the retry error.
        const stored = await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY);
        let storedPlaintext: string | null = null;
        if (stored && stored !== raw) {
          try {
            storedPlaintext = await decryptBackupSettingsRuntime(stored, env);
          } catch {
            storedPlaintext = null;
          }
        }
        if (!stored || storedPlaintext !== plaintext) {
          throw new Error('Backup settings changed during migration, retry');
        }
        currentRaw = stored;
      }
    } catch (error) {
      // Only the low-entropy / cross-encoding-reuse refusals are
      // deferred; a missing/malformed key keeps the established
      // fail-closed migration behavior.
      if (!(error instanceof BackupSettingsKeyError)
        || !(backupSettingsKeyLowEntropy(env)
          || backupSettingsKeyReusedAcrossEncoding(env))) throw error;
    }
  }
  return { settings, raw: currentRaw };
}

export async function loadBackupSettings(storage: StorageService, env: Env, fallbackTimezone: string = 'UTC'): Promise<BackupSettings> {
  const { settings } = await readBackupSettingsSnapshot(storage, env, fallbackTimezone);
  return mergeRuntimeStates(settings, await loadBackupRuntimeStates(storage));
}

/** Load settings together with the exact stored envelope, for CAS saves. */
export async function loadBackupSettingsSnapshot(
  storage: StorageService,
  env: Env,
  fallbackTimezone: string = 'UTC'
): Promise<BackupSettingsSnapshot> {
  const snapshot = await readBackupSettingsSnapshot(storage, env, fallbackTimezone);
  return {
    raw: snapshot.raw,
    settings: mergeRuntimeStates(snapshot.settings, await loadBackupRuntimeStates(storage)),
  };
}

export async function saveBackupSettings(storage: StorageService, env: Env, settings: BackupSettings): Promise<void> {
  const encrypted = await encryptBackupSettingsEnvelope(serializeBackupSettings(settings), env);
  await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, encrypted);
  await saveBackupRuntimeStates(storage, settings);
}

/**
 * Compare-and-swap save: writes only if the stored envelope is still
 * `expectedRaw` (null means the row must still be absent), so a concurrent
 * save or schedule-disable can never be silently overwritten (lost update).
 * Throws BackupSettingsConflictError when another writer won. Returns the
 * new stored envelope. Runtime states live in their own row and are
 * deliberately not rewritten here, so a settings save cannot clobber a
 * backup run's concurrent runtime update — deep3600 only prunes
 * runtime entries for destinations this save removed (CAS-guarded,
 * surviving entries untouched).
 */
export async function saveBackupSettingsCas(
  storage: StorageService,
  env: Env,
  settings: BackupSettings,
  expectedRaw: string | null,
  resetRuntimeDestinationIds?: Iterable<string>
): Promise<string> {
  const encrypted = await encryptBackupSettingsEnvelope(serializeBackupSettings(settings), env);
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL)').run();
  const result = expectedRaw === null
    ? await env.DB.prepare(
        'INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING'
      ).bind(BACKUP_SETTINGS_CONFIG_KEY, encrypted).run()
    : await env.DB.prepare('UPDATE config SET value = ? WHERE key = ? AND value = ?')
        .bind(encrypted, BACKUP_SETTINGS_CONFIG_KEY, expectedRaw).run();
  if (!result.meta.changes) throw new BackupSettingsConflictError();
  // The settings write already committed; a prune failure must not
  // report the save as failed. The next save/update retries it. If a
  // newer save already replaced this envelope, skip: that save prunes
  // against its own destination set.
  await (async () => {
    if (await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY) !== encrypted) return;
    await pruneStaleBackupRuntimeStates(
      storage,
      new Set(settings.destinations.map((destination) => destination.id)),
      new Set(resetRuntimeDestinationIds || [])
    );
  })().catch(() => undefined);
  return encrypted;
}

export async function saveBackupRuntimeStates(storage: StorageService, settings: BackupSettings): Promise<void> {
  await storage.setConfigValue(BACKUP_RUNTIME_CONFIG_KEY, serializeRuntimeState(settings));
}

export async function updateBackupDestinationRuntime(
  storage: StorageService,
  destinationId: string,
  mutator: (runtime: BackupRuntimeState) => BackupRuntimeState,
  // deep3600: when the caller knows the current destination ids,
  // runtime entries for removed destinations are dropped in the same
  // CAS write instead of being carried along forever. Optional so
  // existing callers keep their exact behavior; the settings CAS
  // save prunes regardless.
  currentDestinationIds?: Iterable<string>
): Promise<BackupRuntimeState> {
  // deep840: CAS retry so concurrent runs updating different
  // destinations cannot lose each other's runtime state.
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const raw = await storage.getConfigValue(BACKUP_RUNTIME_CONFIG_KEY);
    const runtimes = await loadBackupRuntimeStates(storage);
    const current = runtimes.get(destinationId) || normalizeRuntime(null);
    const next = normalizeRuntime(mutator(current));
    if (currentDestinationIds) {
      const keep = new Set(currentDestinationIds);
      keep.add(destinationId);
      for (const id of Array.from(runtimes.keys())) {
        if (!keep.has(id)) runtimes.delete(id);
      }
    }
    runtimes.set(destinationId, next);
    const written = await storage.compareAndSwapConfigValue(
      BACKUP_RUNTIME_CONFIG_KEY,
      raw,
      JSON.stringify({ version: 1, destinations: Object.fromEntries(runtimes.entries()) })
    );
    if (written) return next;
  }
  throw new Error('Backup runtime state changed concurrently; retry');
}

export async function normalizeImportedBackupSettingsValue(
  raw: string | null,
  env: Env,
  fallbackTimezone: string = 'UTC',
  disableSchedules: boolean = false
): Promise<string | null> {
  if (!raw) return null;
  const encryptSettings = (settings: BackupSettings): Promise<string> => {
    if (disableSchedules) {
      for (const destination of settings.destinations) destination.schedule.enabled = false;
    }
    return encryptBackupSettingsEnvelope(serializeBackupSettings(settings), env);
  };
  const envelope = parseBackupSettingsEnvelope(raw);
  if (envelope) {
    let decrypted: string;
    try {
      decrypted = await decryptBackupSettingsRuntime(raw, env);
    } catch (error) {
      if (error instanceof BackupSettingsKeyError) throw error;
      // Settings encrypted under another instance's key (including legacy
      // portable-only values) cannot be recovered here; drop them so the
      // administrator re-enters provider credentials after restore.
      return null;
    }
    return encryptSettings(parseBackupSettings(decrypted, fallbackTimezone));
  }
  const settings = parseBackupSettings(raw, fallbackTimezone);
  return encryptSettings(settings);
}

export function findBackupDestination(
  settings: BackupSettings,
  destinationId: string | null | undefined
): BackupDestinationRecord | null {
  const normalizedId = asTrimmedString(destinationId);
  if (!normalizedId) return null;
  return settings.destinations.find((destination) => destination.id === normalizedId) || null;
}

export function requireBackupDestination(settings: BackupSettings, destinationId?: string | null): BackupDestinationRecord {
  const destination = destinationId ? findBackupDestination(settings, destinationId) : settings.destinations[0] || null;
  if (!destination) {
    throw new Error('Backup destination not found');
  }
  return destination;
}

function getDateTimeParts(date: Date, timezone: string): { year: string; month: string; day: string; hour: string; minute: string } {
  const formatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: timezone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const parts = formatter.formatToParts(date);
  const pick = (type: string): string => parts.find((part) => part.type === type)?.value || '';
  return {
    year: pick('year'),
    month: pick('month'),
    day: pick('day'),
    hour: pick('hour'),
    minute: pick('minute'),
  };
}

export function getBackupLocalDateKey(date: Date, timezone: string): string {
  const parts = getDateTimeParts(date, timezone);
  return `${parts.year}-${parts.month}-${parts.day}`;
}

export function getBackupLocalTime(date: Date, timezone: string): string {
  const parts = getDateTimeParts(date, timezone);
  return `${parts.hour}:${parts.minute}`;
}

function parseLocalDateKey(dateKey: string): { year: number; month: number; day: number } | null {
  const match = String(dateKey || '').match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) return null;
  return { year, month, day };
}

function getUtcDateForLocalTime(timezone: string, year: number, month: number, day: number, hour: number, minute: number): Date {
  const utcGuess = Date.UTC(year, month - 1, day, hour, minute, 0, 0);
  const actual = getDateTimeParts(new Date(utcGuess), timezone);
  const actualUtc = Date.UTC(
    Number(actual.year),
    Number(actual.month) - 1,
    Number(actual.day),
    Number(actual.hour),
    Number(actual.minute),
    0,
    0
  );
  const desiredUtc = Date.UTC(year, month - 1, day, hour, minute, 0, 0);
  return new Date(utcGuess - (actualUtc - desiredUtc));
}

function getBackupSlotStartsForLocalDay(
  dateKey: string,
  timezone: string,
  startTime: string,
  intervalHours: number
): Date[] {
  const parsedDate = parseLocalDateKey(dateKey);
  const parsedTime = normalizeStartTime(startTime).split(':').map((value) => Number(value));
  if (!parsedDate || parsedTime.length !== 2) return [];

  const [hour, minute] = parsedTime;
  const firstSlot = getUtcDateForLocalTime(timezone, parsedDate.year, parsedDate.month, parsedDate.day, hour, minute);
  const nextLocalDay = new Date(Date.UTC(parsedDate.year, parsedDate.month - 1, parsedDate.day, 0, 0, 0, 0));
  nextLocalDay.setUTCDate(nextLocalDay.getUTCDate() + 1);
  const nextDay = getUtcDateForLocalTime(
    timezone,
    nextLocalDay.getUTCFullYear(),
    nextLocalDay.getUTCMonth() + 1,
    nextLocalDay.getUTCDate(),
    0,
    0
  );
  const intervalMs = intervalHours * 60 * 60 * 1000;
  const slots: Date[] = [];

  for (let slotMs = firstSlot.getTime(); slotMs < nextDay.getTime(); slotMs += intervalMs) {
    slots.push(new Date(slotMs));
  }
  return slots;
}

/**
 * Intervals longer than a day cannot use the daily-reset slot grid above:
 * resetting at startTime every local day silently turned a 48h/72h/99h
 * setting into a daily backup. Long intervals instead run on a fixed
 * anchor grid — startTime (in the schedule timezone) on the anchor date,
 * then every intervalHours — so 48h means every other day at startTime
 * and 99h means every 99 hours, exactly as the UI summary states. The
 * anchor is a fixed calendar date (not the last attempt), so manual runs
 * and late ticks never drift the grid. Intervals of 24h or less keep the
 * established daily-reset semantics unchanged.
 */
const LONG_INTERVAL_ANCHOR = { year: 2024, month: 1, day: 1 };

function longIntervalSlotGrid(destination: BackupDestinationRecord): { anchorMs: number; intervalMs: number } | null {
  const { intervalHours, startTime, timezone } = destination.schedule;
  if (!Number.isFinite(intervalHours) || intervalHours <= 24) return null;
  const parsedTime = normalizeStartTime(startTime).split(':').map((value) => Number(value));
  if (parsedTime.length !== 2) return null;
  const anchor = getUtcDateForLocalTime(
    timezone,
    LONG_INTERVAL_ANCHOR.year,
    LONG_INTERVAL_ANCHOR.month,
    LONG_INTERVAL_ANCHOR.day,
    parsedTime[0],
    parsedTime[1]
  );
  return { anchorMs: anchor.getTime(), intervalMs: intervalHours * 60 * 60 * 1000 };
}

/** Most recent long-interval slot start at or before `nowMs`. */
function latestLongIntervalSlotMs(grid: { anchorMs: number; intervalMs: number }, nowMs: number): number {
  const steps = Math.floor((nowMs - grid.anchorMs) / grid.intervalMs);
  return grid.anchorMs + steps * grid.intervalMs;
}

/**
 * A schedule slot is consumed by the first attempt at or after its start,
 * whether that attempt succeeds or fails. executeConfiguredBackup records
 * lastAttemptAt before doing any work, so a failing destination is tried
 * once per slot instead of being retried on every scheduler tick (each
 * retry re-exporting the whole vault under the runner lease). The next
 * slot is unaffected; a manual run is always available after fixing the
 * destination.
 */
function lastBackupSlotConsumedMs(destination: BackupDestinationRecord): number {
  let consumedMs = Number.NEGATIVE_INFINITY;
  for (const value of [destination.runtime.lastSuccessAt, destination.runtime.lastAttemptAt]) {
    if (!value) continue;
    const parsedMs = new Date(value).getTime();
    if (Number.isFinite(parsedMs)) consumedMs = Math.max(consumedMs, parsedMs);
  }
  return consumedMs;
}

export function hasBackupSlotBetween(
  destination: BackupDestinationRecord,
  startInclusive: Date,
  endExclusive: Date
): boolean {
  if (!destination.schedule.enabled) return false;
  const startMs = startInclusive.getTime();
  const endMs = endExclusive.getTime();
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return false;

  const lastConsumedMs = lastBackupSlotConsumedMs(destination);

  const longGrid = longIntervalSlotGrid(destination);
  if (longGrid) {
    // First grid slot at or after the window start, then step by the
    // interval. The window is bounded by the caller's attempt-to-now span;
    // each step advances by more than a day, so this stays short.
    let slotMs = latestLongIntervalSlotMs(longGrid, startMs);
    if (slotMs < startMs) slotMs += longGrid.intervalMs;
    for (; slotMs < endMs; slotMs += longGrid.intervalMs) {
      if (lastConsumedMs < slotMs) return true;
    }
    return false;
  }

  const dayCursor = new Date(startMs);
  dayCursor.setUTCHours(0, 0, 0, 0);
  const endDay = new Date(endMs);
  endDay.setUTCHours(0, 0, 0, 0);
  const checkedLocalDateKeys = new Set<string>();

  while (dayCursor.getTime() <= endDay.getTime() + 24 * 60 * 60 * 1000) {
    const localDateKey = getBackupLocalDateKey(dayCursor, destination.schedule.timezone);
    if (!checkedLocalDateKeys.has(localDateKey)) {
      checkedLocalDateKeys.add(localDateKey);
      const slotStarts = getBackupSlotStartsForLocalDay(
        localDateKey,
        destination.schedule.timezone,
        destination.schedule.startTime,
        destination.schedule.intervalHours
      );
      for (const slotStart of slotStarts) {
        const slotStartMs = slotStart.getTime();
        if (slotStartMs < startMs || slotStartMs >= endMs) continue;
        if (lastConsumedMs >= slotStartMs) continue;
        return true;
      }
    }
    dayCursor.setUTCDate(dayCursor.getUTCDate() + 1);
  }

  return false;
}

/**
 * Catch-up due check: a destination is due whenever the most recent slot
 * at or before `now` has not been consumed yet, i.e. the last success /
 * last attempt predates that slot. The due window therefore runs from a
 * slot's start until the next slot starts, not for a fixed few minutes
 * after it: a cron tick delayed past the old 5-minute window, or a tick
 * that found the runner lease held by a long manual backup/restore, no
 * longer silently drops the slot — the next tick that gets the lease
 * still runs it, however late. One attempt per slot is preserved by the
 * consumption record above: the (possibly late) attempt stamps
 * lastAttemptAt at or after the slot start, so later ticks see the slot
 * as consumed and do not busy-loop on a failing destination.
 *
 * A destination with no recorded attempt/success is due immediately
 * (its most recent slot is unconsumed), so enabling a schedule runs a
 * first backup at the next tick instead of waiting for the next slot.
 */
export function isBackupDueNow(
  destination: BackupDestinationRecord,
  now: Date
): boolean {
  if (!destination.schedule.enabled) return false;
  const nowMs = now.getTime();
  if (!Number.isFinite(nowMs)) return false;

  const longGrid = longIntervalSlotGrid(destination);
  if (longGrid) {
    // Due only when the most recent anchor-grid slot is unconsumed: a
    // 48h schedule that ran yesterday is not due again today.
    return lastBackupSlotConsumedMs(destination) < latestLongIntervalSlotMs(longGrid, nowMs);
  }

  // Slots repeat daily from startTime, so the most recent slot at or
  // before `now` is either one of today's or yesterday's last one.
  const todayKey = getBackupLocalDateKey(now, destination.schedule.timezone);
  const parsedToday = parseLocalDateKey(todayKey);
  if (!parsedToday) return false;
  const yesterday = new Date(Date.UTC(parsedToday.year, parsedToday.month - 1, parsedToday.day));
  yesterday.setUTCDate(yesterday.getUTCDate() - 1);
  const yesterdayKey = [
    String(yesterday.getUTCFullYear()).padStart(4, '0'),
    String(yesterday.getUTCMonth() + 1).padStart(2, '0'),
    String(yesterday.getUTCDate()).padStart(2, '0'),
  ].join('-');

  let latestSlotMs = Number.NEGATIVE_INFINITY;
  for (const localDateKey of [yesterdayKey, todayKey]) {
    const slotStarts = getBackupSlotStartsForLocalDay(
      localDateKey,
      destination.schedule.timezone,
      destination.schedule.startTime,
      destination.schedule.intervalHours
    );
    for (const slotStart of slotStarts) {
      const slotStartMs = slotStart.getTime();
      if (slotStartMs <= nowMs && slotStartMs > latestSlotMs) {
        latestSlotMs = slotStartMs;
      }
    }
  }
  if (!Number.isFinite(latestSlotMs)) return false;

  return lastBackupSlotConsumedMs(destination) < latestSlotMs;
}
