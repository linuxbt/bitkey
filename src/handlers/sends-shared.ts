import { Env, Send, SendAuthType, SendResponse, SendType } from '../types';
import {
  notifyUserSendCreate,
  notifyUserSendDelete,
  notifyUserSendUpdate,
  notifyUserVaultSync,
} from '../durable/notifications-hub';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { jsonResponse, errorResponse } from '../utils/response';
import { readActingDeviceIdentifier } from '../utils/device';
import { LIMITS } from '../config/limits';
import { protectSendPasswordHash, verifyProtectedSendPasswordHash } from '../services/send-password';
import { deleteBlobObject, getBlobObject, getSendFileObjectKey } from '../services/blob-store';
import { isRestoreQuiesceActive } from '../services/backup-import';
import { isValidEncString, sanitizeResponseDate } from './ciphers';

export const SEND_INACCESSIBLE_MSG = 'Send does not exist or is no longer available';

// deep1800: a banned (or deleted) owner's Sends stop being publicly
// accessible immediately, like their login/sync do. Fail closed on a
// lookup error; the caller answers the same 404 as an unavailable
// Send so the owner's state is not leaked to link holders.
export async function isSendOwnerActive(env: Env, send: { userId: string }): Promise<boolean> {
  try {
    const row = await env.DB
      .prepare('SELECT status FROM users WHERE id = ? LIMIT 1')
      .bind(send.userId)
      .first<{ status: string | null }>();
    return row?.status === 'active';
  } catch {
    return false;
  }
}
const SEND_PASSWORD_ITERATIONS = 600_000; // deep1080: OWASP floor for new hashes
// deep840: stored/imported iteration counts above this are refused
// instead of burning Worker CPU on an attacker-chosen PBKDF2 cost.
const MAX_SEND_PASSWORD_ITERATIONS = 1_000_000;
export const SEND_PASSWORD_LIMIT_SCOPE = 'send-password';

// deep21840: owner responses / sync carry this fixed sentinel in the
// Send `password` field instead of the stored verifier — clients
// only need truthiness ("a password is set"), and the verifier must
// not ride every sync into client caches. The update handler
// recognizes an echoed sentinel as "password unchanged" (never as a
// new password), so round-tripping clients keep working; the value
// is deliberately not a plausible hash/EncString.
export const SEND_PASSWORD_SET_SENTINEL = 'bitkey:send-password-set';

export function notifyVaultSyncForRequest(
  request: Request,
  env: Env,
  userId: string,
  revisionDate: string
): void {
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
}

export function notifySendCreateForRequest(
  request: Request,
  env: Env,
  sendId: string,
  userId: string,
  revisionDate: string
): void {
  notifyUserSendCreate(env, {
    userId,
    sendId,
    revisionDate,
    contextId: readActingDeviceIdentifier(request),
  });
}

export function notifySendUpdateForRequest(
  request: Request,
  env: Env,
  sendId: string,
  userId: string,
  revisionDate: string
): void {
  notifyUserSendUpdate(env, {
    userId,
    sendId,
    revisionDate,
    contextId: readActingDeviceIdentifier(request),
  });
}

// deep31440: the vault-sync twin of notifySendUpdatePublic —
// public access/purge notifications always carry contextId null,
// never the link holder's (forgeable) acting-device header.
export function notifyVaultSyncPublic(
  env: Env,
  userId: string,
  revisionDate: string
): void {
  notifyUserVaultSync(env, userId, revisionDate, null);
}

// deep3240: public (unauthenticated) Send access must not read the
// acting-device header — a link holder could forge the owner's
// device id and suppress that device's sync notification.
export function notifySendUpdatePublic(
  env: Env,
  sendId: string,
  userId: string,
  revisionDate: string
): void {
  notifyUserSendUpdate(env, { userId, sendId, revisionDate, contextId: null });
}

export function notifySendDeleteForRequest(
  request: Request,
  env: Env,
  sendId: string,
  userId: string,
  revisionDate: string
): void {
  notifyUserSendDelete(env, {
    userId,
    sendId,
    revisionDate,
    contextId: readActingDeviceIdentifier(request),
  });
}

export function getAliasedProp(source: unknown, aliases: string[]): { present: boolean; value: unknown } {
  if (!source || typeof source !== 'object') return { present: false, value: undefined };
  for (const key of aliases) {
    if (Object.prototype.hasOwnProperty.call(source, key)) {
      const value = (source as Record<string, unknown>)[key];
      return { present: true, value };
    }
  }
  return { present: false, value: undefined };
}

// deep5280: known Send field alias pairs (camelCase/PascalCase).
// When both spellings arrive with different values, getAliasedProp
// silently shadows the second — e.g. a benign `deletionDate` in
// front of a far-future `DeletionDate`, or the reverse, whichever
// the client (or a proxy rewriting the body) actually meant is
// unknowable. Identical duplicates stay accepted (some clients
// echo both); conflicting duplicates are a 400 at the write paths.
export const SEND_ALIAS_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ['type', 'Type'],
  ['name', 'Name'],
  ['key', 'Key'],
  ['deletionDate', 'DeletionDate'],
  ['expirationDate', 'ExpirationDate'],
  ['text', 'Text'],
  ['file', 'File'],
  ['fileLength', 'FileLength'],
  ['fileName', 'FileName'],
  ['notes', 'Notes'],
  ['password', 'Password'],
  ['maxAccessCount', 'MaxAccessCount'],
  ['disabled', 'Disabled'],
  ['hideEmail', 'HideEmail'],
  ['authType', 'AuthType'],
  ['emails', 'Emails'],
];

export function findSendAliasConflict(
  source: unknown,
  pairs: ReadonlyArray<readonly string[]> = SEND_ALIAS_PAIRS
): string | null {
  if (!source || typeof source !== 'object' || Array.isArray(source)) return null;
  const record = source as Record<string, unknown>;
  // deep115440 batch8: JSON.stringify on a value nested thousands
  // of levels deep throws RangeError (stack overflow) instead of
  // returning, turning an over-nested alias pair into a 500.
  // An unstringifiable pair cannot be proven identical, so it
  // counts as a conflict and the caller answers its usual 400.
  const valuesDiffer = (a: unknown, b: unknown): boolean => {
    try {
      return (JSON.stringify(a) ?? 'undefined') !== (JSON.stringify(b) ?? 'undefined');
    } catch {
      return true;
    }
  };
  for (const aliases of pairs) {
    const present = aliases.filter(
      (key) => Object.prototype.hasOwnProperty.call(record, key));
    if (present.length < 2) continue;
    for (const key of present.slice(1)) {
      if (valuesDiffer(record[present[0]], record[key])) {
        return present[0];
      }
    }
  }
  // deep6240: nested text/file payloads get the same rule — both
  // spellings of an inner field with different values must not
  // silently shadow (sanitizeSendData keeps only camelCase, so a
  // differing PascalCase half was dropped without a word).
  if (pairs === SEND_ALIAS_PAIRS) {
    const nested: Array<[string, string[]]> = [
      ['text', ['text', 'hidden']],
      ['file', ['fileName', 'id', 'size', 'sizeName']],
    ];
    for (const [container, keys] of nested) {
      for (const spelling of [container, container.charAt(0).toUpperCase() + container.slice(1)]) {
        const inner = record[spelling];
        if (!inner || typeof inner !== 'object' || Array.isArray(inner)) continue;
        const innerRecord = inner as Record<string, unknown>;
        for (const key of keys) {
          const alias = key.charAt(0).toUpperCase() + key.slice(1);
          if (Object.prototype.hasOwnProperty.call(innerRecord, key)
            && Object.prototype.hasOwnProperty.call(innerRecord, alias)
            && valuesDiffer(innerRecord[key], innerRecord[alias])) {
            return `${container}.${key}`;
          }
        }
      }
    }
  }
  return null;
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

export function base64UrlEncode(data: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < data.length; i += 0x8000) {
    binary += String.fromCharCode(...data.subarray(i, i + 0x8000));
  }
  const base64 = btoa(binary);
  return stripTrailingEquals(base64.replace(/\+/g, '-').replace(/\//g, '_'));
}

export function base64UrlDecode(input: string): Uint8Array | null {
  try {
    let normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    while (normalized.length % 4) normalized += '=';
    const raw = atob(normalized);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function uuidToBytes(uuid: string): Uint8Array | null {
  const hex = uuid.replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToUuid(bytes: Uint8Array): string | null {
  if (bytes.length !== 16) return null;
  const hex = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join('-');
}

function toAccessId(sendId: string): string {
  const bytes = uuidToBytes(sendId);
  if (!bytes) return '';
  return base64UrlEncode(bytes);
}

export function fromAccessId(accessId: string): string | null {
  const bytes = base64UrlDecode(accessId);
  if (!bytes || bytes.length !== 16) return null;
  return bytesToUuid(bytes);
}

function isLikelyUuid(value: string): boolean {
  return /^[a-f0-9-]{36}$/i.test(value);
}

export async function resolveSendFromIdOrAccessId(storage: StorageService, idOrAccessId: string): Promise<Send | null> {
  if (isLikelyUuid(idOrAccessId)) {
    const send = await storage.getSend(idOrAccessId);
    if (send) return send;
  }

  const sendId = fromAccessId(idOrAccessId);
  if (!sendId) return null;
  return storage.getSend(sendId);
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} Bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function parseDate(raw: unknown): Date | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  let value = raw.trim();
  // deep1080: component validation — Date() silently rolls 2026-02-30
  // into March and 25:00 into the next day.
  const parts = value.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(?:\s*(?:Z|[+-]\d{2}:?\d{2}))?)?$/i);
  // deep5520: ISO shape only. Free-form strings ("Jan 1 2030",
  // "2030/01/01") parsed in the server's local timezone, so the
  // stored deletion/expiration instant silently differed from what
  // the client meant; official clients always send ISO.
  if (!parts) return null;
  {
    const [, y, mo, d, h, mi, sec] = parts;
    const month = Number(mo); const day = Number(d);
    if (month < 1 || month > 12 || day < 1 || day > 31) return null;
    const probe = new Date(Date.UTC(Number(y), month - 1, day));
    if (probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) return null;
    if (h !== undefined && (Number(h) > 23 || Number(mi) > 59 || (sec !== undefined && Number(sec) > 59))) return null;
  }
  if (!/[zZ]$/.test(value) && !/[+\-]\d{2}:?\d{2}$/.test(value)) {
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)) {
      value += 'Z';
    } else if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(value)) {
      value = value.replace(' ', 'T') + 'Z';
    }
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date;
}

export function parseInteger(raw: unknown): number | null {
  if (raw === null || raw === undefined || raw === '') return null;
  const value = typeof raw === 'string' ? Number(raw) : raw;
  if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) return null;
  return value;
}

// deep1680: whitelist, not passthrough. Text Sends carry {text, hidden};
// file Sends carry {fileName} plus the server-written {id, size,
// sizeName}. Arbitrary client fields used to land in storage/sync/
// backups verbatim. On update, a field that echoes the stored value
// byte-for-byte is kept (legacy rows stay editable); anything new
// outside the whitelist is dropped.
const SEND_DATA_FIELDS: Record<'text' | 'file', readonly string[]> = {
  text: ['text', 'hidden'],
  file: ['fileName', 'id', 'size', 'sizeName'],
};

export function sanitizeSendData(
  raw: unknown,
  kind: 'text' | 'file' = 'text',
  stored?: Record<string, unknown> | null
): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const source = raw as Record<string, unknown>;
  const data: Record<string, unknown> = {};
  for (const key of SEND_DATA_FIELDS[kind]) {
    if (Object.prototype.hasOwnProperty.call(source, key)) {
      data[key] = source[key];
    } else {
      // deep37440 B3: fold the inner PascalCase alias when the
      // camelCase spelling is absent (Text/Hidden, FileName/Id/
      // Size/SizeName) — a PascalCase-only payload used to lose
      // its content entirely. Conflicting duplicates are refused
      // upstream by findSendAliasConflict; camelCase wins here.
      const alias = key.charAt(0).toUpperCase() + key.slice(1);
      if (Object.prototype.hasOwnProperty.call(source, alias)) data[key] = source[alias];
    }
  }
  // deep2040: hidden is a boolean on the wire; a string/object value
  // stored verbatim would read truthy in clients ("false" included).
  if (kind === 'text' && 'hidden' in data) data.hidden = data.hidden === true;
  // deep3120: text/fileName are EncStrings validated trimmed but
  // were stored untrimmed — surrounding whitespace then breaks
  // client decryption / the upload file-name match. Store trimmed.
  if (kind === 'text' && typeof data.text === 'string') data.text = data.text.trim();
  if (kind === 'file' && typeof data.fileName === 'string') data.fileName = data.fileName.trim();
  if (stored) {
    const aliasKeys = new Set(SEND_DATA_FIELDS[kind].map(
      (key) => key.charAt(0).toUpperCase() + key.slice(1)));
    // deep125040: a separator/case variant of a known data field
    // (hid-den, HIDDEN, FILENAME, ...) is never kept as a stored
    // echo — the write paths refuse it outright, and this strip
    // is the defense for any other caller. Truly unknown legacy
    // fields keep their echo.
    const knownNormalized = new Set(
      [...SEND_DATA_FIELDS.text, ...SEND_DATA_FIELDS.file].map(
        (key) => key.replace(/[-_]/g, '').toLowerCase()));
    for (const [key, value] of Object.entries(source)) {
      if (!(key in data) && key !== 'response' && !aliasKeys.has(key)
        && !knownNormalized.has(key.replace(/[-_]/g, '').toLowerCase())
        && JSON.stringify(value) === JSON.stringify(stored[key])) {
        data[key] = value;
      }
    }
  }
  return data;
}

// deep13440: text.hidden present but not boolean/null is a 400 at
// the write paths, not a silent rewrite to false by
// sanitizeSendData ("false"/1 used to flip the flag's meaning).
// sanitizeSendData keeps its coercion as defense for stored data.
export function invalidSendTextHidden(raw: unknown): boolean {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const record = raw as Record<string, unknown>;
  for (const key of ['hidden', 'Hidden']) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) continue;
    const value = record[key];
    if (value !== undefined && value !== null && typeof value !== 'boolean') return true;
  }
  return false;
}

export function parseStoredSendData(send: Send): Record<string, unknown> {
  try {
    const parsed = JSON.parse(send.data) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ...(parsed as Record<string, unknown>) };
    }
    return {};
  } catch {
    return {};
  }
}

// deep18240: response-layer scalar sanitation, same rules as
// cipher/folder responses (deep5040/deep2520): valid stored values
// pass through unchanged, legacy garbage is clamped to a wire-safe
// shape instead of breaking strict clients' whole sync/list parse.
// Stored rows are never rewritten here.
function storedExactInteger(value: unknown): number | null {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) ? value : null;
  }
  if (typeof value === 'string' && /^[+-]?\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

function clampedWireCount(value: unknown, max: number): number {
  const parsed = typeof value === 'number'
    ? value
    : typeof value === 'string' && /^[+-]?\d+(\.\d+)?$/.test(value.trim())
      ? Number(value.trim())
      : NaN;
  if (!Number.isFinite(parsed)) return 0;
  return Math.min(max, Math.max(0, Math.trunc(parsed)));
}

function wireSendType(value: unknown): SendType {
  return storedExactInteger(value) === SendType.File ? SendType.File : SendType.Text;
}

function wireSendAuthType(value: unknown): SendAuthType {
  const parsed = storedExactInteger(value);
  return parsed === SendAuthType.Email || parsed === SendAuthType.Password
    ? parsed
    : SendAuthType.None;
}

function wireMaxAccessCount(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const parsed = typeof value === 'number'
    ? value
    : typeof value === 'string' && /^[+-]?\d+(\.\d+)?$/.test(value.trim())
      ? Number(value.trim())
      : NaN;
  // Negative/garbage reads as no cap on the wire (null is the
  // nullable shape official clients parse; echoing it back takes
  // the access-widening proof path, never a silent strip). A cap
  // above the write-path maximum clamps to it, like cipher type.
  if (!Number.isFinite(parsed) || parsed < 0) return null;
  return Math.min(1_000_000, Math.trunc(parsed));
}

// deep55440 C4: a file Send's data.id is a blob-key segment, not
// free text. The rule mirrors assertBlobKeySegment in blob-store
// (the authority that throws when a key is built): a legacy row
// whose id is a non-string or an illegal segment can never address
// a blob, so sync isolates it (isSendSyncCompatible) and responses
// render it as the empty string instead of a value strict clients
// cannot parse or a segment no download could ever use.
export function isValidSendFileId(value: unknown): value is string {
  return typeof value === 'string'
    && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value)
    && !value.includes('..');
}

// deep55440 C4: key construction as a value, not a throw — mint /
// download / upload paths turn an illegal stored segment (send id
// or file id) into their ordinary 404/400 instead of a 500.
export function trySendFileObjectKey(sendId: string, fileId: string): string | null {
  try {
    return getSendFileObjectKey(sendId, fileId);
  } catch {
    return null;
  }
}

function normalizeSendDataSizeField(data: Record<string, unknown>): Record<string, unknown> {
  const normalized = { ...data };
  if ('id' in normalized) {
    normalized.id = isValidSendFileId(normalized.id) ? normalized.id : '';
  }
  // deep18240: hidden is boolean on the wire (a stored "false"
  // string read truthy in clients), size is a decimal string of a
  // non-negative integer, sizeName a string.
  if ('hidden' in normalized) normalized.hidden = normalized.hidden === true;
  if ('size' in normalized) {
    normalized.size = String(clampedWireCount(normalized.size, Number.MAX_SAFE_INTEGER));
  }
  // deep31440: sizeName is always recomputed from the clamped
  // size — a stored string passed through verbatim could misstate
  // the file size to recipients/owner clients (or ride arbitrary
  // text in a field clients render as a size).
  if ('sizeName' in normalized) {
    normalized.sizeName = formatSize(clampedWireCount(normalized.size, Number.MAX_SAFE_INTEGER));
  }
  return normalized;
}

// deep19440: response data is whitelist-filtered by type before
// normalization, mirroring the write path — a legacy row's extra
// fields (or the other type's payload) must not ride sync/access
// responses verbatim.
function responseSendData(send: Send, type: SendType): Record<string, unknown> {
  const parsed = parseStoredSendData(send);
  const filtered: Record<string, unknown> = {};
  for (const key of SEND_DATA_FIELDS[type === SendType.File ? 'file' : 'text']) {
    if (Object.prototype.hasOwnProperty.call(parsed, key)) filtered[key] = parsed[key];
  }
  return normalizeSendDataSizeField(filtered);
}

// deep17040: one epoch-seconds/ms reading of deletionDate, shared by
// availability and purge-due so a future epoch is available until it
// passes instead of reading as unparseable garbage in one place only.
// deep18240: exported (with parseStoredSendDateMs below) so the
// private update handler compares stored dates through the same
// parser instead of Date.parse, which read epoch rows as NaN.
export function sendDeletionEpochMs(raw: string): number | null {
  // closeout P1-5: only 10-digit (seconds) and 13-digit (ms)
  // epochs are dates. An 11/12-digit value read as ms lands in
  // 1973 and made the row instantly purge-due; it is unparseable
  // instead (and explicitly spared by isSendDeletionDue below).
  if (!/^(?:\d{10}|\d{13})$/.test(raw)) return null;
  return raw.length === 10 ? Number(raw) * 1000 : Number(raw);
}

// Stored Send date (ISO or legacy epoch seconds/ms) as epoch ms;
// NaN for anything else. ISO values read exactly as Date.parse did.
export function parseStoredSendDateMs(raw: unknown): number {
  if (typeof raw !== 'string') return NaN;
  const trimmed = raw.trim();
  if (!trimmed) return NaN;
  return sendDeletionEpochMs(trimmed) ?? Date.parse(trimmed);
}

// Optional response date: valid ISO passes through byte-identical,
// a legacy epoch converts to the same instant in ISO, anything
// else (garbage, empty, non-string) is null.
function sanitizeSendResponseDate(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  const raw = value.trim();
  const epochMs = sendDeletionEpochMs(raw);
  if (epochMs !== null) return new Date(epochMs).toISOString();
  return sanitizeResponseDate(raw, '') || null;
}

export function isSendAvailable(
  send: Send,
  options: { ignoreMaxAccessCount?: boolean } = {}
): boolean {
  const now = Date.now();

  if (!options.ignoreMaxAccessCount
    && send.maxAccessCount !== null && send.accessCount >= send.maxAccessCount) {
    return false;
  }

  if (send.expirationDate) {
    // deep19440: same epoch/ISO parser as deletionDate — a legacy
    // epoch expiration read as unparseable garbage here while the
    // response layer rendered it as a future ISO date.
    const expirationMs = parseStoredSendDateMs(send.expirationDate);
    // deep840: an unparseable date fails closed, never open.
    if (Number.isNaN(expirationMs) || now >= expirationMs) {
      return false;
    }
  }

  const deletionMs = parseStoredSendDateMs(send.deletionDate);
  if (Number.isNaN(deletionMs) || now >= deletionMs) {
    return false;
  }

  if (send.disabled) {
    return false;
  }

  return true;
}

// The deletion date is the Send's hard end of life (expirationDate only
// stops access; the owner may still edit that). Once it passes, the row
// and any file blob are purged and the Send can no longer be edited
// back to life by pushing the date out again.
export function isSendDeletionDue(send: Send, nowMs: number = Date.now()): boolean {
  const raw = String(send.deletionDate ?? '').trim();
  // Numeric epoch column (seconds or ms): compare as epoch, not as
  // unparseable garbage that purge would delete immediately.
  const deletionMs = parseStoredSendDateMs(raw);
  // ISO-shaped but invalid calendar date (2026-99-99T...): do not
  // purge on a typo'd future date; owner can still edit it back.
  // deep55440 C2: the separator spellings the stored-date parser
  // accepts (lowercase t, space) get the same spare — the purge
  // order below already tiers them as not-due, so purging them
  // here would contradict the batch order.
  if (Number.isNaN(deletionMs) && /^\d{4}-\d{2}-\d{2}[Tt ]/.test(raw)) return false;
  // closeout P1-5: an 11/12-digit stamp is not an epoch this
  // system writes; spare it like the invalid-calendar typo above
  // instead of letting the garbage-date fail-closed rule purge it.
  if (/^\d{11,12}$/.test(raw)) return false;
  return Number.isNaN(deletionMs) || nowMs >= deletionMs;
}

async function deleteSendFileBlob(env: Env, send: Send): Promise<void> {
  if (send.type !== SendType.File) return;
  const data = parseStoredSendData(send);
  const fileId = typeof data.id === 'string' ? data.id : null;
  if (!fileId) return;
  try {
    await deleteBlobObject(env, getSendFileObjectKey(send.id, fileId));
  } catch {
    // Row is already gone; an orphaned blob is a storage-cleanup matter,
    // not a reason to report the purge as failed.
    console.warn('Send purge left an orphaned file blob');
  }
}

// Conditional row delete for purge: the exact deletion_date read by
// the caller is re-evaluated inside the DELETE, so an owner edit that
// pushed the date into the future (or any other change to it) after
// the read wins and the live Send — and its blob — survive (deep360
// #26). RETURNING distinguishes "deleted" from trigger side-effects
// in the D1 change count.
//
// deep4800: exact equality is the whole guard — purgeExpiredSend has
// already established the read value is due (past, or unparseable and
// therefore fail-closed), and any change to the stored value breaks
// the equality. The old extra ISO-GLOB + lexical-<= predicate made a
// garbage/empty deletion_date (legacy default '', restore damage)
// permanently unpurgeable: unavailable to recipients and hidden from
// the owner, yet holding its row and file blob forever. `IS ?`
// instead of `= ?` also matches a stored NULL.
async function deleteSendIfStillDue(env: Env, send: Send): Promise<boolean> {
  const row = await env.DB
    .prepare('DELETE FROM sends WHERE id = ? AND user_id = ? AND deletion_date IS ? RETURNING id')
    .bind(send.id, send.userId, send.deletionDate ?? null)
    .first<{ id: string }>();
  return row?.id === send.id;
}

// Row first, blob second: a failed row delete leaves the Send intact
// for a retry instead of stranding a live row without its file.
// With deferNotify, the caller coalesces revision/notify work across
// a batch instead of paying it per Send.
export async function purgeExpiredSend(
  env: Env,
  storage: StorageService,
  send: Send,
  request?: Request,
  options: { deferNotify?: boolean } = {}
): Promise<boolean> {
  if (!isSendDeletionDue(send)) return false;
  if (!(await deleteSendIfStillDue(env, send))) return false;
  await deleteSendFileBlob(env, send);
  if (!options.deferNotify) {
    const revisionDate = await storage.updateRevisionDate(send.userId);
    const contextId = request ? readActingDeviceIdentifier(request) : null;
    notifyUserVaultSync(env, send.userId, revisionDate, contextId);
    notifyUserSendDelete(env, { userId: send.userId, sendId: send.id, revisionDate, contextId });
  }
  return true;
}

// Per-user purge is bounded and index-driven: only due rows are read
// (never the user's whole Send list), at most one batch per call, and
// revision/notification work is coalesced to one vault sync plus one
// delete event per purged Send in the batch. A larger backlog drains
// over successive calls instead of fanning out unboundedly inside a
// single request (deep360 #26).
const SEND_PURGE_BATCH_LIMIT = 100;
// deep17040: batch order must not let not-due rows starve due ones.
// Plain lexical order put future-epoch rows (date() IS NULL, so they
// are candidates the per-row check then spares) ahead of due ISO rows
// forever once 100 accumulated. Parseable due ISO rows go first,
// garbage-date due rows next, and known not-due rows (future epoch,
// invalid-calendar ISO typo) last. Binds: nowIso, nowMs.
// deep20640: due-ness compares instants via unixepoch, not
// lexically — an offset stamp (…T05:00:00+05:00) sorts after a Z
// 'now' it actually precedes (and vice versa). GLOB guard stays;
// an invalid-calendar stamp reads unixepoch NULL, so it never
// lands in tier 0 and the date() IS NULL tier-2 arm still spares it.
// deep55440 C2: one normalized reading of the stored deletion
// date for selection and batch order, matching what
// parseStoredSendDateMs accepts in JS: surrounding whitespace is
// trimmed and the lowercase t/z spellings fold to T/Z (SQLite
// date()/unixepoch() reject both, so a due lowercase/space/
// date-only row was never selected, while a future one read as
// garbage and starved the batch from tier 1). The space separator
// and date-only forms ride the same unixepoch branch. Binds are
// unchanged in count and order: selection nowIso, tier-0 nowIso,
// tier-2 nowMs.
const SEND_DELETION_DATE_NORM =
  "replace(replace(TRIM(deletion_date, char(9,10,13,32)), 't', 'T'), 'z', 'Z')";
const SEND_DELETION_DATE_GLOB =
  "'[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ]*'";
const SEND_DELETION_DUE_ISO =
  `((${SEND_DELETION_DATE_NORM} GLOB ${SEND_DELETION_DATE_GLOB} ` +
  `OR (length(${SEND_DELETION_DATE_NORM}) = 10 ` +
  `AND ${SEND_DELETION_DATE_NORM} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]')) ` +
  `AND unixepoch(${SEND_DELETION_DATE_NORM}, 'subsec') <= unixepoch(?, 'subsec'))`;
const SEND_PURGE_SELECTION =
  `(${SEND_DELETION_DUE_ISO} OR date(${SEND_DELETION_DATE_NORM}) IS NULL)`;
const SEND_PURGE_ORDER_BY =
  `ORDER BY CASE WHEN ${SEND_DELETION_DUE_ISO} THEN 0 ` +
  `WHEN (length(${SEND_DELETION_DATE_NORM}) IN (10, 13) AND ${SEND_DELETION_DATE_NORM} NOT GLOB '*[^0-9]*' ` +
  `AND CASE WHEN length(${SEND_DELETION_DATE_NORM}) <= 10 THEN CAST(${SEND_DELETION_DATE_NORM} AS INTEGER) * 1000 ELSE CAST(${SEND_DELETION_DATE_NORM} AS INTEGER) END > ?) ` +
  `OR (${SEND_DELETION_DATE_NORM} GLOB ${SEND_DELETION_DATE_GLOB} AND date(${SEND_DELETION_DATE_NORM}) IS NULL) ` +
  // closeout P1-5: spared 11/12-digit stamps sort last like the
  // other not-due shapes, so they cannot starve the batch.
  `OR (length(${SEND_DELETION_DATE_NORM}) IN (11, 12) AND ${SEND_DELETION_DATE_NORM} NOT GLOB '*[^0-9]*') THEN 2 ` +
  'ELSE 1 END, deletion_date ASC';
export async function purgeExpiredSendsForUser(
  env: Env,
  storage: StorageService,
  userId: string,
  request?: Request
): Promise<number> {
  // deep4800: also select rows whose deletion_date SQLite cannot
  // parse at all (garbage/empty/NULL — due by the fail-closed rule
  // above); the per-row purgeExpiredSend check still has the final
  // say, so a JS-parseable future date SQLite rejects is selected
  // but never deleted.
  const nowDate = new Date();
  const nowIso = nowDate.toISOString();
  const rows = await env.DB
    .prepare('SELECT id FROM sends WHERE user_id = ? AND ' + SEND_PURGE_SELECTION + ' ' + SEND_PURGE_ORDER_BY + ' LIMIT ?')
    .bind(userId, nowIso, nowIso, nowDate.getTime(), SEND_PURGE_BATCH_LIMIT)
    .all<{ id: string }>();
  const purgedIds: string[] = [];
  for (const row of rows.results || []) {
    const send = await storage.getSend(row.id);
    if (send && send.userId === userId
      && await purgeExpiredSend(env, storage, send, request, { deferNotify: true })) {
      purgedIds.push(send.id);
    }
  }
  if (purgedIds.length) {
    const revisionDate = await storage.updateRevisionDate(userId);
    const contextId = request ? readActingDeviceIdentifier(request) : null;
    notifyUserVaultSync(env, userId, revisionDate, contextId);
    // deep20640: per-Send delete events capped at 100 like bulk
    // folder/Send delete; the vault-sync event covers the rest.
    for (const sendId of purgedIds.slice(0, 100)) {
      notifyUserSendDelete(env, { userId, sendId, revisionDate, contextId });
    }
  }
  return purgedIds.length;
}

// Abandoned pending/claimed file-Send uploads hold file-quota
// reservations; reclaim them from the cron sweep instead of only when
// a backup export happens to run (deep360 #24). Pending rows past the
// TTL never received bytes and are deleted. Claimed rows are
// reconciled against the blob store: a blob at the declared size
// promotes the row to completed, a missing/mismatched blob deletes
// the row and any stray blob. Bounded per call; the quiesce is
// re-checked before each row so a restore starting mid-sweep stops
// further deletes (deep360 #9).
export async function reclaimExpiredPendingSendUploads(
  env: Env,
  nowMs: number = Date.now(),
  limit: number = SEND_PURGE_BATCH_LIMIT
): Promise<number> {
  const cutoff = nowMs - LIMITS.storage.pendingUploadTtlMs;
  // Claimed rows only await a put that already had its body parsed;
  // reconcile them after an hour, matching attachments, not the 2h pending TTL.
  const claimedCutoff = nowMs - 60 * 60 * 1000;
  const rows = await env.DB
    .prepare(
      'SELECT id, user_id, data, file_upload_pending FROM sends ' +
      'WHERE type = 1 AND file_upload_pending IN (1, 2) ' +
      'AND file_upload_pending_since IS NOT NULL AND ((file_upload_pending = 1 AND file_upload_pending_since <= ?) OR (file_upload_pending = 2 AND file_upload_pending_since <= ?)) ' +
      'ORDER BY file_upload_pending_since ASC LIMIT ?'
    )
    .bind(cutoff, claimedCutoff, Math.max(1, Math.min(limit, 500)))
    .all<{ id: string; user_id: string; data: string; file_upload_pending: number }>();
  let reclaimed = 0;
  const affectedUsers = new Set<string>();
  for (const row of rows.results || []) {
    if (await isRestoreQuiesceActive(env.DB)) break;
    let data: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(row.data);
      // deep17040: 'null'/array/scalar data parsed fine but is not a
      // record; reading .id off null threw and stuck the whole sweep.
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        data = parsed as Record<string, unknown>;
      }
    } catch { /* treated as no file id */ }
    const fileId = typeof data.id === 'string' ? data.id : null;
    const declaredSize = typeof data.size === 'number' ? data.size : Number(data.size);
    if (row.file_upload_pending === 2 && fileId) {
      // deep1440: a transient blob-store error is not "blob missing":
      // skip the row this sweep instead of deleting a Send whose
      // upload may have landed.
      // deep21840: an illegal legacy key segment is not transient —
      // no blob can exist under an unaddressable key, so fall
      // through to the row delete instead of skipping it forever.
      let object;
      let blobKey: string | null = null;
      try {
        blobKey = getSendFileObjectKey(row.id, fileId);
      } catch { /* unaddressable blob: treat as missing */ }
      if (blobKey) {
        try {
          object = await getBlobObject(env, blobKey);
        } catch {
          continue;
        }
      }
      if (object && object.size === declaredSize) {
        await object.body?.cancel().catch(() => undefined);
        const promoted = await env.DB
          .prepare('UPDATE sends SET file_upload_pending = 0, file_upload_pending_since = NULL WHERE id = ? AND file_upload_pending = 2 AND file_upload_pending_since <= ? RETURNING id')
          .bind(row.id, claimedCutoff)
          .first<{ id: string }>();
        if (promoted) { reclaimed += 1; affectedUsers.add(row.user_id); }
        continue;
      }
      await object?.body?.cancel().catch(() => undefined);
    }
    if (await isRestoreQuiesceActive(env.DB)) break;
    const deleted = await env.DB
      .prepare('DELETE FROM sends WHERE id = ? AND file_upload_pending IN (1, 2) AND file_upload_pending_since IS NOT NULL AND file_upload_pending_since <= ? RETURNING id')
      .bind(row.id, row.file_upload_pending === 2 ? claimedCutoff : cutoff)
      .first<{ id: string }>();
    if (deleted) {
      reclaimed += 1;
      affectedUsers.add(row.user_id);
      if (fileId) {
        // deep21840: key construction can throw on an illegal legacy
        // segment before .catch attaches; skip only that blob.
        try {
          await deleteBlobObject(env, getSendFileObjectKey(row.id, fileId));
        } catch { /* orphaned blob: reconciliation owns it */ }
      }
    }
  }
  // deep2040: a promoted/deleted pending Send changes the owner's
  // sync payload; bump the revision (coalesced per user) so clients
  // do not keep showing the pending/gone Send until an unrelated edit.
  if (affectedUsers.size) {
    const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    for (const userId of affectedUsers) {
      const revisionDate = await storage.updateRevisionDate(userId);
      notifyUserVaultSync(env, userId, revisionDate, null);
    }
  }
  return reclaimed;
}

// Instance-wide sweep for the scheduled trigger; bounded per call so a
// backlog drains over successive runs instead of one long invocation.
export async function purgeAllExpiredSends(env: Env, limit: number = 100): Promise<number> {
  // deep49440 B1: primary-anchored entry (cron caller in
  // src/index.ts passes the raw env); a lagging replica must not
  // resurrect purged rows or miss due ones. The rebound env also
  // carries into reclaimExpiredPendingSendUploads below.
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  // Never purge against a half-swapped database: rows deleted here would
  // be resurrected (or their blobs orphaned) by the restore swap. The
  // next scheduled sweep after the quiesce lifts drains the backlog.
  // The quiesce is re-checked before every batch item, not only at
  // entry: a restore starting mid-sweep must stop further row/blob
  // deletes immediately (deep360 #9).
  if (await isRestoreQuiesceActive(env.DB)) return 0;
  await reclaimExpiredPendingSendUploads(env).catch((error) => {
    console.warn('Pending Send upload reclaim failed; will retry next sweep', {
      error: error instanceof Error ? error.message : String(error),
    });
  });
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const nowDate = new Date();
  const now = nowDate.toISOString();
  // deep4800: unparseable deletion_date rows are purge candidates
  // too (see purgeExpiredSendsForUser); purgeExpiredSend re-checks.
  const rows = await env.DB
    .prepare('SELECT id FROM sends WHERE ' + SEND_PURGE_SELECTION + ' ' + SEND_PURGE_ORDER_BY + ' LIMIT ?')
    .bind(now, now, nowDate.getTime(), Math.max(1, Math.min(limit, 500)))
    .all<{ id: string }>();
  let purged = 0;
  const purgedByUser = new Map<string, string[]>();
  for (const row of rows.results || []) {
    if (await isRestoreQuiesceActive(env.DB)) break;
    const send = await storage.getSend(row.id);
    if (send && await purgeExpiredSend(env, storage, send, undefined, { deferNotify: true })) {
      purged++;
      const list = purgedByUser.get(send.userId) ?? [];
      list.push(send.id);
      purgedByUser.set(send.userId, list);
    }
  }
  // One revision bump + vault sync per affected user, not per Send.
  for (const [userId, sendIds] of purgedByUser) {
    const revisionDate = await storage.updateRevisionDate(userId);
    notifyUserVaultSync(env, userId, revisionDate, null);
    // deep20640: capped at 100 per user, as in the per-user purge.
    for (const sendId of sendIds.slice(0, 100)) {
      notifyUserSendDelete(env, { userId, sendId, revisionDate, contextId: null });
    }
  }
  return purged;
}

async function deriveSendPasswordHash(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), { name: 'PBKDF2' }, false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    key,
    256
  );
  return new Uint8Array(bits);
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function isLikelyHashB64(value: string): boolean {
  const raw = String(value || '').trim();
  if (!raw) return false;
  if (!/^[A-Za-z0-9+/_=-]+$/.test(raw)) return false;
  const decoded = base64UrlDecode(raw);
  return !!decoded && decoded.length === 32;
}

export async function setSendPassword(send: Send, password: string | null): Promise<void> {
  if (!password) {
    send.passwordHash = null;
    send.passwordSalt = null;
    send.passwordIterations = null;
    if (send.authType === SendAuthType.Password) {
      send.authType = SendAuthType.None;
    }
    return;
  }

  if (isLikelyHashB64(password)) {
    send.passwordHash = await protectSendPasswordHash(password);
    send.passwordSalt = null;
    send.passwordIterations = null;
    send.authType = SendAuthType.Password;
    return;
  }

  const salt = crypto.getRandomValues(new Uint8Array(64));
  const hash = await deriveSendPasswordHash(password, salt, SEND_PASSWORD_ITERATIONS);

  send.passwordSalt = base64UrlEncode(salt);
  send.passwordHash = base64UrlEncode(hash);
  send.passwordIterations = SEND_PASSWORD_ITERATIONS;
  send.authType = SendAuthType.Password;
}

export async function verifySendPassword(send: Send, password: string): Promise<boolean> {
  if (!send.passwordHash) {
    return false;
  }

  if (!send.passwordSalt || !send.passwordIterations) {
    return verifySendPasswordHashB64(send, password);
  }

  if (!Number.isInteger(send.passwordIterations)
    || send.passwordIterations < 1
    || send.passwordIterations > MAX_SEND_PASSWORD_ITERATIONS) return false;
  const salt = base64UrlDecode(send.passwordSalt);
  const expected = base64UrlDecode(send.passwordHash);
  if (!salt || !expected) return false;

  const actual = await deriveSendPasswordHash(password, salt, send.passwordIterations);
  return constantTimeEqual(actual, expected);
}

export async function verifySendPasswordHashB64(send: Send, passwordHashB64: string): Promise<boolean> {
  if (!send.passwordHash || !passwordHashB64) return false;
  // Salted plaintext-password rows must never fall through to digest equality.
  if (send.passwordSalt || send.passwordIterations) return false;
  return verifyProtectedSendPasswordHash(send.passwordHash, passwordHashB64);
}

export function validateDeletionDate(date: Date): Response | null {
  // Lower bound, same on create (text + file) and update: the deletion
  // date must be in the future. A past/now date would create a Send that
  // is already expired (purged on first touch) or, on update, silently
  // kill a live Send without the delete proof.
  if (date.getTime() <= Date.now()) {
    return errorResponse(
      'The Send deletion date must be in the future. Adjust the Deletion Date to a value after now and try again.',
      400
    );
  }
  const maxMs = Date.now() + LIMITS.send.maxDeletionDays * 24 * 60 * 60 * 1000;
  if (date.getTime() > maxMs) {
    return errorResponse(
      'You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again.',
      400
    );
  }
  return null;
}

// deep2520: wire integers must be JSON numbers. parseInteger's
// string coercion accepted "5"/"0x10"/" 5 " for type, authType,
// maxAccessCount and fileLength, none of which official clients
// send. (Stored-data reads keep the lenient parseInteger.)
function parseStrictInteger(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) ? value : null;
}

export function parseMaxAccessCount(
  value: unknown,
  storedValue?: number | null
): { ok: true; value: number | null } | { ok: false; response: Response } {
  // deep23040: wireMaxAccessCount clamps a legacy stored cap above
  // 1_000_000 to 1_000_000 in responses; echoing that clamped value
  // back on update is an unchanged echo, not a deliberate lowering,
  // so the stored over-limit value is retained.
  if (typeof storedValue === 'number' && Number.isFinite(storedValue)
    && storedValue > 1_000_000 && value === 1_000_000) {
    return { ok: true, value: storedValue };
  }
  const parsed = parseStrictInteger(value);
  if (value === undefined || value === null || value === '') {
    return { ok: true, value: null };
  }
  // deep1320: 0 would make the Send permanently inaccessible and an
  // unbounded count is meaningless; require 1..1_000_000.
  if (parsed === null || parsed < 1 || parsed > 1_000_000) {
    return { ok: false, response: errorResponse('Invalid maxAccessCount', 400) };
  }
  return { ok: true, value: parsed };
}

export function parseFileLength(value: unknown): { ok: true; value: number } | { ok: false; response: Response } {
  const parsed = parseStrictInteger(value);
  if (parsed === null) {
    return { ok: false, response: errorResponse('Invalid send length', 400) };
  }
  // deep13440: 0 is as invalid as negative — a zero-length file
  // Send could never complete its upload honestly.
  if (parsed <= 0) {
    return { ok: false, response: errorResponse("Send size can't be negative", 400) };
  }
  return { ok: true, value: parsed };
}

export function parseSendType(value: unknown): SendType | null {
  const type = parseStrictInteger(value);
  if (type === SendType.Text || type === SendType.File) return type;
  return null;
}

export function parseSendAuthType(value: unknown): SendAuthType | null {
  if (value === undefined || value === null || value === '') return null;
  const parsed = parseStrictInteger(value);
  if (parsed === SendAuthType.Email || parsed === SendAuthType.Password || parsed === SendAuthType.None) {
    return parsed;
  }
  return null;
}

export function normalizeEmails(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    const strings = value.filter((v) => typeof v === 'string').map((v) => String(v));
    if (strings.length === 0) return null;
    return strings.join(',');
  }
  return null;
}

export function hasEmailAuth(send: Send): boolean {
  return send.authType === SendAuthType.Email;
}

export function getSafeJwtSecret(env: Env): { ok: true; secret: string } | { ok: false; response: Response } {
  const secret = (env.JWT_SECRET || '').trim();
  if (!secret || secret.length < LIMITS.auth.jwtSecretMinLength) {
    return { ok: false, response: errorResponse('Server configuration error', 500) };
  }
  return { ok: true, secret };
}

export function extractBearerToken(request: Request): string | null {
  const authHeader = request.headers.get('Authorization');
  if (!authHeader) return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

// deep18240: sync isolation for legacy Sends whose required
// EncString fields are not EncStrings, mirroring cipher/folder
// sync filtering (isCipherResponseSyncCompatible, folder name):
// one such row must not break strict clients' whole sync parse.
// Response-layer only — the row is never deleted here, and the
// owner list/get paths still return it so it stays repairable /
// deletable. Notes are optional, so an invalid notes value is
// nulled in sendToResponse (cipher notes rule) instead of
// isolating the whole Send.
export function isSendSyncCompatible(send: Send): boolean {
  if (!isValidEncString(send.name) || !isValidEncString(send.key)) return false;
  const data = parseStoredSendData(send);
  // deep55440 C4: a file Send whose data.id is not a usable blob
  // segment is isolated like a non-EncString payload — syncing it
  // would hand every client a file reference no download can use.
  return wireSendType(send.type) === SendType.File
    ? isValidEncString(data.fileName) && isValidSendFileId(data.id)
    : isValidEncString(data.text);
}

export function sendToResponse(send: Send): SendResponse {
  const type = wireSendType(send.type);
  const data = responseSendData(send, type);
  return {
    id: send.id,
    accessId: toAccessId(send.id),
    type,
    // Name/key pass through verbatim (when strings) so the owner
    // list/get repair path sees the stored value; sync drops
    // non-EncString rows via isSendSyncCompatible instead.
    name: typeof send.name === 'string' ? send.name : '',
    notes: isValidEncString(send.notes) ? send.notes.trim() : null,
    text: type === SendType.Text ? data : null,
    file: type === SendType.File ? data : null,
    key: typeof send.key === 'string' ? send.key : '',
    maxAccessCount: wireMaxAccessCount(send.maxAccessCount),
    accessCount: clampedWireCount(send.accessCount, 2_147_483_647),
    // deep21840: sentinel, never the stored verifier (see above).
    password: typeof send.passwordHash === 'string' && send.passwordHash
      ? SEND_PASSWORD_SET_SENTINEL : null,
    emails: typeof send.emails === 'string' ? send.emails : null,
    authType: wireSendAuthType(send.authType),
    disabled: !!send.disabled,
    hideEmail: typeof send.hideEmail === 'boolean'
      ? send.hideEmail
      : send.hideEmail == null ? null : !!send.hideEmail,
    // Required dates follow the cipher/folder rule: a valid value
    // passes byte-identical, an unparseable one falls back
    // (updated -> created -> epoch placeholder). Expiration is
    // optional, so garbage there is null. A legacy epoch
    // deletion/expiration converts to the same instant in ISO.
    revisionDate: sanitizeSendResponseDate(send.updatedAt)
      ?? sanitizeSendResponseDate(send.createdAt)
      ?? sanitizeResponseDate(null),
    expirationDate: sanitizeSendResponseDate(send.expirationDate),
    deletionDate: sanitizeSendResponseDate(send.deletionDate)
      ?? sanitizeResponseDate(null),
    object: 'send',
  };
}

export function sendToAccessResponse(send: Send, creatorIdentifier: string | null): Record<string, unknown> {
  const type = wireSendType(send.type);
  const data = responseSendData(send, type);
  return {
    id: send.id,
    type,
    name: typeof send.name === 'string' ? send.name : '',
    text: type === SendType.Text ? data : null,
    file: type === SendType.File ? data : null,
    expirationDate: sanitizeSendResponseDate(send.expirationDate),
    deletionDate: sanitizeSendResponseDate(send.deletionDate)
      ?? sanitizeResponseDate(null),
    creatorIdentifier,
    object: 'send-access',
  };
}

// SECURITY FIX [P3]: creator email is never exposed via Send access responses.
// Exposing the creator's email to any holder of a send link enables
// account enumeration and social-engineering attacks. Callers that need the
// creator identifier must use an authenticated admin path instead.
export async function getCreatorIdentifier(_storage: StorageService, _send: Send): Promise<string | null> {
  return null;
}

export type PublicSendAccessValidationResult =
  | { ok: true }
  | { ok: false; response: Response; reason: 'email_auth_unsupported' | 'password_missing' | 'invalid_password' };

export function sendPasswordLimitKey(clientIdentifier: string, sendId: string): string {
  return `${clientIdentifier}:${SEND_PASSWORD_LIMIT_SCOPE}:${String(sendId || '').trim() || 'unknown-send'}`;
}

// Cross-IP per-Send budget key: the IP+Send lockout above can be diluted by
// rotating source IPs, so password guesses also reserve a slot in the same
// atomic hourly budget mechanism as account logins (5/hour hard cap),
// keyed by the Send alone.
export function sendPasswordGlobalLimitKey(sendId: string): string {
  return `send:password:${String(sendId || '').trim() || 'unknown-send'}`;
}

function sendPasswordLockMessage(retryAfterSeconds: number): string {
  return `Too many failed send password attempts. Try again in ${Math.ceil(retryAfterSeconds / 60)} minutes.`;
}

// deep55440 J3: both password-lock 429 shapes carry Retry-After
// (whole seconds, at least 1) like the identity lockouts, so
// clients back off for the stated window instead of guessing.
function sendPasswordRetryAfterHeader(retryAfterSeconds: number): string {
  return String(Math.max(1, Math.ceil(retryAfterSeconds) || 1));
}

export function sendPasswordLockedErrorResponse(retryAfterSeconds: number): Response {
  const response = errorResponse(sendPasswordLockMessage(retryAfterSeconds), 429);
  response.headers.set('Retry-After', sendPasswordRetryAfterHeader(retryAfterSeconds));
  return response;
}

export function sendPasswordLockedOAuthResponse(retryAfterSeconds: number): Response {
  const message = sendPasswordLockMessage(retryAfterSeconds);
  return jsonResponse(
    {
      message,
      error: 'invalid_grant',
      error_description: message,
      send_access_error_type: 'too_many_password_attempts',
      ErrorModel: {
        Message: message,
        Object: 'error',
      },
    },
    429,
    { 'Retry-After': sendPasswordRetryAfterHeader(retryAfterSeconds) }
  );
}

export async function validatePublicSendAccess(send: Send, body: unknown): Promise<PublicSendAccessValidationResult> {
  // deep1440: fail closed on an unknown authType, and on a
  // password-protected Send whose hash is missing (previously both
  // fell through to open access).
  if (send.authType !== SendAuthType.None && send.authType !== SendAuthType.Password
    && send.authType !== SendAuthType.Email) {
    return { ok: false, response: errorResponse('Send authorization is not supported.', 501), reason: 'email_auth_unsupported' };
  }
  if (send.authType === SendAuthType.Password && !send.passwordHash) {
    return { ok: false, response: errorResponse('Password not provided', 401), reason: 'password_missing' };
  }
  if (hasEmailAuth(send)) {
    return {
      ok: false,
      response: errorResponse('Send email verification is not supported by this server.', 501),
      reason: 'email_auth_unsupported',
    };
  }

  if (!send.passwordHash) return { ok: true };

  // deep5280: conflicting duplicates within one credential form
  // (password/Password, or the password-hash spellings) must not
  // silently shadow; the two forms themselves may both arrive.
  // Reason stays password_missing so no guess budget is burned.
  if (findSendAliasConflict(body, [
    ['password', 'Password'],
    ['password_hash_b64', 'passwordHashB64', 'passwordHash', 'password_hash'],
  ])) {
    return { ok: false, response: errorResponse('Conflicting password values', 400), reason: 'password_missing' };
  }

  const passwordRaw = getAliasedProp(body, ['password', 'Password']);
  const passwordHashB64Raw = getAliasedProp(body, [
    'password_hash_b64',
    'passwordHashB64',
    'passwordHash',
    'password_hash',
  ]);

  let validPassword = false;
  if (send.passwordSalt && send.passwordIterations) {
    // deep1440: an empty password is "missing", not a failed attempt
    // (it must not burn the password budget), and overlong
    // candidates are refused before any PBKDF2 work.
    if (typeof passwordRaw.value !== 'string' || passwordRaw.value === '') {
      return { ok: false, response: errorResponse('Password not provided', 401), reason: 'password_missing' };
    }
    if (passwordRaw.value.length > 1024) {
      // deep31440: an overlong candidate is not a guess — reason
      // password_missing so the reserved budget is refunded, not
      // burned as a failed attempt.
      return { ok: false, response: errorResponse('Invalid password', 400), reason: 'password_missing' };
    }
    validPassword = await verifySendPassword(send, passwordRaw.value);
  } else {
    const candidate =
      typeof passwordHashB64Raw.value === 'string'
        ? passwordHashB64Raw.value
        : typeof passwordRaw.value === 'string'
          ? passwordRaw.value
          : '';
    if (!candidate) return { ok: false, response: errorResponse('Password not provided', 401), reason: 'password_missing' };
    if (candidate.length > 256) {
      // deep31440: overlong candidate — password_missing (refund),
      // as above.
      return { ok: false, response: errorResponse('Invalid password', 400), reason: 'password_missing' };
    }
    validPassword = await verifySendPasswordHashB64(send, candidate);
  }
  if (!validPassword) {
    return { ok: false, response: errorResponse('Invalid password', 400), reason: 'invalid_password' };
  }

  return { ok: true };
}
