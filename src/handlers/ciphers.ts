import {
  Env,
  Cipher,
  CipherCard,
  CipherIdentity,
  CipherLogin,
  CipherResponse,
  CipherSecureNote,
  CipherSshKey,
  CipherBankAccount,
  CipherDriversLicense,
  CipherPassport,
  Attachment,
  PasswordHistory,
} from '../types';
import { StorageService, primaryConsistentDb } from '../services/storage';
import {
  notifyUserCipherCreate,
  notifyUserCipherDelete,
  notifyUserCipherUpdate,
  notifyUserCiphersSync,
  notifyUserVaultSync,
} from '../durable/notifications-hub';
import { jsonResponse, errorResponse, unsupportedResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import { deleteBlobObject, getAttachmentObjectKey } from '../services/blob-store';
import { parsePagination, encodeContinuationToken } from '../utils/pagination';
import { readActingDeviceIdentifier } from '../utils/device';
import { auditRequestMetadata, buildAuditLog, maybePruneAuditLogsAfterWrite, writeAuditEvent } from '../services/audit-events';
import { readNullableFullUpdateField } from './cipher-full-update';
import { isCanonicalEncString } from '../utils/canonical-base64';
import { parseBulkIds } from '../utils/bulk-ids';
import { canonicalizeSealedCipherBlob, parseSealedCipherBlob } from '../../shared/cipher-blob';
import { LIMITS } from '../config/limits';
import { isRestoreQuiesceActive } from '../services/backup-import';
import { readOptionalJsonBody, verifySensitiveOperationProof } from '../services/sensitive-operation';
import { attachRotatedRecoveryCode, type TwoFactorStepUpResult } from '../services/two-factor-step-up';
import { RateLimitService } from '../services/ratelimit';

// CONTRACT:
// Cipher JSON is the highest-risk Bitwarden compatibility surface. Preserve
// unknown/future client fields by default, then override only server-owned
// fields. Any change to cipher response shape must be checked against /api/sync,
// attachments, import/export, and current official clients.
export interface CipherResponseOptions {
  preserveRepairableUris?: boolean;
  validFolderIds?: ReadonlySet<string>;
  dropIncompleteFido2Credentials?: boolean;
}

export function shouldPreserveRepairableCipherUris(request: Request): boolean {
  return request.headers.get('X-NodeWarden-Web') === '1';
}

function cipherResponseOptionsForRequest(request: Request): CipherResponseOptions {
  return { preserveRepairableUris: shouldPreserveRepairableCipherUris(request) };
}

// deep25440: a typed cipher payload (login/card/identity/bank/
// drivers/passport/secureNote/sshKey) is a plain object or null.
// A scalar/array reaching a normalize function is a legacy/corrupt
// stored shape (live writes refuse it, import skips it): it must
// normalize to null, never ride through verbatim (string) or spread
// into index junk (array) on the storage/response paths.
function isPlainRecord(value: unknown): value is Record<string, any> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function normalizeOptionalId(value: unknown): string | null {
  if (value == null) return null;
  const normalized = String(value).trim();
  return normalized ? normalized : null;
}

// Entry stamp for the cipher-create predicate (rotation guard),
// same narrow read as sends-private's ownerSecurityStamp. Null
// (legacy row / no user row in a fixture) skips the predicate,
// like import; a real account always carries a stamp.
async function ownerSecurityStamp(env: Env, userId: string): Promise<string | null> {
  if (typeof env.DB?.prepare !== 'function') return null;
  const row = await env.DB
    .prepare('SELECT security_stamp FROM users WHERE id = ? LIMIT 1')
    .bind(userId)
    .first<{ security_stamp: string | null }>()
    .catch(() => null);
  const stamp = String(row?.security_stamp || '').trim();
  return stamp || null;
}

// Strictly newer than the version just read, so successive writes never
// share an updated_at and exact-match CAS cannot pass on a same-ms race.
function nextUpdatedAtAfter(expectedUpdatedAt: string): string {
  const parsed = Date.parse(expectedUpdatedAt);
  return new Date(Math.max(Date.now(), Number.isFinite(parsed) ? parsed + 1 : 0)).toISOString();
}

// A failed CAS means the row changed (409, retry on fresh state) or was
// permanently deleted (404) after this handler read it.
async function cipherCasFailureResponse(
  storage: StorageService,
  id: string,
  userId: string
): Promise<Response> {
  // deep31440: corrupt-data rows exist too — a lost CAS on one is
  // a 409 conflict, not a 404 (getCipherForUser drops corrupt rows).
  const current = await storage.getCipherForDelete(id, userId);
  return current
    ? errorResponse('The cipher was changed by another request. Resync and try again.', 409)
    : errorResponse('Cipher not found', 404);
}

function normalizeResponseFolderId(folderId: unknown, validFolderIds?: ReadonlySet<string>): string | null {
  const normalized = normalizeOptionalId(folderId);
  if (!normalized) return null;
  return validFolderIds && !validFolderIds.has(normalized) ? null : normalized;
}

function notifyVaultSyncForRequest(
  request: Request,
  env: Env,
  userId: string,
  revisionDate: string
): void {
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
}

function notifyCipherCreateForRequest(
  request: Request,
  env: Env,
  cipher: Cipher,
  revisionDate: string
): void {
  notifyUserCipherCreate(env, {
    userId: cipher.userId,
    cipherId: cipher.id,
    revisionDate,
    organizationId: normalizeOptionalId((cipher as any).organizationId ?? null),
    collectionIds: Array.isArray((cipher as any).collectionIds)
      ? (cipher as any).collectionIds.map((id: unknown) => String(id || '').trim()).filter(Boolean)
      : null,
    contextId: readActingDeviceIdentifier(request),
  });
}

function notifyCipherUpdateForRequest(
  request: Request,
  env: Env,
  cipher: Cipher,
  revisionDate: string
): void {
  notifyUserCipherUpdate(env, {
    userId: cipher.userId,
    cipherId: cipher.id,
    revisionDate,
    organizationId: normalizeOptionalId((cipher as any).organizationId ?? null),
    collectionIds: Array.isArray((cipher as any).collectionIds)
      ? (cipher as any).collectionIds.map((id: unknown) => String(id || '').trim()).filter(Boolean)
      : null,
    contextId: readActingDeviceIdentifier(request),
  });
}

function notifyCipherDeleteForRequest(
  request: Request,
  env: Env,
  cipher: Cipher,
  revisionDate: string
): void {
  notifyUserCipherDelete(env, {
    userId: cipher.userId,
    cipherId: cipher.id,
    revisionDate,
    organizationId: normalizeOptionalId((cipher as any).organizationId ?? null),
    collectionIds: Array.isArray((cipher as any).collectionIds)
      ? (cipher as any).collectionIds.map((id: unknown) => String(id || '').trim()).filter(Boolean)
      : null,
    contextId: readActingDeviceIdentifier(request),
  });
}

// deep1080: typed payloads must be plain objects (fields/history
// arrays); a string/number here is plaintext riding into storage.
function invalidTypedCipherField(cipherData: any): string | null {
  for (const key of ['login', 'card', 'identity', 'secureNote', 'sshKey',
    'bankAccount', 'driversLicense', 'passport']) {
    const prop = getAliasedProp(cipherData, [key, key.charAt(0).toUpperCase() + key.slice(1)]);
    if (prop.present && prop.value !== null && prop.value !== undefined
      && (typeof prop.value !== 'object' || Array.isArray(prop.value))) {
      return `Cipher ${key} must be an object`;
    }
  }
  for (const key of ['fields', 'passwordHistory']) {
    const prop = getAliasedProp(cipherData, [key, key.charAt(0).toUpperCase() + key.slice(1)]);
    if (prop.present && prop.value !== null && prop.value !== undefined && !Array.isArray(prop.value)) {
      return `Cipher ${key} must be an array`;
    }
  }
  // deep13440: live-write entries must be plain objects — a
  // string/null/array entry used to be dropped silently by
  // normalization while the write reported success. A history
  // entry's password must be a non-empty EncString (missing/''
  // imported as a broken shell), and field type/linkedId accept
  // only an integer or null ("1"/1.5/true used to coerce).
  // Import keeps its drop/coerce-and-report semantics; this check
  // runs only on the live create/update paths.
  for (const spelling of ['fields', 'Fields']) {
    const fields = cipherData?.[spelling];
    if (!Array.isArray(fields)) continue;
    for (const field of fields) {
      if (!field || typeof field !== 'object' || Array.isArray(field)) {
        return 'Cipher fields entries must be objects';
      }
      for (const key of ['type', 'linkedId']) {
        for (const inner of [key, key.charAt(0).toUpperCase() + key.slice(1)]) {
          if (!Object.prototype.hasOwnProperty.call(field, inner)) continue;
          const value = field[inner];
          if (value != null && !Number.isInteger(value)) {
            return `Cipher field ${key} must be an integer or null`;
          }
        }
      }
    }
  }
  for (const spelling of ['passwordHistory', 'PasswordHistory']) {
    const history = cipherData?.[spelling];
    if (!Array.isArray(history)) continue;
    for (const entry of history) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return 'Cipher passwordHistory entries must be objects';
      }
      const password = getAliasedProp(entry, ['password', 'Password']);
      if (!isValidEncString(password.value)) {
        return 'Cipher passwordHistory entry password must be a non-empty encrypted string';
      }
      // A differing PascalCase password beside a valid camelCase
      // one is an alias conflict (checked below); an identical
      // malformed pair is already refused above.
      if (Object.prototype.hasOwnProperty.call(entry, 'Password')
        && entry.Password !== password.value
        && !isValidEncString(entry.Password)) {
        return 'Cipher passwordHistory entry password must be a non-empty encrypted string';
      }
    }
  }
  // deep12240: login.uris/fido2Credentials present but not an array
  // (either spelling) used to slip through — a string uris persisted
  // verbatim into storage/sync, a string fido2Credentials was
  // silently nulled by normalization, dropping the passkey while the
  // write reported success. Non-object uris entries likewise were
  // dropped silently instead of refused like FIDO2 entries.
  for (const loginKey of ['login', 'Login']) {
    const login = cipherData?.[loginKey];
    if (!login || typeof login !== 'object' || Array.isArray(login)) continue;
    for (const listKey of ['uris', 'fido2Credentials'] as const) {
      for (const spelling of [listKey, listKey.charAt(0).toUpperCase() + listKey.slice(1)]) {
        if (!Object.prototype.hasOwnProperty.call(login, spelling)) continue;
        const value = login[spelling];
        if (value !== null && value !== undefined && !Array.isArray(value)) {
          return `Cipher login.${listKey} must be an array`;
        }
        if (listKey === 'uris' && Array.isArray(value)
          && value.some((entry) => !entry || typeof entry !== 'object' || Array.isArray(entry))) {
          return 'Cipher login.uris entries must be objects';
        }
        // deep14640: uris[].match is an integer enum or null, like
        // field type/linkedId above — "1"/1.5/true used to coerce
        // through normalization on the live write paths.
        if (listKey === 'uris' && Array.isArray(value)) {
          for (const entry of value) {
            if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
            for (const inner of ['match', 'Match']) {
              if (!Object.prototype.hasOwnProperty.call(entry, inner)) continue;
              const match = (entry as Record<string, unknown>)[inner];
              // deep31440: UriMatchType is the closed enum 0-5;
              // an out-of-range integer stored verbatim breaks
              // strict clients' enum parse on sync.
              if (match != null && !(Number.isInteger(match)
                && (match as number) >= 0 && (match as number) <= 5)) {
                return 'Cipher login.uris match must be an integer between 0 and 5 or null';
              }
            }
          }
        }
      }
    }
  }
  // deep14640: secureNote.type likewise — integer or null only.
  for (const spelling of ['secureNote', 'SecureNote']) {
    const secureNote = cipherData?.[spelling];
    if (!secureNote || typeof secureNote !== 'object' || Array.isArray(secureNote)) continue;
    for (const inner of ['type', 'Type']) {
      if (!Object.prototype.hasOwnProperty.call(secureNote, inner)) continue;
      const value = secureNote[inner];
      if (value != null && !Number.isInteger(value)) {
        return 'Cipher secureNote type must be an integer or null';
      }
    }
  }
  for (const key of ['name', 'notes', 'folderId', 'key', 'data']) {
    const prop = getAliasedProp(cipherData, [key, key.charAt(0).toUpperCase() + key.slice(1)]);
    if (prop.present && prop.value !== null && prop.value !== undefined && typeof prop.value !== 'string') {
      return `Cipher ${key} must be a string`;
    }
  }
  const topLevelConflict = topLevelCipherAliasConflict(cipherData);
  if (topLevelConflict) return `Conflicting values for ${topLevelConflict}`;
  const nestedConflict = nestedCipherAliasConflict(cipherData);
  if (nestedConflict) return `Conflicting values for ${nestedConflict}`;
  return null;
}

// Official clients send reprompt as the integer enum 0/1 and
// autofillOnPageLoad as boolean/null (same shapes import enforces).
// "1"/true used to coerce to reprompt 1 and "false" to autofill
// true, silently storing the opposite of what was sent. Null stays
// allowed as unset, matching type/favorite handling.
function cipherScalarTypeError(
  reprompt: { present: boolean; value: unknown },
  login: { present: boolean; value: unknown }
): string | null {
  if (reprompt.present && reprompt.value != null
    && !(typeof reprompt.value === 'number' && Number.isInteger(reprompt.value)
      && (reprompt.value === 0 || reprompt.value === 1))) {
    return 'reprompt must be the integer 0 or 1';
  }
  const loginObject = login.value;
  if (loginObject && typeof loginObject === 'object' && !Array.isArray(loginObject)) {
    // deep12240: httpAuthenticationEnabled is the same boolean/null
    // login setting as autofillOnPageLoad; a string "false" used to
    // ride the passthrough into storage and echo back on sync.
    for (const key of ['autofillOnPageLoad', 'httpAuthenticationEnabled'] as const) {
      const prop = getAliasedProp(loginObject, [key, key.charAt(0).toUpperCase() + key.slice(1)]);
      if (prop.present && prop.value != null && typeof prop.value !== 'boolean') {
        return `${key} must be a boolean or null`;
      }
    }
  }
  return null;
}

function getAliasedProp(source: any, aliases: string[]): { present: boolean; value: any } {
  if (!source || typeof source !== 'object') return { present: false, value: undefined };
  for (const key of aliases) {
    if (Object.prototype.hasOwnProperty.call(source, key)) {
      return { present: true, value: source[key] };
    }
  }
  return { present: false, value: undefined };
}

function readCipherProp<T = unknown>(source: any, aliases: string[]): { present: boolean; value: T | undefined } {
  return getAliasedProp(source, aliases) as { present: boolean; value: T | undefined };
}

// deep31440: epoch stamps (seconds or milliseconds, number or
// digit string) are a legacy date shape; Date.parse reads them as
// garbage/a bare year, so convert explicitly. Other pure-digit
// strings are not dates.
export function epochDateMs(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value >= 1e12 && value < 1e14) return Math.trunc(value);
    if (value >= 1e9 && value < 1e11) return Math.trunc(value) * 1000;
    return null;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d{13}$/.test(trimmed)) return Number(trimmed);
    if (/^\d{10}$/.test(trimmed)) return Number(trimmed) * 1000;
  }
  return null;
}

function normalizeCipherTimestamp(value: unknown): string | null {
  if (value == null || value === '') return null;
  const epochMs = epochDateMs(value);
  if (epochMs !== null) {
    const maxMs = Date.now() + 5 * 60 * 1000;
    return new Date(Math.min(epochMs, maxMs)).toISOString();
  }
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) return null;
  if (typeof value !== 'string') return null;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return null;
  // deep840 L3: clamp far-future client timestamps to now (5 min of
  // clock skew allowed) so a bogus archived/lastUsed date cannot pin
  // ordering or retention logic years ahead.
  const maxMs = Date.now() + 5 * 60 * 1000;
  return new Date(Math.min(parsed.getTime(), maxMs)).toISOString();
}

// deep5040: response-layer date sanitation. A legacy garbage
// created_at/updated_at/deleted_at/archived_at echoed verbatim
// breaks strict clients' whole sync/list parse. Valid values pass
// through byte-identical (CAS echoes keep matching the stored
// stamp); only an unparseable value is replaced, and a nonempty
// trash/archive stamp stays nonempty so the item keeps its
// trash/archive semantics. Stored values are never rewritten here.
export const RESPONSE_DATE_PLACEHOLDER = '1970-01-01T00:00:00.000Z';
export function sanitizeResponseDate(value: unknown, fallback: string = RESPONSE_DATE_PLACEHOLDER): string {
  // deep31440: epoch stamps convert to ISO and non-canonical (but
  // parseable) stamps normalize to ISO; only an already-canonical
  // ISO-Z stamp passes byte-identical (CAS echoes keep matching).
  const epochMs = epochDateMs(value);
  if (epochMs !== null) return new Date(epochMs).toISOString();
  if (typeof value === 'string' && value.trim()
    && !/^\d+$/.test(value.trim())) {
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) {
      return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(value.trim())
        ? value
        : new Date(parsed).toISOString();
    }
  }
  // An explicitly empty fallback is the caller's "no fallback"
  // sentinel (Send response dates map it to null / the next
  // fallback in the chain); substituting the epoch placeholder
  // here short-circuited that chain, so a garbage updatedAt never
  // fell back to createdAt and a garbage expirationDate rendered
  // as 1970 instead of null.
  if (fallback === '') return '';
  const fallbackMs = epochDateMs(fallback);
  if (fallbackMs !== null) return new Date(fallbackMs).toISOString();
  return typeof fallback === 'string' && !Number.isNaN(Date.parse(fallback))
    && !/^\d+$/.test(fallback.trim())
    ? sanitizeResponseDate(fallback, RESPONSE_DATE_PLACEHOLDER)
    : RESPONSE_DATE_PLACEHOLDER;
}
function sanitizeOptionalResponseDate(value: unknown, fallback: string): string | null {
  if (value == null || (typeof value === 'string' && !value.trim())) return null;
  return sanitizeResponseDate(value, fallback);
}

function readCipherArchivedAt(source: any, fallback: string | null = null): string | null {
  const archived = getAliasedProp(source, ['archivedAt', 'ArchivedAt', 'archivedDate', 'ArchivedDate']);
  if (!archived.present) return fallback;
  // deep12240: echoing the stored value verbatim keeps it, even a
  // legacy unparseable stamp — normalization below would otherwise
  // read it as null and silently unarchive the item on any edit.
  if (fallback && archived.value === fallback) return fallback;
  const normalized = normalizeCipherTimestamp(archived.value);
  // deep2880: an already-archived item keeps its stored archive
  // timestamp — clients that stamp "now" on every full update must
  // not churn archivedAt (and with it revision/ordering) on each
  // edit. An explicit null still unarchives; archiving a live item
  // (no fallback) still takes the supplied timestamp.
  if (fallback && normalized) return fallback;
  return normalized;
}

// deep12240: a present, non-null, non-empty archived stamp that does
// not parse used to normalize to null — silently unarchiving on
// update (or never archiving on create) while reporting success.
// Refuse it like other malformed scalars. Explicit null/empty keeps
// its meaning, and echoing the stored legacy value verbatim stays
// allowed so such rows remain editable.
function cipherArchivedAtError(cipherData: any, storedArchivedAt: string | null): string | null {
  if (!cipherData || typeof cipherData !== 'object') return null;
  for (const key of ['archivedAt', 'ArchivedAt', 'archivedDate', 'ArchivedDate']) {
    if (!Object.prototype.hasOwnProperty.call(cipherData, key)) continue;
    const value = cipherData[key];
    if (value == null) continue;
    if (typeof value === 'string' && value.trim() === '') continue;
    if (storedArchivedAt != null && value === storedArchivedAt) continue;
    if (epochDateMs(value) === null
      && (typeof value !== 'string' || /^\d+$/.test(value.trim())
        || Number.isNaN(Date.parse(value)))) {
      return 'archivedAt must be a valid date or null';
    }
  }
  return null;
}


function syncCipherComputedAliases(cipher: Cipher): Cipher {
  cipher.archivedDate = cipher.archivedAt ?? null;
  cipher.deletedDate = cipher.deletedAt ?? null;
  return cipher;
}

function cipherAuditLog(
  request: Request,
  userId: string,
  action: string,
  metadata: Record<string, unknown>
) {
  return buildAuditLog({
    actorUserId: userId,
    action,
    category: 'data',
    level: action.includes('delete') ? 'security' : 'info',
    targetType: 'cipher',
    targetId: typeof metadata.id === 'string' ? metadata.id : null,
    metadata: {
      ...metadata,
      ...auditRequestMetadata(request),
    },
  });
}

async function writeCipherAudit(
  storage: StorageService,
  request: Request,
  userId: string,
  action: string,
  metadata: Record<string, unknown>
): Promise<void> {
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action,
    category: 'data',
    level: action.includes('delete') ? 'security' : 'info',
    targetType: 'cipher',
    targetId: typeof metadata.id === 'string' ? metadata.id : null,
    metadata: {
      ...metadata,
      ...auditRequestMetadata(request),
    },
  });
}

export function isValidEncString(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  // deep2040: no whitespace/control characters anywhere (trimming
  // used to launder " 2. ... " and embedded newlines into storage,
  // where strict clients then fail to parse the field), and the type
  // prefix is the known EncString range 0-7 in canonical decimal
  // form (no "+2", "02", "2e0"). Segment counts stay permissive for
  // the newer types — not narrowed to 2/7 only.
  if (/[\s\u0000-\u001f\u007f]/.test(value)) return false;
  const dot = value.indexOf('.');
  if (dot <= 0) return false;
  const typeText = value.slice(0, dot);
  if (!/^[0-7]$/.test(typeText)) return false;
  const type = Number(typeText);
  const parts = value.slice(dot + 1).split('|');
  if (parts.some((part) => part.length === 0)) return false;
  // deep2160: every segment is base64/base64url text — charset
  // [A-Za-z0-9+/=_-], padding only at the very end, and a length
  // mod 4 of 1 can never decode. Arbitrary punctuation used to ride
  // into storage/sync where strict clients fail the whole item.
  for (const part of parts) {
    if (part.length % 4 === 1) return false;
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(part)) return false;
  }

  // Bitwarden's legacy symmetric EncString variants require IV + data,
  // while the authenticated AES-CBC-HMAC variant requires IV + data + MAC.
  if (type === 0 || type === 1) return parts.length >= 2 && parts.length <= 3;
  if (type === 2) return parts.length === 3;
  // RSA variants: 3/4 are a single segment, 5/6 add a MAC segment.
  if (type === 3 || type === 4) return parts.length === 1;
  if (type === 5 || type === 6) return parts.length >= 1 && parts.length <= 2;

  // Type 7 (COSE Encrypt0) is a single segment.
  return parts.length === 1;
}

// deep1680: the opaque `data` field is only ever a sealed blob (or
// null). An arbitrary string/object used to land in storage/sync/
// backups verbatim beside the validated EncString fields. Echoing
// the stored value verbatim stays allowed so legacy rows remain
// editable; unknown sibling fields keep their passthrough (compat).
function invalidCipherDataField(cipher: Cipher, storedData: unknown): string | null {
  const data = (cipher as any).data;
  if (data == null || data === '') {
    (cipher as any).data = null;
    return null;
  }
  if (data === storedData) return null;
  // deep4080: a newly written sealed blob must carry exactly its
  // three fields — extra keys would persist arbitrary (possibly
  // plaintext) content into storage/sync/backup. Stored rows echoed
  // back unchanged stay exempt above, and reads stay lenient.
  // deep25440: duplicate top-level keys collapse under JSON.parse,
  // so the three-key count alone let a second (plaintext) value
  // ride in the raw string; reject duplicates on write too.
  // deep115440 H-L1: after that validation, store the canonical
  // re-serialization (producer key order, no whitespace/escapes),
  // not the submitted spelling — one blob, one stored string, so
  // byte-equality dedupe/change checks see through respellings.
  // Create passes no stored value, update passes the stored row's:
  // only a non-echo write is canonicalized.
  const canonical = canonicalizeSealedCipherBlob(data, cipher.key);
  if (!canonical) {
    return 'Cipher data must be a sealed blob or null.';
  }
  (cipher as any).data = canonical;
  return null;
}

function optionalEncString(value: unknown): string | null {
  if (value == null || value === '') return null;
  return isValidEncString(value) ? value.trim() : null;
}

function optionalEncStringWithin(value: unknown, maxLength: number): string | null {
  const normalized = optionalEncString(value);
  if (!normalized) return null;
  return normalized.length <= maxLength ? normalized : null;
}

function shouldAcceptCipherKey(value: unknown): boolean {
  return value == null || value === '' || isValidEncString(value);
}

function normalizeCipherKeyForStorage(value: unknown): string | null {
  return optionalEncString(value);
}

function sanitizeEncryptedObject<T extends Record<string, any>>(
  source: T | null | undefined,
  encryptedKeys: readonly string[] | Record<string, number>
): T | null {
  if (!isPlainRecord(source)) return null;
  const next: Record<string, any> = { ...source };
  const entries = Array.isArray(encryptedKeys)
    ? encryptedKeys.map((key) => [key, 10000] as const)
    : Object.entries(encryptedKeys);
  for (const [key, maxLength] of entries) {
    // A legacy row may carry the PascalCase alias beside (or instead
    // of) the camelCase key; the alias must not echo plaintext past
    // the EncString check, like the top-level aliases in
    // cipherToResponse. Fold it only when camelCase is absent, so a
    // valid legacy EncString is not lost.
    const alias = key.charAt(0).toUpperCase() + key.slice(1);
    if (!Object.prototype.hasOwnProperty.call(next, key)
      && Object.prototype.hasOwnProperty.call(next, alias)) {
      next[key] = next[alias];
    }
    delete next[alias];
    if (!Object.prototype.hasOwnProperty.call(next, key)) continue;
    next[key] = optionalEncStringWithin(next[key], maxLength);
  }
  return next as T;
}

const CARD_ENCRYPTED_KEYS = [
  'cardholderName',
  'brand',
  'number',
  'expMonth',
  'expYear',
  'code',
] as const;

const IDENTITY_ENCRYPTED_KEYS = [
  'title',
  'firstName',
  'middleName',
  'lastName',
  'address1',
  'address2',
  'address3',
  'city',
  'state',
  'postalCode',
  'country',
  'company',
  'email',
  'phone',
  'ssn',
  'username',
  'passportNumber',
  'licenseNumber',
] as const;

const BANK_ACCOUNT_ENCRYPTED_KEYS = [
  'bankName',
  'nameOnAccount',
  'accountType',
  'accountNumber',
  'routingNumber',
  'branchNumber',
  'pin',
  'swiftCode',
  'iban',
  'bankContactPhone',
] as const;

const DRIVERS_LICENSE_ENCRYPTED_KEYS = [
  'firstName',
  'middleName',
  'lastName',
  'dateOfBirth',
  'licenseNumber',
  'issuingCountry',
  'issuingState',
  'issueDate',
  'expirationDate',
  'issuingAuthority',
  'licenseClass',
] as const;

const PASSPORT_ENCRYPTED_KEYS = [
  'surname',
  'givenName',
  'dateOfBirth',
  'sex',
  'birthPlace',
  'nationality',
  'issuingCountry',
  'passportNumber',
  'passportType',
  'nationalIdentificationNumber',
  'issuingAuthority',
  'issueDate',
  'expirationDate',
] as const;

// deep6240: nested alias conflicts. Both spellings of a nested
// field arriving with different values used to fold silently
// (camelCase wins, PascalCase deleted), so whichever half the
// client meant could be the half dropped — same ambiguity the
// top-level write paths already refuse with 400 (partial update,
// Send alias pairs, import collections). Identical duplicates stay
// accepted (clients echo both). Returns the conflicting field
// path, or null. Checked on the raw payload before normalization
// deletes the aliases; import reuses it to skip the item.
function aliasConflictIn(source: any, keys: readonly string[]): string | null {
  if (!source || typeof source !== 'object' || Array.isArray(source)) return null;
  for (const key of keys) {
    const alias = key.charAt(0).toUpperCase() + key.slice(1);
    if (Object.prototype.hasOwnProperty.call(source, key)
      && Object.prototype.hasOwnProperty.call(source, alias)
      && (JSON.stringify(source[key]) ?? 'undefined')
        !== (JSON.stringify(source[alias]) ?? 'undefined')) {
      return key;
    }
  }
  return null;
}


// Top-level camelCase/PascalCase duplicates with different values:
// readAliasedProp picks camelCase, so the PascalCase half used to be
// dropped silently on create/update/import. Identical duplicates
// stay accepted (clients echo both spellings).
export function topLevelCipherAliasConflict(cipherData: any): string | null {
  if (!cipherData || typeof cipherData !== 'object' || Array.isArray(cipherData)) return null;
  const conflict = aliasConflictIn(cipherData, [
    'id', 'userId', 'type', 'name', 'notes', 'folderId', 'favorite',
    'reprompt', 'key', 'data', 'organizationId', 'collectionIds',
    'login', 'card', 'identity', 'secureNote', 'sshKey',
    'bankAccount', 'driversLicense', 'passport',
    'fields', 'passwordHistory', 'attachments', 'attachments2',
    'creationDate', 'revisionDate',
  ]);
  if (conflict) return conflict;
  for (const group of [
    ['archivedAt', 'ArchivedAt', 'archivedDate', 'ArchivedDate'],
    ['deletedAt', 'DeletedAt', 'deletedDate', 'DeletedDate'],
  ]) {
    const present = group.filter((key) =>
      Object.prototype.hasOwnProperty.call(cipherData, key));
    if (present.length < 2) continue;
    const first = JSON.stringify(cipherData[present[0]]) ?? 'undefined';
    if (present.slice(1).some((key) =>
      (JSON.stringify(cipherData[key]) ?? 'undefined') !== first)) {
      return present[0];
    }
  }
  return null;
}

export function nestedCipherAliasConflict(cipherData: any): string | null {
  if (!cipherData || typeof cipherData !== 'object' || Array.isArray(cipherData)) return null;
  const containers: Array<[string, readonly string[]]> = [
    ['login', ['username', 'password', 'totp', 'uri', 'uris', 'fido2Credentials', 'autofillOnPageLoad', 'httpAuthenticationEnabled', 'passwordRevisionDate']],
    ['card', CARD_ENCRYPTED_KEYS],
    ['identity', IDENTITY_ENCRYPTED_KEYS],
    ['bankAccount', BANK_ACCOUNT_ENCRYPTED_KEYS],
    ['driversLicense', DRIVERS_LICENSE_ENCRYPTED_KEYS],
    ['passport', PASSPORT_ENCRYPTED_KEYS],
    ['secureNote', ['type']],
    ['sshKey', ['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint']],
  ];
  for (const [container, keys] of containers) {
    for (const spelling of [container, container.charAt(0).toUpperCase() + container.slice(1)]) {
      const inner = cipherData[spelling];
      const conflict = aliasConflictIn(inner, keys);
      if (conflict) return `${container}.${conflict}`;
      if (container === 'login' && inner && typeof inner === 'object') {
        for (const listKey of ['uris', 'fido2Credentials'] as const) {
          const list = getAliasedProp(inner, [listKey, listKey.charAt(0).toUpperCase() + listKey.slice(1)]).value;
          if (!Array.isArray(list)) continue;
          const entryKeys = listKey === 'uris'
            ? ['uri', 'uriChecksum', 'match']
            : [...FIDO2_ENCRYPTED_KEYS, 'creationDate'];
          for (const entry of list) {
            const entryConflict = aliasConflictIn(entry, entryKeys);
            if (entryConflict) return `login.${listKey}.${entryConflict}`;
          }
        }
      }
    }
  }
  const lists: Array<[string, readonly string[]]> = [
    ['fields', ['name', 'value', 'type', 'linkedId']],
    ['passwordHistory', ['password', 'lastUsedDate']],
    ['attachments', ['fileName', 'key', 'fileSize', 'size']],
    ['attachments2', ['fileName', 'key', 'fileSize', 'size']],
  ];
  for (const [listKey, entryKeys] of lists) {
    for (const spelling of [listKey, listKey.charAt(0).toUpperCase() + listKey.slice(1)]) {
      const list = cipherData[spelling];
      if (!Array.isArray(list)) continue;
      for (const entry of list) {
        const conflict = aliasConflictIn(entry, entryKeys);
        if (conflict) return `${listKey}.${conflict}`;
      }
    }
  }
  return null;
}

// deep120240 batchB + deep125040: snake_case / separator-variant
// and case-variant (FOLDERID, login.USERNAME, ...) spellings of
// known cipher fields on the live create/full-update paths.
// Normalization deletes them outright (never folds), so a
// folder_id/secure_note/login.fido2_credentials/... sent as the
// only source — or disagreeing with the camel/Pascal value —
// was silently dropped while the write reported success: the
// item landed unfiled, unarchived, or without its passkey.
// Such an alias is now a 400 on the raw payload, before
// normalization. Two readings stay accepted and are stripped:
// the alias value identical to the camel/Pascal value sent
// beside it, and an echo of the stored value on update (legacy
// rows stay editable). organization_id/collection_ids with a
// non-empty value keep the existing 501 (see
// hasUnsupportedOrganizationScope, which now reads the variant
// spellings too). Matching is normalized-name based: a key whose
// separator-stripped lowercase form equals a known field's and
// which is not that field's canonical camelCase/PascalCase
// spelling (folder-id, FOLDER_ID, folder_id, FOLDERID). Canonical
// spellings (username, Username, privateKey, fileName, and the
// FIDO2 userName, whose normalized form collides with username)
// are never touched; truly unknown fields keep passthrough.
function normalizedCipherFieldKey(key: string): string {
  return key.replace(/[-_]/g, '').toLowerCase();
}

const CIPHER_KNOWN_FIELD_NAMES = [
  'id', 'userId', 'type', 'name', 'notes', 'folderId', 'favorite',
  'reprompt', 'key', 'data', 'organizationId', 'collectionIds',
  'edit', 'viewPassword', 'organizationUseTotp', 'encryptedFor',
  'permissions', 'creationDate', 'revisionDate', 'createdAt',
  'updatedAt', 'archivedAt', 'archivedDate', 'deletedAt',
  'deletedDate', 'login', 'card', 'identity', 'secureNote',
  'sshKey', 'bankAccount', 'driversLicense', 'passport', 'fields',
  'passwordHistory', 'attachments', 'attachments2',
  'lastKnownRevisionDate', 'preserveRevisionDate',
  'masterPasswordHash', 'currentTotpToken', 'totpToken',
  'recoveryCode',
  'username', 'password', 'totp', 'uri', 'uris', 'fido2Credentials',
  'autofillOnPageLoad', 'httpAuthenticationEnabled',
  'passwordRevisionDate', 'uriChecksum', 'match', 'credentialId',
  'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId',
  'rpName', 'userHandle', 'userName', 'userDisplayName',
  'counter', 'discoverable',
  ...CARD_ENCRYPTED_KEYS, ...IDENTITY_ENCRYPTED_KEYS,
  ...BANK_ACCOUNT_ENCRYPTED_KEYS, ...DRIVERS_LICENSE_ENCRYPTED_KEYS,
  ...PASSPORT_ENCRYPTED_KEYS,
  'privateKey', 'publicKey', 'keyFingerprint', 'fingerprint',
  'value', 'linkedId', 'lastUsedDate', 'fileName', 'fileSize',
  'size', 'sizeName',
] as const;
const CIPHER_KNOWN_FIELD_NORMALIZED = new Set(
  CIPHER_KNOWN_FIELD_NAMES.map(normalizedCipherFieldKey));
const CIPHER_KNOWN_FIELD_CANONICAL = new Set(
  CIPHER_KNOWN_FIELD_NAMES.flatMap((name) => [
    name, name.charAt(0).toUpperCase() + name.slice(1)]));

function isCipherVariantFieldKey(key: string): boolean {
  return !CIPHER_KNOWN_FIELD_CANONICAL.has(key)
    && CIPHER_KNOWN_FIELD_NORMALIZED.has(normalizedCipherFieldKey(key));
}

function cipherDeepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') {
    return false;
  }
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const aKeys = Object.keys(a as Record<string, unknown>);
  const bKeys = Object.keys(b as Record<string, unknown>);
  if (aKeys.length !== bKeys.length) return false;
  return aKeys.every((key) => Object.prototype.hasOwnProperty.call(b, key)
    && cipherDeepEqual(
      (a as Record<string, unknown>)[key],
      (b as Record<string, unknown>)[key]));
}

// Canonical field groups: archivedAt/archivedDate (and the
// deleted pair) are one field under two canonical names, so an
// archived_at alias may agree with either.
type CipherFieldGroup = readonly string[];
const cipherFieldGroups = (
  names: readonly string[]
): CipherFieldGroup[] => names.map((name) => [name]);

function cipherVariantFieldIn(
  record: any,
  groups: readonly CipherFieldGroup[],
  storedRecords: readonly any[],
  path: string
): string | null {
  if (!isPlainRecord(record)) return null;
  const groupByNormalized = new Map<string, CipherFieldGroup>();
  for (const group of groups) {
    for (const name of group) {
      groupByNormalized.set(normalizedCipherFieldKey(name), group);
    }
  }
  for (const key of Object.keys(record)) {
    const group = groupByNormalized.get(normalizedCipherFieldKey(key));
    if (!group) continue;
    // Canonical camel/Pascal spellings of this group are the field
    // itself; anything else with the same normalized name (a
    // separator or case variant, or the cross-canonical
    // username/userName collision) is the variant spelling.
    if (group.some((name) => key === name
      || key === name.charAt(0).toUpperCase() + name.slice(1))) continue;
    // Proof fields ride a flat full-update body legitimately and
    // are stripped, never persisted; their variant spellings keep
    // that strip-only treatment (a variant proof simply does not
    // verify, which fails loudly when proof is required).
    if (group.some((name) => isSensitiveProofFieldKey(name))) continue;
    const value = record[key];
    const canonicalSpellings = group.flatMap((name) => [
      name, name.charAt(0).toUpperCase() + name.slice(1)]);
    const agreesWithSent = canonicalSpellings.some((spelling) =>
      Object.prototype.hasOwnProperty.call(record, spelling)
      && cipherDeepEqual(record[spelling], value));
    if (agreesWithSent) continue;
    const agreesWithStored = storedRecords.some((stored) =>
      isPlainRecord(stored) && (
        (Object.prototype.hasOwnProperty.call(stored, key)
          && cipherDeepEqual(stored[key], value))
        || canonicalSpellings.some((spelling) =>
          Object.prototype.hasOwnProperty.call(stored, spelling)
          && cipherDeepEqual(stored[spelling], value))));
    if (agreesWithStored) continue;
    return `${path}${key}`;
  }
  return null;
}

const CIPHER_TOP_FIELD_GROUPS: CipherFieldGroup[] = [
  ...cipherFieldGroups([
    'id', 'userId', 'type', 'name', 'notes', 'folderId', 'favorite',
    'reprompt', 'key', 'data', 'organizationId', 'collectionIds',
    'edit', 'viewPassword', 'organizationUseTotp', 'encryptedFor',
    'permissions', 'creationDate', 'revisionDate', 'createdAt',
    'updatedAt', 'login', 'card', 'identity', 'secureNote',
    'sshKey', 'bankAccount', 'driversLicense', 'passport', 'fields',
    'passwordHistory', 'attachments', 'attachments2',
    'lastKnownRevisionDate', 'preserveRevisionDate',
  ]),
  ['archivedAt', 'archivedDate'],
  ['deletedAt', 'deletedDate'],
];

export function cipherSnakeVariantField(
  cipherData: any,
  storedCipher?: any
): string | null {
  if (!isPlainRecord(cipherData)) return null;
  const top = cipherVariantFieldIn(
    cipherData, CIPHER_TOP_FIELD_GROUPS,
    storedCipher ? [storedCipher] : [], '');
  if (top) return top;
  const containers: Array<[string, CipherFieldGroup[]]> = [
    ['login', cipherFieldGroups([
      'username', 'password', 'totp', 'uri', 'uris',
      'fido2Credentials', 'autofillOnPageLoad',
      'httpAuthenticationEnabled', 'passwordRevisionDate',
    ])],
    ['card', cipherFieldGroups(CARD_ENCRYPTED_KEYS)],
    ['identity', cipherFieldGroups(IDENTITY_ENCRYPTED_KEYS)],
    ['bankAccount', cipherFieldGroups(BANK_ACCOUNT_ENCRYPTED_KEYS)],
    ['driversLicense', cipherFieldGroups(DRIVERS_LICENSE_ENCRYPTED_KEYS)],
    ['passport', cipherFieldGroups(PASSPORT_ENCRYPTED_KEYS)],
    ['secureNote', cipherFieldGroups(['type'])],
    ['sshKey', cipherFieldGroups([
      'privateKey', 'publicKey', 'keyFingerprint', 'fingerprint'])],
  ];
  for (const [container, groups] of containers) {
    const storedContainer = storedCipher?.[container]
      ?? storedCipher?.[container.charAt(0).toUpperCase() + container.slice(1)];
    for (const spelling of [
      container, container.charAt(0).toUpperCase() + container.slice(1),
    ]) {
      const inner = cipherData[spelling];
      const conflict = cipherVariantFieldIn(
        inner, groups, storedContainer ? [storedContainer] : [],
        `${container}.`);
      if (conflict) return conflict;
      if (container === 'login' && isPlainRecord(inner)) {
        const lists: Array<[string, CipherFieldGroup[]]> = [
          ['uris', cipherFieldGroups(['uri', 'uriChecksum', 'match'])],
          ['fido2Credentials', cipherFieldGroups([
            'credentialId', 'keyType', 'keyAlgorithm', 'keyCurve',
            'keyValue', 'rpId', 'counter', 'discoverable',
            'userHandle', 'userName', 'rpName', 'userDisplayName',
            'creationDate',
          ])],
        ];
        for (const [listKey, entryGroups] of lists) {
          const storedEntries = Array.isArray(storedContainer?.[listKey])
            ? storedContainer[listKey] : [];
          for (const listSpelling of [
            listKey, listKey.charAt(0).toUpperCase() + listKey.slice(1),
          ]) {
            const list = inner[listSpelling];
            if (!Array.isArray(list)) continue;
            for (const entry of list) {
              const entryConflict = cipherVariantFieldIn(
                entry, entryGroups, storedEntries,
                `login.${listKey}.`);
              if (entryConflict) return entryConflict;
            }
          }
        }
      }
    }
  }
  const entryLists: Array<[string, CipherFieldGroup[]]> = [
    ['fields', cipherFieldGroups(['name', 'value', 'type', 'linkedId'])],
    ['passwordHistory', cipherFieldGroups(['password', 'lastUsedDate'])],
    ['attachments', cipherFieldGroups([
      'id', 'fileName', 'key', 'fileSize', 'size', 'sizeName'])],
    ['attachments2', cipherFieldGroups([
      'id', 'fileName', 'key', 'fileSize', 'size', 'sizeName'])],
  ];
  for (const [listKey, entryGroups] of entryLists) {
    const storedRaw = storedCipher?.[listKey];
    const storedEntries = Array.isArray(storedRaw)
      ? storedRaw
      : isPlainRecord(storedRaw) ? Object.values(storedRaw) : [];
    for (const spelling of [
      listKey, listKey.charAt(0).toUpperCase() + listKey.slice(1),
    ]) {
      const list = cipherData[spelling];
      const entries = Array.isArray(list)
        ? list
        : isPlainRecord(list) ? Object.values(list) : [];
      for (const entry of entries) {
        const conflict = cipherVariantFieldIn(
          entry, entryGroups, storedEntries, `${listKey}.`);
        if (conflict) return conflict;
      }
    }
  }
  return null;
}

// PascalCase aliases of known cipher fields. The opaque passthrough
// preserves unknown fields, but a known field under its PascalCase
// spelling must not ride beside the camelCase value: plaintext could
// hide there past EncString validation, and the two spellings could
// disagree about the stored value. Fold the alias in when the
// camelCase field is absent, then always delete the alias.
const CIPHER_PASCAL_ALIASES = [
  'id', 'userId', 'type', 'name', 'notes', 'folderId', 'favorite',
  'reprompt', 'key', 'data', 'organizationId', 'collectionIds', 'edit',
  'viewPassword', 'organizationUseTotp', 'encryptedFor', 'permissions',
  'creationDate', 'revisionDate', 'archivedAt', 'archivedDate',
  'deletedAt', 'deletedDate',
  'secureNote', 'sshKey', 'fields', 'passwordHistory',
  'attachments', 'attachments2',
] as const;

function foldPascalAliases(target: Record<string, any>, keys: readonly string[]): void {
  for (const key of keys) {
    const alias = key.charAt(0).toUpperCase() + key.slice(1);
    if (target[key] === undefined && alias in target) {
      target[key] = target[alias];
    }
    delete target[alias];
  }
}

// deep12240: server-owned org/permission state (single-user
// instance: response layer already forces null/[]/true) and snake_case
// spellings of scalar columns must not persist in the stored payload
// under any spelling — client-claimed values rode the passthrough
// into storage/sync/backups. buildCipherData strips the same set.
const CIPHER_SERVER_OWNED_FIELDS = [
  'organizationId', 'collectionIds', 'edit', 'viewPassword',
  'organizationUseTotp', 'encryptedFor', 'permissions',
] as const;
const CIPHER_SNAKE_SCALAR_ALIASES = [
  'user_id', 'folder_id', 'organization_id', 'collection_ids',
  'view_password', 'organization_use_totp', 'encrypted_for',
  'creation_date', 'revision_date', 'last_known_revision_date',
  'created_at', 'updated_at', 'archived_at', 'archived_date',
  'deleted_at', 'deleted_date',
] as const;
// deep25440: snake_case spellings of the typed payloads whose
// camelCase name is multi-word, likewise deleted outright (never
// folded): a secure_note/ssh_key/... object beside the real
// payload is an unvalidated plaintext hiding place. Deleted in
// normalizeCipherForStorage, cipherToResponse, and buildCipherData
// (storage-cipher-repo) — the same three places as the scalar set.
const CIPHER_SNAKE_TYPED_ALIASES = [
  'secure_note', 'ssh_key', 'bank_account', 'drivers_license',
  'password_history',
] as const;
// deep19440: PascalCase created/updated stamps and the
// preserve-revision request flag are deleted outright, never folded
// into createdAt/updatedAt (the columns are server-owned) and never
// persisted or echoed. buildCipherData strips the same set.
const CIPHER_NON_PERSISTED_FIELDS = [
  'CreatedAt', 'UpdatedAt', 'preserveRevisionDate', 'PreserveRevisionDate',
  // deep31440: the optimistic-concurrency request flag is never
  // persisted or echoed (a stored legacy copy rode the response
  // passthrough back to clients as if it were item state).
  'lastKnownRevisionDate', 'LastKnownRevisionDate',
] as const;

export function normalizeCipherForStorage(cipher: Cipher): Cipher {
  foldPascalAliases(cipher as any, CIPHER_PASCAL_ALIASES);
  for (const key of [
    ...CIPHER_SERVER_OWNED_FIELDS,
    ...CIPHER_SNAKE_SCALAR_ALIASES,
    ...CIPHER_SNAKE_TYPED_ALIASES,
    ...CIPHER_NON_PERSISTED_FIELDS,
  ]) {
    delete (cipher as any)[key];
  }
  // deep43440 B4: a FIDO2 credential without a usable
  // creationDate falls back to the cipher's own creation stamp,
  // not to "now" (which rewrote history on every legacy edit).
  cipher.login = normalizeCipherLoginForStorage(
    getAliasedProp(cipher as any, ['login', 'Login']).value, cipher.createdAt);
  delete cipher.Login;
  // Fold PascalCase typed-object aliases into camelCase and normalize
  // inner keys, so plaintext cannot hide under Card/Identity/etc. in the
  // opaque passthrough and bypass EncString validation/storage shape.
  const typedObjects: Array<[string, readonly string[]]> = [
    ['card', CARD_ENCRYPTED_KEYS],
    ['identity', IDENTITY_ENCRYPTED_KEYS],
    ['bankAccount', BANK_ACCOUNT_ENCRYPTED_KEYS],
    ['driversLicense', DRIVERS_LICENSE_ENCRYPTED_KEYS],
    ['passport', PASSPORT_ENCRYPTED_KEYS],
  ];
  for (const [key, innerKeys] of typedObjects) {
    const alias = key.charAt(0).toUpperCase() + key.slice(1);
    const prop = getAliasedProp(cipher as any, [key, alias]);
    if (prop.present) {
      const value = prop.value;
      if (isPlainRecord(value)) {
        const normalized = normalizeLoginAliases(value, [...innerKeys]);
        // Preserve differing PascalCase inner values so validation can
        // reject plaintext hiding beside a valid camelCase field.
        for (const inner of innerKeys) {
          const innerAlias = inner.charAt(0).toUpperCase() + inner.slice(1);
          if (innerAlias in value && value[innerAlias] !== normalized[inner]) {
            normalized[innerAlias] = value[innerAlias];
          }
        }
        (cipher as any)[key] = normalized;
      } else {
        // deep25440: non-plain-object typed payload -> null.
        (cipher as any)[key] = null;
      }
    }
    delete (cipher as any)[alias];
  }
  if (isPlainRecord(cipher.secureNote)) {
    foldPascalAliases(cipher.secureNote as any, ['type']);
  } else if (cipher.secureNote != null) {
    cipher.secureNote = null;
  }
  if (isPlainRecord(cipher.sshKey)) {
    foldPascalAliases(cipher.sshKey as any,
      ['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint']);
  }
  // deep3000: non-object entries in fields/passwordHistory/uris are
  // dropped at normalization, never stored (they round-trip as junk
  // strict clients reject, and validation skips them silently).
  if (Array.isArray(cipher.fields)) {
    cipher.fields = cipher.fields.filter(
      (field) => !!field && typeof field === 'object' && !Array.isArray(field));
    for (const field of cipher.fields) {
      foldPascalAliases(field as any, ['name', 'value', 'type', 'linkedId']);
    }
  }
  if (Array.isArray(cipher.passwordHistory)) {
    cipher.passwordHistory = cipher.passwordHistory.filter(
      (entry) => !!entry && typeof entry === 'object' && !Array.isArray(entry));
    for (const entry of cipher.passwordHistory) {
      foldPascalAliases(entry as any, ['password', 'lastUsedDate']);
    }
  }
  cipher.sshKey = normalizeCipherSshKeyForCompatibility(cipher.sshKey);
  // deep1320: strip decrypted/proof fields and normalize scalars and
  // dates so stored shape is canonical (content snapshot runs this
  // same normalization, so it is not miscounted as a rewrite).
  stripDecAndProofFieldsDeep(cipher);
  (cipher as any).favorite = !!(cipher as any).favorite;
  (cipher as any).reprompt = Number((cipher as any).reprompt) === 1 ? 1 : 0;
  const typeInt = normalizeScalarInt((cipher as any).type);
  if (typeInt !== null) (cipher as any).type = typeInt;
  // deep2040: a typed payload that does not match the item type is
  // nulled on every write path (create/import previously stored it
  // beside the real payload; update already nulled it). Clients key
  // rendering/decryption off type, so the stray payload is dead
  // weight at best and a plaintext hiding place at worst.
  if (typeInt !== null && typeInt >= 1 && typeInt <= 8) {
    const typedKeys = ['login', 'secureNote', 'card', 'identity',
      'sshKey', 'bankAccount', 'driversLicense', 'passport'] as const;
    typedKeys.forEach((key, index) => {
      if (index + 1 !== typeInt) (cipher as any)[key] = null;
    });
  }
  if (cipher.secureNote && typeof cipher.secureNote === 'object') {
    (cipher.secureNote as any).type = normalizeScalarInt((cipher.secureNote as any).type) ?? 0;
  }
  if (Array.isArray(cipher.fields)) {
    for (const field of cipher.fields) {
      if (field && typeof field === 'object') {
        (field as any).type = normalizeScalarInt((field as any).type) ?? 0;
        (field as any).linkedId = normalizeScalarInt((field as any).linkedId);
      }
    }
  }
  if (Array.isArray(cipher.passwordHistory)) {
    for (const entry of cipher.passwordHistory) {
      if (entry && typeof entry === 'object') {
        (entry as any).lastUsedDate = normalizeCipherTimestamp((entry as any).lastUsedDate);
      }
    }
  }
  if (cipher.login && typeof cipher.login === 'object') {
    const login = (cipher.login ?? (cipher as any).Login) as any;
    for (const key of ['autofillOnPageLoad', 'httpAuthenticationEnabled'] as const) {
      if (login[key] !== undefined) {
        // Legacy rows only (write paths reject non-booleans): 1/0 map
        // to true/false, anything else ("false") is unset, never true.
        login[key] = typeof login[key] === 'boolean'
          ? login[key]
          : login[key] === 1 ? true
            : login[key] === 0 ? false : null;
      }
    }
    if (login.passwordRevisionDate !== undefined) {
      login.passwordRevisionDate = normalizeCipherTimestamp(login.passwordRevisionDate);
    }
    if (Array.isArray(login.uris)) {
      for (const uri of login.uris) {
        if (uri && typeof uri === 'object' && uri.match !== undefined) {
          uri.match = normalizeScalarInt(uri.match);
        }
      }
    }
  }
  // deep31440: empty-string / empty-array cleared states store as
  // null (see normalizeCipherLoginForStorage). SSH publicKey /
  // fingerprint keep '' — that is their stored cleared shape and
  // the sync placeholder fill keys off it.
  if ((cipher as any).notes === '') (cipher as any).notes = null;
  if (Array.isArray(cipher.fields)) {
    for (const field of cipher.fields) {
      if (field && typeof field === 'object') {
        if ((field as any).name === '') (field as any).name = null;
        if ((field as any).value === '') (field as any).value = null;
      }
    }
    if (!cipher.fields.length) cipher.fields = null;
  }
  if (Array.isArray(cipher.passwordHistory) && !cipher.passwordHistory.length) {
    cipher.passwordHistory = null;
  }
  for (const key of ['card', 'identity', 'bankAccount',
    'driversLicense', 'passport'] as const) {
    const typed = (cipher as any)[key];
    if (typed && typeof typed === 'object') {
      for (const inner of Object.keys(typed)) {
        if (typed[inner] === '') typed[inner] = null;
      }
    }
  }
  cipher.folderId = normalizeOptionalId(cipher.folderId);
  const hasArchivedAt = Object.prototype.hasOwnProperty.call(cipher as object, 'archivedAt');
  const rawArchivedAt = hasArchivedAt ? cipher.archivedAt : cipher.archivedDate;
  // deep12240: a non-empty unparseable stamp reaching normalization
  // is a stored legacy value (live writes refuse new ones); keep it
  // verbatim instead of nulling it into a silent unarchive.
  cipher.archivedAt = normalizeCipherTimestamp(rawArchivedAt)
    ?? (typeof rawArchivedAt === 'string' && rawArchivedAt.trim() !== '' ? rawArchivedAt : null);
  // deep2160: an empty-string deletedAt is not a trash timestamp.
  if (typeof cipher.deletedAt === 'string' && cipher.deletedAt.trim() === '') {
    cipher.deletedAt = null;
  }
  return syncCipherComputedAliases(cipher);
}

// Core fields only: keyType/keyAlgorithm/keyCurve/counter/discoverable
// may be null (official clients send them null for passkeys from older
// exports; Web fills encrypted defaults). Requiring them dropped whole
// items on client import while the client reported success.
const FIDO2_REQUIRED_ENCRYPTED_KEYS = [
  'credentialId', 'keyValue', 'rpId',
] as const;
const FIDO2_OPTIONAL_ENCRYPTED_KEYS = [
  'keyType', 'keyAlgorithm', 'keyCurve', 'counter', 'discoverable',
  'userHandle', 'userName', 'rpName', 'userDisplayName',
] as const;
const FIDO2_ENCRYPTED_KEYS = [...FIDO2_REQUIRED_ENCRYPTED_KEYS, ...FIDO2_OPTIONAL_ENCRYPTED_KEYS];

function normalizeLoginAliases(source: Record<string, any>, keys: readonly string[]): Record<string, any> {
  const normalized = { ...source };
  for (const key of keys) {
    const alias = key.charAt(0).toUpperCase() + key.slice(1);
    const property = getAliasedProp(source, [key, alias]);
    if (property.present) normalized[key] = property.value;
    delete normalized[alias];
  }
  return normalized;
}

export function normalizeCipherLoginForStorage(login: any, fallbackCreationDate?: string | null): any {
  if (!isPlainRecord(login)) return null;
  const normalized = normalizeLoginAliases(login, [
    'username', 'password', 'totp', 'uri', 'uris', 'fido2Credentials', 'autofillOnPageLoad', 'httpAuthenticationEnabled', 'passwordRevisionDate',
  ]);
  // deep125040: variant spellings of known fields strip here too
  // (this normalization also runs standalone on import/response),
  // including the cross-canonical userName/UserName, which are
  // FIDO2 spellings and never login fields. Unknown keys stay.
  for (const key of Object.keys(normalized)) {
    if (isCipherVariantFieldKey(key)
      || key === 'userName' || key === 'UserName') {
      delete normalized[key];
    }
  }
  // deep31440: empty-string cleared markers and empty arrays
  // canonicalize to null in storage (the response layer already
  // read them as null, so ''/[] vs null churned content snapshots
  // and stored shape for the same cleared state).
  for (const key of ['username', 'password', 'totp', 'uri']) {
    if (normalized[key] === '') normalized[key] = null;
  }
  if (Array.isArray(normalized.uris)) {
    const uris = normalized.uris
      .filter((uri) => !!uri && typeof uri === 'object' && !Array.isArray(uri))
      .map((uri) => {
        const next = normalizeLoginAliases(uri, ['uri', 'uriChecksum', 'match']);
        for (const key of Object.keys(next)) {
          if (isCipherVariantFieldKey(key)) delete next[key];
        }
        if (next.uri === '') next.uri = null;
        if (next.uriChecksum === '') next.uriChecksum = null;
        if (next.match != null && !(Number.isInteger(next.match)
          && next.match >= 0 && next.match <= 5)) next.match = null;
        return next;
      });
    normalized.uris = uris.length ? uris : null;
  } else if ('uris' in normalized) {
    // deep12240: defense for legacy/internal rows — live writes
    // refuse a non-array uris, but normalization must never carry
    // one into storage/sync verbatim.
    normalized.uris = null;
  }
  normalized.fido2Credentials = Array.isArray(normalized.fido2Credentials)
    && normalized.fido2Credentials.length
    ? normalized.fido2Credentials.map((credential) => {
      if (!credential || typeof credential !== 'object') return credential;
      const next = normalizeLoginAliases(credential, [...FIDO2_ENCRYPTED_KEYS, 'creationDate']);
      // deep125040: as login above, mirrored — username/Username
      // are login spellings, never FIDO2 fields (userName is).
      for (const key of Object.keys(next)) {
        if (isCipherVariantFieldKey(key)
          || key === 'username' || key === 'Username') {
          delete next[key];
        }
      }
      // deep2040: canonicalize the plaintext creationDate like every
      // other cipher timestamp (invalid/far-future values must not
      // ride into storage/sync verbatim).
      next.creationDate = normalizeCipherTimestamp(next.creationDate)
        ?? normalizeCipherTimestamp(fallbackCreationDate)
        ?? new Date().toISOString();
      for (const key of FIDO2_OPTIONAL_ENCRYPTED_KEYS) {
        if (typeof next[key] === 'string' && next[key].trim() === '') next[key] = null;
      }
      return next;
    })
    : null;
  return normalized;
}

export function normalizeCipherLoginForCompatibility(
  login: any,
  requiresUriChecksum: boolean = false,
  preserveRepairableUris: boolean = false,
  fallbackCreationDate?: string | null,
  dropIncompleteFido2Credentials: boolean = false
): any {
  const normalized = normalizeCipherLoginForStorage(login, fallbackCreationDate);
  if (!normalized || typeof normalized !== 'object') return normalized ?? null;
  const next = sanitizeEncryptedObject(normalized, {
    username: 1000,
    password: 5000,
    totp: 1000,
    uri: 10000,
  });
  if (!next) return null;
  // Canonical boolean/null on the wire: a legacy "false"/1 must not
  // echo back for the client to re-send (write paths reject it).
  for (const key of ['autofillOnPageLoad', 'httpAuthenticationEnabled'] as const) {
    if (key in next) {
      next[key] = typeof next[key] === 'boolean'
        ? next[key]
        : next[key] === 1 ? true
          : next[key] === 0 ? false : null;
    }
  }
  next.uris = normalizeCipherLoginUrisForCompatibility(next.uris, {
    requiresUriChecksum,
    preserveRepairableUris,
  });
  next.fido2Credentials = normalizeFido2CredentialsForCompatibility(next.fido2Credentials, fallbackCreationDate, dropIncompleteFido2Credentials);
  return next;
}

function normalizeCipherLoginUrisForCompatibility(
  uris: any,
  _options: { requiresUriChecksum?: boolean; preserveRepairableUris?: boolean } = {}
): any[] | null {
  if (!Array.isArray(uris) || uris.length === 0) return null;
  const out: any[] = [];

  for (const uri of uris) {
    if (!uri || typeof uri !== 'object') continue;
    const next = sanitizeEncryptedObject(uri, ['uri', 'uriChecksum']);
    if (!next) continue;
    if (next.match === undefined && 'Match' in next) next.match = next.Match;
    delete next.Match;
    // deep3480: legacy rows may carry a non-integer match; strict
    // clients reject the enum. Null it on read (future integer
    // values pass through untouched).
    // deep31440: UriMatchType is the closed enum 0-5 on the wire
    // too; a legacy out-of-range integer nulls instead of breaking
    // strict clients' enum parse.
    if (next.match != null && !(Number.isInteger(next.match)
      && next.match >= 0 && next.match <= 5)) {
      next.match = null;
    }

    const hasUri = isValidEncString(next.uri);
    const hasChecksum = isValidEncString(next.uriChecksum);
    const hasMatch = next.match != null;

    if (hasUri && String(next.uri).trim().length > 10000) continue;
    if (hasChecksum && String(next.uriChecksum).trim().length > 10000) {
      next.uriChecksum = null;
    }

    if (hasUri && isValidEncString(next.uriChecksum)) {
      out.push(next);
      continue;
    }

    if (hasUri && !hasChecksum) {
      // Official Bitwarden treats UriChecksum as nullable encrypted metadata.
      // Keep the URI intact and let clients that can repair checksums do so.
      out.push({ ...next, uriChecksum: null });
      continue;
    }

    if (hasChecksum || hasMatch) {
      out.push(next);
    }
  }

  return out.length ? out : null;
}

export function validateCipherEncryptedFieldsForCompatibility(
  cipher: Cipher,
  storedEchoSource?: unknown,
): string | null {
  // deep43440 H2: write-path canonical base64. Every EncString-shaped
  // string in the incoming cipher (fields, login, card, identity,
  // ssh, fields, history, fido2, attachments) must be canonical;
  // reads/sync never re-judge stored values. The payload is already
  // size-capped by the request limits, and the walk is depth-capped.
  // Update echo exemption (same bar as folder rename / attachment
  // metadata): a legacy stored value echoed back verbatim may be
  // re-saved, so an old non-canonical item stays editable. The
  // exemption is a multiset of the exact stored spellings — each
  // echo consumes one stored occurrence, so copying a legacy value
  // into an extra field, or writing any new/changed field with a
  // non-canonical spelling, is still refused. Create/import pass no
  // stored source and get no exemption.
  const isNonCanonicalEncString = (value: string): boolean => {
    const trimmed = value.trim();
    return /^[0-7]\.[A-Za-z0-9+/=_|-]+$/.test(trimmed)
      && isValidEncString(trimmed)
      && !isCanonicalEncString(trimmed);
  };
  const storedEchoes = new Map<string, number>();
  const collectStoredEchoes = (value: unknown, depth: number): void => {
    if (typeof value === 'string') {
      if (isNonCanonicalEncString(value)) {
        storedEchoes.set(value, (storedEchoes.get(value) ?? 0) + 1);
      }
      return;
    }
    if (!value || typeof value !== 'object' || depth > 8) return;
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectStoredEchoes(entry, depth + 1);
    }
  };
  if (storedEchoSource !== undefined) collectStoredEchoes(storedEchoSource, 0);
  const hasNonCanonicalEncString = (value: unknown, depth: number): boolean => {
    if (typeof value === 'string') {
      if (!isNonCanonicalEncString(value)) return false;
      const echoesLeft = storedEchoes.get(value) ?? 0;
      if (echoesLeft > 0) {
        storedEchoes.set(value, echoesLeft - 1);
        return false;
      }
      return true;
    }
    if (!value || typeof value !== 'object' || depth > 6) return false;
    return Object.values(value as Record<string, unknown>)
      .some((entry) => hasNonCanonicalEncString(entry, depth + 1));
  };
  if (hasNonCanonicalEncString(cipher, 0)) {
    return 'Cipher encrypted fields must use canonical base64.';
  }
  if (cipher.name != null && !optionalEncStringWithin(cipher.name, LIMITS.request.cipherNameMaxEncLength)) return `Cipher name must be an encrypted string up to ${LIMITS.request.cipherNameMaxEncLength} characters.`;
  // deep2760: '' is the official cleared-field marker for optional
  // encrypted fields; only the required name still rejects it.
  if (cipher.notes != null && cipher.notes !== '' && !optionalEncStringWithin(cipher.notes, LIMITS.request.cipherNotesMaxEncLength)) return `Cipher notes must be an encrypted string up to ${LIMITS.request.cipherNotesMaxEncLength} characters.`;
  if (cipher.key != null && cipher.key !== '' && !optionalEncStringWithin(cipher.key, LIMITS.request.cipherKeyMaxLength)) return `Cipher key must be an encrypted string up to ${LIMITS.request.cipherKeyMaxLength} characters.`;

  const login = (cipher.login ?? (cipher as any).Login) as any;
  if (login && typeof login === 'object') {
    if (login.username != null && login.username !== '' && !optionalEncStringWithin(login.username, LIMITS.request.loginUsernameMaxEncLength)) return `Login username must be an encrypted string up to ${LIMITS.request.loginUsernameMaxEncLength} characters.`;
    if (login.password != null && login.password !== '' && !optionalEncStringWithin(login.password, LIMITS.request.loginPasswordMaxEncLength)) return `Login password must be an encrypted string up to ${LIMITS.request.loginPasswordMaxEncLength} characters.`;
    if (login.totp != null && login.totp !== '' && !optionalEncStringWithin(login.totp, LIMITS.request.loginTotpMaxEncLength)) return `Login TOTP must be an encrypted string up to ${LIMITS.request.loginTotpMaxEncLength} characters.`;
    if (login.uri != null && login.uri !== '' && !optionalEncStringWithin(login.uri, 10000)) return 'Login URI must be an encrypted string up to 10000 characters.';

    // deep12240: shape defense matching the live-write check, for
    // any caller that reaches validation without it.
    for (const listKey of ['uris', 'fido2Credentials'] as const) {
      for (const spelling of [listKey, listKey.charAt(0).toUpperCase() + listKey.slice(1)]) {
        const value = login[spelling];
        if (value != null && !Array.isArray(value)) {
          return `Login ${listKey} must be an array.`;
        }
      }
    }
    const uris = login.uris ?? login.Uris;
    if (Array.isArray(uris)) {
      if (uris.length > LIMITS.request.cipherMaxUris) return `Login URIs exceed the maximum of ${LIMITS.request.cipherMaxUris} entries.`;
      for (const uri of uris) {
        if (!uri || typeof uri !== 'object' || Array.isArray(uri)) {
          return 'Login URI entry must be an object.';
        }
        if (uri.uri != null && uri.uri !== '' && !optionalEncStringWithin(uri.uri, 10000)) return 'Login URI must be an encrypted string up to 10000 characters.';
        if (uri.uriChecksum != null && uri.uriChecksum !== '' && !optionalEncStringWithin(uri.uriChecksum, 10000)) return 'Login URI checksum must be an encrypted string up to 10000 characters.';
      }
    }

    // Validate FIDO2 credentials — all encrypted-string fields, both required and optional, must be valid.
    const fido2Credentials = login.fido2Credentials ?? login.Fido2Credentials;
    if (Array.isArray(fido2Credentials)) {
      if (fido2Credentials.length > LIMITS.request.cipherMaxFido2Credentials) return `FIDO2 credentials exceed the maximum of ${LIMITS.request.cipherMaxFido2Credentials} entries.`;
      for (const cred of fido2Credentials) {
        // deep2880: same bar as import — a non-object entry or a
        // credential missing a required field is a broken shell
        // that sync would silently drop. Refuse the live
        // create/update (400) instead of storing it.
        if (!cred || typeof cred !== 'object' || Array.isArray(cred)) {
          return 'FIDO2 credential must be an object.';
        }
        for (const key of FIDO2_REQUIRED_ENCRYPTED_KEYS) {
          if (cred[key] == null || cred[key] === '') {
            return `FIDO2 credential is missing required field ${key}.`;
          }
        }
        for (const key of FIDO2_ENCRYPTED_KEYS) {
          if (cred[key] != null && cred[key] !== '' && !optionalEncStringWithin(cred[key], 10000)) return `FIDO2 credential ${key} must be an encrypted string.`;
        }
      }
    }
  }

  // Validate SSH key fields — all three must be encrypted strings.
  const sshKey = cipher.sshKey as any;
  if (sshKey && typeof sshKey === 'object') {
    if (sshKey.privateKey != null && sshKey.privateKey !== '' && !optionalEncStringWithin(sshKey.privateKey, 100000)) return 'SSH key private key must be an encrypted string.';
    if (sshKey.publicKey != null && sshKey.publicKey !== '' && !optionalEncStringWithin(sshKey.publicKey, 100000)) return 'SSH key public key must be an encrypted string.';
    const fingerprint = sshKey.keyFingerprint ?? sshKey.fingerprint;
    if (fingerprint != null && fingerprint !== '' && !optionalEncStringWithin(fingerprint, 100000)) return 'SSH key fingerprint must be an encrypted string.';
  }

  // Card/identity fields were previously only masked on the way out, so a
  // plaintext card number or SSN was stored as-is. Reject anything that is
  // not an EncString before it reaches storage (null/'' stay valid: that
  // is how official clients send cleared fields). PascalCase aliases are
  // checked too, since the opaque passthrough would otherwise store them.
  const typedEncryptedObjects: Array<[string, any, readonly string[], number]> = [
    ['Card', (cipher as any).card, CARD_ENCRYPTED_KEYS, 1000],
    ['Identity', (cipher as any).identity, IDENTITY_ENCRYPTED_KEYS, 10000],
    ['Bank account', (cipher as any).bankAccount, BANK_ACCOUNT_ENCRYPTED_KEYS, 10000],
    ['Drivers license', (cipher as any).driversLicense, DRIVERS_LICENSE_ENCRYPTED_KEYS, 10000],
    ['Passport', (cipher as any).passport, PASSPORT_ENCRYPTED_KEYS, 10000],
  ];
  for (const [label, source, keys, maxLength] of typedEncryptedObjects) {
    if (!source || typeof source !== 'object') continue;
    for (const key of keys) {
      const alias = key.charAt(0).toUpperCase() + key.slice(1);
      for (const candidate of [source[key], source[alias]]) {
        if (candidate != null && candidate !== '' && !optionalEncStringWithin(candidate, maxLength)) {
          return `${label} ${key} must be an encrypted string.`;
        }
      }
    }
  }

  // Validate password history — each password must be an encrypted string.
  const passwordHistory = cipher.passwordHistory ?? (cipher as any).PasswordHistory;
  if (Array.isArray(passwordHistory)) {
    if (passwordHistory.length > LIMITS.request.cipherMaxPasswordHistory) return `Password history exceeds the maximum of ${LIMITS.request.cipherMaxPasswordHistory} entries.`;
    for (const entry of passwordHistory) {
      if (!entry || typeof entry !== 'object') continue;
      if (entry.password != null && entry.password !== '' && !optionalEncStringWithin(entry.password, 10000)) return 'Password history entry must be an encrypted string.';
    }
  }

  // Custom fields are an array of small encrypted entries: bound both the count
  // and the per-entry encrypted value length.
  const cipherFields = (cipher as any).fields ?? (cipher as any).Fields;
  if (Array.isArray(cipherFields)) {
    if (cipherFields.length > LIMITS.request.cipherMaxFields) return `Cipher fields exceed the maximum of ${LIMITS.request.cipherMaxFields} entries.`;
    for (const field of cipherFields) {
      if (!field || typeof field !== 'object') continue;
      if (field.name != null && field.name !== '' && !optionalEncStringWithin(field.name, LIMITS.request.cipherFieldNameMaxEncLength)) return `Cipher field name must be an encrypted string up to ${LIMITS.request.cipherFieldNameMaxEncLength} characters.`;
      if (field.value != null && field.value !== '' && !optionalEncStringWithin(field.value, LIMITS.request.cipherFieldValueMaxEncLength)) return `Cipher field value must be an encrypted string up to ${LIMITS.request.cipherFieldValueMaxEncLength} characters.`;
    }
  }

  return null;
}

const FIDO2_SDK_REQUIRED_ENCRYPTED_KEYS = [
  'credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue',
  'rpId', 'counter', 'discoverable',
] as const;

function normalizeFido2CredentialsForCompatibility(credentials: any, fallbackCreationDate?: string | null, dropIncomplete: boolean = false): any[] | null {
  if (!Array.isArray(credentials) || credentials.length === 0) return null;
    if (credentials.length > LIMITS.request.cipherMaxFido2Credentials) credentials = credentials.slice(0, LIMITS.request.cipherMaxFido2Credentials);
  const out: any[] = [];

  for (const credential of credentials) {
    if (!credential || typeof credential !== 'object') continue;
    const next: Record<string, any> = { ...credential };
    // PascalCase aliases of the encrypted keys never echo beside
    // the camelCase values (fold only when camelCase is absent).
    for (const key of [...FIDO2_ENCRYPTED_KEYS, 'creationDate']) {
      const alias = key.charAt(0).toUpperCase() + key.slice(1);
      if (next[key] === undefined && alias in next) next[key] = next[alias];
      delete next[alias];
    }
    let valid = true;
    for (const key of FIDO2_REQUIRED_ENCRYPTED_KEYS) {
        if (!optionalEncStringWithin(next[key], 10000)) {
        valid = false;
        break;
      }
    }
    if (!valid) continue;
    // Strict official SDK model: these encrypted fields are
    // non-optional; a null (older export) hides the whole item
    // in the client while Web shows it. The server cannot
    // fabricate encrypted defaults, so sync omits only the
    // incomplete credential — the item shows, the stored
    // credential is preserved for Web (which fills defaults
    // on re-import/edit), and update preserves it (below).
    if (dropIncomplete && FIDO2_SDK_REQUIRED_ENCRYPTED_KEYS.some(
      (key) => !optionalEncStringWithin(next[key], 10000))) continue;
    for (const key of FIDO2_OPTIONAL_ENCRYPTED_KEYS) {
      if (Object.prototype.hasOwnProperty.call(next, key)) {
          next[key] = optionalEncStringWithin(next[key], 10000);
      }
    }
    // SDK-required plaintext date: stored null/missing (older
    // exports) hides the whole item in strict official clients.
    // Backfill from the cipher's creation date so already-stored
    // items reappear on sync without re-import.
    next.creationDate = normalizeCipherTimestamp(next.creationDate)
      ?? normalizeCipherTimestamp(fallbackCreationDate)
      ?? new Date(0).toISOString();
    out.push(next);
  }

  return out.length ? out : null;
}

// Android 2026.2.0 requires sshKey.keyFingerprint in sync payloads.
// Keep legacy alias "fingerprint" in parallel for older web payloads.
export function normalizeCipherSshKeyForCompatibility(sshKey: any): any {
  if (!isPlainRecord(sshKey)) return null;

  // PascalCase aliases fold in only when camelCase is absent and
  // never echo beside it (legacy-row plaintext must not ride out).
  const {
    PrivateKey: _privateKeyAlias, PublicKey: _publicKeyAlias,
    KeyFingerprint: _keyFingerprintAlias, Fingerprint: _fingerprintAlias,
    ...rest
  } = sshKey;
  const privateKey = sshKey.privateKey === undefined ? _privateKeyAlias : sshKey.privateKey;
  const publicKey = sshKey.publicKey === undefined ? _publicKeyAlias : sshKey.publicKey;
  const keyFingerprint = sshKey.keyFingerprint === undefined
    ? _keyFingerprintAlias : sshKey.keyFingerprint;
  const fingerprint = sshKey.fingerprint === undefined ? _fingerprintAlias : sshKey.fingerprint;

  const candidate =
    keyFingerprint !== undefined && keyFingerprint !== null
      ? keyFingerprint
      : fingerprint;

  const normalizedFingerprint =
    candidate === undefined || candidate === null
      ? ''
      : String(candidate);

  // Only privateKey is core (SDK model: publicKey/keyFingerprint
  // optional, client import may send them null). Missing/invalid
  // optional fields drop to '' instead of losing the whole item;
  // sync fills placeholder EncStrings for strict clients. The cap
  // is generous: an RSA-4096+ private key EncString is several KB.
  const validPrivate = optionalEncStringWithin(privateKey, 100000);
  if (!validPrivate) return null;
  const validPublic = optionalEncStringWithin(publicKey, 100000) ?? '';
  const validFingerprint = normalizedFingerprint !== ''
    && optionalEncStringWithin(normalizedFingerprint, 100000)
    ? normalizedFingerprint : '';

  return {
    ...rest,
    privateKey: validPrivate,
    publicKey: validPublic,
    keyFingerprint: validFingerprint,
    fingerprint: validFingerprint,
  };
}

function normalizeCipherSecureNoteForCompatibility(secureNote: any): CipherSecureNote | null {
  if (!isPlainRecord(secureNote)) return null;
  const type = Number(secureNote?.type ?? secureNote?.Type ?? 0);
  const { Type: _typeAlias, ...rest } = secureNote;
  return {
    ...rest,
    type: Number.isFinite(type) ? Math.max(0, Math.min(2147483647, Math.trunc(type))) : 0,
  };
}

// Format attachments for API response
export function normalizeAttachmentSize(value: unknown): number {
  const size = Number(value);
  return Number.isSafeInteger(size) && size > 0 ? size : 0;
}

export function formatAttachmentSizeName(bytes: number): string {
  const size = normalizeAttachmentSize(bytes);
  if (size < 1024) return `${size} Bytes`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(2)} KB`;
  if (size < 1024 * 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(2)} MB`;
  return `${(size / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

// deep55440 B1/B2: strict clients model ids as UUIDs; a legacy
// non-UUID attachment/folder id must not ride into sync (whole
// parse breaks) or be filed into.
const CIPHER_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isUuidShape(value: unknown): boolean {
  return typeof value === 'string' && CIPHER_UUID_RE.test(value);
}

export function formatAttachments(attachments: Attachment[]): any[] | null {
  if (attachments.length === 0) return null;
  const formatted = attachments
    .filter((a) => isUuidShape(a.id) && isValidEncString(a.fileName))
    .map(a => ({
      id: a.id,
      fileName: a.fileName.trim(),
      // Bitwarden clients decode attachment size as string in cipher payloads.
      // deep2160: size/sizeName are recomputed from the stored size —
      // a legacy row's arbitrary sizeName (or negative/fractional
      // size) must not ride into sync verbatim.
      size: String(normalizeAttachmentSize(a.size)),
      sizeName: formatAttachmentSizeName(a.size),
      key: optionalEncString(a.key),
      url: `/api/ciphers/${a.cipherId}/attachment/${a.id}`,  // Android requires non-null url!
      object: 'attachment',
    }));
  return formatted.length ? formatted : null;
}


interface IncomingAttachmentMetadata {
  id: string;
  fileName?: unknown;
  key?: unknown;
  fileSize?: unknown;
  hasFileName: boolean;
  hasKey: boolean;
  hasFileSize: boolean;
}

function readIncomingAttachmentMetadataMap(
  value: unknown,
  options: { legacyFileNameMap?: boolean } = {}
): IncomingAttachmentMetadata[] {
  if (!value || typeof value !== 'object') return [];
  const out: IncomingAttachmentMetadata[] = [];

  if (Array.isArray(value)) {
    for (const item of value) {
      if (!item || typeof item !== 'object') continue;
      const row = item as Record<string, unknown>;
      const id = String(row.id ?? row.Id ?? '').trim();
      if (!id) continue;
      const fileName = getAliasedProp(row, ['fileName', 'FileName']);
      const key = getAliasedProp(row, ['key', 'Key']);
      const fileSize = getAliasedProp(row, ['fileSize', 'FileSize', 'size', 'Size']);
      out.push({
        id,
        fileName: fileName.value,
        key: key.value,
        fileSize: fileSize.value,
        hasFileName: fileName.present,
        hasKey: key.present,
        hasFileSize: fileSize.present,
      });
    }
    return out;
  }

  for (const [rawId, rawValue] of Object.entries(value as Record<string, unknown>)) {
    const id = String(rawId || '').trim();
    if (!id) continue;

    if (options.legacyFileNameMap && (typeof rawValue === 'string' || rawValue == null)) {
      out.push({
        id,
        fileName: rawValue,
        key: undefined,
        fileSize: undefined,
        hasFileName: rawValue != null,
        hasKey: false,
        hasFileSize: false,
      });
      continue;
    }

    if (!rawValue || typeof rawValue !== 'object') continue;
    const row = rawValue as Record<string, unknown>;
    const fileName = getAliasedProp(row, ['fileName', 'FileName']);
    const key = getAliasedProp(row, ['key', 'Key']);
    const fileSize = getAliasedProp(row, ['fileSize', 'FileSize', 'size', 'Size']);
    out.push({
      id,
      fileName: fileName.value,
      key: key.value,
      fileSize: fileSize.value,
      hasFileName: fileName.present,
      hasKey: key.present,
      hasFileSize: fileSize.present,
    });
  }

  return out;
}

function readIncomingAttachmentMetadata(source: any): IncomingAttachmentMetadata[] {
  const merged = new Map<string, IncomingAttachmentMetadata>();
  const legacy = getAliasedProp(source, ['attachments', 'Attachments']);
  const current = getAliasedProp(source, ['attachments2', 'Attachments2']);

  if (legacy.present) {
    for (const item of readIncomingAttachmentMetadataMap(legacy.value, { legacyFileNameMap: true })) {
      merged.set(item.id, item);
    }
  }

  if (current.present) {
    for (const item of readIncomingAttachmentMetadataMap(current.value)) {
      const previous = merged.get(item.id);
      merged.set(item.id, {
        id: item.id,
        fileName: item.hasFileName ? item.fileName : previous?.fileName,
        key: item.hasKey ? item.key : previous?.key,
        fileSize: item.hasFileSize ? item.fileSize : previous?.fileSize,
        hasFileName: item.hasFileName || previous?.hasFileName || false,
        hasKey: item.hasKey || previous?.hasKey || false,
        hasFileSize: item.hasFileSize || previous?.hasFileSize || false,
      });
    }
  }

  return [...merged.values()];
}

// Embedded attachment metadata must already be encrypted: a plaintext
// fileName/key is rejected outright instead of being silently dropped
// (fileName) or stored as a nulled key. Official clients round-trip the
// EncStrings from sync, so this only fires on hand-crafted payloads.
function validateIncomingAttachmentMetadata(cipherData: any, storedAttachments: Attachment[] = []): string | null {
  void storedAttachments;
  // deep31440: malformed embedded metadata is refused (400), never
  // silently skipped/merged: a non-object entry, a missing or
  // non-string id, a map value that is not an object, an inner id
  // disagreeing with its map key, a duplicate id carrying
  // conflicting fileName/key, or a present-but-null fileName (the
  // EncString is required when the field is sent; omitting it is
  // the no-change shape, key stays nullable as the clear shape).
  // Official clients round-trip the sync shape, so this only fires
  // on hand-crafted payloads.
  const seen = new Map<string, { fileName?: unknown; key?: unknown }>();
  const checkEntry = (
    id: unknown,
    row: Record<string, unknown> | null,
    legacyFileName?: unknown,
    hasLegacyFileName = false
  ): string | null => {
    if (typeof id !== 'string' || !id.trim() || id.trim().length > 128) {
      return 'Attachment id must be a nonempty string.';
    }
    const cleanId = id.trim();
    let fileName: { present: boolean; value: unknown } = { present: false, value: undefined };
    let key: { present: boolean; value: unknown } = { present: false, value: undefined };
    if (hasLegacyFileName) {
      fileName = { present: true, value: legacyFileName };
    }
    if (row) {
      const innerId = getAliasedProp(row, ['id', 'Id']);
      if (innerId.present && (typeof innerId.value !== 'string'
        || innerId.value.trim() !== cleanId)) {
        return 'Attachment id must match its metadata key.';
      }
      for (const [label, aliases] of [
        ['fileName', ['fileName', 'FileName']],
        ['key', ['key', 'Key']],
      ] as const) {
        const camel = row[aliases[0]];
        const pascal = row[aliases[1]];
        if (Object.prototype.hasOwnProperty.call(row, aliases[0])
          && Object.prototype.hasOwnProperty.call(row, aliases[1])
          && camel !== pascal) {
          return `Conflicting values for attachment ${label}`;
        }
      }
      fileName = getAliasedProp(row, ['fileName', 'FileName']);
      key = getAliasedProp(row, ['key', 'Key']);
      const fileSize = getAliasedProp(row, ['fileSize', 'FileSize', 'size', 'Size']);
      if (fileSize.present && fileSize.value != null) {
        const size = typeof fileSize.value === 'string'
          && /^\d+$/.test(fileSize.value.trim())
          ? Number(fileSize.value.trim())
          : fileSize.value;
        if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) {
          return 'Attachment fileSize must be a nonnegative integer.';
        }
      }
    }
    if (fileName.present
      && !optionalEncStringWithin(fileName.value, LIMITS.request.attachmentFileNameMaxLength)) {
      return `Attachment fileName must be an encrypted string up to ${LIMITS.request.attachmentFileNameMaxLength} characters.`;
    }
    if (key.present && key.value != null && key.value !== ''
      && !optionalEncStringWithin(key.value, LIMITS.request.attachmentKeyMaxLength)) {
      return `Attachment key must be an encrypted string up to ${LIMITS.request.attachmentKeyMaxLength} characters.`;
    }
    const previous = seen.get(cleanId);
    if (previous) {
      if (fileName.present && previous.fileName !== undefined
        && previous.fileName !== fileName.value) {
        return 'Conflicting attachment metadata for the same attachment id.';
      }
      if (key.present && previous.key !== undefined
        && (previous.key ?? null) !== (key.value ?? null)) {
        return 'Conflicting attachment metadata for the same attachment id.';
      }
      seen.set(cleanId, {
        fileName: fileName.present ? fileName.value : previous.fileName,
        key: key.present ? key.value : previous.key,
      });
    } else {
      seen.set(cleanId, {
        fileName: fileName.present ? fileName.value : undefined,
        key: key.present ? key.value : undefined,
      });
    }
    return null;
  };

  for (const spelling of ['attachments', 'Attachments', 'attachments2', 'Attachments2'] as const) {
    if (!Object.prototype.hasOwnProperty.call(cipherData ?? {}, spelling)) continue;
    const value = cipherData[spelling];
    if (value == null) continue;
    const legacy = spelling === 'attachments' || spelling === 'Attachments';
    if (Array.isArray(value)) {
      for (const item of value) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          return 'Attachment metadata entries must be objects.';
        }
        const row = item as Record<string, unknown>;
        const id = getAliasedProp(row, ['id', 'Id']);
        const error = checkEntry(id.present ? id.value : undefined, row);
        if (error) return error;
      }
    } else if (typeof value === 'object') {
      for (const [rawId, rawValue] of Object.entries(value as Record<string, unknown>)) {
        if (legacy && (typeof rawValue === 'string' || rawValue == null)) {
          const error = checkEntry(rawId, null, rawValue, true);
          if (error) return error;
          continue;
        }
        if (!rawValue || typeof rawValue !== 'object' || Array.isArray(rawValue)) {
          return 'Attachment metadata entries must be objects.';
        }
        const error = checkEntry(rawId, rawValue as Record<string, unknown>);
        if (error) return error;
      }
    } else {
      return 'Attachment metadata must be an array or object.';
    }
  }

  const items = readIncomingAttachmentMetadata(cipherData);
  if (items.length > LIMITS.request.cipherMaxAttachments) {
    return `Attachment metadata exceeds the maximum of ${LIMITS.request.cipherMaxAttachments} entries.`;
  }
  return null;
}

const ATTACHMENT_METADATA_WORDING = {
  action: 'Changing an attachment file name or key',
  webVaultHint: 'repair attachment metadata',
};

// Removing master-password reprompt (reprompt 1 -> anything else) and
// rewriting the per-item key are protection-class: a stolen session
// must not strip the reprompt gate the owner set, or re-key an item so
// its stored fields no longer decrypt under the recorded key. Turning
// reprompt on, echoing the stored reprompt/key, or omitting either
// field stays session-only, as does creating a new item. One proof
// covers every sensitive part of a single update (including an
// embedded attachment fileName/key rewrite); the refusal names each.
function cipherUpdateProofWording(
  repromptRemoved: boolean,
  keyRewritten: boolean,
  attachmentMetadataChanged: boolean,
  bulkOverwrite = false,
  bulkArchive = false,
  bulkMove = false,
  bulkFavorite = false
): { action: string; webVaultHint: string } {
  if (!repromptRemoved && !keyRewritten && !bulkOverwrite && !bulkArchive && !bulkMove && !bulkFavorite && attachmentMetadataChanged) {
    return ATTACHMENT_METADATA_WORDING;
  }
  const actions: string[] = [];
  const hints: string[] = [];
  if (bulkOverwrite) {
    actions.push('bulk-overwriting vault items');
    hints.push('bulk-overwrite vault items');
  }
  if (bulkArchive) {
    actions.push('archiving vault items');
    hints.push('archive vault items');
  }
  if (bulkMove) {
    actions.push('moving vault items between folders');
    hints.push('move vault items between folders');
  }
  if (bulkFavorite) {
    actions.push('changing vault item favorites');
    hints.push('change vault item favorites');
  }
  if (repromptRemoved) {
    actions.push('removing master password reprompt from an item');
    hints.push('remove master password reprompt from an item');
  }
  if (keyRewritten) {
    actions.push("rewriting an item's key");
    hints.push("rewrite an item's key");
  }
  if (attachmentMetadataChanged) {
    actions.push('changing an attachment file name or key');
    hints.push('repair attachment metadata');
  }
  const join = (parts: string[]) => parts.length <= 1
    ? parts.join('')
    : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
  const action = join(actions);
  return {
    action: action.charAt(0).toUpperCase() + action.slice(1),
    webVaultHint: join(hints),
  };
}

// A stolen session must not be able to irreversibly overwrite the whole
// vault item by item: cipher content has no server-side version history,
// so each content-changing full update is counted per account and, past
// an abnormal-volume allowance, further overwrites take the same
// master-password + step-up proof as permanent deletion. Ordinary
// single-item edits and byte-identical re-sync echoes stay session-only
// (official-client login/sync/autofill unaffected); a successful proof
// resets the allowance so an owner doing a genuine bulk rewrite proves
// once per allowance block instead of once per item. Fixed-window
// buckets mean a boundary burst can reach twice the allowance; that is
// accepted over a version-snapshot store, which would double stored
// ciphertext and leak through sync passthrough.
const CIPHER_OVERWRITE_FREE_PER_HOUR = 20;
const CIPHER_OVERWRITE_WINDOW_SECONDS = 3600;
// Fields excluded from the overwrite-budget content comparison:
// server/volatile stamps, archive/trash state (its own bulk budget),
// attachment metadata (its own proof gate; echo format differs from
// storage), proof fields, and request flags. Everything else —
// including unknown passthrough fields — counts, so rewriting content
// under a field the server does not know cannot bypass the allowance.
const CIPHER_CONTENT_EXCLUDED_FIELDS = new Set([
  'id', 'userId', 'createdAt', 'updatedAt', 'creationDate', 'revisionDate',
  // deep3840 (revises deep2880): 'key' stays out of the content
  // snapshot so a content edit that also re-wraps the key counts
  // once, but a pure key change (rekey or first-setting a key,
  // content ciphertext unchanged) is charged to the same overwrite
  // allowance explicitly in handleUpdateCipher. The server cannot
  // tell a fresh-IV re-wrap from a destructive re-key that strands
  // the stored fields under a key they were not encrypted with, so
  // unlimited session-only pure rekeys would let a stolen session
  // silently brick the whole vault item by item. Tradeoff: a pure
  // re-wrap echo with no content change now burns allowance too;
  // ordinary edits already counted once for their content, and a
  // checksum-only repair (key unchanged) still burns nothing.
  'key',
  'lastKnownRevisionDate', 'LastKnownRevisionDate',
  'archivedAt', 'archivedDate', 'deletedAt', 'deletedDate',
  'attachments', 'attachments2', 'Attachments', 'Attachments2',
  'preserveRevisionDate', 'PreserveRevisionDate',
  'masterPasswordHash', 'MasterPasswordHash',
  'currentTotpToken', 'CurrentTotpToken',
  'totpToken', 'TotpToken', 'recoveryCode', 'RecoveryCode',
]);

function stableContentStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableContentStringify).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    // null and absent are the same cleared state in client echoes.
    .filter(([, entry]) => entry !== undefined && entry !== null)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${stableContentStringify(entry)}`).join(',')}}`;
}

function cipherContentSnapshot(cipher: Cipher): string {
  // Normalize a clone the same way storage does, so alias cleanup or
  // shape normalization of a legacy row is not counted as a rewrite.
  const clone = structuredClone(cipher) as Cipher;
  stripSensitiveProofFields(clone);
  normalizeCipherForStorage(clone);
  const snapshot: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(clone as Record<string, unknown>)) {
    if (CIPHER_CONTENT_EXCLUDED_FIELDS.has(key)) continue;
    snapshot[key] = value;
  }
  snapshot.type = Number(snapshot.type) || 0;
  snapshot.favorite = !!snapshot.favorite;
  snapshot.reprompt = Number(snapshot.reprompt) === 1 ? 1 : 0;
  return stableContentStringify(snapshot);
}

export function cipherContentChanged(existing: Cipher, next: Cipher): boolean {
  return cipherContentSnapshot(existing) !== cipherContentSnapshot(next);
}

// deep3120: URI checksum-only repair detection on the same
// normalized, stable-serialized snapshot as cipherContentChanged.
// The previous ad-hoc JSON.stringify comparison was key-order and
// alias/null-shape sensitive, so a genuine checksum-only repair
// (legacy row shape vs the web client's echo) was misread as a
// content edit: updatedAt advanced and the overwrite budget burned.
// Key/archived/deleted ride along explicitly (the content snapshot
// excludes them): a re-key or archive transition is never a repair.
function uriChecksumSnapshot(cipher: Cipher): string {
  const clone = structuredClone(cipher) as Cipher;
  stripSensitiveProofFields(clone);
  normalizeCipherForStorage(clone);
  const snapshot: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(clone as Record<string, unknown>)) {
    if (CIPHER_CONTENT_EXCLUDED_FIELDS.has(key)) continue;
    snapshot[key] = value;
  }
  snapshot.type = Number(snapshot.type) || 0;
  snapshot.favorite = !!snapshot.favorite;
  snapshot.reprompt = Number(snapshot.reprompt) === 1 ? 1 : 0;
  snapshot.key = normalizeCipherKeyForStorage(clone.key);
  snapshot.archivedAt = clone.archivedAt ?? null;
  snapshot.deletedAt = clone.deletedAt ?? null;
  const login = snapshot.login as Record<string, unknown> | null;
  if (login && typeof login === 'object' && Array.isArray(login.uris)) {
    for (const uri of login.uris as Array<Record<string, unknown>>) {
      if (uri && typeof uri === 'object') {
        delete uri.uriChecksum;
        delete uri.UriChecksum;
      }
    }
  }
  return stableContentStringify(snapshot);
}

export function isUriChecksumOnlyChange(existing: Cipher, next: Cipher): boolean {
  return uriChecksumSnapshot(existing) === uriChecksumSnapshot(next);
}

// Sensitive-operation proof fields must never ride the opaque cipher
// passthrough into storage or back out in a response.
// deep117840: variant spellings (master-password-hash,
// Master_Password_Hash, recovery-code, ...) bypassed the exact-name
// set, so proof keys are matched on the normalized key name
// (separators removed, lowercased) instead of an enumerated list.
const SENSITIVE_PROOF_FIELD_KEYS = new Set([
  'masterpasswordhash', 'currenttotptoken', 'totptoken',
  'recoverycode',
]);

function isSensitiveProofFieldKey(key: string): boolean {
  return SENSITIVE_PROOF_FIELD_KEYS.has(
    key.replace(/[-_]/g, '').toLowerCase());
}

export function stripSensitiveProofFields(cipher: Cipher): void {
  for (const key of Object.keys(cipher)) {
    if (isSensitiveProofFieldKey(key)) delete (cipher as any)[key];
  }
}

// deep1320: decrypted plaintext fields (decName/decPassword/...) and
// sensitive proof fields must never ride the opaque passthrough into
// storage or back out in a response, at any nesting level.
// deep117840: variant spellings (DecPassword, dec_password,
// dec-password, DECPassword, ...) bypassed /^dec[A-Z]/, so the dec
// prefix is matched case-insensitively — but only when it is
// immediately followed by an uppercase letter or a separator and a
// letter. A lowercase continuation (decrypted, decryptNote, ...) is
// an ordinary unknown field and keeps its passthrough.
function isDecFieldKey(key: string): boolean {
  if (key.length < 4 || key.slice(0, 3).toLowerCase() !== 'dec') {
    return false;
  }
  const next = key[3];
  if (next >= 'A' && next <= 'Z') return true;
  if (next !== '-' && next !== '_') return false;
  let index = 3;
  while (index < key.length && (key[index] === '-' || key[index] === '_')) {
    index += 1;
  }
  if (index >= key.length) return false;
  const letter = key[index];
  return (letter >= 'A' && letter <= 'Z')
    || (letter >= 'a' && letter <= 'z');
}
// deep31440: snake_case spellings of nested cipher fields
// (login.user_name, uris[].uri_checksum, fido2 credential_id,
// card.exp_month, identity.first_name, fields[].linked_id,
// passwordHistory[].last_used_date, attachments[].file_name, ...)
// and of the proof fields are deleted outright at any depth,
// never folded: beside the real camelCase value they are an
// unvalidated plaintext hiding place, and alone they are not a
// spelling any official client sends. Applied by
// normalizeCipherForStorage and cipherToResponse (both call this
// deep strip); buildCipherData in storage-cipher-repo mirrors the
// same set for the stored payload.
export const CIPHER_NESTED_SNAKE_ALIASES = new Set([
  // proof fields
  'master_password_hash', 'current_totp_token', 'totp_token',
  'recovery_code',
  // login / uris / fido2
  'user_name', 'fido2_credentials', 'autofill_on_page_load',
  'http_authentication_enabled', 'password_revision_date',
  'uri_checksum', 'credential_id', 'key_type', 'key_algorithm',
  'key_curve', 'key_value', 'rp_id', 'rp_name', 'user_handle',
  'user_display_name', 'creation_date',
  // card / identity
  'cardholder_name', 'exp_month', 'exp_year', 'first_name',
  'middle_name', 'last_name', 'postal_code', 'passport_number',
  'license_number',
  // bank account
  'bank_name', 'name_on_account', 'account_type', 'account_number',
  'routing_number', 'branch_number', 'swift_code',
  'bank_contact_phone',
  // drivers license / passport
  'date_of_birth', 'issuing_country', 'issuing_state',
  'issue_date', 'expiration_date', 'issuing_authority',
  'license_class', 'given_name', 'birth_place', 'passport_type',
  'national_identification_number',
  // ssh / fields / history / attachments
  'private_key', 'public_key', 'key_fingerprint', 'linked_id',
  'last_used_date', 'file_name', 'file_size', 'size_name',
]);
export function stripDecAndProofFieldsDeep(value: unknown, depth = 0): void {
  if (!value || typeof value !== 'object' || depth > 32) return;
  if (Array.isArray(value)) {
    for (const item of value) stripDecAndProofFieldsDeep(item, depth + 1);
    return;
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (isDecFieldKey(key)
      || isSensitiveProofFieldKey(key)
      || CIPHER_NESTED_SNAKE_ALIASES.has(key)
      // deep120240 batchB + deep125040: separator and case
      // variants of known fields (folder-id, FOLDER_ID, FOLDERID,
      // exp-month, ...) strip like their snake spellings;
      // canonical camel/Pascal keys are never matched.
      || isCipherVariantFieldKey(key)) {
      delete record[key];
    } else {
      stripDecAndProofFieldsDeep(record[key], depth + 1);
    }
  }
}


// deep1440: unknown passthrough fields are preserved, but their shape
// is bounded: nesting deeper than 32 or more than 8192 total keys /
// array entries is refused before recursive normalization, content
// hashing or storage ever walks it. Iterative so the check itself
// cannot stack-overflow on the payload it rejects.
export function cipherPayloadShapeError(value: unknown): string | null {
  let total = 0;
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 0 }];
  while (stack.length) {
    const { node, depth } = stack.pop()!;
    if (!node || typeof node !== 'object') continue;
    if (depth > 32) return 'Cipher payload is nested too deeply.';
    const entries = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>);
    total += entries.length;
    if (total > 8192) return 'Cipher payload has too many fields.';
    for (const entry of entries) {
      if (entry && typeof entry === 'object') stack.push({ node: entry, depth: depth + 1 });
    }
  }
  return null;
}

function normalizeScalarInt(value: unknown): number | null {
  const num = typeof value === 'number' ? value : typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN;
  if (!Number.isFinite(num)) return null;
  // deep2040: clamp to int32 — official clients parse these scalars
  // (type/match/linkedId/field type) as 32-bit ints and a larger
  // stored value breaks their sync parse for the whole item.
  return Math.max(-2147483648, Math.min(2147483647, Math.trunc(num)));
}

// Mirror syncIncomingAttachmentMetadata's change detection without
// writing: an embedded fileName/key that differs from the stored
// attachment row is a destructive-class rewrite (the blob would no
// longer decrypt under its recorded metadata) and takes
// master-password + step-up proof, exactly like the dedicated
// attachment metadata endpoint. Echoing the stored values, naming an
// attachment this cipher does not have (sync skips it), or omitting
// attachment metadata stays session-only, so ordinary official-client
// edits that round-trip sync data are unaffected.
// deep3600: the proof decision and the metadata write are separated
// by the rest of the update (budgets, proof verification, the cipher
// CAS write), so the stored metadata captured when proof was decided
// travels with the request. syncIncomingAttachmentMetadata compares
// the then-current row against this snapshot: a row that moved in
// between (a concurrent proven rename/re-key) is skipped instead of
// being rolled back by a stale echo that never took proof.
type AttachmentMetadataSnapshot = Map<string, { fileName: string; sizeName: string; key: string | null }>;

async function attachmentMetadataChangePending(
  storage: StorageService,
  cipherId: string,
  cipherData: any
): Promise<{ changed: boolean; snapshot: AttachmentMetadataSnapshot }> {
  const incoming = readIncomingAttachmentMetadata(cipherData);
  const snapshot: AttachmentMetadataSnapshot = new Map();
  if (!incoming.length) return { changed: false, snapshot };

  const currentById = new Map((await storage.getAttachmentsByCipher(cipherId)).map((attachment) => [attachment.id, attachment]));
  for (const attachment of currentById.values()) {
    snapshot.set(attachment.id, {
      fileName: attachment.fileName,
      sizeName: attachment.sizeName,
      key: attachment.key,
    });
  }
  let changed = false;
  for (const item of incoming) {
    const attachment = currentById.get(item.id);
    if (!attachment) continue;
    if (item.hasFileName) {
      const fileName = String(item.fileName || '').trim();
      if (isValidEncString(fileName) && fileName !== String(attachment.fileName || '').trim()) {
        changed = true;
      }
    }
    if (item.hasKey) {
      const key = optionalEncString(item.key);
      if (key !== (String(attachment.key || '').trim() || null)) {
        changed = true;
      }
    }
  }
  return { changed, snapshot };
}

async function syncIncomingAttachmentMetadata(
  storage: StorageService,
  cipherId: string,
  cipherData: any,
  userId: string,
  snapshot: AttachmentMetadataSnapshot
): Promise<boolean> {
  const incoming = readIncomingAttachmentMetadata(cipherData);
  if (!incoming.length) return true;
  let allStored = true;

  const currentById = new Map((await storage.getAttachmentsByCipher(cipherId)).map((attachment) => [attachment.id, attachment]));
  for (const item of incoming) {
    const attachment = currentById.get(item.id);
    if (!attachment) continue;
    const expected = { fileName: attachment.fileName, sizeName: attachment.sizeName, key: attachment.key };

    let changed = false;
    if (item.hasFileName) {
      const fileName = String(item.fileName || '').trim();
      if (isValidEncString(fileName) && fileName !== attachment.fileName) {
        attachment.fileName = fileName;
        changed = true;
      }
    }

    if (item.hasKey) {
      const key = optionalEncString(item.key);
      if (key !== attachment.key) {
        attachment.key = key;
        changed = true;
      }
    }

    // Attachment size is server-authoritative: it was recorded from the
    // actual uploaded bytes and drives the storage quota. Never accept a
    // client-declared size here — rewriting it to 0 would release quota
    // while the blob remains stored.
    void item.hasFileSize;

    if (changed) {
      // deep3600: the row must still match the proof-time snapshot
      // (an attachment absent then, or renamed/re-keyed since, was
      // never covered by this request's proof decision); skip it
      // through the same CAS-skip handling as a lost save race.
      const captured = snapshot.get(item.id);
      if (!captured
        || captured.fileName !== expected.fileName
        || captured.sizeName !== expected.sizeName
        || captured.key !== expected.key) {
        allStored = false;
        continue;
      }
      // CAS: if the metadata changed concurrently, that newer write wins
      // and this stale sync is skipped instead of rolling it back.
      if (!await storage.saveAttachment(attachment, { mustExist: true, userId, expected })) {
        allStored = false;
      }
    }
  }
  return allStored;
}

function normalizeCipherFieldsForCompatibility(fields: any): any[] | null {
  if (!Array.isArray(fields) || fields.length === 0) return null;
    const limited = fields.length > LIMITS.request.cipherMaxFields ? fields.slice(0, LIMITS.request.cipherMaxFields) : fields;
  const out = limited
      .map((field: any) => {
      if (!field || typeof field !== 'object') return null;
      // Legacy PascalCase aliases (Name/Value/Type/LinkedId) must
      // not ride beside the sanitized camelCase values; fold one in
      // only when its camelCase key is absent.
      const {
        Name: _nameAlias, Value: _valueAlias,
        Type: _typeAlias, LinkedId: _linkedIdAlias, ...rest
      } = field;
      return {
        ...rest,
          // Same caps validateCipherEncryptedFieldsForCompatibility
          // enforces on create/import/update (deep600): the sync
          // read-back used a stale 10000 value cap, so a long custom
          // field that imported fine (up to 100000) came back null
          // and the next edit silently overwrote the stored value.
          // Over-cap values are rejected explicitly at write/import
          // time with the cap named, never nulled here.
          name: optionalEncStringWithin(field.name === undefined ? _nameAlias : field.name, LIMITS.request.cipherFieldNameMaxEncLength),
          value: optionalEncStringWithin(field.value === undefined ? _valueAlias : field.value, LIMITS.request.cipherFieldValueMaxEncLength),
        type: normalizeScalarInt(field.type === undefined ? _typeAlias : field.type) ?? 0,
        linkedId: normalizeScalarInt(field.linkedId === undefined ? _linkedIdAlias : field.linkedId),
      };
    })
    .filter(Boolean);
  return out.length ? out : null;
}

function normalizePasswordHistoryForCompatibility(passwordHistory: any): PasswordHistory[] | null {
  if (!Array.isArray(passwordHistory) || passwordHistory.length === 0) return null;
    const limited = passwordHistory.length > LIMITS.request.cipherMaxPasswordHistory
      ? passwordHistory.slice(0, LIMITS.request.cipherMaxPasswordHistory)
      : passwordHistory;
  const out = limited
      .filter((entry: any) => entry && typeof entry === 'object'
        && optionalEncStringWithin(entry.password === undefined ? entry.Password : entry.password, 10000))
    .map((entry: any) => {
      // Same PascalCase-alias rule as fields: Password/LastUsedDate
      // never echo beside the sanitized camelCase values.
      const { Password: _passwordAlias, LastUsedDate: _lastUsedAlias, ...rest } = entry;
      const password = entry.password === undefined ? _passwordAlias : entry.password;
      return {
        ...rest,
        password: String(password).trim().slice(0, 10000),
        lastUsedDate: normalizeCipherTimestamp(
          entry.lastUsedDate === undefined ? _lastUsedAlias : entry.lastUsedDate),
      };
    });
  return out.length ? out : null;
}

export function isCipherResponseSyncCompatible(cipher: CipherResponse): boolean {
  return isValidEncString(cipher.name) || (cipher.name == null && !!parseSealedCipherBlob(cipher.data, cipher.key));
}

// Convert internal cipher to API response format.
// Uses opaque passthrough: spreads ALL stored fields (including unknown/future ones),
// then overlays server-computed fields. This ensures new Bitwarden client fields
// survive a round-trip without code changes.
export function cipherToResponse(
  cipher: Cipher,
  attachments: Attachment[] = [],
  options: CipherResponseOptions = {}
): CipherResponse {
  // Strip internal-only fields that must not appear in the API response
  const { userId, createdAt, updatedAt, archivedAt, deletedAt, Login: _loginAlias, ...passthrough } = cipher;
  // Legacy rows may carry the typed containers only under their
  // PascalCase spelling (Card/Identity/.../Fields/PasswordHistory):
  // fold them into camelCase (camel wins when both spellings are
  // present) so the sanitizers below see the real payload instead
  // of nulling the item's typed data. Attachments is deliberately
  // NOT folded — the attachments table is authoritative and a
  // legacy embedded copy must never resurrect — and the rest of
  // CIPHER_PASCAL_ALIASES stays delete-only below, as do the
  // snake_case typed spellings.
  foldPascalAliases(passthrough as any, [
    'card', 'identity', 'bankAccount', 'driversLicense', 'passport',
    'secureNote', 'sshKey', 'fields', 'passwordHistory',
  ]);
  // deep1320: legacy stored rows must not echo PascalCase aliases,
  // attachments2, decrypted plaintext or proof fields.
  for (const key of CIPHER_PASCAL_ALIASES) {
    delete (passthrough as any)[key.charAt(0).toUpperCase() + key.slice(1)];
  }
  for (const alias of ['Card', 'Identity', 'BankAccount', 'DriversLicense', 'Passport', 'SecureNote', 'SshKey', 'Fields', 'PasswordHistory', 'Attachments', 'Attachments2', 'attachments2']) {
    delete (passthrough as any)[alias];
  }
  // deep15840: legacy stored rows must not echo snake_case
  // spellings of the server-owned scalars either (storage strips
  // them on write; the response layer now matches).
  for (const alias of CIPHER_SNAKE_SCALAR_ALIASES) {
    delete (passthrough as any)[alias];
  }
  // deep25440: nor snake_case typed-payload spellings.
  for (const alias of CIPHER_SNAKE_TYPED_ALIASES) {
    delete (passthrough as any)[alias];
  }
  // deep19440: nor PascalCase created/updated stamps or the
  // preserve-revision request flag from a legacy stored row.
  for (const alias of CIPHER_NON_PERSISTED_FIELDS) {
    delete (passthrough as any)[alias];
  }
  stripDecAndProofFieldsDeep(passthrough);
  // Internal corrupt-row marker must never reach the wire.
  delete (passthrough as any).__corruptCipherData;
  const responseCipherKey = optionalEncString(cipher.key);
  const normalizedLogin = normalizeCipherLoginForCompatibility(
    readCipherProp(cipher, ['login', 'Login']).value,
    !!responseCipherKey,
    !!options.preserveRepairableUris,
    sanitizeResponseDate(createdAt),
    !!options.dropIncompleteFido2Credentials
  );
  const normalizedCard = sanitizeEncryptedObject((passthrough as any).card ?? null, {
    cardholderName: 1000,
    brand: 1000,
    number: 1000,
    expMonth: 1000,
    expYear: 1000,
    code: 1000,
  });
  const normalizedIdentity = sanitizeEncryptedObject((passthrough as any).identity ?? null, [
    'title',
    'firstName',
    'middleName',
    'lastName',
    'address1',
    'address2',
    'address3',
    'city',
    'state',
    'postalCode',
    'country',
    'company',
    'email',
    'phone',
    'ssn',
    'username',
    'passportNumber',
    'licenseNumber',
  ]);
  let normalizedSshKey = normalizeCipherSshKeyForCompatibility((passthrough as any).sshKey ?? null);
  // Strict SDK clients require all three sshKey fields as EncString
  // values; a shell/private-only SSH item would be hidden whole.
  // Fill missing fields with the item's encrypted name as a
  // placeholder (Vaultwarden's approach) so the item displays and
  // can be repaired in the client; stored data is untouched.
  if (Number(cipher.type) === 5 && isValidEncString(cipher.name)) {
    const placeholder = cipher.name.trim();
    normalizedSshKey = {
      // closeout P1-6: unknown stored sshKey fields ride along;
      // only the known placeholders are filled over them.
      ...(normalizedSshKey || {}),
      privateKey: normalizedSshKey?.privateKey || placeholder,
      publicKey: normalizedSshKey?.publicKey || placeholder,
      keyFingerprint: normalizedSshKey?.keyFingerprint || placeholder,
      fingerprint: normalizedSshKey?.fingerprint || placeholder,
    };
  }
  const normalizedBankAccount = sanitizeEncryptedObject(
    (passthrough as any).bankAccount ?? null,
    BANK_ACCOUNT_ENCRYPTED_KEYS
  );
  const normalizedDriversLicense = sanitizeEncryptedObject(
    (passthrough as any).driversLicense ?? null,
    DRIVERS_LICENSE_ENCRYPTED_KEYS
  );
  const normalizedPassport = sanitizeEncryptedObject(
    (passthrough as any).passport ?? null,
    PASSPORT_ENCRYPTED_KEYS
  );
  // deep2520: clamp legacy scalars to the wire shape — a stored
  // type outside 1-8 (or fractional) breaks strict clients' sync
  // parse for the whole vault, not just this item.
  const rawResponseType = Number(cipher.type);
  const responseType = Number.isInteger(rawResponseType)
    && rawResponseType >= 1 && rawResponseType <= 8 ? rawResponseType : 1;
  const normalizedSecureNote = responseType === 2
    ? normalizeCipherSecureNoteForCompatibility((passthrough as any).secureNote ?? null) ?? { type: 0 }
    : null;
  // deep3840: the attachments table is authoritative. Legacy
  // embedded attachments/attachments2 metadata inside the stored
  // cipher JSON must not override the DB row's fileName/key (a
  // rename/re-key through the metadata endpoint would otherwise
  // read back stale and the blob would not decrypt).
  const responseAttachments = attachments;

  return {
    // Pass through ALL stored cipher fields (known + unknown)
    ...passthrough,
    // Server-computed / enforced fields (always override)
    folderId: normalizeResponseFolderId(cipher.folderId, options.validFolderIds),
    type: responseType,
    favorite: !!cipher.favorite,
    reprompt: Number(cipher.reprompt) === 1 ? 1 : 0,
    // deep1080: single-user instance has no organizations; never echo
    // client-claimed org/collection/permission state back.
    organizationId: null,
    organizationUseTotp: false,
    creationDate: sanitizeResponseDate(createdAt),
    revisionDate: sanitizeResponseDate(updatedAt, sanitizeResponseDate(createdAt)),
    // deep2160: empty-string stamps read as null, never as trash/archive.
    deletedDate: sanitizeOptionalResponseDate(deletedAt, sanitizeResponseDate(updatedAt)),
    archivedDate: sanitizeOptionalResponseDate(archivedAt, sanitizeResponseDate(updatedAt)),
    edit: true,
    viewPassword: true,
    permissions: { delete: true, restore: true },
    object: 'cipherDetails',
    collectionIds: [],
    attachments: formatAttachments(responseAttachments),
    name: isValidEncString(cipher.name) ? cipher.name.trim() : null,
    notes: optionalEncString(cipher.notes),
    // deep3240: typed payloads only ride their own type (a stored
    // login blob on a card item must not leak into sync).
    login: responseType === 1 ? normalizedLogin : null,
    card: responseType === 3 ? normalizedCard : null,
    identity: responseType === 4 ? normalizedIdentity : null,
    secureNote: normalizedSecureNote,
    fields: normalizeCipherFieldsForCompatibility((passthrough as any).fields),
    passwordHistory: normalizePasswordHistoryForCompatibility((passthrough as any).passwordHistory),
    sshKey: responseType === 5 ? normalizedSshKey : null,
    bankAccount: responseType === 6 ? normalizedBankAccount : null,
    driversLicense: responseType === 7 ? normalizedDriversLicense : null,
    passport: responseType === 8 ? normalizedPassport : null,
    key: responseCipherKey,
    // deep25440: data only ever rides the wire as a validated
    // sealed blob (with the response key it validates against);
    // a legacy arbitrary string/object must not echo into sync.
    data: parseSealedCipherBlob((passthrough as any).data, responseCipherKey)
      ? (passthrough as any).data : null,
    encryptedFor: null,
  };
}

// GET /api/ciphers
export async function handleGetCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // editfix: primary-consistent, like sync/update (see revision-date).
  const storage = new StorageService(primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
  const url = new URL(request.url);
  const deletedParam = url.searchParams.get('deleted')?.toLowerCase();
  const includeDeleted = deletedParam === '1' || deletedParam === 'true' || deletedParam === 'yes';
  const pagination = parsePagination(url);

  let filteredCiphers: Cipher[];
  let continuationToken: string | null = null;
  if (pagination) {
    const page = await storage.getCiphersPageCursor(
      userId,
      includeDeleted,
      pagination.limit,
      pagination.offset
    );
    filteredCiphers = page.ciphers;
    continuationToken = page.nextOffset !== null
      ? encodeContinuationToken(page.nextOffset)
      : null;
  } else {
    const ciphers = await storage.getAllCiphers(userId);
    filteredCiphers = includeDeleted
      ? ciphers
      : ciphers.filter(c => !c.deletedAt);
  }

  // deep6240: pending/claimed uploads stay out of sync-like reads.
  const attachmentsByCipher = await storage.getAttachmentsByCipherIds(
    filteredCiphers.map((cipher) => cipher.id),
    { completedOnly: true }
  );
  // deep2760: invalid-name folders are dropped like sync, so their
  // ciphers read as unfiled here too.
  const validFolderIds = new Set((await storage.getAllFolders(userId)).filter((folder) => isValidEncString(folder.name)).map((folder) => folder.id));

  // Build responses only for the current page to keep pagination cheap.
  const responseOptions = { ...cipherResponseOptionsForRequest(request), validFolderIds };
  const cipherResponses: CipherResponse[] = [];
  for (const cipher of filteredCiphers) {
    const attachments = attachmentsByCipher.get(cipher.id) || [];
    cipherResponses.push(cipherToResponse(cipher, attachments, responseOptions));
  }

  return jsonResponse({
    data: cipherResponses,
    object: 'list',
    continuationToken: continuationToken,
  });
}

// GET /api/ciphers/:id
export async function handleGetCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // editfix: primary-consistent, like sync/update (see revision-date).
  const storage = new StorageService(primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
  // deep1080: same folderId validation as list/sync (dangling folder
  // ids must not echo back on the single-item read either).
  const validFolderIds = new Set((await storage.getAllFolders(userId)).filter((f) => isValidEncString(f.name)).map((f) => f.id));
  const responseOptions = { ...cipherResponseOptionsForRequest(request), validFolderIds };
  return jsonResponse(
    cipherToResponse(cipher, attachments, responseOptions)
  );
}

async function verifyFolderOwnership(storage: StorageService, folderId: string | null | undefined, userId: string): Promise<boolean> {
  if (!folderId) return true;
  // deep55440 B2: a non-UUID folder id is filtered out of sync
  // (deep31440), so filing into it — even a legacy owned row with
  // that id — would strand the item outside folder views. Refuse
  // like a missing folder, before any lookup.
  if (!isUuidShape(folderId)) return false;
  const folder = await storage.getFolderForUser(folderId, userId);
  // deep2880: a folder whose stored name is not a valid EncString is
  // filtered out of sync/list responses, so filing an item into it
  // would make the item vanish from folder views. Refuse the move
  // like a missing folder instead.
  return !!folder && isValidEncString(folder.name);
}

// deep31440: unwrap the {cipher|Cipher: {...}} envelope some
// clients send. A mixed shape — wrapper beside flat cipher fields,
// a non-object wrapper, or a wrapper nested inside the cipher — is
// ambiguous about which half is the item, so it is refused instead
// of silently dropping one half. Proof fields and the
// preserve-revision flag may legitimately ride beside the wrapper.
const CIPHER_WRAPPER_SIBLINGS = new Set([
  'masterPasswordHash', 'MasterPasswordHash',
  'currentTotpToken', 'CurrentTotpToken',
  'totpToken', 'TotpToken', 'recoveryCode', 'RecoveryCode',
  'preserveRevisionDate', 'PreserveRevisionDate',
]);
// deep49440 H2: this is a single-user instance with no
// organizations/collections. A create/update/partial carrying a
// non-empty organizationId/collectionIds (either spelling) used to
// be silently stripped and stored as a personal item, so the client
// believed the item was shared while it was not. Refuse with 501
// instead; null / empty-string / [] (what personal-item clients
// echo) pass unchanged.
export function hasUnsupportedOrganizationScope(data: any): boolean {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  // deep120240 batchB + deep125040: snake/separator/case-variant
  // spellings (organization_id, collection-ids, ORGANIZATIONID,
  // ...) take the same 501 when non-empty instead of being
  // stripped into a personal item the client believed was shared.
  const variantKeys = (canonical: string) => Object.keys(data).filter(
    (key) => key !== canonical
      && key !== canonical.charAt(0).toUpperCase() + canonical.slice(1)
      && normalizedCipherFieldKey(key) === normalizedCipherFieldKey(canonical));
  for (const key of ['organizationId', 'OrganizationId',
    ...variantKeys('organizationId')]) {
    const value = data[key];
    if (value !== undefined && value !== null
      && !(typeof value === 'string' && value.trim() === '')) return true;
  }
  for (const key of ['collectionIds', 'CollectionIds',
    ...variantKeys('collectionIds')]) {
    const value = data[key];
    if (value === undefined || value === null) continue;
    if (Array.isArray(value)) {
      if (value.some((entry) => entry !== null && entry !== undefined
        && !(typeof entry === 'string' && entry.trim() === ''))) return true;
    } else if (!(typeof value === 'string' && value.trim() === '')) {
      return true;
    }
  }
  return false;
}

const ORGANIZATION_SCOPE_UNSUPPORTED =
  'Organization and collection ciphers are not supported by this server.';

function unwrapCipherBody(body: any): { cipherData: any; error: string | null } {
  const hasCamel = Object.prototype.hasOwnProperty.call(body, 'cipher');
  const hasPascal = Object.prototype.hasOwnProperty.call(body, 'Cipher');
  if (!hasCamel && !hasPascal) return { cipherData: body, error: null };
  if (hasCamel && hasPascal) {
    // deep115440 batch8: this comparison runs before
    // cipherPayloadShapeError, and JSON.stringify on a cipher
    // nested thousands of levels deep throws RangeError (stack
    // overflow) instead of returning — a 500 for what is simply
    // an over-nested payload. Treat an unstringifiable pair as
    // the same 400 the shape check would have produced.
    let conflicting: boolean;
    try {
      conflicting = JSON.stringify(body.cipher) !== JSON.stringify(body.Cipher);
    } catch {
      return { cipherData: null, error: 'Cipher payload is nested too deeply.' };
    }
    if (conflicting) {
      return { cipherData: null, error: 'Conflicting values for cipher' };
    }
  }
  const cipherData = hasPascal ? body.Cipher : body.cipher;
  if (!cipherData || typeof cipherData !== 'object' || Array.isArray(cipherData)) {
    return { cipherData: null, error: 'Invalid JSON' };
  }
  for (const key of Object.keys(body)) {
    if (key === 'cipher' || key === 'Cipher') continue;
    if (!CIPHER_WRAPPER_SIBLINGS.has(key)) {
      return {
        cipherData: null,
        error: 'Cipher must not be sent both wrapped and as flat fields',
      };
    }
  }
  if (Object.prototype.hasOwnProperty.call(cipherData, 'cipher')
    || Object.prototype.hasOwnProperty.call(cipherData, 'Cipher')) {
    return { cipherData: null, error: 'Invalid JSON' };
  }
  return { cipherData, error: null };
}

// POST /api/ciphers
export async function handleCreateCipher(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: anchor to the D1 primary at entry, like
  // folders/sync — a lagging replica handed back stale rows
  // and made CAS/budget reads disagree with the write. The
  // rebound env carries the session into every helper below.
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Entry stamp for the create predicate below (rotation guard).
  const createStamp = await ownerSecurityStamp(env, userId);

  let body: any;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }

  // Handle nested cipher object (from some clients)
  // Android client sends PascalCase "Cipher" for organization ciphers
  const { cipherData, error: createWrapperError } = unwrapCipherBody(body);
  if (createWrapperError) return errorResponse(createWrapperError, 400);
  if (hasUnsupportedOrganizationScope(cipherData)) {
    return unsupportedResponse(ORGANIZATION_SCOPE_UNSUPPORTED);
  }
  const createShapeError = cipherPayloadShapeError(cipherData);
  if (createShapeError) return errorResponse(createShapeError, 400);
  // deep120240 batchB: snake/variant known-field spellings that
  // are the only source or disagree with camel/Pascal are a 400,
  // never silently stripped (see cipherSnakeVariantField).
  const createVariantField = cipherSnakeVariantField(cipherData);
  if (createVariantField) {
    return errorResponse(`Unsupported field: ${createVariantField}`, 400);
  }
  const createTypedError = invalidTypedCipherField(cipherData);
  if (createTypedError) return errorResponse(createTypedError, 400);
  const createFolderId = readCipherProp<string | null>(cipherData, ['folderId', 'FolderId']);
  const createKey = readCipherProp<string | null>(cipherData, ['key', 'Key']);
  const createLogin = readCipherProp<CipherLogin | null>(cipherData, ['login', 'Login']);
  const createCard = readCipherProp<CipherCard | null>(cipherData, ['card', 'Card']);
  const createIdentity = readCipherProp<CipherIdentity | null>(cipherData, ['identity', 'Identity']);
  const createSecureNote = readCipherProp<CipherSecureNote | null>(cipherData, ['secureNote', 'SecureNote']);
  const createSshKey = readCipherProp<CipherSshKey | null>(cipherData, ['sshKey', 'SshKey']);
  const createBankAccount = readCipherProp<CipherBankAccount | null>(cipherData, ['bankAccount', 'BankAccount']);
  const createDriversLicense = readCipherProp<CipherDriversLicense | null>(cipherData, ['driversLicense', 'DriversLicense']);
  const createPassport = readCipherProp<CipherPassport | null>(cipherData, ['passport', 'Passport']);
  const createPasswordHistory = readCipherProp<PasswordHistory[] | null>(cipherData, ['passwordHistory', 'PasswordHistory']);
  const createReprompt = readCipherProp(cipherData, ['reprompt', 'Reprompt']);

  if (createKey.present && !shouldAcceptCipherKey(createKey.value)) {
    return errorResponse('Cipher key encryption is not supported by this server. Resync the client and try again.', 400);
  }

  // deep840 M2: type must be an integer 1-8 when present (import
  // already enforces this); absent keeps the legacy default of 1.
  const rawCreateType = cipherData.type ?? cipherData.Type;
  // deep2520: strict scalars — "2"/true coerced through Number()
  // and favorite:"false" through !!() silently stored the opposite
  // of what the client sent.
  if (rawCreateType != null && (typeof rawCreateType !== 'number'
    || !Number.isInteger(rawCreateType) || rawCreateType < 1 || rawCreateType > 8)) {
    return errorResponse('Unsupported cipher type', 400);
  }
  const rawCreateFavorite = cipherData.favorite ?? cipherData.Favorite;
  if (rawCreateFavorite != null && typeof rawCreateFavorite !== 'boolean') {
    return errorResponse('favorite must be a boolean', 400);
  }
  const createScalarError = cipherScalarTypeError(createReprompt, createLogin);
  if (createScalarError) return errorResponse(createScalarError, 400);
  const createArchivedError = cipherArchivedAtError(cipherData, null);
  if (createArchivedError) return errorResponse(createArchivedError, 400);
  const now = new Date().toISOString();
  // Opaque passthrough: spread ALL client fields to preserve unknown/future ones,
  // then override only server-controlled fields.
  const cipher: Cipher = {
    ...cipherData,
    // Server-controlled fields (always override client values)
    id: generateUUID(),
    userId: userId,
    type: Number(cipherData.type ?? cipherData.Type) || 1,
    favorite: !!(cipherData.favorite ?? cipherData.Favorite),
    reprompt: Number(createReprompt.value) === 1 ? 1 : 0,
    createdAt: now,
    updatedAt: now,
    archivedAt: readCipherArchivedAt(cipherData, null),
    deletedAt: null,
  };
  cipher.folderId = createFolderId.present ? normalizeOptionalId(createFolderId.value) : normalizeOptionalId(cipher.folderId);
  cipher.key = normalizeCipherKeyForStorage(createKey.present ? createKey.value : cipher.key);
  cipher.login = createLogin.present ? (createLogin.value ?? null) : (cipher.login ?? null);
  cipher.card = createCard.present ? (createCard.value ?? null) : (cipher.card ?? null);
  cipher.identity = createIdentity.present ? (createIdentity.value ?? null) : (cipher.identity ?? null);
  cipher.secureNote = createSecureNote.present ? (createSecureNote.value ?? null) : (cipher.secureNote ?? null);
  cipher.sshKey = createSshKey.present ? (createSshKey.value ?? null) : (cipher.sshKey ?? null);
  cipher.bankAccount = createBankAccount.present ? (createBankAccount.value ?? null) : ((cipher as any).bankAccount ?? null);
  cipher.driversLicense = createDriversLicense.present ? (createDriversLicense.value ?? null) : ((cipher as any).driversLicense ?? null);
  cipher.passport = createPassport.present ? (createPassport.value ?? null) : ((cipher as any).passport ?? null);
  cipher.passwordHistory = createPasswordHistory.present ? (createPasswordHistory.value ?? null) : (cipher.passwordHistory ?? null);
  const createFields = getAliasedProp(cipherData, ['fields', 'Fields']);
  cipher.fields = createFields.present ? (createFields.value ?? null) : (cipher.fields ?? null);
  stripSensitiveProofFields(cipher);
  normalizeCipherForStorage(cipher);
  const createDataError = invalidCipherDataField(cipher, undefined);
  if (createDataError) return errorResponse(createDataError, 400);
  // deep840 M1: a null name is only acceptable with a sealed data
  // blob (same rule as import); otherwise the item is unusable.
  if (cipher.name == null && !parseSealedCipherBlob(cipher.data, cipher.key)) {
    return errorResponse('Cipher name is required', 400);
  }
  const compatibilityError = validateCipherEncryptedFieldsForCompatibility(cipher);
  if (compatibilityError) return errorResponse(compatibilityError, 400);
  // deep2160: an SSH item created without valid key material is a
  // broken shell (import already skips these); refuse it up front.
  if (cipher.type === 5 && !cipher.sshKey) {
    return errorResponse('SSH key item is missing valid key material.', 400);
  }
  const attachmentMetadataError = validateIncomingAttachmentMetadata(cipherData);
  if (attachmentMetadataError) return errorResponse(attachmentMetadataError, 400);
  // deep960: same total-size precheck as import, before any budget
  // consumption or write, so an oversized item is refused up front.
  if (new TextEncoder().encode(JSON.stringify(cipher)).byteLength > LIMITS.request.cipherMaxTotalBytes) {
    return errorResponse(`Exceeds the maximum total size of ${LIMITS.request.cipherMaxTotalBytes} bytes.`, 400);
  }

  // Prevent referencing a folder owned by another user.
  if (cipher.folderId) {
    const folderOk = await verifyFolderOwnership(storage, cipher.folderId, userId);
    if (!folderOk) return errorResponse('Folder not found', 404);
  }

  // dupfix: a byte-identical replay (client retry after a lost/slow
  // response) returns the original item instead of minting a twin.
  const { cipher: storedCipher, created, revisionDate } =
    await storage.saveCipherAndBumpRevision(cipher, createStamp);
  if (!storedCipher) {
    // The insert+bump batch is atomic, so no pre-bump is needed:
    // a rotation snapshot from before the batch fails its
    // revision guard, and the stamp predicate refuses the insert
    // when the rotation committed first. A dedup replay still
    // returns the existing row above; only a refused insert with
    // a moved stamp is a 409, not the folder-vanished 404.
    if (createStamp && await ownerSecurityStamp(env, userId) !== createStamp) {
      return errorResponse(
        'Vault changed during cipher creation; sync and retry', 409);
    }
    return errorResponse('Folder not found', 404);
  }
  if (created && revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyCipherCreateForRequest(request, env, storedCipher, revisionDate);
  }
  const responseOptions = cipherResponseOptionsForRequest(request);
  // deep3480: a dedup replay returns the original item; include its
  // current attachments so the retrying client does not briefly
  // believe they are gone. Fresh creates skip the extra query.
  const replayAttachments = created ? [] : await storage.getAttachmentsByCipher(storedCipher.id, { completedOnly: true });
  return jsonResponse(
    cipherToResponse(storedCipher, replayAttachments, responseOptions),
    200
  );
}

// PUT /api/ciphers/:id
export async function handleUpdateCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  // stalefix: read the row from the primary so a lagging replica
  // cannot make a just-synced client copy look out of date (or fail
  // the CAS against a version the client already has). env.DB is
  // already the primary session from the entry anchor above, so
  // the budget/proof helpers below share the same handle.
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const existingCipher = await storage.getCipherForUser(id, userId);

  if (!existingCipher || existingCipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  let body: any;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }

  // Handle nested cipher object
  // Android client sends PascalCase "Cipher" for organization ciphers
  const { cipherData, error: updateWrapperError } = unwrapCipherBody(body);
  if (updateWrapperError) return errorResponse(updateWrapperError, 400);
  if (hasUnsupportedOrganizationScope(cipherData)) {
    return unsupportedResponse(ORGANIZATION_SCOPE_UNSUPPORTED);
  }
  // deep1080: an empty full-update must not clear folder/notes/fields/
  // typed payload via replacement semantics; return current as no-op.
  if (Object.keys(cipherData).length === 0) {
    const attachments = await storage.getAttachmentsByCipher(existingCipher.id, { completedOnly: true });
    return jsonResponse(cipherToResponse(
      existingCipher, attachments, cipherResponseOptionsForRequest(request)));
  }
  // deep1440: a trashed cipher is read-only until restored; editing
  // it in place (or archiving it) bypassed trash semantics.
  if (existingCipher.deletedAt) {
    return errorResponse('Cannot edit a deleted cipher. Restore it first.', 400);
  }
  const updateShapeError = cipherPayloadShapeError(cipherData);
  if (updateShapeError) return errorResponse(updateShapeError, 400);
  // deep120240 batchB: as create, with the stored row as the
  // echo exemption (an alias repeating the stored value strips).
  const updateVariantField = cipherSnakeVariantField(cipherData, existingCipher);
  if (updateVariantField) {
    return errorResponse(`Unsupported field: ${updateVariantField}`, 400);
  }
  const updateTypedError = invalidTypedCipherField(cipherData);
  if (updateTypedError) return errorResponse(updateTypedError, 400);
  const incomingKey = readCipherProp<string | null>(cipherData, ['key', 'Key']);
  const incomingReprompt = readCipherProp(cipherData, ['reprompt', 'Reprompt']);
  const incomingLogin = readCipherProp<CipherLogin | null>(cipherData, ['login', 'Login']);
  const incomingCard = readCipherProp<CipherCard | null>(cipherData, ['card', 'Card']);
  const incomingIdentity = readCipherProp<CipherIdentity | null>(cipherData, ['identity', 'Identity']);
  const incomingSecureNote = readCipherProp<CipherSecureNote | null>(cipherData, ['secureNote', 'SecureNote']);
  const incomingSshKey = readCipherProp<CipherSshKey | null>(cipherData, ['sshKey', 'SshKey']);
  const incomingBankAccount = readCipherProp<CipherBankAccount | null>(cipherData, ['bankAccount', 'BankAccount']);
  const incomingDriversLicense = readCipherProp<CipherDriversLicense | null>(cipherData, ['driversLicense', 'DriversLicense']);
  const incomingPassport = readCipherProp<CipherPassport | null>(cipherData, ['passport', 'Passport']);
  const incomingPasswordHistory = readCipherProp<PasswordHistory[] | null>(cipherData, ['passwordHistory', 'PasswordHistory']);
  const preserveRevisionDate =
    shouldPreserveRepairableCipherUris(request)
    && (body.preserveRevisionDate === true || cipherData.preserveRevisionDate === true);

  if (incomingKey.present && !shouldAcceptCipherKey(incomingKey.value)) {
    return errorResponse('Cipher key encryption is not supported by this server. Resync the client and try again.', 400);
  }

  // editfix2: no lastKnownRevisionDate optimistic-concurrency guard.
  // It kept misreading legitimate single-user edits as stale
  // (snapshot/repair/re-wrap bumps move updated_at past the copy the
  // editor opened), so Web Vault showed the conflict toast and
  // official clients got "out of date" right after sync. Like the
  // official server, accept the edit; the exact-match CAS on the
  // server-read row at write time still prevents lost updates.

  const rawNextType = cipherData.type ?? cipherData.Type;
  if (rawNextType != null && (typeof rawNextType !== 'number'
    || !Number.isInteger(rawNextType) || rawNextType < 1 || rawNextType > 8)) {
    return errorResponse('Unsupported cipher type', 400);
  }
  const rawNextFavorite = cipherData.favorite ?? cipherData.Favorite;
  if (rawNextFavorite != null && typeof rawNextFavorite !== 'boolean') {
    return errorResponse('favorite must be a boolean', 400);
  }
  const updateScalarError = cipherScalarTypeError(incomingReprompt, incomingLogin);
  if (updateScalarError) return errorResponse(updateScalarError, 400);
  const updateArchivedError = cipherArchivedAtError(cipherData, existingCipher.archivedAt ?? null);
  if (updateArchivedError) return errorResponse(updateArchivedError, 400);
  // typefix: a client that does not carry newer cipher types (SSH
  // key and beyond) reports a downgraded type and/or omits (or nulls)
  // the typed payload. Refusing the whole edit made such items
  // uneditable right after sync; the merge below already preserves
  // the stored typed payload, so keep the stored type and payload
  // and let the rest of the edit land.
  // A legacy stored type outside 1-8 (99, fractional) is not a real
  // type to preserve: the incoming type (default 1) decides, and the
  // merge below keeps that type's stored payload instead of nulling
  // every typed payload.
  const existingTypeValid = Number.isInteger(existingCipher.type)
    && existingCipher.type >= 1 && existingCipher.type <= 8;
  // deep55440 B5: the typefix preserve below is only for an older
  // client reporting a downgraded type (< 5) for a newer item. A
  // client that names a DIFFERENT newer type (>= 5) means a real
  // conversion — silently keeping the stored type/payload while
  // reporting success would drop the payload it sent. Refuse like
  // the 1-4 conversion below.
  if (existingTypeValid && existingCipher.type >= 5
    && rawNextType != null && Number(rawNextType) >= 5
    && Number(rawNextType) !== existingCipher.type) {
    return errorResponse('Cipher type cannot be changed. Create a new item instead.', 400);
  }
  const nextType = !existingTypeValid
    ? (rawNextType == null ? 1 : Number(rawNextType))
    : existingCipher.type >= 5
      ? existingCipher.type
      : (rawNextType == null ? existingCipher.type : Number(rawNextType));
  // deep1440: types 1-4 do not convert into each other either; a type
  // change silently nulls the old typed payload below.
  if (existingTypeValid && nextType !== existingCipher.type) {
    return errorResponse('Cipher type cannot be changed. Create a new item instead.', 400);
  }
  if (existingCipher.key && incomingKey.present && !incomingKey.value) {
    return errorResponse('This item uses a per-item key and requires a newer client. Update the client and try again.', 400);
  }

  // Opaque passthrough: merge existing stored data with ALL incoming client fields.
  // Unknown/future fields from the client are preserved; server-controlled fields are protected.
  const {
    preserveRevisionDate: _preserveRevisionDate,
    PreserveRevisionDate: _pascalPreserveRevisionDate,
    lastKnownRevisionDate: _lastKnownRevisionDate,
    LastKnownRevisionDate: _pascalLastKnownRevisionDate,
    ...cipherDataWithoutFlags
  } = cipherData;
  const cipher: Cipher = {
    ...existingCipher,   // start with all existing stored data (including unknowns)
    ...cipherDataWithoutFlags, // overlay all client data (including new/unknown fields)
    // Server-controlled fields (never from client)
    id: existingCipher.id,
    userId: existingCipher.userId,
    type: nextType,
    // deep840 L4: normalize to boolean / 0|1 on every write path.
    favorite: !!(cipherData.favorite ?? cipherData.Favorite ?? existingCipher.favorite),
    reprompt: Number(incomingReprompt.value ?? existingCipher.reprompt) === 1 ? 1 : 0,
    createdAt: existingCipher.createdAt,
    updatedAt: preserveRevisionDate ? existingCipher.updatedAt : nextUpdatedAtAfter(existingCipher.updatedAt),
    archivedAt: readCipherArchivedAt(cipherData, existingCipher.archivedAt ?? null),
    deletedAt: existingCipher.deletedAt,
  };
  if (incomingKey.present) {
    const normalizedIncomingKey = normalizeCipherKeyForStorage(incomingKey.value);
    cipher.key = normalizedIncomingKey || normalizeCipherKeyForStorage(existingCipher.key);
  } else {
    cipher.key = normalizeCipherKeyForStorage(existingCipher.key);
  }
  cipher.login = nextType === 1 ? (incomingLogin.present ? (incomingLogin.value ?? null) : (existingCipher.login ?? null)) : null;
  // Sync omits SDK-incomplete fido2 credentials (null required
  // encrypted fields) so strict clients show the item; a client
  // edit-save then sends no credentials. Preserve the stored
  // incomplete ones instead of letting that save delete the
  // passkey. Web (which sees them) can still delete explicitly.
  if (nextType === 1 && cipher.login && !shouldPreserveRepairableCipherUris(request)) {
    const incomingCreds = (cipher.login as any).fido2Credentials;
    const existingCreds = (existingCipher.login as any)?.fido2Credentials;
    if ((!Array.isArray(incomingCreds) || incomingCreds.length === 0)
      && Array.isArray(existingCreds)
      && existingCreds.some((cred: any) => cred && typeof cred === 'object'
        && FIDO2_SDK_REQUIRED_ENCRYPTED_KEYS.some(
          (key) => !optionalEncStringWithin(cred[key], 10000)))) {
      (cipher.login as any).fido2Credentials = existingCreds;
    }
  }
  cipher.secureNote = nextType === 2 ? (incomingSecureNote.present ? (incomingSecureNote.value ?? null) : (existingCipher.secureNote ?? null)) : null;
  cipher.card = nextType === 3 ? (incomingCard.present ? (incomingCard.value ?? null) : (existingCipher.card ?? null)) : null;
  cipher.identity = nextType === 4 ? (incomingIdentity.present ? (incomingIdentity.value ?? null) : (existingCipher.identity ?? null)) : null;
  // typefix: an omitted or null typed payload on a type >= 5 item
  // preserves the stored one instead of dropping it.
  cipher.sshKey = nextType === 5 ? (incomingSshKey.value ?? existingCipher.sshKey ?? null) : null;
  cipher.bankAccount = nextType === 6 ? (incomingBankAccount.value ?? (existingCipher as any).bankAccount ?? null) : null;
  cipher.driversLicense = nextType === 7 ? (incomingDriversLicense.value ?? (existingCipher as any).driversLicense ?? null) : null;
  cipher.passport = nextType === 8 ? (incomingPassport.value ?? (existingCipher as any).passport ?? null) : null;
  if (incomingPasswordHistory.present) {
    cipher.passwordHistory = incomingPasswordHistory.value ?? null;
  }

  // Nullable fields use replacement semantics on this full-update endpoint.
  // Some clients omit cleared values, so merge fallback must not resurrect them.
  cipher.folderId = normalizeOptionalId(readNullableFullUpdateField<string>(cipherData, ['folderId', 'FolderId']));
  cipher.notes = readNullableFullUpdateField<string>(cipherData, ['notes', 'Notes']);
  // PascalCase-only name/data are the incoming values, not echoes of
  // the stored row the merge started from.
  if (cipherData.name === undefined && cipherData.Name !== undefined) {
    cipher.name = cipherData.Name;
  }
  if (cipherData.data === undefined && cipherData.Data !== undefined) {
    cipher.data = cipherData.Data;
  }
  cipher.fields = readNullableFullUpdateField<Cipher['fields']>(cipherData, ['fields', 'Fields']);
  // The SDK prefers data over individual fields. A full field-based save replaces the old blob.
  // deep3840: read name/data alias-aware (either spelling). A
  // PascalCase Name-only save used to keep the old sealed blob, so
  // the edit was swallowed by it; a camelCase name beside a new
  // PascalCase Data blob used to clear that new blob instead.
  const incomingName = getAliasedProp(cipherData, ['name', 'Name']);
  const incomingData = getAliasedProp(cipherData, ['data', 'Data']);
  if (incomingName.present && incomingName.value != null
    && (!incomingData.present || incomingData.value == null)
    && parseSealedCipherBlob(existingCipher.data, existingCipher.key)) {
    cipher.data = null;
  }
  stripSensitiveProofFields(cipher);
  normalizeCipherForStorage(cipher);
  // deep12240: an already-archived item keeps its stored stamp
  // verbatim (deep2880) — normalization canonicalizes/clamps, and
  // the lenient date parser even reads some legacy garbage as a
  // real date. Explicit null/empty already nulled it above and
  // still unarchives.
  if (existingCipher.archivedAt && cipher.archivedAt) {
    cipher.archivedAt = existingCipher.archivedAt;
    cipher.archivedDate = existingCipher.archivedAt;
  }
  // deep2400: preserveRevisionDate is for the web URI/checksum
  // repair only. The web header is self-asserted, so any other
  // content change still advances updatedAt like an ordinary edit.
  // deep2640: only a checksum-only change counts as URI repair.
  // Stripping whole uris would let a session bulk-rewrite autofill
  // URIs under the repair flag; uri/match must stay identical.
  // deep3120: detection no longer depends on the self-asserted
  // flag — a checksum-only change from any client neither advances
  // updatedAt nor burns the overwrite budget below, and a flagged
  // non-repair still advances like an ordinary edit.
  const checksumOnlyRepair = isUriChecksumOnlyChange(existingCipher, cipher)
    && cipherContentChanged(existingCipher, cipher);
  if (checksumOnlyRepair) {
    cipher.updatedAt = existingCipher.updatedAt;
  } else if (preserveRevisionDate) {
    cipher.updatedAt = nextUpdatedAtAfter(existingCipher.updatedAt);
  }
  const updateDataError = invalidCipherDataField(cipher, existingCipher.data);
  if (updateDataError) return errorResponse(updateDataError, 400);
  // deep2160: an incoming SSH payload that does not normalize to
  // valid key material is refused instead of silently keeping the
  // stored key (omitted/null still preserves it, per typefix).
  if (nextType === 5 && incomingSshKey.present && incomingSshKey.value != null && !cipher.sshKey) {
    return errorResponse('SSH key item is missing valid key material.', 400);
  }
  if (cipher.name == null && !parseSealedCipherBlob(cipher.data, cipher.key)) {
    return errorResponse('Cipher name is required', 400);
  }
  // deep43440 H2 echo exemption: stored cipher fields (and stored
  // attachment metadata, when the client echoes it) re-saved
  // verbatim stay editable; new/changed fields must be canonical.
  const storedForEcho = (cipherData.attachments || cipherData.Attachments || cipherData.attachments2 || cipherData.Attachments2)
    ? await storage.getAttachmentsByCipher(existingCipher.id)
    : [];
  const compatibilityError = validateCipherEncryptedFieldsForCompatibility(
    cipher, [existingCipher, storedForEcho]);
  if (compatibilityError) return errorResponse(compatibilityError, 400);
  const attachmentMetadataError = validateIncomingAttachmentMetadata(cipherData, storedForEcho);
  if (attachmentMetadataError) return errorResponse(attachmentMetadataError, 400);
  // deep960: same total-size precheck as import, before any budget
  // consumption or write, so an oversized item is refused up front.
  if (new TextEncoder().encode(JSON.stringify(cipher)).byteLength > LIMITS.request.cipherMaxTotalBytes) {
    return errorResponse(`Exceeds the maximum total size of ${LIMITS.request.cipherMaxTotalBytes} bytes.`, 400);
  }

  // Prevent referencing a folder owned by another user. deep2160:
  // echoing the stored (legacy dangling) folderId unchanged stays
  // allowed — only moving INTO a folder needs it to exist/be owned.
  if (cipher.folderId && cipher.folderId !== normalizeOptionalId(existingCipher.folderId)) {
    const folderOk = await verifyFolderOwnership(storage, cipher.folderId, userId);
    if (!folderOk) return errorResponse('Folder not found', 404);
  }

  // Embedded attachment fileName/key rewrites take the same proof as
  // the dedicated metadata endpoint; removing reprompt (stored 1 ->
  // anything else, either alias) takes it too. Without proof the
  // whole update is refused before anything is written. Every other
  // validation above runs first so an invalid update never burns a
  // one-time code. Proof may ride the flat body or beside a nested
  // Cipher object.
  const repromptRemoved = Number(existingCipher.reprompt) === 1
    && incomingReprompt.present
    && incomingReprompt.value !== null
    && incomingReprompt.value !== undefined
    && Number(incomingReprompt.value) !== 1;
  const { changed: attachmentMetadataChanged, snapshot: attachmentMetadataSnapshot } =
    await attachmentMetadataChangePending(storage, cipher.id, cipherData);
  // deep4080: a checksum repair riding an attachment metadata
  // rewrite is a real edit — advance updatedAt so clients caching
  // by cipher revisionDate pick up the new attachment name/key.
  if (checksumOnlyRepair && attachmentMetadataChanged) {
    cipher.updatedAt = nextUpdatedAtAfter(existingCipher.updatedAt);
  }
  // keyfix/itemfix2: official clients re-wrap the per-item key with
  // a fresh IV on every save, so its ciphertext differs on every
  // ordinary edit; the server cannot tell a re-wrap from a genuine
  // re-key. Retaining the stored key while accepting the incoming
  // content (the first keyfix) silently mismatched key and fields
  // whenever the content really was encrypted under a new key —
  // web expansion of a legacy sealed item generates a fresh key —
  // and the item then rendered nameless/empty. The incoming key is
  // therefore accepted together with its content, as on the
  // official server; a session can already overwrite or delete the
  // item, so this grants nothing new. Presented proof is still
  // verified, and a key change riding a reprompt removal or
  // attachment metadata rewrite still takes that proof. First-
  // setting a key on a keyless item stays session-only.
  const storedKey = normalizeCipherKeyForStorage(existingCipher.key);
  const incomingKeyNormalized = incomingKey.present
    ? normalizeCipherKeyForStorage(incomingKey.value)
    : storedKey;
  const proofPresented = [body.masterPasswordHash, body.MasterPasswordHash,
    cipherData.masterPasswordHash, cipherData.MasterPasswordHash]
    .some((value) => typeof value === 'string' && value.trim() !== '');
  const keyRewritten = incomingKey.present && incomingKeyNormalized !== storedKey
    && storedKey !== null;
  const keyRewriteNeedsProof = keyRewritten
    && (proofPresented || repromptRemoved || attachmentMetadataChanged);
  // deep1440: a full update that changes nothing writes nothing: no
  // updated_at churn, no revision bump, no overwrite-budget burn.
  if (!attachmentMetadataChanged && !repromptRemoved && !keyRewritten
    && incomingKeyNormalized === storedKey
    && (cipher.archivedAt ?? null) === (existingCipher.archivedAt ?? null)
    && !cipherContentChanged(existingCipher, cipher)) {
    const attachments = await storage.getAttachmentsByCipher(existingCipher.id, { completedOnly: true });
    return jsonResponse(cipherToResponse(
      existingCipher, attachments, cipherResponseOptionsForRequest(request)));
  }
  // deep4320: refuse archiving a trashed item before any budget is
  // consumed, so the refusal burns no allowance.
  const archiveTransition = !existingCipher.archivedAt && Boolean(cipher.archivedAt);
  if (archiveTransition && existingCipher.deletedAt) {
    return errorResponse('Cannot archive a deleted cipher', 400);
  }
  // deep4320: budget units this update actually consumed (an
  // over-budget consume increments nothing; a successful proof
  // clears its bucket). Refunded when the update then fails —
  // proof denied, CAS lost, or the write aborted (e.g. quota) —
  // so a failed edit burns no allowance, as in the Send update.
  const budgetReservations: Array<{
    key: string; windowSeconds: number; bucketKey?: string;
  }> = [];
  const refundUpdateBudgets = async (): Promise<void> => {
    for (const reservation of budgetReservations.splice(0)) {
      await new RateLimitService(env.DB).refundBudgetWithWindow(
        reservation.key, reservation.windowSeconds, 1, reservation.bucketKey
      ).catch(() => undefined);
    }
  };
  const pendingProofClears: Array<{
    key: string; windowSeconds: number; bucketKey?: string;
  }> = [];
  const settleClearedBudget = (bucketKey?: string): void => {
    for (let i = budgetReservations.length - 1; i >= 0; i -= 1) {
      if (budgetReservations[i].bucketKey === bucketKey) budgetReservations.splice(i, 1);
    }
  };
  // Abnormal-volume overwrite gate (see CIPHER_OVERWRITE_FREE_PER_HOUR):
  // counted when stored content actually moves, or on a pure key
  // change (deep3840, see the 'key' exclusion note above) — one
  // consume either way, so a content edit that also rekeys is not
  // charged twice and a checksum-only repair is not charged at all.
  // Counted after every other
  // validation so a refused update never burns allowance or a one-time
  // code. A limiter-store failure falls open to the ordinary gates: the
  // counter lives in the same D1 as the cipher write, so a store outage
  // fails the write itself, and refusing every ordinary edit on a
  // counter hiccup would break official clients for no security gain.
  const overwriteBudgetKey = `${userId}:cipher-overwrite`;
  let bulkOverwrite = false;
  let overwriteBucketKey: string | undefined;
  // deep2640: the web auto-repair of missing uriChecksums must not
  // eat the overwrite allowance (20+ legacy items would interrupt
  // repair and then block normal edits for the hour).
  const keyChanged = normalizeCipherKeyForStorage(cipher.key) !== storedKey;
  if (!checksumOnlyRepair && (keyChanged || cipherContentChanged(existingCipher, cipher))) {
    try {
      const allowance = await new RateLimitService(env.DB).consumeBudgetWithWindow(
        overwriteBudgetKey, CIPHER_OVERWRITE_FREE_PER_HOUR, CIPHER_OVERWRITE_WINDOW_SECONDS
      );
      bulkOverwrite = !allowance.allowed;
      overwriteBucketKey = allowance.bucketKey;
      if (allowance.allowed) {
        budgetReservations.push({
          key: overwriteBudgetKey,
          windowSeconds: CIPHER_OVERWRITE_WINDOW_SECONDS,
          bucketKey: allowance.bucketKey,
        });
      }
    } catch {
      bulkOverwrite = false;
    }
  }
  // Archiving through this full update (archivedAt null -> timestamp, via
  // any alias) draws on the same bulk move/archive/soft-delete budget as
  // the dedicated archive endpoints (deep360 #32): without this, a stolen
  // session could archive the whole vault item by item through PUT,
  // bypassing the 20/hour allowance entirely. Already-archived echoes
  // (including a changed archive timestamp) and unarchiving (the undo
  // direction) stay free, matching the dedicated endpoints. The budget
  // is consumed here, after every other validation, and an over-budget
  // archive joins the single proof below so one one-time code covers
  // every sensitive part of the update.
  const bulkBudgetKey = `${userId}:cipher-bulk`;
  let bulkArchive = false;
  let bulkBucketKey: string | undefined;
  if (archiveTransition) {
    try {
      const allowance = await new RateLimitService(env.DB).consumeStrictBudgetWithWindow(
        bulkBudgetKey, CIPHER_BULK_FREE_PER_HOUR, CIPHER_BULK_WINDOW_SECONDS, 1
      );
      bulkArchive = !allowance.allowed;
      bulkBucketKey = allowance.bucketKey;
      if (allowance.allowed) {
        budgetReservations.push({
          key: bulkBudgetKey,
          windowSeconds: CIPHER_BULK_WINDOW_SECONDS,
          bucketKey: allowance.bucketKey,
        });
      }
    } catch {
      // Limiter-store failure falls open, as with the other budgets: the
      // counter lives in the same D1 as the cipher write itself.
      bulkArchive = false;
    }
  }
  // deep3240: a folderId change through this full update draws on
  // the same bulk-move budget as the dedicated bulk-move endpoint
  // (like archiveTransition above); echoing the stored folder is free.
  const folderMoveTransition = normalizeOptionalId(existingCipher.folderId) !== cipher.folderId;
  let bulkMove = false;
  let bulkMoveBucketKey: string | undefined;
  if (folderMoveTransition) {
    try {
      const allowance = await new RateLimitService(env.DB).consumeStrictBudgetWithWindow(
        bulkBudgetKey, CIPHER_BULK_FREE_PER_HOUR, CIPHER_BULK_WINDOW_SECONDS, 1
      );
      bulkMove = !allowance.allowed;
      bulkMoveBucketKey = allowance.bucketKey;
      if (allowance.allowed) {
        budgetReservations.push({
          key: bulkBudgetKey,
          windowSeconds: CIPHER_BULK_WINDOW_SECONDS,
          bucketKey: allowance.bucketKey,
        });
      }
    } catch {
      bulkMove = false;
    }
  }
  // deep55440 B4: a favorite flip through this full update draws
  // on the same bulk budget as the partial endpoint (deep49440
  // B2); looping full updates could otherwise favorite-scramble
  // the whole vault session-only. Echoing the stored flag is free.
  const favoriteTransition = !!cipher.favorite !== !!existingCipher.favorite;
  let bulkFavorite = false;
  let bulkFavoriteBucketKey: string | undefined;
  if (favoriteTransition) {
    try {
      const allowance = await new RateLimitService(env.DB).consumeStrictBudgetWithWindow(
        bulkBudgetKey, CIPHER_BULK_FREE_PER_HOUR, CIPHER_BULK_WINDOW_SECONDS, 1
      );
      bulkFavorite = !allowance.allowed;
      bulkFavoriteBucketKey = allowance.bucketKey;
      if (allowance.allowed) {
        budgetReservations.push({
          key: bulkBudgetKey,
          windowSeconds: CIPHER_BULK_WINDOW_SECONDS,
          bucketKey: allowance.bucketKey,
        });
      }
    } catch {
      bulkFavorite = false;
    }
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  if (repromptRemoved || keyRewriteNeedsProof || attachmentMetadataChanged || bulkOverwrite || bulkArchive || bulkMove || bulkFavorite) {
    // alerts6 (#131): body/cipherData were already validated as plain
    // objects above, so the conditional spreads were useless.
    const proofBody = { ...body, ...cipherData };
    const denied = await verifySensitiveOperationProof(
      env, storage, userId, proofBody,
      cipherUpdateProofWording(repromptRemoved, keyRewriteNeedsProof, attachmentMetadataChanged, bulkOverwrite, bulkArchive, bulkMove, bulkFavorite),
      stepUpResult
    );
    if (denied) {
      await refundUpdateBudgets();
      return attachRotatedRecoveryCode(denied, stepUpResult);
    }
    // closeout3: proof clears are deferred until the write lands
    // (below, after cipherStored); a failed CAS/quota write must
    // not hand out a free allowance block.
    if (bulkOverwrite) {
      pendingProofClears.push({
        key: overwriteBudgetKey,
        windowSeconds: CIPHER_OVERWRITE_WINDOW_SECONDS,
        bucketKey: overwriteBucketKey,
      });
    }
    if (bulkArchive) {
      pendingProofClears.push({
        key: bulkBudgetKey, windowSeconds: CIPHER_BULK_WINDOW_SECONDS,
        bucketKey: bulkBucketKey,
      });
    }
    if (bulkMove) {
      pendingProofClears.push({
        key: bulkBudgetKey, windowSeconds: CIPHER_BULK_WINDOW_SECONDS,
        bucketKey: bulkMoveBucketKey,
      });
    }
    if (bulkFavorite) {
      pendingProofClears.push({
        key: bulkBudgetKey, windowSeconds: CIPHER_BULK_WINDOW_SECONDS,
        bucketKey: bulkFavoriteBucketKey,
      });
    }
  }

  let cipherStored: boolean;
  try {
    cipherStored = await storage.updateCipherIfUnchanged(cipher, existingCipher.updatedAt);
  } catch (error) {
    // The write aborted (e.g. vault-data quota): nothing landed,
    // so the consumed allowance goes back before rethrowing.
    await refundUpdateBudgets();
    throw error;
  }
  if (!cipherStored) {
    await refundUpdateBudgets();
    return attachRotatedRecoveryCode(
      errorResponse('The client copy of this cipher is out of date. Resync the client and try again.', 400),
      stepUpResult
    );
  }
  // closeout3: the write landed; now settle the deferred proof clears.
  for (const clear of pendingProofClears) {
    try {
      await new RateLimitService(env.DB).clearBudgetWithWindow(
        clear.key, clear.windowSeconds, clear.bucketKey);
      settleClearedBudget(clear.bucketKey);
    } catch {
      // Allowance stays exhausted; the next overwrite proves again.
    }
  }
  // Rejected updates must not modify attachment metadata either.
  // deep23040: the cipher row already landed above, so a metadata
  // sync throw must still bump the revision (and notify) before it
  // propagates — otherwise other clients keep the stale copy until
  // an unrelated write. The throw itself is never swallowed into a
  // success response; a bump failure only surfaces when the metadata
  // sync itself succeeded (the original error wins otherwise).
  let revisionDate = '';
  let attachmentMetadataFailed = false;
  try {
    const attachmentMetadataStored = await syncIncomingAttachmentMetadata(
      storage, cipher.id, cipherData, userId, attachmentMetadataSnapshot);
    if (!attachmentMetadataStored) {
      // A CAS-skipped metadata write must not echo back as if stored:
      // drop the embedded copy so the response carries the DB values.
      delete (cipher as any).attachments;
      delete (cipher as any).attachments2;
      delete (cipher as any).Attachments;
      delete (cipher as any).Attachments2;
    }
  } catch (error) {
    attachmentMetadataFailed = true;
    throw error;
  } finally {
    try {
      revisionDate = await storage.updateRevisionDate(userId);
      notifyVaultSyncForRequest(request, env, userId, revisionDate);
      notifyCipherUpdateForRequest(request, env, cipher, revisionDate);
    } catch (error) {
      if (!attachmentMetadataFailed) throw error;
    }
  }
  const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
  const responseOptions = cipherResponseOptionsForRequest(request);

  return attachRotatedRecoveryCode(jsonResponse(
    cipherToResponse(cipher, attachments, responseOptions)
  ), stepUpResult);
}

// DELETE /api/ciphers/:id
export async function handleDeleteCipher(
  request: Request,
  env: Env,
  userId: string,
  id: string,
  // Compat DELETE already read the cipher to decide idempotence;
  // re-reading it here cost the official client another remote
  // round trip on every delete.
  prefetchedCipher?: Cipher
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = prefetchedCipher ?? await storage.getCipherForDelete(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  // Single-item soft delete counts toward the bulk volume budget
  // (deep360 #32); re-trashing an already-trashed item is a no-op and
  // neither burns allowance nor demands proof.
  const stepUpResult: TwoFactorStepUpResult = {};
  // deep1320: re-trashing an already-trashed item is a true no-op:
  // no write, no revision bump, no duplicate audit event.
  if (cipher.deletedAt) {
    const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
    return jsonResponse(cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request)));
  }
  const attachmentsPromise = storage.getAttachmentsByCipher(cipher.id, { completedOnly: true }).catch(() => []);
  const budgetReservation: BulkBudgetReservation = { units: 0 };
  {
    const denied = await bulkCipherBudgetGate(
      env, storage, userId, await readOptionalJsonBody(request), 1,
      { action: 'Deleting vault items to the trash', webVaultHint: 'delete vault items to the trash' },
      stepUpResult, budgetReservation
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  // Soft delete: CAS save + revision bump + audit insert in ONE
  // batch round trip (was three sequential remote trips; the
  // official client's delete sat at ten-plus seconds over a
  // high-latency D1). Budget/step-up checks above are unchanged.
  const expectedUpdatedAt = cipher.updatedAt;
  cipher.deletedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  cipher.updatedAt = cipher.deletedAt;
  syncCipherComputedAliases(cipher);
  let saved: boolean;
  let revisionDate: string | null;
  if ((cipher as any).__corruptCipherData) {
    // deep4800: corrupt-data row — column-only trash, data untouched.
    saved = await storage.softDeleteCorruptCipher(id, userId, expectedUpdatedAt, cipher.deletedAt);
    if (!saved) {
      await refundBulkBudget(env, userId, budgetReservation, 0);
      return cipherCasFailureResponse(storage, id, userId);
    }
    revisionDate = await storage.bumpRevisionAndAudit(
      userId,
      cipherAuditLog(request, userId, 'cipher.delete.soft', { id: cipher.id, type: cipher.type, folderId: cipher.folderId ?? null })
    );
    await settleBulkBudgetClear(env, userId, budgetReservation);
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyCipherDeleteForRequest(request, env, cipher, revisionDate);
    await maybePruneAuditLogsAfterWrite(storage);
    return attachRotatedRecoveryCode(jsonResponse(
      cipherToResponse(cipher, await attachmentsPromise, cipherResponseOptionsForRequest(request))
    ), stepUpResult);
  }
  try {
    ({ saved, revisionDate } = await storage.softDeleteCipherWithRevisionAndAudit(
      cipher,
      expectedUpdatedAt,
      cipherAuditLog(request, userId, 'cipher.delete.soft', {
        id: cipher.id,
        type: cipher.type,
        folderId: cipher.folderId ?? null,
      })
    ));
  } catch (error) {
    await refundBulkBudget(env, userId, budgetReservation, 0);
    throw error;
  }
  if (!saved || !revisionDate) {
    if (!saved) await refundBulkBudget(env, userId, budgetReservation, 0);
    return cipherCasFailureResponse(storage, id, userId);
  }
  await settleBulkBudgetClear(env, userId, budgetReservation);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherDeleteForRequest(request, env, cipher, revisionDate);
  await maybePruneAuditLogsAfterWrite(storage);

  // deep1440: same attachments口径 as the re-trash no-op above.
  return attachRotatedRecoveryCode(jsonResponse(
    cipherToResponse(cipher, await attachmentsPromise, cipherResponseOptionsForRequest(request))
  ), stepUpResult);
}

// Permanent delete removes rows before blobs: if the row delete fails,
// the cipher and its attachments are still fully intact and the delete
// can be retried. The reverse order could strand a live cipher whose
// attachment blobs are already gone. Blob keys are captured first
// because deleting the cipher row cascades to attachment rows.
interface CapturedAttachmentBlobs {
  attachmentIds: string[];
  blobKeys: string[];
}

async function captureAttachmentBlobsByCipher(
  storage: StorageService,
  cipherIds: string[]
): Promise<Map<string, CapturedAttachmentBlobs>> {
  const byCipher = await storage.getAttachmentsByCipherIds(cipherIds);
  const captured = new Map<string, CapturedAttachmentBlobs>();
  for (const [cipherId, attachments] of byCipher.entries()) {
    // deep21840: a legacy row whose cipher/attachment id is not a
    // legal blob-key segment must not poison the whole permanent
    // delete / trash purge batch — its row still deletes, only the
    // (unaddressable) blob is skipped for orphan reconciliation.
    const blobKeys: string[] = [];
    for (const attachment of attachments) {
      try {
        blobKeys.push(getAttachmentObjectKey(cipherId, attachment.id));
      } catch {
        console.warn('Permanent cipher delete skipped an attachment blob with an invalid key segment');
      }
    }
    captured.set(cipherId, {
      attachmentIds: attachments.map((attachment) => attachment.id),
      blobKeys,
    });
  }
  return captured;
}

function mergeCapturedAttachmentBlobs(
  byCipher: Map<string, CapturedAttachmentBlobs>,
  cipherIds: string[]
): CapturedAttachmentBlobs {
  const attachmentIds: string[] = [];
  const blobKeys: string[] = [];
  for (const cipherId of cipherIds) {
    const captured = byCipher.get(cipherId);
    if (!captured) continue;
    attachmentIds.push(...captured.attachmentIds);
    blobKeys.push(...captured.blobKeys);
  }
  return { attachmentIds, blobKeys };
}

async function deleteCapturedAttachmentBlobs(
  env: Env,
  storage: StorageService,
  captured: CapturedAttachmentBlobs
): Promise<void> {
  // closeout3: rows with no blob key (legacy/pending residue) must
  // still be deleted; only a fully empty capture may early-return.
  if (!captured.blobKeys.length && !captured.attachmentIds.length) return;
  // Attachment rows normally cascade with the cipher row; delete any
  // survivors explicitly so no row points at a removed blob.
  await storage.bulkDeleteAttachmentsByIds(captured.attachmentIds);
  let failures = 0;
  const concurrency = Math.max(1, LIMITS.performance.attachmentDeleteConcurrency);
  for (let i = 0; i < captured.blobKeys.length; i += concurrency) {
    const chunk = captured.blobKeys.slice(i, i + concurrency);
    const results = await Promise.allSettled(chunk.map((key) => deleteBlobObject(env, key)));
    failures += results.filter((result) => result.status === 'rejected').length;
  }
  if (failures) {
    // Rows are already gone; an orphaned blob is recoverable by storage
    // cleanup, failing the request now would only misreport the delete.
    console.warn(`Permanent cipher delete left ${failures} orphaned attachment blob(s)`);
  }
}

// DELETE /api/ciphers/:id (compat mode)
// DELETE always soft-deletes only. A retry after a lost response, or a
// stale second device deleting again, must never escalate to permanent
// deletion; permanent delete is only via the dedicated endpoints and
// only for items already in the trash.
export async function handleDeleteCipherCompat(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForDelete(id, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  // deep3000: delegate unconditionally — handleDeleteCipher's
  // already-trashed no-op returns the real attachment list, this
  // shortcut returned an empty one.
  return handleDeleteCipher(request, env, userId, id, cipher);
}

const PERMANENT_DELETE_WORDING = {
  action: 'Permanent deletion',
  webVaultHint: 'permanently delete items from the trash',
};

// DELETE /api/ciphers/:id (permanent)
// Irreversible destruction takes master-password + step-up proof; a
// session alone (official clients included) is refused with guidance.
// Soft delete and restore stay session-only.
export async function handlePermanentDeleteCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForDelete(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (!cipher.deletedAt) {
    return errorResponse('Cipher must be in the trash before permanent deletion', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const denied = await verifySensitiveOperationProof(
    env, storage, userId, await readOptionalJsonBody(request), PERMANENT_DELETE_WORDING, stepUpResult
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  const capturedByCipher = await captureAttachmentBlobsByCipher(storage, [id]);
  // Conditional delete: the trashed predicate (pinned to the exact
  // deletedAt read above) is re-evaluated inside the DELETE, so a
  // restore racing this request wins and the live cipher — and its
  // attachment blobs — survive untouched.
  const deleted = await storage.deleteCipher(id, userId, {
    onlyTrashed: true,
    expectedDeletedAt: cipher.deletedAt,
  });
  if (!deleted) {
    return attachRotatedRecoveryCode(errorResponse('Cipher is no longer in the trash', 409), stepUpResult);
  }
  await deleteCapturedAttachmentBlobs(env, storage, mergeCapturedAttachmentBlobs(capturedByCipher, [id]));
  const revisionDate = await storage.bumpRevisionAndAudit(
    userId,
    cipherAuditLog(request, userId, 'cipher.delete.permanent', {
      id,
      type: cipher.type,
      folderId: cipher.folderId ?? null,
    })
  );
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherDeleteForRequest(request, env, cipher, revisionDate);
  await maybePruneAuditLogsAfterWrite(storage);

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}

// deep6240: single-item restore/archive/unarchive must reach a
// corrupt-data row (getCipherForUser answers 404 for it forever,
// like delete before deep4800). The stub from getCipherForDelete
// carries only columns, so these filing actions write columns
// directly with an updated_at CAS and never feed the stub into a
// full saveCipher that would overwrite the stored data payload.
async function corruptCipherColumnUpdate(
  env: Env,
  sql: string,
  binds: unknown[]
): Promise<boolean> {
  const result = await env.DB.prepare(sql).bind(...binds).run();
  return Number(result.meta?.changes ?? 0) >= 1;
}

// PUT /api/ciphers/:id/restore
export async function handleRestoreCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForDelete(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  // deep840 L1: restoring a live item is an idempotent no-op.
  if (!cipher.deletedAt) {
    const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
    return jsonResponse(cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request)));
  }
  const expectedUpdatedAt = cipher.updatedAt;
  cipher.deletedAt = null;
  cipher.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  syncCipherComputedAliases(cipher);
  const restoreStored = (cipher as any).__corruptCipherData
    ? await corruptCipherColumnUpdate(
      env,
      'UPDATE ciphers SET deleted_at = NULL, updated_at = ? WHERE id = ? AND user_id = ? AND updated_at = ?',
      [cipher.updatedAt, id, userId, expectedUpdatedAt]
    )
    : await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt });
  if (!restoreStored) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
  return jsonResponse(
    cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
  );
}

// PUT /api/ciphers/:id/partial - Update only favorite/folderId
export async function handlePartialUpdateCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep20640: like restore/archive, a corrupt-data row must be
  // reachable for filing (folder/favorite); getCipherForUser 404ed
  // it forever. The stub carries only columns — the save below
  // writes columns directly for it, never a full saveCipher.
  const cipher = await storage.getCipherForDelete(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  const expectedUpdatedAt = cipher.updatedAt;

  let body: { folderId?: string | null; favorite?: boolean };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  if (hasUnsupportedOrganizationScope(body)) {
    return unsupportedResponse(ORGANIZATION_SCOPE_UNSUPPORTED);
  }
  // deep117840: snake_case folder_id was silently ignored, so the
  // client believed the item moved while it stayed put (fail-open).
  // Reject it outright instead of folding it into effect.
  // deep122640 B2 + deep125040: every separator/case variant of
  // folderId/favorite (folder-id, FOLDER_ID, FOLDERID, fav_orite,
  // FAVORITE, ...) takes the same 400, before any budget or
  // proof is spent.
  const partialVariant = Object.keys(body).find((key) =>
    key !== 'folderId' && key !== 'FolderId'
    && key !== 'favorite' && key !== 'Favorite'
    && (normalizedCipherFieldKey(key) === 'folderid'
      || normalizedCipherFieldKey(key) === 'favorite'));
  if (partialVariant) {
    return errorResponse(`Unsupported field: ${partialVariant}`, 400);
  }
  if (body.favorite !== undefined && typeof body.favorite !== 'boolean') {
    return errorResponse('favorite must be a boolean', 400);
  }
  if (body.folderId !== undefined && body.folderId !== null && typeof body.folderId !== 'string') {
    return errorResponse('folderId must be a string or null', 400);
  }

  // deep2400: PascalCase aliases mean the same partial update, not
  // a silent no-op success. deep2520: an alias with an illegal type,
  // or both spellings disagreeing, is a 400 — not a silent ignore
  // of the half the client meant.
  const rawBody = body as Record<string, unknown>;
  if (rawBody.Favorite !== undefined && typeof rawBody.Favorite !== 'boolean') {
    return errorResponse('Favorite must be a boolean', 400);
  }
  if (rawBody.FolderId !== undefined && rawBody.FolderId !== null
    && typeof rawBody.FolderId !== 'string') {
    return errorResponse('FolderId must be a string or null', 400);
  }
  if (body.favorite !== undefined && rawBody.Favorite !== undefined
    && body.favorite !== rawBody.Favorite) {
    return errorResponse('favorite and Favorite disagree', 400);
  }
  if (body.folderId !== undefined && rawBody.FolderId !== undefined
    && normalizeOptionalId(body.folderId) !== normalizeOptionalId(rawBody.FolderId as string | null)) {
    return errorResponse('folderId and FolderId disagree', 400);
  }
  if (body.favorite === undefined && typeof rawBody.Favorite === 'boolean') body.favorite = rawBody.Favorite;
  if (body.folderId === undefined && (typeof rawBody.FolderId === 'string' || rawBody.FolderId === null)) {
    body.folderId = rawBody.FolderId as string | null;
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const budgetReservation: BulkBudgetReservation = { units: 0 };
  const originalFolderId = normalizeOptionalId(cipher.folderId);
  const originalFavorite = !!cipher.favorite;
  // deep1320: trashed items cannot be moved (bulk move already
  // excludes them); a same-folder no-op stays allowed.
  if (body?.folderId !== undefined && cipher.deletedAt
    && originalFolderId !== normalizeOptionalId(body.folderId)) {
    return errorResponse('Trashed items cannot be moved', 400);
  }
  // deep1680: same for favorite — a trashed item is read-only until
  // restored; echoing the stored flag stays a no-op.
  if (body?.favorite !== undefined && cipher.deletedAt
    && body.favorite !== originalFavorite) {
    return errorResponse('Trashed items cannot be favorited', 400);
  }
  if (body?.folderId !== undefined) {
    const folderId = normalizeOptionalId(body.folderId);
    if (folderId && folderId !== originalFolderId) {
      const folderOk = await verifyFolderOwnership(storage, folderId, userId);
      if (!folderOk) return errorResponse('Folder not found', 404);
    }
    cipher.folderId = folderId;
  }
  if (body.favorite !== undefined) {
    cipher.favorite = body.favorite;
  }
  // deep49440 B2: a folder move counts toward the bulk volume
  // budget (deep360 #32), and so does an actual favorite flip —
  // looping the single-item partial endpoint could otherwise
  // favorite-scramble the whole vault session-only. Same-value
  // echoes count nothing, and move+favorite in one request count
  // once (one item changed, one unit), exactly like the bulk
  // operations count actually-affected items.
  const folderChanged = normalizeOptionalId(cipher.folderId) !== originalFolderId;
  const favoriteChanged = !!cipher.favorite !== originalFavorite;
  if (folderChanged || favoriteChanged) {
    const denied = await bulkCipherBudgetGate(
      env, storage, userId, body as Record<string, unknown>, 1,
      folderChanged
        ? { action: 'Moving vault items', webVaultHint: 'move vault items' }
        : { action: 'Changing vault item favorites', webVaultHint: 'change vault item favorites' },
      stepUpResult, budgetReservation
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }
  // deep1320: no-op partial update returns current state with real
  // attachments, without a write or revision bump.
  const partialChanged = normalizeOptionalId(cipher.folderId) !== originalFolderId
    || !!cipher.favorite !== originalFavorite;
  if (!partialChanged) {
    const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
    return attachRotatedRecoveryCode(jsonResponse(
      cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
    ), stepUpResult);
  }
  cipher.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  syncCipherComputedAliases(cipher);

  let partialStored: boolean;
  try {
    partialStored = (cipher as any).__corruptCipherData
      ? await corruptCipherColumnUpdate(
        env,
        // deep31440: same folder EXISTS guard as the CAS save — a
        // folder deleted after the ownership check must not leave
        // a dangling folder_id; echoing the stored folder (even a
        // legacy dangling one) stays allowed.
        'UPDATE ciphers SET folder_id = ?, favorite = ?, updated_at = ? WHERE id = ? AND user_id = ? AND updated_at = ? ' +
        'AND (? IS NULL OR folder_id IS ? OR EXISTS (SELECT 1 FROM folders WHERE id = ? AND user_id = ?))',
        [normalizeOptionalId(cipher.folderId), cipher.favorite ? 1 : 0,
          cipher.updatedAt, id, userId, expectedUpdatedAt,
          normalizeOptionalId(cipher.folderId), normalizeOptionalId(cipher.folderId),
          normalizeOptionalId(cipher.folderId), userId]
      )
      : await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt });
  } catch (error) {
    await refundBulkBudget(env, userId, budgetReservation, 0);
    throw error;
  }
  if (!partialStored) {
    await refundBulkBudget(env, userId, budgetReservation, 0);
    return attachRotatedRecoveryCode(await cipherCasFailureResponse(storage, id, userId), stepUpResult);
  }
  await settleBulkBudgetClear(env, userId, budgetReservation);
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
  return attachRotatedRecoveryCode(jsonResponse(
    cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
  ), stepUpResult);
}

// Bulk move/archive/soft-delete volume budget, same allowance and window
// as the content-overwrite gate above (20 items/hour): a stolen session
// must not be able to trash, archive away, or folder-scramble the whole
// vault in one (or a few chunked) session-only requests. The three bulk
// operations share one per-account budget counted in actually-affected
// owned items (no-ops — already in the target folder, already archived,
// already trashed, or not owned — neither burn allowance nor demand
// proof), so splitting across operations or requests cannot multiply the
// free volume. Past the allowance the whole batch takes the same
// master-password + step-up proof as permanent deletion; one proof covers
// the batch and resets the allowance. The id cap matches bulk permanent
// delete (20000) so a genuine bulk operation never needs chunking across
// single-use proof codes. Fixed-window boundary bursts can reach twice
// the allowance, as with the overwrite gate. Single-item move/archive/
// soft-delete draw on the SAME budget one item at a time (deep360 #32):
// looping the single-item endpoints cannot trash/archive/folder-scramble
// the whole vault session-only either — past 20/hour they take the same
// proof, and one proof resets the allowance for the next block. Bulk
// unarchive/restore (the undo directions) stay session-only.
const CIPHER_BULK_FREE_PER_HOUR = CIPHER_OVERWRITE_FREE_PER_HOUR;
const CIPHER_BULK_WINDOW_SECONDS = CIPHER_OVERWRITE_WINDOW_SECONDS;
const CIPHER_BULK_MAX_IDS = 20000;

// deep4320: units a gate call actually consumed, for refunding the
// part of the batch that did not change (or a CAS/quota failure).
// An over-budget consume increments nothing and a successful proof
// clears the bucket, so those paths leave units at 0.
interface BulkBudgetReservation {
  units: number;
  bucketKey?: string;
  // closeout3: proof succeeded over-budget; the allowance clear is
  // deferred until the write actually lands (settleBulkBudgetClear),
  // so a failed write does not hand out a free allowance block.
  pendingClearBucketKey?: string;
  proofCleared?: boolean;
}

async function settleBulkBudgetClear(
  env: Env, userId: string, reservation: BulkBudgetReservation
): Promise<void> {
  if (!reservation.proofCleared) return;
  reservation.proofCleared = false;
  try {
    await new RateLimitService(env.DB).clearBudgetWithWindow(
      `${userId}:cipher-bulk`, CIPHER_BULK_WINDOW_SECONDS,
      reservation.pendingClearBucketKey);
  } catch {
    // Allowance stays exhausted; the next bulk operation proves again.
  }
}

async function refundBulkBudget(
  env: Env,
  userId: string,
  reservation: BulkBudgetReservation,
  changed: number
): Promise<void> {
  if (changed > 0) await settleBulkBudgetClear(env, userId, reservation);
  const units = reservation.units - Math.max(0, changed);
  if (units <= 0) return;
  reservation.units = Math.max(0, changed);
  await new RateLimitService(env.DB).refundBudgetWithWindow(
    `${userId}:cipher-bulk`, CIPHER_BULK_WINDOW_SECONDS, units, reservation.bucketKey
  ).catch(() => undefined);
}

async function bulkCipherBudgetGate(
  env: Env,
  storage: StorageService,
  userId: string,
  body: Record<string, unknown>,
  affectedCount: number,
  wording: { action: string; webVaultHint: string },
  stepUpResult: TwoFactorStepUpResult,
  reservation?: BulkBudgetReservation
): Promise<Response | null> {
  if (affectedCount <= 0) return null;
  const budgetKey = `${userId}:cipher-bulk`;
  let overBudget = false;
  let allowanceBucketKey: string | undefined;
  try {
    const allowance = await new RateLimitService(env.DB).consumeStrictBudgetWithWindow(
      budgetKey, CIPHER_BULK_FREE_PER_HOUR, CIPHER_BULK_WINDOW_SECONDS, affectedCount
    );
    overBudget = !allowance.allowed;
    allowanceBucketKey = allowance.bucketKey;
    if (allowance.allowed && reservation) {
      reservation.units = affectedCount;
      reservation.bucketKey = allowance.bucketKey;
    }
  } catch {
    // Limiter-store failure falls open, as with the overwrite gate: the
    // counter lives in the same D1 as the cipher write itself.
    overBudget = false;
  }
  if (!overBudget) return null;
  const denied = await verifySensitiveOperationProof(env, storage, userId, body, wording, stepUpResult);
  if (denied) return denied;
  // closeout3: defer the allowance clear until the caller's write
  // lands (settleBulkBudgetClear / refundBulkBudget with changed>0).
  if (reservation) {
    reservation.proofCleared = true;
    reservation.pendingClearBucketKey = allowanceBucketKey;
  }
  return null;
}

// deep120240 batchB: a PascalCase Ids beside ids was silently
// ignored, so the batch acted on whichever list the client did
// not mean. Ids present must name the same set as ids (order
// and duplicates carry no meaning; parseBulkIds trims/dedups
// both), otherwise the request is a 400 before any budget or
// proof is spent. Ids alone still fails the ids check above it.
// deep122640 B2 + deep125040: separator/case variants of ids
// (i_ds, i-ds, I_DS, IDS, ...) take the same same-set check.
function bulkIdsAliasConflict(
  body: unknown, ids: string[], maxIds: number
): boolean {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  const record = body as Record<string, unknown>;
  const idSet = new Set(ids);
  for (const key of Object.keys(record)) {
    if (key === 'ids' || normalizedCipherFieldKey(key) !== 'ids') continue;
    const alias = parseBulkIds(record[key], maxIds);
    if (!alias || alias.length !== ids.length) return true;
    if (alias.some((id) => !idSet.has(id))) return true;
  }
  return false;
}

// POST/PUT /api/ciphers/move - Bulk move to folder
export async function handleBulkMoveCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[]; folderId?: string | null } & Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // deep117840: snake_case folder_id was silently ignored, so the
  // batch was unfiled (or left put) while the client believed it
  // moved to the named folder (fail-open). Reject, never fold.
  // deep120240 batchB + deep125040: separator/case variants
  // (folder-id, FOLDER_ID, FOLDERID) take the same rejection,
  // before any budget, proof or write.
  if (body && typeof body === 'object') {
    const folderVariant = Object.keys(body).find((key) =>
      key !== 'folderId' && key !== 'FolderId'
      && normalizedCipherFieldKey(key) === 'folderid');
    if (folderVariant) {
      return errorResponse(`Unsupported field: ${folderVariant}`, 400);
    }
  }

  const ids = parseBulkIds(body?.ids, CIPHER_BULK_MAX_IDS);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids, CIPHER_BULK_MAX_IDS)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  // deep2760: FolderId is the same bulk-move target, not a silent
  // null (which unfiled the whole batch); illegal types and
  // disagreeing spellings are 400, as in partial update.
  const rawBody = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  for (const key of ['folderId', 'FolderId']) {
    if (rawBody[key] !== undefined && rawBody[key] !== null && typeof rawBody[key] !== 'string') {
      return errorResponse(`${key} must be a string or null`, 400);
    }
  }
  if (rawBody.folderId !== undefined && rawBody.FolderId !== undefined
    && normalizeOptionalId(rawBody.folderId as string | null)
      !== normalizeOptionalId(rawBody.FolderId as string | null)) {
    return errorResponse('folderId and FolderId disagree', 400);
  }
  const folderId = normalizeOptionalId(
    rawBody.folderId !== undefined ? rawBody.folderId as string | null : rawBody.FolderId as string | null | undefined
  );
  if (folderId) {
    const folderOk = await verifyFolderOwnership(storage, folderId, userId);
    if (!folderOk) return errorResponse('Folder not found', 404);
  }

  const owned = await storage.getCiphersByIdsIncludingCorrupt(ids, userId);
  // deep1080: trashed items are not movable and must not burn the
  // bulk budget (or demand proof) for a no-visible-effect move.
  const affectedIds = owned
    .filter((cipher) => !cipher.deletedAt && normalizeOptionalId(cipher.folderId) !== folderId)
    .map((cipher) => cipher.id);
  const stepUpResult: TwoFactorStepUpResult = {};
  const budgetReservation: BulkBudgetReservation = { units: 0 };
  const denied = await bulkCipherBudgetGate(
    env, storage, userId, body, affectedIds.length,
    { action: 'Bulk-moving vault items', webVaultHint: 'bulk-move vault items' },
    stepUpResult, budgetReservation
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  if (affectedIds.length) {
    const changedOut = { changed: 0 };
    let revisionDate: string | null;
    try {
      revisionDate = await storage.bulkMoveCiphers(affectedIds, folderId, userId, changedOut);
    } catch (error) {
      await refundBulkBudget(env, userId, budgetReservation, changedOut.changed);
      throw error;
    }
    // deep4320: rows that vanished/were trashed/moved concurrently
    // did not change; their budget units go back.
    await refundBulkBudget(env, userId, budgetReservation, changedOut.changed);
    if (revisionDate) {
      notifyVaultSyncForRequest(request, env, userId, revisionDate);
    } else {
      // deep2640: every target vanished/was trashed between the read
      // and the write — fail loudly like single partial move instead
      // of a silent 204 the client reads as moved. Partial success
      // still returns 204 (official bulk contract).
      return attachRotatedRecoveryCode(errorResponse('Ciphers could not be moved', 409), stepUpResult);
    }
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}

async function buildCipherListResponse(
  request: Request,
  storage: StorageService,
  userId: string,
  ids: string[]
): Promise<Response> {
  // deep31440: corrupt-data rows keep their id/stub in bulk
  // responses (archive/unarchive/restore acted on them by column);
  // dropping them made the client read the item as vanished.
  const ciphers = await storage.getCiphersByIdsIncludingCorrupt(ids, userId);
  const attachmentsByCipher = await storage.getAttachmentsByCipherIds(
    ciphers.map((cipher) => cipher.id),
    { completedOnly: true }
  );
  // deep2160: same folder filtering as list/sync, and rows come
  // back in the caller's input order (deduplicated), not DB order.
  // deep2760: invalid-name folders are dropped like sync, so their
  // ciphers read as unfiled here too.
  const validFolderIds = new Set((await storage.getAllFolders(userId)).filter((folder) => isValidEncString(folder.name)).map((folder) => folder.id));
  const byId = new Map(ciphers.map((cipher) => [cipher.id, cipher]));
  const ordered = [...new Set(ids)].flatMap((id) => {
    const cipher = byId.get(id);
    return cipher ? [cipher] : [];
  });

  return jsonResponse({
    data: ordered.map((cipher) =>
      cipherToResponse(cipher, attachmentsByCipher.get(cipher.id) || [], {
        ...cipherResponseOptionsForRequest(request),
        validFolderIds,
      })
    ),
    object: 'list',
    continuationToken: null,
  });
}

function parseCipherIdList(body: { ids?: unknown }): string[] | null {
  return parseBulkIds(body?.ids, CIPHER_BULK_MAX_IDS);
}

// PUT/POST /api/ciphers/:id/archive
export async function handleArchiveCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForDelete(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (cipher.deletedAt) {
    return errorResponse('Cannot archive a deleted cipher', 400);
  }

  // Single-item archive counts toward the bulk volume budget
  // (deep360 #32); re-archiving an archived item is a no-op for the
  // budget. Proof may ride the optional JSON body.
  const stepUpResult: TwoFactorStepUpResult = {};
  const budgetReservation: BulkBudgetReservation = { units: 0 };
  if (!cipher.archivedAt) {
    const denied = await bulkCipherBudgetGate(
      env, storage, userId, await readOptionalJsonBody(request), 1,
      { action: 'Archiving vault items', webVaultHint: 'archive vault items' },
      stepUpResult, budgetReservation
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  if (cipher.archivedAt) {
    const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
    return attachRotatedRecoveryCode(jsonResponse(
      cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
    ), stepUpResult);
  }
  const expectedUpdatedAt = cipher.updatedAt;
  cipher.archivedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  cipher.updatedAt = cipher.archivedAt;
  // deep3840: archive touches only archivedAt/updatedAt (+ aliases).
  // Full normalizeCipherForStorage here could wipe a stored SSH or
  // other typed payload it does not recognize as valid, turning a
  // filing action into data loss.
  syncCipherComputedAliases(cipher);
  let archiveStored: boolean;
  try {
    archiveStored = (cipher as any).__corruptCipherData
      ? await corruptCipherColumnUpdate(
        env,
        'UPDATE ciphers SET archived_at = ?, updated_at = ? WHERE id = ? AND user_id = ? AND updated_at = ?',
        [cipher.archivedAt, cipher.updatedAt, id, userId, expectedUpdatedAt]
      )
      : await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt });
  } catch (error) {
    await refundBulkBudget(env, userId, budgetReservation, 0);
    throw error;
  }
  if (!archiveStored) {
    await refundBulkBudget(env, userId, budgetReservation, 0);
    return cipherCasFailureResponse(storage, id, userId);
  }
  await settleBulkBudgetClear(env, userId, budgetReservation);
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
  return attachRotatedRecoveryCode(jsonResponse(
    cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
  ), stepUpResult);
}

// PUT/POST /api/ciphers/:id/unarchive
export async function handleUnarchiveCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForDelete(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (cipher.deletedAt) {
    return errorResponse('Cannot unarchive a deleted cipher', 400);
  }

  if (!cipher.archivedAt) {
    const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
    return jsonResponse(cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request)));
  }
  const expectedUpdatedAt = cipher.updatedAt;
  cipher.archivedAt = null;
  cipher.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  // deep3840: unarchive touches only archivedAt/updatedAt
  // (+ aliases), as in handleArchiveCipher above.
  syncCipherComputedAliases(cipher);
  const unarchiveStored = (cipher as any).__corruptCipherData
    ? await corruptCipherColumnUpdate(
      env,
      'UPDATE ciphers SET archived_at = NULL, updated_at = ? WHERE id = ? AND user_id = ? AND updated_at = ?',
      [cipher.updatedAt, id, userId, expectedUpdatedAt]
    )
    : await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt });
  if (!unarchiveStored) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  const attachments = await storage.getAttachmentsByCipher(cipher.id, { completedOnly: true });
  return jsonResponse(
    cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
  );
}

// PUT/POST /api/ciphers/archive
export async function handleBulkArchiveCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: unknown } & Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids, CIPHER_BULK_MAX_IDS);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids, CIPHER_BULK_MAX_IDS)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  const owned = await storage.getCiphersByIdsIncludingCorrupt(ids, userId);
  const affectedIds = owned
    .filter((cipher) => !cipher.deletedAt && !cipher.archivedAt)
    .map((cipher) => cipher.id);
  const stepUpResult: TwoFactorStepUpResult = {};
  const budgetReservation: BulkBudgetReservation = { units: 0 };
  const denied = await bulkCipherBudgetGate(
    env, storage, userId, body, affectedIds.length,
    { action: 'Bulk-archiving vault items', webVaultHint: 'bulk-archive vault items' },
    stepUpResult, budgetReservation
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  if (affectedIds.length) {
    const changedOut = { changed: 0 };
    let revisionDate: string | null;
    try {
      revisionDate = await storage.bulkArchiveCiphers(affectedIds, userId, changedOut);
    } catch (error) {
      await refundBulkBudget(env, userId, budgetReservation, changedOut.changed);
      throw error;
    }
    await refundBulkBudget(env, userId, budgetReservation, changedOut.changed);
    if (revisionDate) {
      notifyVaultSyncForRequest(request, env, userId, revisionDate);
      notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
    } else if (changedOut.changed === 0) {
      // deep6000: every target changed concurrently between the
      // read and the write; fail loudly like bulk move instead of
      // a list response the client reads as archived. Partial
      // success keeps the official bulk contract.
      return attachRotatedRecoveryCode(errorResponse('Ciphers could not be archived', 409), stepUpResult);
    }
  }

  return attachRotatedRecoveryCode(
    await buildCipherListResponse(request, storage, userId, ids), stepUpResult
  );
}

// PUT/POST /api/ciphers/unarchive
export async function handleBulkUnarchiveCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: unknown };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseCipherIdList(body);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids, CIPHER_BULK_MAX_IDS)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  const revisionDate = await storage.bulkUnarchiveCiphers(ids, userId);
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  }

  return buildCipherListResponse(request, storage, userId, ids);
}

// POST /api/ciphers/delete - Bulk soft delete
export async function handleBulkDeleteCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] } & Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids, CIPHER_BULK_MAX_IDS);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids, CIPHER_BULK_MAX_IDS)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  const owned = await storage.getCiphersByIdsIncludingCorrupt(ids, userId);
  const affectedIds = owned
    .filter((cipher) => !cipher.deletedAt)
    .map((cipher) => cipher.id);
  const stepUpResult: TwoFactorStepUpResult = {};
  const budgetReservation: BulkBudgetReservation = { units: 0 };
  const denied = await bulkCipherBudgetGate(
    env, storage, userId, body, affectedIds.length,
    { action: 'Bulk-deleting vault items to the trash', webVaultHint: 'bulk-delete vault items to the trash' },
    stepUpResult, budgetReservation
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  if (affectedIds.length) {
    // Chunk updates + revision bump + audit insert share one batch.
    const changedOut = { changed: 0 };
    let revisionDate: string | null;
    try {
      revisionDate = await storage.bulkSoftDeleteCiphers(
        affectedIds,
        userId,
        cipherAuditLog(request, userId, 'cipher.delete.soft.bulk', {
          count: affectedIds.length,
          requestedCount: ids.length,
        }),
        changedOut
      );
    } catch (error) {
      await refundBulkBudget(env, userId, budgetReservation, changedOut.changed);
      throw error;
    }
    await refundBulkBudget(env, userId, budgetReservation, changedOut.changed);
    if (revisionDate) {
      notifyVaultSyncForRequest(request, env, userId, revisionDate);
      notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
      await maybePruneAuditLogsAfterWrite(storage);
    } else if (changedOut.changed === 0) {
      // deep6000: all targets landed nowhere (concurrent restore /
      // permanent delete); a bare 204 read as trashed. Partial
      // success still returns 204.
      return attachRotatedRecoveryCode(errorResponse('Ciphers could not be deleted', 409), stepUpResult);
    }
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}

// PUT /api/ciphers/restore (POST retained for older NodeWarden clients)
export async function handleBulkRestoreCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids, CIPHER_BULK_MAX_IDS);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids, CIPHER_BULK_MAX_IDS)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  const revisionDate = await storage.bulkRestoreCiphers(ids, userId);
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  }

  return buildCipherListResponse(request, storage, userId, ids);
}

// POST /api/ciphers/delete-permanent - Bulk permanent delete
export async function handleBulkPermanentDeleteCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // Higher cap than the chunked bulk ops: one proof covers the batch
  // and step-up codes are single-use, so this must not need chunking.
  const ids = parseBulkIds(body?.ids, 20000);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids, 20000)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  if (!ids.length) {
    return new Response(null, { status: 204 });
  }

  const ownedCiphers = await storage.getCiphersByIdsIncludingCorrupt(ids, userId);
  const ownedIds = ownedCiphers.filter((cipher) => cipher.deletedAt).map((cipher) => cipher.id);
  if (!ownedIds.length) {
    // Nothing trashed to destroy: a no-op never demands (or burns) proof.
    return new Response(null, { status: 204 });
  }
  // One proof covers the whole batch (step-up codes are single-use).
  const stepUpResult: TwoFactorStepUpResult = {};
  const denied = await verifySensitiveOperationProof(
    env, storage, userId, body as Record<string, unknown>, PERMANENT_DELETE_WORDING, stepUpResult
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  const capturedByCipher = await captureAttachmentBlobsByCipher(storage, ownedIds);
  // Conditional delete re-checks the trash state inside the DELETE;
  // ciphers restored after the read above are excluded from
  // deletedIds, so their rows and attachment blobs both survive.
  // deep4080: pin the exact trashed stamp read above (see repo).
  const expectedDeletedAtById = new Map(
    ownedCiphers.filter((cipher) => cipher.deletedAt).map((cipher) => [cipher.id, cipher.deletedAt as string])
  );
  const { deletedIds, revisionDate } = await storage.bulkDeleteCiphers(ownedIds, userId, { expectedDeletedAtById });
  await deleteCapturedAttachmentBlobs(env, storage, mergeCapturedAttachmentBlobs(capturedByCipher, deletedIds));
  // deep5280: every target was restored (or re-trashed under a new
  // stamp) between the read and the conditional delete, so nothing
  // was permanently deleted — a 204 here told the client the trash
  // was emptied while the items live on. Partial success keeps the
  // official bulk 204 contract below.
  if (!deletedIds.length) {
    return attachRotatedRecoveryCode(
      errorResponse('Items changed concurrently; retry', 409), stepUpResult);
  }
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
    await writeCipherAudit(storage, request, userId, 'cipher.delete.permanent.bulk', {
      count: deletedIds.length,
      requestedCount: ids.length,
    });
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}

// Trash retention: soft-deleted ciphers older than 30 days are purged
// permanently (rows first, then attachment blobs), bounded per sweep.
export const TRASH_RETENTION_DAYS = 30;
export async function purgeExpiredTrash(env: Env, now: Date = new Date()): Promise<number> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  // Never purge against a half-swapped database: rows deleted here would
  // be resurrected (or their blobs orphaned) by the restore swap. The
  // next scheduled sweep after the quiesce lifts drains the backlog.
  if (await isRestoreQuiesceActive(env.DB)) return 0;
  const cutoff = new Date(now.getTime() - TRASH_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  // deep1080: same trashed predicate as permanent delete (legacy JSON
  // deletedAt/deletedDate rows included), nonempty timestamps only.
  // deep2640: NULLIF so an empty-string column falls through to the
  // legacy JSON stamp (parse layer already reads it as trashed).
  const trashedAt = "COALESCE(CASE WHEN TRIM(deleted_at, char(9,10,13,32)) <> '' THEN deleted_at END, CASE WHEN json_valid(data) AND typeof(json_extract(data, '$.deletedAt')) = 'text' AND TRIM(json_extract(data, '$.deletedAt'), char(9,10,13,32)) <> '' THEN json_extract(data, '$.deletedAt') END, CASE WHEN json_valid(data) AND typeof(json_extract(data, '$.deletedDate')) = 'text' AND TRIM(json_extract(data, '$.deletedDate'), char(9,10,13,32)) <> '' THEN json_extract(data, '$.deletedDate') END)";
  // deep2160: only a text ISO-prefixed stamp can be purge-due; a
  // numeric/garbage deleted_at sorts before any cutoff string and
  // must never make a live row purge-eligible.
  const rows = await env.DB.prepare(
    `SELECT id, user_id FROM ciphers WHERE typeof(${trashedAt}) = 'text' AND (` +
    // Valid ISO only: an invalid calendar date (2026-99-99T...) sorts
    // before the cutoff lexically but must never purge.
    // deep20640: compare instants, not lexically — an offset stamp
    // (…T05:00:00+05:00) sorts after a Z cutoff it actually precedes.
    // GLOB + date() guards stay, so garbage/invalid-calendar stamps
    // still never purge; 'subsec' keeps millisecond precision.
    `(${trashedAt} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*' AND date(${trashedAt}) IS NOT NULL AND unixepoch(${trashedAt}, 'subsec') < unixepoch(?, 'subsec'))` +
    // Numeric epoch column (seconds or ms, stored as text by TEXT
    // affinity): purge once the epoch is past the cutoff.
    ` OR (${trashedAt} GLOB '[0-9]*' AND length(${trashedAt}) IN (10, 13) AND ${trashedAt} NOT GLOB '*[^0-9]*' ` +
    `AND (CASE WHEN length(${trashedAt}) <= 10 THEN CAST(${trashedAt} AS INTEGER) * 1000 ELSE CAST(${trashedAt} AS INTEGER) END) < unixepoch(?, 'subsec') * 1000)` +
    // deep23040: order the bounded batch by the same instant the due
    // predicate compares (offset ISO / epoch stamps sort wrong
    // lexically, so the oldest due rows could starve behind newer
    // ones batch after batch).
    `) ORDER BY (CASE WHEN ${trashedAt} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*' AND date(${trashedAt}) IS NOT NULL THEN unixepoch(${trashedAt}, 'subsec') * 1000 ` +
    `WHEN ${trashedAt} GLOB '[0-9]*' AND length(${trashedAt}) IN (10, 13) AND ${trashedAt} NOT GLOB '*[^0-9]*' ` +
    `THEN (CASE WHEN length(${trashedAt}) <= 10 THEN CAST(${trashedAt} AS INTEGER) * 1000 ELSE CAST(${trashedAt} AS INTEGER) END) END) ASC LIMIT 200`
  ).bind(cutoff, cutoff).all<{ id: string; user_id: string }>();
  const expired = rows.results ?? [];
  if (!expired.length) return 0;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const byUser = new Map<string, string[]>();
  for (const row of expired) {
    const list = byUser.get(row.user_id) ?? [];
    list.push(row.id);
    byUser.set(row.user_id, list);
  }
  let purged = 0;
  for (const [userId, ids] of byUser) {
    // Re-check the quiesce before every user batch, not only at
    // entry: a restore starting mid-purge must stop further row and
    // blob deletes (deep360 #9). Remaining batches drain next sweep.
    if (await isRestoreQuiesceActive(env.DB)) break;
    const capturedByCipher = await captureAttachmentBlobsByCipher(storage, ids);
    // The cutoff is re-evaluated inside the DELETE: an item restored
    // (or restored and re-trashed) after the sweep's SELECT no longer
    // matches and is left alone, blobs included.
    const { deletedIds, revisionDate } = await storage.bulkDeleteCiphers(ids, userId, {
      trashedBefore: cutoff,
    });
    // Rows are gone; if a restore started since, leave the blobs for
    // the orphan sweep rather than deleting keys the restored
    // instance may reference again.
    if (!(await isRestoreQuiesceActive(env.DB))) {
      await deleteCapturedAttachmentBlobs(env, storage, mergeCapturedAttachmentBlobs(capturedByCipher, deletedIds));
    }
    if (revisionDate) notifyUserCiphersSync(env, userId, revisionDate, null);
    purged += deletedIds.length;
  }
  return purged;
}
