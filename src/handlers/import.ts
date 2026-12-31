import { Env, Cipher, Folder, CipherType } from '../types';
import { notifyUserVaultSync } from '../durable/notifications-hub';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { enforceInstanceDailyLimit, refundInstanceDailyLimit } from '../services/ratelimit';
import { exceedsVaultDataQuota, exceedsVaultRowQuota, getUserVaultDataBytes, VAULT_DATA_QUOTA_ERROR, vaultDataRowBytes } from '../services/storage-quota';
import { errorResponse, jsonResponse } from '../utils/response';
import { readActingDeviceIdentifier } from '../utils/device';
import { LIMITS } from '../config/limits';
import { canonicalizeSealedCipherBlob } from '../../shared/cipher-blob';
import { cipherPayloadShapeError, epochDateMs, isValidEncString, nestedCipherAliasConflict, topLevelCipherAliasConflict, normalizeCipherForStorage, normalizeCipherLoginForStorage, normalizeCipherSshKeyForCompatibility, stripSensitiveProofFields, validateCipherEncryptedFieldsForCompatibility } from './ciphers';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { buildCipherData } from '../services/storage-cipher-repo';
import { isCanonicalEncString } from '../utils/canonical-base64';

// Bitwarden client import request format
interface CiphersImportRequest {
  ciphers: Array<{
    id?: string | null;
    type: number;
    name?: string | null;
    notes?: string | null;
    favorite?: boolean;
    reprompt?: number;
    sshKey?: any | null;
    bankAccount?: any | null;
    driversLicense?: any | null;
    passport?: any | null;
    key?: string | null;
    login?: {
      uris?: Array<{ uri: string | null; uriChecksum?: string | null; match?: number | null }> | null;
      username?: string | null;
      password?: string | null;
      totp?: string | null;
      autofillOnPageLoad?: boolean | null;
      httpAuthenticationEnabled?: boolean | null;
      uri?: string | null;
      passwordRevisionDate?: string | null;
      [key: string]: any;
    } | null;
    card?: {
      cardholderName?: string | null;
      brand?: string | null;
      number?: string | null;
      expMonth?: string | null;
      expYear?: string | null;
      code?: string | null;
    } | null;
    identity?: {
      title?: string | null;
      firstName?: string | null;
      middleName?: string | null;
      lastName?: string | null;
      address1?: string | null;
      address2?: string | null;
      address3?: string | null;
      city?: string | null;
      state?: string | null;
      postalCode?: string | null;
      country?: string | null;
      company?: string | null;
      email?: string | null;
      phone?: string | null;
      ssn?: string | null;
      username?: string | null;
      passportNumber?: string | null;
      licenseNumber?: string | null;
    } | null;
    secureNote?: { type: number } | null;
    fields?: Array<{
      name?: string | null;
      value?: string | null;
      type: number;
      linkedId?: number | null;
    }> | null;
    passwordHistory?: Array<{
      password: string;
      lastUsedDate: string;
    }> | null;
    [key: string]: any;
  }>;
  folders: Array<{
    name: string;
  }>;
  folderRelationships: Array<{
    key: number;   // cipher index
    value: number; // folder index
  }>;
}


class ImportStampChangedError extends Error {
  constructor() {
    super('Import refused: security stamp changed during import');
    this.name = 'ImportStampChangedError';
  }
}

function bindNull(v: any): any {
  return v === undefined ? null : v;
}

function isPlainRecord(value: unknown): value is Record<string, any> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

// deep3600: a `data` value shaped like a sealed cipher blob (a JSON
// object carrying format_version/wrapped_cek/envelope) that fails
// sealed validation is damaged sealed content, not arbitrary junk:
// importing the item by name alone would silently drop the sealed
// payload and report success. Arbitrary non-sealed `data` beside a
// valid name keeps the old discard behavior.
function looksLikeSealedCipherBlob(data: unknown): boolean {
  // The sealed shape sent as a bare object instead of its JSON string
  // is the same damaged sealed content, not junk to discard.
  if (isPlainRecord(data)) {
    return Object.prototype.hasOwnProperty.call(data, 'format_version')
      && Object.prototype.hasOwnProperty.call(data, 'wrapped_cek')
      && Object.prototype.hasOwnProperty.call(data, 'envelope');
  }
  if (typeof data !== 'string') return false;
  const trimmed = data.trim();
  if (!trimmed.startsWith('{')) return false;
  // deep5040: no substring precheck — an escaped key spelling
  // ("format\u005fversion") is the same sealed content after
  // JSON.parse, and the substring gate let it import by name alone,
  // silently dropping the sealed payload.
  try {
    const parsed = JSON.parse(trimmed);
    return isPlainRecord(parsed)
      && Object.prototype.hasOwnProperty.call(parsed, 'format_version')
      && Object.prototype.hasOwnProperty.call(parsed, 'wrapped_cek')
      && Object.prototype.hasOwnProperty.call(parsed, 'envelope');
  } catch {
    return false;
  }
}

// deep1200: imported ciphers are rebuilt from whitelists instead of
// spreading the request object. The old passthrough let unknown nested
// fields (login.custom, card.note, a top-level plaintext string, ...)
// ride into storage/sync/backups unchecked, because validation only
// covers the known encrypted fields. Only fields the sync format
// understands survive an import; anything else is dropped, never
// stored. Known fields keep their exact values (validation below
// still rejects plaintext in them, skipping the item).
function pickAliasedFields(source: any, keys: readonly string[]): Record<string, any> | null {
  if (!isPlainRecord(source)) return null;
  const out: Record<string, any> = {};
  for (const key of keys) {
    const alias = key.charAt(0).toUpperCase() + key.slice(1);
    out[key] = readAliasedImportProp(source, [key, alias]) ?? null;
  }
  return out;
}

const IMPORT_CARD_KEYS = ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code'] as const;
const IMPORT_IDENTITY_KEYS = [
  'title', 'firstName', 'middleName', 'lastName', 'address1', 'address2', 'address3',
  'city', 'state', 'postalCode', 'country', 'company', 'email', 'phone', 'ssn',
  'username', 'passportNumber', 'licenseNumber',
] as const;
const IMPORT_BANK_ACCOUNT_KEYS = [
  'bankName', 'nameOnAccount', 'accountType', 'accountNumber', 'routingNumber',
  'branchNumber', 'pin', 'swiftCode', 'iban', 'bankContactPhone',
] as const;
const IMPORT_DRIVERS_LICENSE_KEYS = [
  'firstName', 'middleName', 'lastName', 'dateOfBirth', 'licenseNumber',
  'issuingCountry', 'issuingState', 'issueDate', 'expirationDate',
  'issuingAuthority', 'licenseClass',
] as const;
const IMPORT_PASSPORT_KEYS = [
  'surname', 'givenName', 'dateOfBirth', 'sex', 'birthPlace', 'nationality',
  'issuingCountry', 'passportNumber', 'passportType',
  'nationalIdentificationNumber', 'issuingAuthority', 'issueDate', 'expirationDate',
] as const;
const IMPORT_FIDO2_KEYS = [
  'credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId',
  'counter', 'discoverable', 'userHandle', 'userName', 'rpName',
  'userDisplayName', 'creationDate',
] as const;

function readAliasedImportProp<T = unknown>(source: any, aliases: string[]): T | undefined {
  if (!source || typeof source !== 'object') return undefined;
  for (const key of aliases) {
    if (Object.prototype.hasOwnProperty.call(source, key)) {
      return source[key] as T;
    }
  }
  return undefined;
}

// Imported trash/archive state (Bitwarden deletedDate/archivedDate, or
// deletedAt/archivedAt aliases) is preserved in the deleted_at /
// archived_at columns instead of resurrecting the item as a normal
// vault entry. Unparseable values are ignored; a boolean true marker
// without a date uses the import time.
function normalizeImportedStateDate(value: unknown, now: string): string | null {
  // deep1080: clamp to [2000-01-01, now] — a far-future deletedDate
  // would pin the item in trash forever, a pre-epoch one would make
  // it instantly purge-eligible.
  const clamp = (date: Date): string | null => {
    if (Number.isNaN(date.getTime())) return null;
    const min = Date.UTC(2000, 0, 1);
    const max = Date.parse(now);
    return new Date(Math.min(Math.max(date.getTime(), min), max)).toISOString();
  };
  if (value === true) return now;
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return clamp(new Date(value >= 1_000_000_000_000 ? value : value * 1000));
  }
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.toLowerCase() === 'false' || trimmed === '0') return null;
  if (trimmed.toLowerCase() === 'true') return now;
  // Epoch digit strings use the same shape rule as the cipher paths
  // (epochDateMs): exactly 10 digits = seconds, 13 = milliseconds.
  // An 11/12-digit string is malformed, not a date to clamp into
  // range (Date.parse reads it as garbage/a bare year anyway).
  if (/^\d+$/.test(trimmed)) {
    const epochMs = epochDateMs(trimmed);
    return epochMs === null ? null : clamp(new Date(epochMs));
  }
  return clamp(new Date(trimmed));
}

// deep13440: a present-but-unparseable imported date is ignored by
// normalizeImportedStateDate (compatibility semantics unchanged),
// but the loss is reported via skippedNested instead of vanishing.
// Unset markers (null/false/''/'false'/'0'/0) and the boolean-true
// "use import time" marker are not malformed; parseable values
// that merely clamp into range are not either.
function isMalformedImportedDate(value: unknown): boolean {
  if (value == null || value === false || value === true) return false;
  if (typeof value === 'number') return !Number.isFinite(value) || value < 0;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    const lower = trimmed.toLowerCase();
    if (!trimmed || lower === 'false' || lower === '0' || lower === 'true') return false;
    if (/^\d+$/.test(trimmed)) return epochDateMs(trimmed) === null;
    return Number.isNaN(Date.parse(trimmed));
  }
  return true;
}

// deep14640: state/creation dates arrive under several aliases; a
// null first spelling must not shadow a real later one. Take the
// first non-null value, and flag when several non-null spellings
// normalize to different instants (the losers are reported via
// skippedNested instead of vanishing). Spellings that normalize
// alike (same instant, different format) are not a conflict.
function readImportedStateAlias(
  source: any, aliases: string[], now: string
): { value: unknown; conflict: boolean } {
  const present: unknown[] = [];
  if (source && typeof source === 'object') {
    for (const key of aliases) {
      if (Object.prototype.hasOwnProperty.call(source, key)
        && source[key] != null) {
        present.push(source[key]);
      }
    }
  }
  if (!present.length) return { value: undefined, conflict: false };
  const normalized = present.map((value) => normalizeImportedStateDate(value, now));
  return {
    value: present[0],
    conflict: normalized.some((value) => value !== normalized[0]),
  };
}

// deep14640: a nested plaintext date (fido2 creationDate, login
// passwordRevisionDate, passwordHistory lastUsedDate) that is
// present but not a parseable date string is dropped/nulled by
// normalization; report it via skippedNested. Empty string is an
// unset marker, not malformed.
function isMalformedNestedDate(value: unknown): boolean {
  if (value == null || value === '') return false;
  if (typeof value !== 'string') return true;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) return epochDateMs(trimmed) === null;
  return Number.isNaN(Date.parse(value));
}

// Nested plaintext dates: an epoch digit string in the epochDateMs
// shape (10/13 digits) converts to ISO; any other digit string is
// malformed (reported via isMalformedNestedDate) and nulled, never
// clamped into a plausible-looking date.
function normalizeImportedNestedDate(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    const epochMs = epochDateMs(trimmed);
    return epochMs === null ? null : new Date(epochMs).toISOString();
  }
  return Number.isNaN(Date.parse(value)) ? null : value;
}

function normalizeOptionalId(value: unknown): string | null {
  if (value == null) return null;
  const normalized = String(value).trim();
  return normalized ? normalized : null;
}

async function runBatchInChunks(db: D1Database, statements: D1PreparedStatement[], chunkSize: number): Promise<void> {
  for (let i = 0; i < statements.length; i += chunkSize) {
    const chunk = statements.slice(i, i + chunkSize);
    await db.batch(chunk);
  }
}

// Import idempotency: folder/cipher ids are derived deterministically
// from (userId, idempotency seed, kind, index) instead of
// random UUIDs, and inserts use ON CONFLICT(id) DO NOTHING. A retry of
// the same import after a partial failure (chunked batches are not one
// transaction) therefore re-inserts only the missing rows instead of
// doubling everything that already committed, and rows the user has
// since edited are never overwritten by the retry.
//
// The seed is the client's Idempotency-Key header bound to the
// payload hash when present (the web vault mints one per selected
// file + import options and reuses it on retry; a retry of the
// same payload derives the same ids, while the same key with a
// different payload imports instead of silently skipping).
// Without a header (official Bitwarden clients)
// the seed is a hash of the request body: their payload is already
// encrypted and byte-stable across retries, so the same export
// re-submitted is a no-op rather than a duplicate copy.
async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function deterministicImportId(
  userId: string,
  seed: string,
  kind: 'folder' | 'cipher',
  index: number
): Promise<string> {
  // Item content is deliberately not part of the derivation: a plaintext
  // import is re-encrypted with fresh IVs on every attempt, so content
  // would change the ids and defeat the client's idempotency key.
  const hex = await sha256Hex(`bitkey-import:v1\n${userId}\n${seed}\n${kind}\n${index}`);
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50; // version 5 (name-based)
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
  const h = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

interface ExistingImportRow {
  userId: string;
  updatedAt: string | null;
}

async function findExistingImportRows(
  db: D1Database,
  table: 'folders' | 'ciphers',
  ids: string[]
): Promise<Map<string, ExistingImportRow>> {
  const owners = new Map<string, ExistingImportRow>();
  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);
    if (!chunk.length) continue;
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = await db
      .prepare(`SELECT id, user_id, updated_at FROM ${table} WHERE id IN (${placeholders})`)
      .bind(...chunk)
      .all<{ id: string; user_id: string; updated_at: string | null }>();
    for (const row of rows.results || []) {
      owners.set(row.id, { userId: row.user_id, updatedAt: row.updated_at ?? null });
    }
  }
  return owners;
}

// deep43440 E3: unknown non-empty keys must not vanish silently.
// Top-level unknown collections (sends, collections, ...) cannot be
// honored by this endpoint, so they refuse the request; item-level
// unknown keys are dropped by the whitelist rebuild and reported
// via skippedNested. Known compatibility keys (official-client
// metadata, empty org collections, dec* plaintext mirrors that are
// stripped by design) stay allowed.
const IMPORT_TOP_LEVEL_KEYS = new Set([
  'folders', 'Folders', 'ciphers', 'Ciphers',
  'folderRelationships', 'FolderRelationships',
  // Known metadata official clients may carry; it holds no vault
  // content, so it is exempt from the unknown-field refusal.
  'object', 'Object',
]);
function isNonEmptyImportCollection(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0;
  if (isPlainRecord(value)) return Object.keys(value).length > 0;
  // deep115440 batch5: a non-empty unknown scalar (a count, a
  // note, a flag for a section this endpoint cannot honor) used
  // to vanish silently; refuse it like an unknown collection.
  // Empty markers (null/false/0/'') carry nothing to lose.
  if (typeof value === 'string') return value.trim() !== '';
  if (typeof value === 'number') return value !== 0;
  return value === true;
}
const IMPORT_ITEM_KNOWN_KEYS = new Set([
  'id', 'Id', 'object', 'Object', 'organizationId', 'OrganizationId',
  'folderId', 'FolderId', 'collectionIds', 'CollectionIds',
  'type', 'Type', 'name', 'Name', 'notes', 'Notes',
  'favorite', 'Favorite', 'reprompt', 'Reprompt', 'key', 'Key',
  'login', 'Login', 'card', 'Card', 'identity', 'Identity',
  'secureNote', 'SecureNote', 'fields', 'Fields',
  'passwordHistory', 'PasswordHistory', 'sshKey', 'SshKey',
  'bankAccount', 'BankAccount', 'driversLicense', 'DriversLicense',
  'passport', 'Passport', 'data', 'Data',
  'attachments', 'Attachments', 'attachments2', 'Attachments2',
  'deletedDate', 'DeletedDate', 'deletedAt', 'DeletedAt', 'deleted', 'trashed',
  'archivedDate', 'ArchivedDate', 'archivedAt', 'ArchivedAt', 'archived',
  'creationDate', 'CreationDate', 'createdAt', 'CreatedAt',
  'revisionDate', 'RevisionDate', 'updatedAt', 'UpdatedAt',
  'edit', 'Edit', 'viewPassword', 'ViewPassword',
  'permissions', 'Permissions', 'lastKnownRevisionDate',
]);
const IMPORT_LOGIN_KNOWN_KEYS = new Set([
  'username', 'Username', 'password', 'Password', 'totp', 'Totp', 'TOTP',
  'uris', 'Uris', 'uri', 'Uri', 'autofillOnPageLoad', 'AutofillOnPageLoad',
  'httpAuthenticationEnabled', 'HttpAuthenticationEnabled',
  'passwordRevisionDate', 'PasswordRevisionDate',
  'fido2Credentials', 'Fido2Credentials',
]);
function unknownImportKeys(
  source: unknown, known: Set<string>, prefix: string, out: string[]
): void {
  if (!isPlainRecord(source)) return;
  for (const [key, value] of Object.entries(source)) {
    if (known.has(key) || /^dec[A-Z]/.test(key)) continue;
    // Empty/null unknown values carry nothing to lose.
    if (value == null || value === '' || value === false
      || (Array.isArray(value) && value.length === 0)
      || (isPlainRecord(value) && Object.keys(value).length === 0)) continue;
    out.push(prefix ? `${prefix}.${key}` : key);
  }
}
function aliasedKnownSet(keys: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const key of keys) {
    out.add(key);
    out.add(key.charAt(0).toUpperCase() + key.slice(1));
  }
  return out;
}

// POST /api/ciphers/import - Bitwarden client import endpoint
export async function handleCiphersImport(request: Request, env: Env, userId: string): Promise<Response> {
  // deep49440 G6: primary-anchored entry; the rebound env carries
  // the session into every helper below (dedup/quota reads must not
  // trail the rows a just-finished import wrote).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Security stamp at import start: every INSERT below carries it as
  // a predicate, so an import that began before a user-key rotation
  // (or password change) cannot land old-key rows after the rotation
  // commits — the predicate fails, the landed-row check after the
  // batches reports the whole chunk as a 409 instead of silently
  // skipping the refused rows.
  const importStampRow = typeof env.DB?.prepare === 'function'
    ? await env.DB
      .prepare('SELECT security_stamp FROM users WHERE id = ?')
      .bind(userId).first<{ security_stamp: string }>()
      .catch(() => null)
    : null;
  // Null stamp (legacy row / no user row in a fixture): the INSERT
  // predicates below are skipped and behavior is the pre-stamp one;
  // a real account always carries a stamp, and rotation sets one.
  const importSecurityStamp = importStampRow?.security_stamp ?? null;
  const url = new URL(request.url);
  const returnCipherMap = url.searchParams.get('returnCipherMap') === '1';

  let importData: CiphersImportRequest;
  try {
    importData = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!importData || typeof importData !== 'object' || Array.isArray(importData)) {
    return errorResponse('Invalid JSON', 400);
  }
  // A present-but-non-array collection is a malformed request, not an
  // empty import: silently importing nothing reported success for a
  // payload the client believed carried items.
  for (const key of ['folders', 'ciphers', 'folderRelationships'] as const) {
    if (importData[key] != null && !Array.isArray(importData[key])) {
      return errorResponse(`Import field ${key} must be an array`, 400);
    }
  }
  // deep2400: PascalCase top-level collections are the same import,
  // not an empty one reporting success. deep2520: a non-array
  // PascalCase collection, or both spellings at once (the camelCase
  // one — often an empty array — silently shadowing the PascalCase
  // items), is malformed, not an empty import reporting success.
  const rawImport = importData as unknown as Record<string, unknown>;
  for (const [key, alias] of [
    ['folders', 'Folders'],
    ['ciphers', 'Ciphers'],
    ['folderRelationships', 'FolderRelationships'],
  ] as const) {
    if (rawImport[alias] != null && !Array.isArray(rawImport[alias])) {
      return errorResponse(`Import field ${alias} must be an array`, 400);
    }
    if (rawImport[key] != null && rawImport[alias] != null) {
      return errorResponse(`Import field ${key} must not be sent as both ${key} and ${alias}`, 400);
    }
    rawImport[key] ??= rawImport[alias];
  }
  for (const [key, value] of Object.entries(rawImport)) {
    if (IMPORT_TOP_LEVEL_KEYS.has(key)) continue;
    if (isNonEmptyImportCollection(value)) {
      return errorResponse(
        `Import field ${key} is not supported by this endpoint; ` +
        'remove it or import it through its own flow instead of losing it silently', 400);
    }
  }
  const folders = Array.isArray(importData.folders) ? importData.folders : [];
  const ciphers = Array.isArray(importData.ciphers) ? importData.ciphers : [];
  const folderRelationships = Array.isArray(importData.folderRelationships) ? importData.folderRelationships : [];

  if (folders.length + ciphers.length > LIMITS.performance.importItemLimit) {
    return errorResponse(`Import exceeds maximum of ${LIMITS.performance.importItemLimit} items`, 400);
  }
  // Checked before the idempotency hash below hashes the whole array.
  if (folderRelationships.length > LIMITS.performance.importItemLimit) {
    return errorResponse(`Import exceeds maximum of ${LIMITS.performance.importItemLimit} folder relationships`, 400);
  }

  // deep115440 batch8: shape-check every cipher BEFORE the
  // idempotency hash below JSON.stringifies the whole array — a
  // cipher nested thousands of levels deep overflowed the stack
  // inside stringify (500) before any per-item check could refuse
  // it. cipherPayloadShapeError is iterative and depth/field
  // capped, so it rejects the payload as a plain 400 instead.
  for (const cipher of ciphers) {
    const shapeError = cipherPayloadShapeError(cipher);
    if (shapeError) return errorResponse(shapeError, 400);
  }

  const idempotencyKeyHeader = (request.headers.get('Idempotency-Key') || '').trim();
  if (idempotencyKeyHeader.length > 200 || /[^\x21-\x7e]/.test(idempotencyKeyHeader)) {
    return errorResponse('Invalid Idempotency-Key header', 400);
  }
  // closeout P1-7: the header seed also binds the payload hash.
  // Reusing one Idempotency-Key with a DIFFERENT payload used to
  // derive the same deterministic ids, so the new items silently
  // conflict-skipped against the old rows and never imported.
  // Same key + same payload still derives identical ids (retry
  // stays a no-op); different payload imports as its own rows.
  // The Web Vault re-encrypts a plaintext chunk with fresh IVs on
  // every attempt, so binding the seed to the wire body hash made
  // each retry derive new ids and duplicate the whole chunk — the
  // idempotency key was cancelled out by the body binding. The web
  // client instead sends X-Import-Payload-Hmac: a stable HMAC (user
  // MAC key) over the plaintext chunk before encryption. When the
  // header is present the seed binds that HMAC (same key + different
  // plaintext still separates; same plaintext + fresh IVs still
  // deduplicates); without it (official clients, byte-stable
  // encrypted payloads) the body hash binding is unchanged.
  const payloadHmacHeader = (request.headers.get('X-Import-Payload-Hmac') || '').trim().toLowerCase();
  if (payloadHmacHeader && !/^[0-9a-f]{64}$/.test(payloadHmacHeader)) {
    return errorResponse('Invalid X-Import-Payload-Hmac header', 400);
  }
  const payloadBinding = payloadHmacHeader
    ? `hmac:${payloadHmacHeader}`
    : `body:${await sha256Hex(JSON.stringify({ folders, ciphers, folderRelationships }))}`;
  const idempotencySeed = idempotencyKeyHeader
    ? `key:${idempotencyKeyHeader}:${payloadBinding}`
    : payloadBinding;

  // Oversized folder names are skipped individually below (deep600):
  // rejecting the whole request let one poison folder abort its chunk
  // and every later chunk, losing the import summary for chunks that
  // had already committed. Its ciphers import unfiled and the skip is
  // reported (skippedFolders / X-Import-Skipped-Folders).

  const now = new Date().toISOString();
  const batchChunkSize = LIMITS.performance.bulkMoveChunkSize;

  // Create folders and build index -> id mapping
  const folderIdMap = new Map<number, string>();
  const folderRows: Folder[] = [];
  const skippedFolders: Array<{ index: number; reason: string }> = [];

  for (let i = 0; i < folders.length; i++) {
    const importedFolder = isPlainRecord(folders[i]) ? folders[i] : null;
    const importedFolderName = readAliasedImportProp<string>(importedFolder, ['name', 'Name']);
    if (importedFolder
      && Object.prototype.hasOwnProperty.call(importedFolder, 'name')
      && Object.prototype.hasOwnProperty.call(importedFolder, 'Name')
      && (importedFolder as any).name !== (importedFolder as any).Name) {
      skippedFolders.push({
        index: i,
        reason: 'Conflicting values for folder name; folder skipped, its items import unfiled.',
      });
      continue;
    }
    // deep127440 A3: a name variant key (NAME, nAme, name_,
    // na-me — normalized to "name") carrying a value that disagrees
    // with the canonical name/Name was silently dropped while the
    // folder imported under the canonical name. Report it like
    // the name/Name conflict above; an identical echo (or an
    // empty marker) carries nothing to lose and passes.
    if (importedFolder && Object.keys(importedFolder).some((key) => {
      if (key === 'name' || key === 'Name') return false;
      if (key.replace(/[-_]/g, '').toLowerCase() !== 'name') return false;
      const variantValue = (importedFolder as any)[key];
      if (variantValue == null
        || (typeof variantValue === 'string' && variantValue.trim() === '')) {
        return false;
      }
      return !(typeof variantValue === 'string'
        && typeof importedFolderName === 'string'
        && variantValue.trim() === importedFolderName.trim());
    })) {
      skippedFolders.push({
        index: i,
        reason: 'Conflicting values for folder name; folder skipped, its items import unfiled.',
      });
      continue;
    }
    if (typeof importedFolderName === 'string'
      && importedFolderName.length > LIMITS.request.folderNameMaxLength) {
      skippedFolders.push({
        index: i,
        reason: `Folder name must be ${LIMITS.request.folderNameMaxLength} characters or fewer; folder skipped, its items import unfiled.`,
      });
      continue;
    }
    // Folder names are EncStrings (same rule as folder create/update):
    // a plaintext, empty or non-string name must not land in storage.
    // Skip only that folder; its items import unfiled and the skip is
    // reported, mirroring the oversized-name handling above. (The old
    // fallback stored the plaintext literal 'Folder'.)
    if (typeof importedFolderName !== 'string' || !isValidEncString(importedFolderName.trim())
      || !isCanonicalEncString(importedFolderName.trim())) {
      skippedFolders.push({
        index: i,
        reason: 'Folder name must be an encrypted string; folder skipped, its items import unfiled.',
      });
      continue;
    }
    // Cross-chunk folder identity: the Web Vault sends a stable
    // sourceKey per source folder (HMAC over the import base key +
    // folder identity), so the same source folder riding in several
    // chunks derives ONE folder id — later chunks find it existing
    // and it counts against neither missing/budget nor quota again,
    // instead of landing as a same-name duplicate per chunk. The
    // base key inside the HMAC keeps different files' same-name
    // folders apart. No/invalid sourceKey (official clients) keeps
    // the per-chunk index derivation.
    const rawSourceKey = readAliasedImportProp<unknown>(importedFolder, ['sourceKey']);
    const sourceKey = typeof rawSourceKey === 'string'
      && /^[0-9a-f]{64}$/i.test(rawSourceKey.trim())
      ? rawSourceKey.trim().toLowerCase() : null;
    const folderId = sourceKey
      ? await deterministicImportId(userId, `folder-source:${sourceKey}`, 'folder', 0)
      : await deterministicImportId(userId, idempotencySeed, 'folder', i);
    folderIdMap.set(i, folderId);
    const sameIdFolder = folderRows.find((row) => row.id === folderId);
    if (sameIdFolder) {
      // closeout3: same sourceKey (same derived id) but a different
      // encrypted name is not a harmless repeat — the second folder
      // silently vanished into the first. Count it as skipped.
      if (sameIdFolder.name !== importedFolderName.trim()) {
        skippedFolders.push({
          index: i,
          reason: 'Folder shares the source identity of an earlier folder but has a different name; folder skipped, its items import into the earlier folder.',
        });
      }
      continue;
    }

    const folder: Folder = {
      id: folderId,
      userId: userId,
      name: importedFolderName.trim(),
      createdAt: now,
      updatedAt: now,
    };

    folderRows.push(folder);
  }

  // Build cipher index -> folder id mapping from relationships.
  // Every relationship that does not apply (malformed, out of
  // range, duplicate, or naming a skipped folder) is counted and
  // reported via X-Import-Skipped-Relationships, like skipped
  // items/folders — silently importing unfiled hid the loss.
  const cipherFolderMap = new Map<number, string>();
  // deep31440: folder index each cipher was assigned, so a duplicate
  // relationship naming a DIFFERENT folder is a counted conflict
  // while an exact duplicate relationship is a harmless repeat.
  const cipherFolderIndex = new Map<number, number>();
  let skippedRelationships = 0;
  // deep13440: cipher indices whose folder assignment already
  // counted as skipped, so a dangling direct folderId on the same
  // item (below) is not double-counted for one lost assignment.
  const skippedRelationshipCiphers = new Set<number>();
  const countSkippedRelationship = (key: unknown) => {
    skippedRelationships++;
    if (Number.isInteger(key) && (key as number) >= 0 && (key as number) < ciphers.length) {
      skippedRelationshipCiphers.add(key as number);
    }
  };
  for (const rel of folderRelationships) {
    if (!rel || typeof rel !== 'object') { skippedRelationships++; continue; }
    // deep1320: integer in-range indices only (Key/Value aliases
    // accepted); a duplicate cipher key keeps the first relation.
    if (((rel as any).key !== undefined && (rel as any).Key !== undefined
        && (rel as any).key !== (rel as any).Key)
      || ((rel as any).value !== undefined && (rel as any).Value !== undefined
        && (rel as any).value !== (rel as any).Value)) {
      countSkippedRelationship((rel as any).key ?? (rel as any).Key);
      continue;
    }
    const key = (rel as any).key ?? (rel as any).Key;
    const value = (rel as any).value ?? (rel as any).Value;
    if (!Number.isInteger(key) || !Number.isInteger(value)) { countSkippedRelationship(key); continue; }
    if (key < 0 || key >= ciphers.length || value < 0 || value >= folders.length) {
      countSkippedRelationship(key);
      continue;
    }
    if (cipherFolderMap.has(key)) {
      if (cipherFolderIndex.get(key) !== value) countSkippedRelationship(key);
      continue;
    }
    const folderId = folderIdMap.get(value);
    if (folderId) {
      cipherFolderMap.set(key, folderId);
      cipherFolderIndex.set(key, value);
    } else {
      countSkippedRelationship(key);
    }
  }
  // deep2520: an imported folderId naming a legacy folder whose
  // name is not an EncString must not hang the item on a folder
  // sync/list never show; it imports unfiled instead.
  const existingFolderIds = new Set(
    (await storage.getAllFolders(userId))
      .filter((folder) => isValidEncString(folder.name))
      .map((folder) => folder.id)
  );

  // Create ciphers. Every item is prechecked before anything is
  // inserted: an item that is oversized or otherwise unimportable is
  // skipped and counted (reported via the X-Import-Skipped-Items
  // header and the cipherMap response body) instead of failing the
  // whole batch, so the qualified items still import.
  const cipherRows: Cipher[] = [];
  const cipherMapRows: Array<{ index: number; sourceId: string | null; id: string }> = [];
  const skippedCiphers: Array<{ index: number; sourceId: string | null; reason: string }> = [];
  // deep6240: nested entries dropped (non-object fields/history/uri
  // entries) and scalar values coerced (string/boolean type, match,
  // linkedId, ...) used to vanish silently while the item imported
  // as a clean success. They are counted and reported
  // (skippedNested / X-Import-Skipped-Nested-Entries); the item
  // itself still imports, matching the long-standing drop/coerce
  // behavior for the qualified remainder.
  const skippedNested: Array<{ index: number; sourceId: string | null; reason: string }> = [];
  // deep31440: duplicate source ids make the cipherMap (and any
  // attachment targeting by source id) ambiguous; later duplicates
  // still import but are reported via skippedNested.
  const seenSourceIds = new Set<string>();
  for (let i = 0; i < ciphers.length; i++) {
    // One malformed item must never 500 the whole batch: shape errors
    // skip that item with a reported reason, the rest still import.
    try {
    if (!isPlainRecord(ciphers[i])) {
      skippedCiphers.push({ index: i, sourceId: null, reason: 'Cipher entry is not an object.' });
      continue;
    }
    const c = ciphers[i] as CiphersImportRequest['ciphers'][number];
    const importedFolderId = normalizeOptionalId(readAliasedImportProp<string | null>(c, ['folderId', 'FolderId']));
    const folderId = cipherFolderMap.get(i) || (importedFolderId && existingFolderIds.has(importedFolderId) ? importedFolderId : null);
    // deep13440: a direct folderId naming no existing (visible)
    // folder imports unfiled; count that lost assignment like a
    // skipped relationship, unless this item's assignment already
    // counted via an invalid relationship or a valid relationship
    // supplied the folder instead.
    if (!cipherFolderMap.has(i) && importedFolderId
      && !existingFolderIds.has(importedFolderId)
      && !skippedRelationshipCiphers.has(i)) {
      skippedRelationships++;
      skippedRelationshipCiphers.add(i);
    }
    // deep31440: a direct folderId that disagrees with the folder
    // relationship loses to the relationship; count the conflict
    // instead of silently discarding the direct assignment.
    if (cipherFolderMap.has(i) && importedFolderId
      && importedFolderId !== cipherFolderMap.get(i)
      && !skippedRelationshipCiphers.has(i)) {
      skippedRelationships++;
      skippedRelationshipCiphers.add(i);
    }
    const rawSourceId = readAliasedImportProp<unknown>(c, ['id', 'Id']);
    const sourceId = typeof rawSourceId === 'string' && rawSourceId.trim() ? rawSourceId.trim() : null;
    const duplicateSourceId = !!sourceId && seenSourceIds.has(sourceId);
    if (sourceId) seenSourceIds.add(sourceId);
    const rawLogin = readAliasedImportProp<any | null>(c, ['login', 'Login']);
    const card = readAliasedImportProp<any | null>(c, ['card', 'Card']);
    const identity = readAliasedImportProp<any | null>(c, ['identity', 'Identity']);
    const secureNote = readAliasedImportProp<any | null>(c, ['secureNote', 'SecureNote']);
    const sshKey = readAliasedImportProp<any | null>(c, ['sshKey', 'SshKey']);
    const bankAccount = readAliasedImportProp<any | null>(c, ['bankAccount', 'BankAccount']);
    const driversLicense = readAliasedImportProp<any | null>(c, ['driversLicense', 'DriversLicense']);
    const passport = readAliasedImportProp<any | null>(c, ['passport', 'Passport']);
    const fields = readAliasedImportProp<any[] | null>(c, ['fields', 'Fields']);
    const passwordHistory = readAliasedImportProp<any[] | null>(c, ['passwordHistory', 'PasswordHistory']);
    const key = readAliasedImportProp<string | null>(c, ['key', 'Key']);
    // deep43440 E3: collect unknown non-empty item/nested keys for
    // the skippedNested report (added once addPendingReason exists).
    const unknownKeys: string[] = [];
    unknownImportKeys(c, IMPORT_ITEM_KNOWN_KEYS, '', unknownKeys);
    unknownImportKeys(rawLogin, IMPORT_LOGIN_KNOWN_KEYS, 'login', unknownKeys);
    unknownImportKeys(card, aliasedKnownSet(IMPORT_CARD_KEYS), 'card', unknownKeys);
    unknownImportKeys(identity, aliasedKnownSet(IMPORT_IDENTITY_KEYS), 'identity', unknownKeys);
    unknownImportKeys(sshKey,
      aliasedKnownSet(['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint']),
      'sshKey', unknownKeys);
    unknownImportKeys(bankAccount, aliasedKnownSet(IMPORT_BANK_ACCOUNT_KEYS), 'bankAccount', unknownKeys);
    unknownImportKeys(driversLicense, aliasedKnownSet(IMPORT_DRIVERS_LICENSE_KEYS), 'driversLicense', unknownKeys);
    unknownImportKeys(passport, aliasedKnownSet(IMPORT_PASSPORT_KEYS), 'passport', unknownKeys);
    unknownImportKeys(secureNote, aliasedKnownSet(['type']), 'secureNote', unknownKeys);
    if (Array.isArray(fields)) {
      for (const field of fields) {
        unknownImportKeys(field,
          aliasedKnownSet(['name', 'value', 'type', 'linkedId']), 'fields[]', unknownKeys);
      }
    }
    if (Array.isArray(passwordHistory)) {
      for (const entry of passwordHistory) {
        unknownImportKeys(entry,
          aliasedKnownSet(['password', 'lastUsedDate']), 'passwordHistory[]', unknownKeys);
      }
    }
    if (isPlainRecord(rawLogin)) {
      const rawUriList = readAliasedImportProp(rawLogin, ['uris', 'Uris']);
      if (Array.isArray(rawUriList)) {
        for (const uri of rawUriList) {
          unknownImportKeys(uri,
            aliasedKnownSet(['uri', 'uriChecksum', 'match']), 'login.uris[]', unknownKeys);
        }
      }
      const rawFido2List = readAliasedImportProp(rawLogin, ['fido2Credentials', 'Fido2Credentials']);
      if (Array.isArray(rawFido2List)) {
        for (const cred of rawFido2List) {
          unknownImportKeys(cred, aliasedKnownSet(IMPORT_FIDO2_KEYS),
            'login.fido2Credentials[]', unknownKeys);
        }
      }
    }
    // Typed sub-objects must be objects when present; a string/array
    // here previously spread into character-index junk or threw on
    // nested .map (login.uris as a non-array crashed the batch).
    const malformedTyped = [
      ['login', rawLogin], ['card', card], ['identity', identity],
      ['secureNote', secureNote], ['sshKey', sshKey],
      ['bankAccount', bankAccount], ['driversLicense', driversLicense],
      ['passport', passport],
    ].find(([, value]) => value != null && !isPlainRecord(value));
    if (malformedTyped) {
      skippedCiphers.push({ index: i, sourceId, reason: `Cipher ${malformedTyped[0]} must be an object.` });
      continue;
    }
    // deep14640: state/creation dates are resolved here, before
    // the alias-conflict skip below: a null first spelling must
    // not shadow a real later one, and several non-null spellings
    // that normalize differently import with the first and report
    // the rest via skippedNested instead of losing the whole item
    // (the live write paths keep the strict conflict refusal).
    const deletedAlias = readImportedStateAlias(c,
      ['deletedDate', 'DeletedDate', 'deletedAt', 'DeletedAt', 'deleted', 'trashed'], now);
    const archivedAlias = readImportedStateAlias(c,
      ['archivedDate', 'ArchivedDate', 'archivedAt', 'ArchivedAt', 'archived'], now);
    const creationAlias = readImportedStateAlias(c,
      ['creationDate', 'CreationDate', 'createdAt', 'CreatedAt'], now);
    for (const key of [
      'deletedDate', 'DeletedDate', 'deletedAt', 'DeletedAt', 'deleted', 'trashed',
      'archivedDate', 'ArchivedDate', 'archivedAt', 'ArchivedAt', 'archived',
      'creationDate', 'CreationDate', 'createdAt', 'CreatedAt',
    ]) {
      delete (c as Record<string, unknown>)[key];
    }
    // deep6240: nested alias conflict (both spellings, different
    // values) skips the item, like the live write path's 400 —
    // folding silently would drop whichever half was meant.
    const nestedConflict = topLevelCipherAliasConflict(c) || nestedCipherAliasConflict(c);
    if (nestedConflict) {
      skippedCiphers.push({
        index: i, sourceId,
        reason: `Conflicting values for ${nestedConflict}.`,
      });
      continue;
    }
    // deep6240: report nested drops/coercions (see skippedNested).
    // Held until the item actually imports, so an item skipped
    // whole for another reason is not double-counted.
    let pendingNestedReason: string | null = null;
    const addPendingReason = (reason: string) => {
      pendingNestedReason = pendingNestedReason
        ? `${pendingNestedReason} ${reason}`
        : reason;
    };
    if (duplicateSourceId) {
      addPendingReason('Duplicate source id in this import; attachment targeting by source id is ambiguous.');
    }
    if (unknownKeys.length) {
      addPendingReason(
        `Unknown import field(s) dropped: ${[...new Set(unknownKeys)].slice(0, 20).join(', ')}.`);
    }
    {
      const dropped: string[] = [];
      const countNonObjects = (list: unknown, label: string) => {
        if (!Array.isArray(list)) return;
        const count = list.filter((entry) => !isPlainRecord(entry)).length;
        if (count) dropped.push(`${count} non-object ${label} entr${count === 1 ? 'y' : 'ies'} dropped`);
      };
      countNonObjects(fields, 'fields');
      countNonObjects(passwordHistory, 'passwordHistory');
      // deep31440: empty uri/field entries carry no content and are
      // dropped below; count them instead of importing shells that
      // sync then hides.
      const isEmptyValue = (value: unknown) =>
        value == null || (typeof value === 'string' && value.trim() === '');
      if (Array.isArray(fields)) {
        const count = fields.filter((field) => isPlainRecord(field)
          && isEmptyValue(readAliasedImportProp(field, ['name', 'Name']))
          && isEmptyValue(readAliasedImportProp(field, ['value', 'Value']))).length;
        if (count) dropped.push(`${count} empty fields entr${count === 1 ? 'y' : 'ies'} dropped`);
      }
      if (isPlainRecord(rawLogin)) {
        const rawUriList = readAliasedImportProp(rawLogin, ['uris', 'Uris']);
        if (Array.isArray(rawUriList)) {
          const count = rawUriList.filter((uri) => isPlainRecord(uri)
            && isEmptyValue(readAliasedImportProp(uri, ['uri', 'Uri']))).length;
          if (count) dropped.push(`${count} empty login.uris entr${count === 1 ? 'y' : 'ies'} dropped`);
        }
      }
      if (isPlainRecord(rawLogin)) {
        countNonObjects(readAliasedImportProp(rawLogin, ['uris', 'Uris']), 'login.uris');
      }
      if (Array.isArray(passwordHistory)) {
        const count = passwordHistory.filter((entry) => isPlainRecord(entry)
          && !(typeof readAliasedImportProp(entry, ['password', 'Password']) === 'string'
            && (readAliasedImportProp(entry, ['password', 'Password']) as string) !== '')).length;
        if (count) dropped.push(`${count} passwordHistory entr${count === 1 ? 'y' : 'ies'} without a password dropped`);
      }
      const coerced: string[] = [];
      const checkScalar = (value: unknown, label: string) => {
        // deep14640: a numeric but non-integer / out-of-int32
        // scalar is truncated/clamped by normalization just like
        // a string one is coerced — report both.
        if (value != null && (typeof value !== 'number'
          || !Number.isInteger(value)
          || value < -2147483648 || value > 2147483647)) coerced.push(label);
      };
      if (Array.isArray(fields)) {
        for (const field of fields) {
          if (!isPlainRecord(field)) continue;
          checkScalar(readAliasedImportProp(field, ['type', 'Type']), 'fields.type');
          checkScalar(readAliasedImportProp(field, ['linkedId', 'LinkedId']), 'fields.linkedId');
        }
      }
      if (isPlainRecord(rawLogin)) {
        const rawUris = readAliasedImportProp(rawLogin, ['uris', 'Uris']);
        if (Array.isArray(rawUris)) {
          for (const uri of rawUris) {
            if (isPlainRecord(uri)) {
              const match = readAliasedImportProp(uri, ['match', 'Match']);
              checkScalar(match, 'login.uris.match');
              // deep55440 E9: an integer match outside the valid
              // 0-5 range is nulled by normalization just like a
              // string one is coerced — count it the same way.
              if (typeof match === 'number' && Number.isInteger(match)
                && (match < 0 || match > 5)) {
                coerced.push('login.uris.match');
              }
            }
          }
        }
        const autofill = readAliasedImportProp(rawLogin, ['autofillOnPageLoad', 'AutofillOnPageLoad']);
        if (autofill != null && typeof autofill !== 'boolean') coerced.push('login.autofillOnPageLoad');
        const httpAuth = readAliasedImportProp(rawLogin, ['httpAuthenticationEnabled', 'HttpAuthenticationEnabled']);
        if (httpAuth != null && typeof httpAuth !== 'boolean') coerced.push('login.httpAuthenticationEnabled');
      }
      if (isPlainRecord(secureNote)) {
        checkScalar(readAliasedImportProp(secureNote, ['type', 'Type']), 'secureNote.type');
      }
      const rawFolderId = readAliasedImportProp(c, ['folderId', 'FolderId']);
      if (rawFolderId != null && typeof rawFolderId !== 'string') coerced.push('folderId');
      if (coerced.length) {
        dropped.push(`scalar value(s) coerced: ${[...new Set(coerced)].join(', ')}`);
      }
      // deep14640: malformed nested plaintext dates are nulled /
      // replaced by normalization; report them like the top-level
      // state dates below instead of dropping them silently.
      const malformedNestedDates: string[] = [];
      if (isPlainRecord(rawLogin)) {
        if (isMalformedNestedDate(
          readAliasedImportProp(rawLogin, ['passwordRevisionDate', 'PasswordRevisionDate']))) {
          malformedNestedDates.push('login.passwordRevisionDate');
        }
        const rawFido2List = readAliasedImportProp(rawLogin, ['fido2Credentials', 'Fido2Credentials']);
        if (Array.isArray(rawFido2List) && rawFido2List.some((cred) => isPlainRecord(cred)
          && isMalformedNestedDate(
            readAliasedImportProp(cred, ['creationDate', 'CreationDate'])))) {
          malformedNestedDates.push('login.fido2Credentials.creationDate');
        }
      }
      if (Array.isArray(passwordHistory) && passwordHistory.some((entry) => isPlainRecord(entry)
        && isMalformedNestedDate(
          readAliasedImportProp(entry, ['lastUsedDate', 'LastUsedDate'])))) {
        malformedNestedDates.push('passwordHistory.lastUsedDate');
      }
      if (malformedNestedDates.length) {
        dropped.push(`malformed ${malformedNestedDates.join(', ')} value(s) ignored`);
      }
      if (dropped.length) addPendingReason(dropped.join('; ') + '.');
    }
    const login = normalizeCipherLoginForStorage(rawLogin);
    // deep12240: check the raw shapes — normalization now nulls a
    // non-array uris defensively, which would hide the malformed
    // import instead of skipping/reporting the item.
    const rawUris = isPlainRecord(rawLogin)
      ? readAliasedImportProp(rawLogin, ['uris', 'Uris'])
      : null;
    const rawFido2 = isPlainRecord(rawLogin)
      ? readAliasedImportProp(rawLogin, ['fido2Credentials', 'Fido2Credentials'])
      : null;
    if (login && ((rawUris != null && !Array.isArray(rawUris))
      || (rawFido2 != null && !Array.isArray(rawFido2)))) {
      skippedCiphers.push({ index: i, sourceId, reason: 'Login uris/fido2Credentials must be arrays.' });
      continue;
    }
    const rawDeletedValue = deletedAlias.value;
    const rawDeletedAt = normalizeImportedStateDate(rawDeletedValue, now);
    // deep4080: an imported trash stamp older than the 30-day
    // retention would be purge-deleted by the next sweep right
    // after a "successful" import; floor it so the item keeps a
    // recovery window in trash.
    const deletedFloor = new Date(Date.parse(now) - 29 * 24 * 60 * 60 * 1000).toISOString();
    const deletedAt = rawDeletedAt && rawDeletedAt < deletedFloor ? deletedFloor : rawDeletedAt;
    // deep2760: deleted and archived are independent states; a
    // trashed-then-archived (or archived-then-trashed) import keeps
    // both stamps instead of clearing archivedAt.
    const rawArchivedValue = archivedAlias.value;
    const archivedAt = normalizeImportedStateDate(rawArchivedValue, now);
    // deep3240: keep the source creation date (clamped to
    // [2000-01-01, now] like deleted/archived) instead of stamping
    // every imported item with the import time.
    const rawCreationDate = creationAlias.value;
    const importedCreatedAt = (typeof rawCreationDate === 'string'
      || typeof rawCreationDate === 'number')
      ? normalizeImportedStateDate(rawCreationDate, now)
      : null;
    // deep13440: report malformed deleted/archived/creation dates
    // (ignored above / import time substituted) via skippedNested.
    // deep14640: a creationDate that is neither string nor number
    // (boolean/object/array) is malformed too, even though the
    // boolean markers are meaningful for deleted/archived.
    const malformedDates = [
      ['deletedDate', rawDeletedValue],
      ['archivedDate', rawArchivedValue],
    ].filter(([, value]) => isMalformedImportedDate(value))
      .map(([label]) => label);
    if (rawCreationDate !== undefined
      && (typeof rawCreationDate !== 'string' && typeof rawCreationDate !== 'number'
        || isMalformedImportedDate(rawCreationDate))) {
      malformedDates.push('creationDate');
    }
    if (malformedDates.length) {
      const reason = `malformed ${malformedDates.join(', ')} value(s) ignored`;
      pendingNestedReason = pendingNestedReason
        ? `${pendingNestedReason} ${reason}.`
        : `${reason}.`;
    }
    // deep14640: several non-null alias spellings that normalize
    // to different instants — the first won above; report the
    // discarded spellings instead of dropping them silently.
    const conflictingDates = [
      ['deletedDate', deletedAlias.conflict],
      ['archivedDate', archivedAlias.conflict],
      ['creationDate', creationAlias.conflict],
    ].filter(([, conflict]) => conflict).map(([label]) => label);
    if (conflictingDates.length) {
      const reason = `conflicting ${conflictingDates.join(', ')} alias value(s) ignored`;
      pendingNestedReason = pendingNestedReason
        ? `${pendingNestedReason} ${reason}.`
        : `${reason}.`;
    }
    // deep31440: a parseable date outside [2000-01-01, now] (or a
    // trash stamp floored to the retention window) is clamped by
    // normalization; report the clamp instead of silently moving
    // the item's dates.
    {
      const clampedDates: string[] = [];
      const wasClamped = (value: unknown): boolean => {
        let ms: number | null = null;
        if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
          ms = value >= 1_000_000_000_000 ? value : value * 1000;
        } else if (typeof value === 'string' && value.trim()
          && !['true', 'false', '0'].includes(value.trim().toLowerCase())) {
          const trimmed = value.trim();
          if (/^\d+$/.test(trimmed)) {
            ms = epochDateMs(trimmed);
          } else {
            const parsed = Date.parse(trimmed);
            ms = Number.isNaN(parsed) ? null : parsed;
          }
        }
        return ms !== null && (ms < Date.UTC(2000, 0, 1) || ms > Date.parse(now));
      };
      if (wasClamped(rawDeletedValue)
        || (rawDeletedAt && rawDeletedAt < deletedFloor)) clampedDates.push('deletedDate');
      if (wasClamped(rawArchivedValue)) clampedDates.push('archivedDate');
      if (wasClamped(rawCreationDate)) clampedDates.push('creationDate');
      if (clampedDates.length) {
        addPendingReason(`Out-of-range ${clampedDates.join(', ')} value(s) clamped.`);
      }
    }
    const importedName = readAliasedImportProp<string | null>(c, ['name', 'Name']);
    const importedNotes = readAliasedImportProp<string | null>(c, ['notes', 'Notes']);
    const importedType = readAliasedImportProp<unknown>(c, ['type', 'Type']);
    const importedData = readAliasedImportProp<unknown>(c, ['data', 'Data']);
    const importedFavorite = readAliasedImportProp<unknown>(c, ['favorite', 'Favorite']);
    const importedReprompt = readAliasedImportProp<unknown>(c, ['reprompt', 'Reprompt']);
    // deep4080: extra keys in a sealed blob could smuggle plaintext
    // into storage/sync/backup; only the exact three-field shape
    // imports (matching the live write path). deep25440: duplicate
    // top-level keys collapse under JSON.parse, so they are
    // rejected here too (a sealed-only item then skips below; a
    // named item imports without the damaged sealed payload).
    // deep115440 batch6: canonicalizeSealedCipherBlob applies that
    // same validation (parse + duplicate keys + exactly three
    // fields) and returns the producer-order re-serialization, so
    // the imported row stores the canonical string instead of the
    // submitted respelling; null keeps the skip/count semantics
    // below unchanged.
    const sealedData = canonicalizeSealedCipherBlob(importedData, key);
    // Client import: sealed shape the official client mangled, but
    // complete outer fields present — import the outer item instead
    // of dropping it (Web import keeps the sealed shape intact).
    if (!sealedData && looksLikeSealedCipherBlob(importedData) && importedName == null) {
      skippedCiphers.push({
        index: i,
        sourceId,
        reason: 'Sealed cipher data is invalid; item skipped instead of importing without its sealed content.',
      });
      continue;
    }
    if (importedName == null && !sealedData) {
      skippedCiphers.push({ index: i, sourceId, reason: 'Missing encrypted name or invalid sealed data.' });
      continue;
    }
    // deep31440: a named item with a damaged sealed payload imports
    // its outer fields, but the sealed content is lost — report it
    // instead of a clean success.
    if (!sealedData && looksLikeSealedCipherBlob(importedData)) {
      addPendingReason('Damaged sealed cipher data dropped; item imported from its outer fields only.');
    }
    // deep31440: attachment metadata in the payload is stripped
    // (blobs are not in this request); count it so the loss is
    // reported instead of phantom-free silence.
    {
      let attachmentMetadataCount = 0;
      for (const key of ['attachments', 'Attachments', 'attachments2', 'Attachments2']) {
        const value = (c as Record<string, unknown>)[key];
        if (Array.isArray(value)) attachmentMetadataCount += value.length;
        else if (value != null) attachmentMetadataCount += 1;
      }
      if (attachmentMetadataCount > 0) {
        addPendingReason(
          `${attachmentMetadataCount} attachment metadata entr${attachmentMetadataCount === 1 ? 'y' : 'ies'} dropped; attachment files are not part of this import.`);
      }
    }
    // deep31440: organization/collection assignment cannot exist on
    // this single-user instance; the item imports as personal and
    // the dropped assignment is reported.
    {
      const orgId = readAliasedImportProp<unknown>(c, ['organizationId', 'OrganizationId']);
      const collectionIds = readAliasedImportProp<unknown>(c, ['collectionIds', 'CollectionIds']);
      const hasOrg = orgId != null && String(orgId).trim() !== '';
      const hasCollections = Array.isArray(collectionIds)
        ? collectionIds.length > 0
        : collectionIds != null && String(collectionIds).trim() !== '';
      if (hasOrg || hasCollections) {
        addPendingReason('Organization/collection assignment dropped; item imported as a personal item.');
      }
    }
    // deep3240: strict integer type — "1"/true/[1] must not coerce
    // into a login item; reprompt/favorite likewise (below).
    if (typeof importedType !== 'number' || !Number.isInteger(importedType)
      || importedType < 1 || importedType > 8) {
      skippedCiphers.push({ index: i, sourceId, reason: `Unsupported cipher type ${String(importedType)}.` });
      continue;
    }
    if (importedReprompt != null
      && !(typeof importedReprompt === 'number' && Number.isInteger(importedReprompt)
        && (importedReprompt === 0 || importedReprompt === 1))) {
      skippedCiphers.push({ index: i, sourceId, reason: 'Cipher reprompt must be the integer 0 or 1.' });
      continue;
    }
    if (importedFavorite != null
      && typeof importedFavorite !== 'boolean'
      && importedFavorite !== 0 && importedFavorite !== 1) {
      skippedCiphers.push({ index: i, sourceId, reason: 'Cipher favorite must be a boolean.' });
      continue;
    }
    // Nested array bounds are checked before any .map over them, and
    // non-array shapes skip the item instead of throwing mid-import.
    const nestedTooLarge =
      (fields != null && (!Array.isArray(fields) || fields.length > LIMITS.request.cipherMaxFields))
      || (passwordHistory != null
        && (!Array.isArray(passwordHistory) || passwordHistory.length > LIMITS.request.cipherMaxPasswordHistory))
      || (Array.isArray(login?.uris) && login.uris.length > LIMITS.request.cipherMaxUris)
      || (Array.isArray(login?.fido2Credentials)
        && login.fido2Credentials.length > LIMITS.request.cipherMaxFido2Credentials);
    if (nestedTooLarge) {
      skippedCiphers.push({ index: i, sourceId, reason: 'Nested cipher arrays exceed the maximum entries.' });
      continue;
    }

    // deep1440: an SSH item without its key material, or a FIDO2
    // credential missing identity/key fields, would import as a
    // broken shell that looks present but cannot be used. Skip and
    // report it instead of storing the shell.
    // SSH items are never skipped whole: official clients may send
    // sshKey null / privateKey only (publicKey and keyFingerprint are
    // optional in the SDK model), and skipping lost all 7 SSH items
    // of a 29-item client import while the client reported success.
    // A missing/invalid key payload imports as a shell (sync fills
    // placeholder strings); valid key material is kept as-is.
    if (Array.isArray(login?.fido2Credentials)) {
      const incomplete = login.fido2Credentials.some((cred: any) => {
        // deep2880: a non-object entry used to be filtered out here
        // and in the rebuild below, silently dropping the passkey
        // while the item imported as a success. Skip and report it
        // like any other incomplete credential.
        if (!isPlainRecord(cred)) return true;
        const picked = pickAliasedFields(cred, IMPORT_FIDO2_KEYS) as any;
        // deep1920: sync drops credentials missing any required
        // field, so importing them would silently lose the passkey.
        // Only the core identity/key fields are required. Official
        // clients send counter/discoverable (and sometimes
        // keyType/keyAlgorithm/keyCurve) as null for passkeys from
        // older exports; Web import fills encrypted defaults, the
        // server cannot, and skipping the whole item lost it
        // silently (29 imported, 22 landed). Null defaults ride
        // through sync; clients default them on decrypt.
        return !picked?.credentialId || !picked?.keyValue || !picked?.rpId;
      });
      if (incomplete) {
        skippedCiphers.push({ index: i, sourceId, reason: 'FIDO2 credential is missing required fields.' });
        continue;
      }
    }

    // deep31440: SSH fingerprint may ride either alias; keep the
    // VALID one (normalization prefers keyFingerprint and would
    // drop a valid fingerprint behind a damaged keyFingerprint),
    // and report public-key/fingerprint parts that do not survive.
    let pickedSshKey: Record<string, unknown> | null =
      isPlainRecord(sshKey) ? sshKey : null;
    if (Number(importedType) === 5 && pickedSshKey) {
      const sshPicked = pickAliasedFields(pickedSshKey,
        ['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint']) as Record<string, unknown>;
      const isUsableEnc = (value: unknown) =>
        typeof value === 'string' && value.trim() !== '' && value.length <= 100000
        && isValidEncString(value.trim()) && isCanonicalEncString(value.trim());
      const keyFingerprint = sshPicked.keyFingerprint;
      const fingerprint = sshPicked.fingerprint;
      pickedSshKey = !isUsableEnc(keyFingerprint) && isUsableEnc(fingerprint)
        ? { ...sshPicked, keyFingerprint: fingerprint }
        : sshPicked;
      if (isUsableEnc(sshPicked.privateKey)) {
        const lostParts: string[] = [];
        const publicKey = sshPicked.publicKey;
        if (typeof publicKey === 'string' && publicKey.trim() !== '' && !isUsableEnc(publicKey)) {
          lostParts.push('publicKey');
        }
        const anyFingerprint = [keyFingerprint, fingerprint]
          .some((value) => typeof value === 'string' && value.trim() !== '');
        if (anyFingerprint && !isUsableEnc(keyFingerprint) && !isUsableEnc(fingerprint)) {
          lostParts.push('fingerprint');
        }
        if (lostParts.length) {
          addPendingReason(`SSH key ${lostParts.join(' and ')} dropped (invalid); private key imported.`);
        }
      }
    }

    // Rebuilt from whitelists (see pickAliasedFields): no request
    // passthrough, so unknown top-level/nested plaintext cannot be
    // stored. Malformed nested entries (null URI, string field, ...)
    // are dropped individually instead of losing the whole item.
    const cipher: Cipher = {
      id: await deterministicImportId(userId, idempotencySeed, 'cipher', i),
      userId: userId,
      type: Number(importedType) as CipherType,
      folderId: folderId,
      organizationId: null,
      collectionIds: [],
      name: importedName ?? null,
      notes: importedNotes ?? null,
      favorite: importedFavorite === true || importedFavorite === 1,
      login: login ? {
        username: login.username ?? null,
        password: login.password ?? null,
        uris: Array.isArray(login.uris)
          // deep31440: drop the contentless uri shells counted above.
          ? login.uris.filter((u: any) => isPlainRecord(u)
              && u.uri != null && String(u.uri).trim() !== '')
            .map((u: any) => ({
            uri: u.uri ?? null,
            uriChecksum: u.uriChecksum ?? null,
            // deep31440: UriMatchType is the closed enum 0-5; import
            // keeps only null / 0-5 (no string/float/out-of-range coercion).
            match: Number.isInteger(u.match) && u.match >= 0 && u.match <= 5 ? u.match : null,
          }))
          : null,
        totp: login.totp ?? null,
        autofillOnPageLoad: typeof login.autofillOnPageLoad === 'boolean' ? login.autofillOnPageLoad : null,
        // deep12240: retain the http-auth login setting like
        // autofillOnPageLoad instead of dropping it on import.
        httpAuthenticationEnabled: typeof login.httpAuthenticationEnabled === 'boolean' ? login.httpAuthenticationEnabled : null,
        fido2Credentials: Array.isArray(login.fido2Credentials)
          ? login.fido2Credentials.filter(isPlainRecord)
            .map((cred: any) => pickAliasedFields(cred, IMPORT_FIDO2_KEYS))
          : null,
        uri: login.uri ?? null,
        passwordRevisionDate: normalizeImportedNestedDate(login.passwordRevisionDate),
      } : null,
      card: pickAliasedFields(card, IMPORT_CARD_KEYS),
      identity: pickAliasedFields(identity, IMPORT_IDENTITY_KEYS),
      secureNote: secureNote
        ? { type: Number(readAliasedImportProp(secureNote, ['type', 'Type']) ?? 0) || 0 }
        : null,
      fields: Array.isArray(fields)
        // deep31440: drop the contentless field shells counted above.
        ? fields.filter((f: any) => isPlainRecord(f) && !(
            (readAliasedImportProp(f, ['name', 'Name']) == null
              || String(readAliasedImportProp(f, ['name', 'Name'])).trim() === '')
            && (readAliasedImportProp(f, ['value', 'Value']) == null
              || String(readAliasedImportProp(f, ['value', 'Value'])).trim() === '')))
          .map((f: any) => ({
          name: readAliasedImportProp(f, ['name', 'Name']) ?? null,
          value: readAliasedImportProp(f, ['value', 'Value']) ?? null,
          type: Number.isFinite(Number(readAliasedImportProp(f, ['type', 'Type']))) ? Number(readAliasedImportProp(f, ['type', 'Type'])) : 0,
          linkedId: Number.isFinite(Number(readAliasedImportProp(f, ['linkedId', 'LinkedId']))) && readAliasedImportProp(f, ['linkedId', 'LinkedId']) != null ? Number(readAliasedImportProp(f, ['linkedId', 'LinkedId'])) : null,
        }))
        : null,
      passwordHistory: Array.isArray(passwordHistory)
        ? passwordHistory.filter((entry: any) => isPlainRecord(entry)
            && typeof readAliasedImportProp(entry, ['password', 'Password']) === 'string'
            && (readAliasedImportProp(entry, ['password', 'Password']) as string) !== '')
          .map((entry: any) => ({
          password: readAliasedImportProp(entry, ['password', 'Password']) ?? null,
          lastUsedDate: normalizeImportedNestedDate(
            readAliasedImportProp(entry, ['lastUsedDate', 'LastUsedDate'])),
        }))
        : null,
      reprompt: Number(importedReprompt) === 1 ? 1 : 0,
      sshKey: normalizeCipherSshKeyForCompatibility(
        pickAliasedFields(pickedSshKey ?? sshKey, ['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint'])),
      bankAccount: pickAliasedFields(bankAccount, IMPORT_BANK_ACCOUNT_KEYS),
      driversLicense: pickAliasedFields(driversLicense, IMPORT_DRIVERS_LICENSE_KEYS),
      passport: pickAliasedFields(passport, IMPORT_PASSPORT_KEYS),
      key: key ?? null,
      // Sealed blob only in its validated shape; arbitrary `data`
      // strings are not stored beside a normal encrypted name.
      data: sealedData,
      createdAt: importedCreatedAt ?? now,
      updatedAt: now,
      archivedAt,
      deletedAt,
      // Keep the Bitwarden-shaped dates in the stored payload consistent
      // with the columns, whatever alias the client sent.
      deletedDate: deletedAt,
      archivedDate: archivedAt,
    } as Cipher;
    // deep1440: imported attachment metadata is stripped entirely
    // (both spellings). The blobs are not in the import payload;
    // storing the metadata created phantom attachments pointing at
    // blobs that do not exist. Real attachments arrive as rows via
    // the Web Vault attachment upload after import.
    delete (cipher as any).attachments;
    delete (cipher as any).attachments2;
    delete (cipher as any).Attachments;
    delete (cipher as any).Attachments2;
    // Same alias folding/stripping and proof-field removal as the live
    // create/update paths, so PascalCase plaintext cannot ride the
    // import passthrough past validation.
    stripSensitiveProofFields(cipher);
    // deep17040: normalizeCipherForStorage nulls a typed payload that
    // does not match the item type; a non-empty one is real content
    // being dropped, so report it via skippedNested instead of
    // importing as a clean success. Empty shells (all-null fields,
    // secureNote {type:0}) stay silent. Nulling itself is unchanged.
    {
      const typedKeys = ['login', 'secureNote', 'card', 'identity',
        'sshKey', 'bankAccount', 'driversLicense', 'passport'] as const;
      const hasContent = (value: unknown): boolean => {
        if (value == null || value === '' || value === false || value === 0) return false;
        if (Array.isArray(value)) return value.some(hasContent);
        if (typeof value === 'object') return Object.values(value).some(hasContent);
        return true;
      };
      const droppedTyped = typedKeys.filter((key, index) =>
        index + 1 !== Number(importedType) && hasContent((cipher as any)[key]));
      if (droppedTyped.length) {
        const reason = `Non-matching ${droppedTyped.join(', ')} payload dropped for cipher type ${Number(importedType)}.`;
        pendingNestedReason = pendingNestedReason
          ? `${pendingNestedReason} ${reason}`
          : reason;
      }
    }
    normalizeCipherForStorage(cipher);
    // deep1920: SSH item whose key material normalized away
    // (missing/plaintext fingerprint or keys) must not import as
    // an empty shell reported as success.
    if (Number(importedType) === 5 && !cipher.sshKey && !sealedData) {
      const reason = 'SSH key item imported without valid key material.';
      pendingNestedReason = pendingNestedReason
        ? `${pendingNestedReason} ${reason}`
        : reason;
    }
    const compatibilityError = validateCipherEncryptedFieldsForCompatibility(cipher);
    if (compatibilityError) {
      skippedCiphers.push({ index: i, sourceId, reason: compatibilityError });
      continue;
    }
    if (new TextEncoder().encode(JSON.stringify(cipher)).byteLength > LIMITS.request.cipherMaxTotalBytes) {
      skippedCiphers.push({
        index: i,
        sourceId,
        reason: `Exceeds the maximum total size of ${LIMITS.request.cipherMaxTotalBytes} bytes.`,
      });
      continue;
    }

    cipherRows.push(cipher);
    cipherMapRows.push({ index: i, sourceId, id: cipher.id });
    if (pendingNestedReason) {
      skippedNested.push({ index: i, sourceId, reason: pendingNestedReason });
    }
    } catch {
      // Unexpected per-item shape: skip and report, never 500 the batch.
      skippedCiphers.push({ index: i, sourceId: null, reason: 'Cipher entry is malformed.' });
    }
  }

  // A batch where every cipher was precheck-skipped imports nothing:
  // fail loudly (and write no folders) instead of reporting success.
  // Mixed batches import the qualified items and report the skips.
  // Folder-only import where every folder was skipped imports
  // nothing: fail loudly like the all-ciphers-skipped batch instead
  // of a 200 the client reads as success.
  if (ciphers.length === 0 && folders.length > 0
    && folderRows.length === 0 && skippedFolders.length > 0) {
    const first = skippedFolders[0];
    return errorResponse(
      `Import failed: all ${skippedFolders.length} folder(s) were skipped as unimportable ` +
      `(first: folder ${first.index + 1}: ${first.reason})`,
      400
    );
  }
  if (ciphers.length > 0 && cipherRows.length === 0 && skippedCiphers.length > 0) {
    const first = skippedCiphers[0];
    return errorResponse(
      `Import failed: all ${skippedCiphers.length} item(s) were skipped as unimportable ` +
      `(first: item ${first.index + 1}: ${first.reason})`,
      400
    );
  }

  // Validate every item before creating folders so a rejected retry leaves no duplicate folders.
  // Rows already present from an earlier attempt of this same import are
  // skipped (never overwritten); only missing rows are inserted and only
  // they count against the daily import budget, so a pure replay is not
  // charged again and cannot be blocked by the quota it already used.
  const [existingFolderOwners, existingCipherOwners] = await Promise.all([
    findExistingImportRows(env.DB, 'folders', folderRows.map((folder) => folder.id)),
    findExistingImportRows(env.DB, 'ciphers', cipherRows.map((cipher) => cipher.id)),
  ]);
  for (const owners of [existingFolderOwners, existingCipherOwners]) {
    for (const owner of owners.values()) {
      if (owner.userId !== userId) return errorResponse('Import idempotency conflict', 409);
    }
  }
  const missingFolders = folderRows.filter((folder) => !existingFolderOwners.has(folder.id));
  const missingCiphers = cipherRows.filter((cipher) => !existingCipherOwners.has(cipher.id));
  const missingItems = missingFolders.length + missingCiphers.length;
  const replayedItems = folderRows.length + cipherRows.length - missingItems;
  // Reservations live outside the block below so the chunk-failure
  // catch can refund against the exact bucket that was charged.
  const cipherDataById = new Map<string, string>();
  const importReservation: { bucketKey?: string } = {};
  const importItemsReservation: { bucketKey?: string } = {};
  if (missingItems > 0) {
    // Vault-data quota precheck for the whole batch, before any budget
    // is reserved or any row is written: without it the quota trigger
    // would abort a later chunk after earlier chunks (and the daily
    // import budget) already committed. Only missing rows count, so an
    // idempotent replay is never charged or rejected for rows it
    // already stored. Concurrent writes can still trip the trigger
    // mid-import; the router maps that to the same 413 and a retry
    // resumes from the rows that committed.
    // One buildCipherData per missing cipher, shared by the quota
    // precheck and the INSERT below (structuredClone + stringify of
    // every item twice was pure free-plan CPU waste).
    for (const cipher of missingCiphers) {
      cipherDataById.set(cipher.id, buildCipherData(cipher, cipher.folderId ?? null));
    }
    const newRowBytes = [
      ...missingFolders.map((folder) => vaultDataRowBytes([folder.name])),
      ...missingCiphers.map((cipher) => vaultDataRowBytes([cipherDataById.get(cipher.id), cipher.name, cipher.notes, cipher.key])),
    ];
    if (exceedsVaultDataQuota(await getUserVaultDataBytes(env.DB, userId), newRowBytes)) {
      return errorResponse(VAULT_DATA_QUOTA_ERROR, 413);
    }
    // deep1680: row-count caps get the same whole-batch precheck as
    // bytes — without it the row-quota trigger aborted a later chunk
    // after earlier chunks (and the daily budget) already committed.
    const rowCounts = await env.DB.prepare(
      'SELECT (SELECT COUNT(*) FROM ciphers WHERE user_id = ?) AS ciphers, ' +
      '(SELECT COUNT(*) FROM folders WHERE user_id = ?) AS folders'
    ).bind(userId, userId).first<{ ciphers: number; folders: number }>();
    if (exceedsVaultRowQuota(
      { ciphers: Number(rowCounts?.ciphers ?? 0), folders: Number(rowCounts?.folders ?? 0) },
      { ciphers: missingCiphers.length, folders: missingFolders.length }
    )) {
      return errorResponse(VAULT_DATA_QUOTA_ERROR, 413);
    }
    // Reserve the whole request before any folder or cipher batch can commit.
    // deep43440 E11: a throw from either reservation stage refunds
    // whichever stage already charged (bucketKey set), instead of
    // leaking the first unit when the second stage errors.
    try {
      const denied = await enforceInstanceDailyLimit(env.DB, 'imports', 1, importReservation);
      if (denied) return denied;
      const overLimit = await enforceInstanceDailyLimit(
        env.DB, 'importItems', missingItems, importItemsReservation);
      if (overLimit) {
        // deep1200: nothing was imported; refund the imports unit.
        await refundInstanceDailyLimit(env.DB, 'imports', 1, importReservation.bucketKey);
        return overLimit;
      }
    } catch (error) {
      if (importItemsReservation.bucketKey) {
        await refundInstanceDailyLimit(
          env.DB, 'importItems', missingItems, importItemsReservation.bucketKey);
      }
      if (importReservation.bucketKey) {
        await refundInstanceDailyLimit(env.DB, 'imports', 1, importReservation.bucketKey);
      }
      throw error;
    }
  }

  try {
  // closeout3: bump the revision BEFORE the first INSERT. A user-key
  // rotation whose snapshot/id-set precheck ran before this import
  // must fail its in-batch revision guard instead of committing a
  // transform set that excludes these rows (they would stay wrapped
  // under the old user key); a rotation starting after the bump sees
  // the new revision and its id-set check catches the landed rows.
  // The post-import bump below stays, so clients still sync once the
  // rows are in.
  if (missingItems > 0) {
    await storage.updateRevisionDate(userId);
  }
  if (missingFolders.length > 0) {
    const folderStatements = missingFolders.map(folder =>
      importSecurityStamp
        ? env.DB
          .prepare(
            'INSERT INTO folders(id, user_id, name, created_at, updated_at) ' +
            'SELECT ?, ?, ?, ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) ' +
            'ON CONFLICT(id) DO NOTHING'
          )
          .bind(folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt,
            userId, importSecurityStamp)
        : env.DB
          .prepare(
            'INSERT INTO folders(id, user_id, name, created_at, updated_at) VALUES(?, ?, ?, ?, ?) ' +
            'ON CONFLICT(id) DO NOTHING'
          )
          .bind(folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt)
    );
    await runBatchInChunks(env.DB, folderStatements, batchChunkSize);
  }

  if (missingCiphers.length > 0) {
    const cipherStatements = missingCiphers.map(cipher => {
      // deep4080: store the same scalar-stripped payload as the live
      // write paths; the full JSON double-counted name/notes/key
      // against the vault quota and could 413 a whole batch.
      const data = cipherDataById.get(cipher.id)
        ?? buildCipherData(cipher, cipher.folderId ?? null);
      // Folder-delete race: the folder may be deleted after the
      // existing-folder check above and before this insert; its
      // delete batch already cleared references, so inserting the
      // stale folder_id would resurrect a dangling reference. Guard
      // atomically in the INSERT: folder gone -> import unfiled.
      return env.DB
        .prepare(
          'INSERT INTO ciphers(id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at) ' +
          'SELECT ?, ?, ?, CASE WHEN ? IS NOT NULL AND EXISTS(SELECT 1 FROM folders WHERE id = ? AND user_id = ?) THEN ? ELSE NULL END, ?, ?, ?, ' +
          "CASE WHEN ? IS NOT NULL AND EXISTS(SELECT 1 FROM folders WHERE id = ? AND user_id = ?) THEN ? ELSE json_set(?, '$.folderId', NULL) END, ?, ?, ?, ?, ?, ? " +
          (importSecurityStamp
            ? 'WHERE EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) '
            : '') +
          'ON CONFLICT(id) DO NOTHING'
        )
        .bind(
          cipher.id,
          cipher.userId,
          Number(cipher.type) || 1,
          bindNull(cipher.folderId),
          bindNull(cipher.folderId),
          userId,
          bindNull(cipher.folderId),
          bindNull(cipher.name),
          bindNull(cipher.notes),
          cipher.favorite ? 1 : 0,
          bindNull(cipher.folderId),
          bindNull(cipher.folderId),
          userId,
          data,
          data,
          bindNull(cipher.reprompt ?? 0),
          bindNull(cipher.key),
          cipher.createdAt,
          cipher.updatedAt,
          bindNull(cipher.archivedAt),
          bindNull(cipher.deletedAt),
          ...(importSecurityStamp ? [userId, importSecurityStamp] : [])
        );
    });
    await runBatchInChunks(env.DB, cipherStatements, batchChunkSize);
  }

  // ON CONFLICT DO NOTHING also swallows a failed stamp predicate
  // (changes = 0 either way), so verify every missing row actually
  // landed under this user. A concurrent identical import landing
  // the same deterministic ids counts as landed; anything else is
  // the stamp predicate refusing (rotation/password change landed
  // mid-import) and the whole chunk errors instead of reporting a
  // silent partial success. The catch below refunds the unlanded
  // budget share and returns the 409.
  if (missingItems > 0) {
    const [landedFolders, landedCiphers] = await Promise.all([
      findExistingImportRows(env.DB, 'folders', missingFolders.map((folder) => folder.id)),
      findExistingImportRows(env.DB, 'ciphers', missingCiphers.map((cipher) => cipher.id)),
    ]);
    const landedCount = [...landedFolders.values(), ...landedCiphers.values()]
      .filter((owner) => owner.userId === userId).length;
    if (landedCount < missingItems) {
      throw new ImportStampChangedError();
    }
  }

  } catch (error) {
    // deep1440: a chunk failure after earlier chunks committed must
    // still bump the revision so clients sync the partial import
    // instead of trusting a stale snapshot.
    if (missingItems > 0) {
      // The daily importItems budget was reserved for every missing
      // row up front, but only the rows that actually landed may
      // stay charged: refunding nothing double-charged the unlanded
      // remainder on retry (the retry reserves it again), while
      // refunding everything would let a landed partial import be
      // re-spent on a different, larger payload. Recheck the
      // missing ids and refund only the unlanded part, into the
      // bucket that was charged. Best-effort: if the recheck itself
      // fails, the charge stands (fail closed) and the original
      // error still wins.
      try {
        const [landedFolders, landedCiphers] = await Promise.all([
          findExistingImportRows(env.DB, 'folders', missingFolders.map((folder) => folder.id)),
          findExistingImportRows(env.DB, 'ciphers', missingCiphers.map((cipher) => cipher.id)),
        ]);
        const landed = [...landedFolders.values(), ...landedCiphers.values()]
          .filter((owner) => owner.userId === userId).length;
        const unlanded = missingItems - landed;
        if (unlanded > 0) {
          await refundInstanceDailyLimit(
            env.DB, 'importItems', unlanded, importItemsReservation.bucketKey);
        }
        // deep31440: a chunk that landed nothing also refunds the
        // imports unit — no import happened. A partial landing
        // keeps it, since an import did occur.
        if (landed === 0) {
          await refundInstanceDailyLimit(
            env.DB, 'imports', 1, importReservation.bucketKey);
        }
      } catch { /* original error wins; unrefunded budget fails closed */ }
      const partialRevision = await storage.updateRevisionDate(userId).catch(() => null);
      if (partialRevision) notifyUserVaultSync(env, userId, partialRevision, readActingDeviceIdentifier(request));
    }
    if (error instanceof ImportStampChangedError) {
      return errorResponse(
        'Vault changed during import (key rotation or password change); sync and retry the import', 409);
    }
    throw error;
  }

  // deep1440: an empty / fully replayed import changes nothing and
  // must not bump the revision (every client would resync for free).
  // deep25440: except when the replayed rows already in the vault
  // carry an updated_at past the stored revision — the first attempt
  // landed rows but died before its bump, so clients trusting the
  // revision never sync them. Repair exactly that: bump only when a
  // replayed row is newer than the revision (or no revision row
  // exists), never unconditionally on replay.
  if (missingItems === 0 && replayedItems > 0) {
    const replayedUpdatedAt = [...existingFolderOwners.values(), ...existingCipherOwners.values()]
      .map((owner) => Date.parse(owner.updatedAt || ''))
      .filter((value) => Number.isFinite(value));
    if (replayedUpdatedAt.length) {
      const revisionRow = await env.DB
        .prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?')
        .bind(userId)
        .first<{ revision_date: string }>();
      const revisionMs = revisionRow ? Date.parse(revisionRow.revision_date) : Number.NaN;
      if (!Number.isFinite(revisionMs) || Math.max(...replayedUpdatedAt) > revisionMs) {
        const revisionDate = await storage.updateRevisionDate(userId);
        notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
      }
    }
  }
  if (missingItems > 0) {
    const revisionDate = await storage.updateRevisionDate(userId);
    notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
    // deep2160: a successful import is audited (counts only); a
    // fully replayed import changed nothing and writes no event.
    await writeAuditEvent(storage, {
      actorUserId: userId,
      action: 'cipher.import',
      category: 'data',
      level: 'info',
      targetType: 'user',
      targetId: userId,
      metadata: {
        count: missingItems,
        ciphers: missingCiphers.length,
        requestedCount: ciphers.length,
        ...auditRequestMetadata(request),
      },
    });
  }

  const replayHeaders = {
    'X-Import-Replayed-Items': String(replayedItems),
    'X-Import-Inserted-Items': String(missingItems),
    'X-Import-Skipped-Items': String(skippedCiphers.length),
    'X-Import-Skipped-Folders': String(skippedFolders.length),
    'X-Import-Skipped-Relationships': String(skippedRelationships),
    'X-Import-Skipped-Nested-Entries': String(skippedNested.length),
  };
  if (returnCipherMap) {
    const response = jsonResponse({
      object: 'import-result',
      cipherMap: cipherMapRows,
      skipped: skippedCiphers,
      skippedFolders,
      skippedNested,
    });
    for (const [name, value] of Object.entries(replayHeaders)) response.headers.set(name, value);
    return response;
  }

  return new Response(null, { status: 200, headers: replayHeaders });
}
