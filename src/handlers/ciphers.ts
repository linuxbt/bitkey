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
import { StorageService } from '../services/storage';
import {
  notifyUserCipherCreate,
  notifyUserCipherDelete,
  notifyUserCipherUpdate,
  notifyUserCiphersSync,
  notifyUserVaultSync,
} from '../durable/notifications-hub';
import { jsonResponse, errorResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import { deleteBlobObject, getAttachmentObjectKey } from '../services/blob-store';
import { parsePagination, encodeContinuationToken } from '../utils/pagination';
import { readActingDeviceIdentifier } from '../utils/device';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { readNullableFullUpdateField } from './cipher-full-update';
import { parseBulkIds } from '../utils/bulk-ids';
import { parseSealedCipherBlob } from '../../shared/cipher-blob';
import { LIMITS } from '../config/limits';

// CONTRACT:
// Cipher JSON is the highest-risk Bitwarden compatibility surface. Preserve
// unknown/future client fields by default, then override only server-owned
// fields. Any change to cipher response shape must be checked against /api/sync,
// attachments, import/export, and current official clients.
export interface CipherResponseOptions {
  preserveRepairableUris?: boolean;
  validFolderIds?: ReadonlySet<string>;
}

export function shouldPreserveRepairableCipherUris(request: Request): boolean {
  return request.headers.get('X-NodeWarden-Web') === '1';
}

function cipherResponseOptionsForRequest(request: Request): CipherResponseOptions {
  return { preserveRepairableUris: shouldPreserveRepairableCipherUris(request) };
}

function normalizeOptionalId(value: unknown): string | null {
  if (value == null) return null;
  const normalized = String(value).trim();
  return normalized ? normalized : null;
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
  const current = await storage.getCipherForUser(id, userId);
  return current
    ? errorResponse('The cipher was changed by another request. Resync and try again.', 409)
    : errorResponse('Cipher not found', 404);
}

function normalizeResponseFolderId(folderId: unknown, validFolderIds?: ReadonlySet<string>): string | null {
  const normalized = normalizeOptionalId(folderId);
  if (!normalized) return null;
  return validFolderIds && !validFolderIds.has(normalized) ? null : normalized;
}

function readBooleanOrFallback(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function buildCipherPermissions(passthrough: Record<string, unknown>): { delete: boolean; restore: boolean } {
  const raw = passthrough.permissions;
  const source = raw && typeof raw === 'object' && !Array.isArray(raw)
    ? raw as Record<string, unknown>
    : null;

  return {
    delete: readBooleanOrFallback(source?.delete, true),
    restore: readBooleanOrFallback(source?.restore, true),
  };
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

function normalizeCipherTimestamp(value: unknown): string | null {
  if (value == null || value === '') return null;
  const parsed = new Date(String(value));
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
}

function readCipherArchivedAt(source: any, fallback: string | null = null): string | null {
  const archived = getAliasedProp(source, ['archivedAt', 'ArchivedAt', 'archivedDate', 'ArchivedDate']);
  return archived.present ? normalizeCipherTimestamp(archived.value) : fallback;
}

function isStaleCipherUpdate(existingUpdatedAt: string, clientRevisionDate: unknown): boolean {
  const normalizedRevisionDate = normalizeCipherTimestamp(clientRevisionDate);
  if (!normalizedRevisionDate) return false;
  const existingTs = Date.parse(existingUpdatedAt);
  const clientTs = Date.parse(normalizedRevisionDate);
  // The Bitwarden SDK sends whole seconds. An explicit fractional part, including .000, keeps its precision.
  const wholeSeconds = typeof clientRevisionDate === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$/i.test(clientRevisionDate);
  if (wholeSeconds) return Math.floor(existingTs / 1000) * 1000 > clientTs;
  return existingTs > clientTs;
}

function syncCipherComputedAliases(cipher: Cipher): Cipher {
  cipher.archivedDate = cipher.archivedAt ?? null;
  cipher.deletedDate = cipher.deletedAt ?? null;
  return cipher;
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
  const trimmed = value.trim();
  const dot = trimmed.indexOf('.');
  if (dot <= 0) return false;
  const type = Number(trimmed.slice(0, dot));
  if (!Number.isInteger(type) || type < 0) return false;
  const parts = trimmed.slice(dot + 1).split('|');
  if (parts.some((part) => part.length === 0)) return false;

  // Bitwarden's legacy symmetric EncString variants require IV + data,
  // while the authenticated AES-CBC-HMAC variant requires IV + data + MAC.
  if (type === 0 || type === 1 || type === 4) return parts.length >= 2;
  if (type === 2) return parts.length === 3;

  // Keep newer one-part formats, such as COSE Encrypt0, future-compatible.
  return parts.length >= 1;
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
  if (!source || typeof source !== 'object') return source ?? null;
  const next: Record<string, any> = { ...source };
  const entries = Array.isArray(encryptedKeys)
    ? encryptedKeys.map((key) => [key, 10000] as const)
    : Object.entries(encryptedKeys);
  for (const [key, maxLength] of entries) {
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

function normalizeCipherForStorage(cipher: Cipher): Cipher {
  cipher.login = normalizeCipherLoginForStorage(cipher.login);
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
      if (value && typeof value === 'object') {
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
        (cipher as any)[key] = value ?? null;
      }
    }
    delete (cipher as any)[alias];
  }
  cipher.sshKey = normalizeCipherSshKeyForCompatibility(cipher.sshKey);
  cipher.folderId = normalizeOptionalId(cipher.folderId);
  const hasArchivedAt = Object.prototype.hasOwnProperty.call(cipher as object, 'archivedAt');
  cipher.archivedAt = hasArchivedAt
    ? normalizeCipherTimestamp(cipher.archivedAt) ?? null
    : normalizeCipherTimestamp(cipher.archivedDate) ?? null;
  return syncCipherComputedAliases(cipher);
}

const FIDO2_REQUIRED_ENCRYPTED_KEYS = [
  'credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'counter', 'discoverable',
] as const;
const FIDO2_OPTIONAL_ENCRYPTED_KEYS = ['userHandle', 'userName', 'rpName', 'userDisplayName'] as const;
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

export function normalizeCipherLoginForStorage(login: any): any {
  if (!login || typeof login !== 'object') return login ?? null;
  const normalized = normalizeLoginAliases(login, [
    'username', 'password', 'totp', 'uri', 'uris', 'fido2Credentials', 'autofillOnPageLoad', 'passwordRevisionDate',
  ]);
  if (Array.isArray(normalized.uris)) {
    normalized.uris = normalized.uris.map((uri) =>
      uri && typeof uri === 'object' ? normalizeLoginAliases(uri, ['uri', 'uriChecksum', 'match']) : uri);
  }
  normalized.fido2Credentials = Array.isArray(normalized.fido2Credentials)
    ? normalized.fido2Credentials.map((credential) => {
      if (!credential || typeof credential !== 'object') return credential;
      const next = normalizeLoginAliases(credential, [...FIDO2_ENCRYPTED_KEYS, 'creationDate']);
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
  preserveRepairableUris: boolean = false
): any {
  const normalized = normalizeCipherLoginForStorage(login);
  if (!normalized || typeof normalized !== 'object') return normalized ?? null;
  const next = sanitizeEncryptedObject(normalized, {
    username: 1000,
    password: 5000,
    totp: 1000,
    uri: 10000,
  });
  if (!next) return null;
  next.uris = normalizeCipherLoginUrisForCompatibility(next.uris, {
    requiresUriChecksum,
    preserveRepairableUris,
  });
  next.fido2Credentials = normalizeFido2CredentialsForCompatibility(next.fido2Credentials);
  return next;
}

function normalizeCipherLoginUrisForCompatibility(
  uris: any,
  options: { requiresUriChecksum?: boolean; preserveRepairableUris?: boolean } = {}
): any[] | null {
  if (!Array.isArray(uris) || uris.length === 0) return null;
  const out: any[] = [];

  for (const uri of uris) {
    if (!uri || typeof uri !== 'object') continue;
    const next = sanitizeEncryptedObject(uri, ['uri', 'uriChecksum']);
    if (!next) continue;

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

export function validateCipherEncryptedFieldsForCompatibility(cipher: Cipher): string | null {
  if (cipher.name != null && !optionalEncStringWithin(cipher.name, 1000)) return 'Cipher name must be an encrypted string up to 1000 characters.';
  if (cipher.notes != null && !optionalEncStringWithin(cipher.notes, 10000)) return 'Cipher notes must be an encrypted string up to 10000 characters.';

  const login = cipher.login as any;
  if (login && typeof login === 'object') {
    if (login.username != null && !optionalEncStringWithin(login.username, 1000)) return 'Login username must be an encrypted string up to 1000 characters.';
    if (login.password != null && !optionalEncStringWithin(login.password, 5000)) return 'Login password must be an encrypted string up to 5000 characters.';
    if (login.totp != null && !optionalEncStringWithin(login.totp, 1000)) return 'Login TOTP must be an encrypted string up to 1000 characters.';
    if (login.uri != null && !optionalEncStringWithin(login.uri, 10000)) return 'Login URI must be an encrypted string up to 10000 characters.';

    if (Array.isArray(login.uris)) {
      if (login.uris.length > LIMITS.request.cipherMaxUris) return `Login URIs exceed the maximum of ${LIMITS.request.cipherMaxUris} entries.`;
      for (const uri of login.uris) {
        if (!uri || typeof uri !== 'object') continue;
        if (uri.uri != null && !optionalEncStringWithin(uri.uri, 10000)) return 'Login URI must be an encrypted string up to 10000 characters.';
        if (uri.uriChecksum != null && !optionalEncStringWithin(uri.uriChecksum, 10000)) return 'Login URI checksum must be an encrypted string up to 10000 characters.';
      }
    }

    // Validate FIDO2 credentials — all encrypted-string fields, both required and optional, must be valid.
    if (Array.isArray(login.fido2Credentials)) {
      if (login.fido2Credentials.length > LIMITS.request.cipherMaxFido2Credentials) return `FIDO2 credentials exceed the maximum of ${LIMITS.request.cipherMaxFido2Credentials} entries.`;
      for (const cred of login.fido2Credentials) {
        if (!cred || typeof cred !== 'object') continue;
        for (const key of FIDO2_ENCRYPTED_KEYS) {
          if (cred[key] != null && !optionalEncStringWithin(cred[key], 10000)) return `FIDO2 credential ${key} must be an encrypted string.`;
        }
      }
    }
  }

  // Validate SSH key fields — all three must be encrypted strings.
  const sshKey = cipher.sshKey as any;
  if (sshKey && typeof sshKey === 'object') {
    if (sshKey.privateKey != null && !optionalEncStringWithin(sshKey.privateKey, 10000)) return 'SSH key private key must be an encrypted string.';
    if (sshKey.publicKey != null && !optionalEncStringWithin(sshKey.publicKey, 10000)) return 'SSH key public key must be an encrypted string.';
    const fingerprint = sshKey.keyFingerprint ?? sshKey.fingerprint;
    if (fingerprint != null && !optionalEncStringWithin(fingerprint, 10000)) return 'SSH key fingerprint must be an encrypted string.';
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
  if (Array.isArray(cipher.passwordHistory)) {
    if (cipher.passwordHistory.length > LIMITS.request.cipherMaxPasswordHistory) return `Password history exceeds the maximum of ${LIMITS.request.cipherMaxPasswordHistory} entries.`;
    for (const entry of cipher.passwordHistory) {
      if (!entry || typeof entry !== 'object') continue;
      if (entry.password != null && !optionalEncStringWithin(entry.password, 10000)) return 'Password history entry must be an encrypted string.';
    }
  }

  // Custom fields are an array of small encrypted entries: bound both the count
  // and the per-entry encrypted value length.
  if (Array.isArray((cipher as any).fields)) {
    if ((cipher as any).fields.length > LIMITS.request.cipherMaxFields) return `Cipher fields exceed the maximum of ${LIMITS.request.cipherMaxFields} entries.`;
    for (const field of (cipher as any).fields) {
      if (!field || typeof field !== 'object') continue;
      if (field.name != null && !optionalEncStringWithin(field.name, 1000)) return 'Cipher field name must be an encrypted string up to 1000 characters.';
      if (field.value != null && !optionalEncStringWithin(field.value, 10000)) return 'Cipher field value must be an encrypted string up to 10000 characters.';
    }
  }

  return null;
}

function normalizeFido2CredentialsForCompatibility(credentials: any): any[] | null {
  if (!Array.isArray(credentials) || credentials.length === 0) return null;
    if (credentials.length > LIMITS.request.cipherMaxFido2Credentials) credentials = credentials.slice(0, LIMITS.request.cipherMaxFido2Credentials);
  const out: any[] = [];

  for (const credential of credentials) {
    if (!credential || typeof credential !== 'object') continue;
    const next: Record<string, any> = { ...credential };
    let valid = true;
    for (const key of FIDO2_REQUIRED_ENCRYPTED_KEYS) {
        if (!optionalEncStringWithin(next[key], 10000)) {
        valid = false;
        break;
      }
    }
    if (!valid) continue;
    for (const key of FIDO2_OPTIONAL_ENCRYPTED_KEYS) {
      if (Object.prototype.hasOwnProperty.call(next, key)) {
          next[key] = optionalEncStringWithin(next[key], 10000);
      }
    }
    out.push(next);
  }

  return out.length ? out : null;
}

// Android 2026.2.0 requires sshKey.keyFingerprint in sync payloads.
// Keep legacy alias "fingerprint" in parallel for older web payloads.
export function normalizeCipherSshKeyForCompatibility(sshKey: any): any {
  if (!sshKey || typeof sshKey !== 'object') return sshKey ?? null;

  const candidate =
    sshKey.keyFingerprint !== undefined && sshKey.keyFingerprint !== null
      ? sshKey.keyFingerprint
      : sshKey.fingerprint;

  const normalizedFingerprint =
    candidate === undefined || candidate === null
      ? ''
      : String(candidate);

  if (
    !optionalEncStringWithin(sshKey.privateKey, 10000) ||
    !optionalEncStringWithin(sshKey.publicKey, 10000) ||
    !optionalEncStringWithin(normalizedFingerprint, 10000)
  ) {
    return null;
  }

  return {
    ...sshKey,
    privateKey: String(sshKey.privateKey).trim(),
    publicKey: String(sshKey.publicKey).trim(),
    keyFingerprint: normalizedFingerprint,
    fingerprint: normalizedFingerprint,
  };
}

function normalizeCipherSecureNoteForCompatibility(secureNote: any): CipherSecureNote | null {
  if (!secureNote || typeof secureNote !== 'object') return null;
  const type = Number(secureNote?.type ?? secureNote?.Type ?? 0);
  return {
    ...secureNote,
    type: Number.isFinite(type) ? type : 0,
  };
}

// Format attachments for API response
export function formatAttachments(attachments: Attachment[]): any[] | null {
  if (attachments.length === 0) return null;
  const formatted = attachments
    .filter((a) => isValidEncString(a.fileName))
    .map(a => ({
      id: a.id,
      fileName: a.fileName.trim(),
      // Bitwarden clients decode attachment size as string in cipher payloads.
      size: String(Number(a.size) || 0),
      sizeName: a.sizeName,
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
function validateIncomingAttachmentMetadata(cipherData: any): string | null {
  for (const item of readIncomingAttachmentMetadata(cipherData)) {
    if (item.hasFileName && item.fileName != null && item.fileName !== ''
      && !isValidEncString(item.fileName)) {
      return 'Attachment fileName must be an encrypted string.';
    }
    if (item.hasKey && item.key != null && item.key !== '' && !isValidEncString(item.key)) {
      return 'Attachment key must be an encrypted string.';
    }
  }
  return null;
}

async function syncIncomingAttachmentMetadata(
  storage: StorageService,
  cipherId: string,
  cipherData: any,
  userId: string
): Promise<void> {
  const incoming = readIncomingAttachmentMetadata(cipherData);
  if (!incoming.length) return;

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
      // CAS: if the metadata changed concurrently, that newer write wins
      // and this stale sync is skipped instead of rolling it back.
      await storage.saveAttachment(attachment, { mustExist: true, userId, expected });
    }
  }
}

export function applyCipherEmbeddedAttachmentMetadata(cipherData: any, attachments: Attachment[]): Attachment[] {
  const incoming = readIncomingAttachmentMetadata(cipherData);
  if (!incoming.length || !attachments.length) return attachments;

  const incomingById = new Map(incoming.map((item) => [item.id, item]));
  return attachments.map((attachment) => {
    const item = incomingById.get(attachment.id);
    if (!item) return attachment;

    const next: Attachment = { ...attachment };
    if (item.hasFileName) {
      const fileName = String(item.fileName || '').trim();
      if (isValidEncString(fileName)) {
        next.fileName = fileName;
      }
    }
    if (item.hasKey) {
      next.key = optionalEncString(item.key);
    }
    // Keep the server-recorded size (see syncIncomingAttachmentMetadata);
    // embedded client metadata must not override quota-relevant fields.
    return next;
  });
}

function normalizeCipherFieldsForCompatibility(fields: any): any[] | null {
  if (!Array.isArray(fields) || fields.length === 0) return null;
    const limited = fields.length > LIMITS.request.cipherMaxFields ? fields.slice(0, LIMITS.request.cipherMaxFields) : fields;
  const out = limited
      .map((field: any) => {
      if (!field || typeof field !== 'object') return null;
      return {
        ...field,
          name: optionalEncStringWithin(field.name, 1000),
          value: optionalEncStringWithin(field.value, 10000),
        type: Number(field.type) || 0,
        linkedId: field.linkedId ?? null,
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
      .filter((entry: any) => entry && typeof entry === 'object' && optionalEncStringWithin(entry.password, 10000))
    .map((entry: any) => ({
      ...entry,
        password: String(entry.password).trim().slice(0, 10000),
      lastUsedDate: normalizeCipherTimestamp(entry.lastUsedDate) ?? new Date().toISOString(),
    }));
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
  const responseCipherKey = optionalEncString(cipher.key);
  const normalizedLogin = normalizeCipherLoginForCompatibility(
    readCipherProp(cipher, ['login', 'Login']).value,
    !!responseCipherKey,
    !!options.preserveRepairableUris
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
  const normalizedSshKey = normalizeCipherSshKeyForCompatibility((passthrough as any).sshKey ?? null);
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
  const responseType = Number(cipher.type) || 1;
  const normalizedSecureNote = responseType === 2
    ? normalizeCipherSecureNoteForCompatibility((passthrough as any).secureNote ?? null) ?? { type: 0 }
    : null;
  const responseAttachments = applyCipherEmbeddedAttachmentMetadata(cipher, attachments);
  const responsePermissions = buildCipherPermissions(passthrough);

  return {
    // Pass through ALL stored cipher fields (known + unknown)
    ...passthrough,
    // Server-computed / enforced fields (always override)
    folderId: normalizeResponseFolderId(cipher.folderId, options.validFolderIds),
    type: responseType,
    organizationId: normalizeOptionalId((passthrough as any).organizationId ?? null),
    organizationUseTotp: !!((passthrough as any).organizationUseTotp ?? false),
    creationDate: createdAt,
    revisionDate: updatedAt,
    deletedDate: deletedAt,
    archivedDate: archivedAt ?? null,
    edit: readBooleanOrFallback((passthrough as any).edit, true),
    viewPassword: readBooleanOrFallback((passthrough as any).viewPassword, true),
    permissions: responsePermissions,
    object: 'cipherDetails',
    collectionIds: Array.isArray((passthrough as any).collectionIds) ? (passthrough as any).collectionIds : [],
    attachments: formatAttachments(responseAttachments),
    name: isValidEncString(cipher.name) ? cipher.name.trim() : cipher.name,
    notes: optionalEncString(cipher.notes),
    login: normalizedLogin,
    card: normalizedCard,
    identity: normalizedIdentity,
    secureNote: normalizedSecureNote,
    fields: normalizeCipherFieldsForCompatibility((passthrough as any).fields),
    passwordHistory: normalizePasswordHistoryForCompatibility((passthrough as any).passwordHistory),
    sshKey: normalizedSshKey,
    bankAccount: responseType === 6 ? normalizedBankAccount : null,
    driversLicense: responseType === 7 ? normalizedDriversLicense : null,
    passport: responseType === 8 ? normalizedPassport : null,
    key: responseCipherKey,
    data: typeof (passthrough as any).data === 'string' ? (passthrough as any).data : null,
    encryptedFor: (passthrough as any).encryptedFor ?? null,
  };
}

// GET /api/ciphers
export async function handleGetCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const url = new URL(request.url);
  const includeDeleted = url.searchParams.get('deleted') === 'true';
  const pagination = parsePagination(url);

  let filteredCiphers: Cipher[];
  let continuationToken: string | null = null;
  if (pagination) {
    const pageRows = await storage.getCiphersPage(
      userId,
      includeDeleted,
      pagination.limit + 1,
      pagination.offset
    );
    const hasNext = pageRows.length > pagination.limit;
    filteredCiphers = hasNext ? pageRows.slice(0, pagination.limit) : pageRows;
    continuationToken = hasNext ? encodeContinuationToken(pagination.offset + filteredCiphers.length) : null;
  } else {
    const ciphers = await storage.getAllCiphers(userId);
    filteredCiphers = includeDeleted
      ? ciphers
      : ciphers.filter(c => !c.deletedAt);
  }

  const attachmentsByCipher = await storage.getAttachmentsByCipherIds(
    filteredCiphers.map((cipher) => cipher.id)
  );
  const validFolderIds = new Set((await storage.getAllFolders(userId)).map((folder) => folder.id));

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
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  const attachments = await storage.getAttachmentsByCipher(cipher.id);
  const responseOptions = cipherResponseOptionsForRequest(request);
  return jsonResponse(
    cipherToResponse(cipher, attachments, responseOptions)
  );
}

async function verifyFolderOwnership(storage: StorageService, folderId: string | null | undefined, userId: string): Promise<boolean> {
  if (!folderId) return true;
  const folder = await storage.getFolderForUser(folderId, userId);
  return !!folder;
}

// POST /api/ciphers
export async function handleCreateCipher(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: any;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // Handle nested cipher object (from some clients)
  // Android client sends PascalCase "Cipher" for organization ciphers
  const cipherData = body.Cipher || body.cipher || body;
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

  if (createKey.present && !shouldAcceptCipherKey(createKey.value)) {
    return errorResponse('Cipher key encryption is not supported by this server. Resync the client and try again.', 400);
  }

  const now = new Date().toISOString();
  // Opaque passthrough: spread ALL client fields to preserve unknown/future ones,
  // then override only server-controlled fields.
  const cipher: Cipher = {
    ...cipherData,
    // Server-controlled fields (always override client values)
    id: generateUUID(),
    userId: userId,
    type: Number(cipherData.type) || 1,
    favorite: !!cipherData.favorite,
    reprompt: cipherData.reprompt || 0,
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
  normalizeCipherForStorage(cipher);
  const compatibilityError = validateCipherEncryptedFieldsForCompatibility(cipher);
  if (compatibilityError) return errorResponse(compatibilityError, 400);
  const attachmentMetadataError = validateIncomingAttachmentMetadata(cipherData);
  if (attachmentMetadataError) return errorResponse(attachmentMetadataError, 400);

  // Prevent referencing a folder owned by another user.
  if (cipher.folderId) {
    const folderOk = await verifyFolderOwnership(storage, cipher.folderId, userId);
    if (!folderOk) return errorResponse('Folder not found', 404);
  }

  await storage.saveCipher(cipher);
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherCreateForRequest(request, env, cipher, revisionDate);
  const responseOptions = cipherResponseOptionsForRequest(request);

  return jsonResponse(
    cipherToResponse(cipher, [], responseOptions),
    200
  );
}

// PUT /api/ciphers/:id
export async function handleUpdateCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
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

  // Handle nested cipher object
  // Android client sends PascalCase "Cipher" for organization ciphers
  const cipherData = body.Cipher || body.cipher || body;
  const incomingKey = readCipherProp<string | null>(cipherData, ['key', 'Key']);
  const incomingLogin = readCipherProp<CipherLogin | null>(cipherData, ['login', 'Login']);
  const incomingCard = readCipherProp<CipherCard | null>(cipherData, ['card', 'Card']);
  const incomingIdentity = readCipherProp<CipherIdentity | null>(cipherData, ['identity', 'Identity']);
  const incomingSecureNote = readCipherProp<CipherSecureNote | null>(cipherData, ['secureNote', 'SecureNote']);
  const incomingSshKey = readCipherProp<CipherSshKey | null>(cipherData, ['sshKey', 'SshKey']);
  const incomingBankAccount = readCipherProp<CipherBankAccount | null>(cipherData, ['bankAccount', 'BankAccount']);
  const incomingDriversLicense = readCipherProp<CipherDriversLicense | null>(cipherData, ['driversLicense', 'DriversLicense']);
  const incomingPassport = readCipherProp<CipherPassport | null>(cipherData, ['passport', 'Passport']);
  const incomingPasswordHistory = readCipherProp<PasswordHistory[] | null>(cipherData, ['passwordHistory', 'PasswordHistory']);
  const incomingRevisionDate = readCipherProp(cipherData, ['lastKnownRevisionDate', 'LastKnownRevisionDate']).value;
  const preserveRevisionDate =
    shouldPreserveRepairableCipherUris(request)
    && (body.preserveRevisionDate === true || cipherData.preserveRevisionDate === true);

  if (incomingKey.present && !shouldAcceptCipherKey(incomingKey.value)) {
    return errorResponse('Cipher key encryption is not supported by this server. Resync the client and try again.', 400);
  }

  if (isStaleCipherUpdate(existingCipher.updatedAt, incomingRevisionDate)) {
    return errorResponse('The client copy of this cipher is out of date. Resync the client and try again.', 400);
  }

  const nextType = Number(cipherData.type) || existingCipher.type;

  // Old-client guard: clients that do not understand newer cipher types
  // (SSH key and beyond) or per-item keys must not rewrite such items
  // into a shape that drops their typed payload. Reject type downgrades
  // and updates that omit the existing typed object.
  const typedPayloadByType: Record<number, { present: boolean; existing: unknown }> = {
    5: { present: incomingSshKey.present, existing: existingCipher.sshKey },
    6: { present: incomingBankAccount.present, existing: (existingCipher as any).bankAccount },
    7: { present: incomingDriversLicense.present, existing: (existingCipher as any).driversLicense },
    8: { present: incomingPassport.present, existing: (existingCipher as any).passport },
  };
  if (existingCipher.type >= 5 && nextType !== existingCipher.type) {
    return errorResponse('This item type requires a newer client. Update the client and try again.', 400);
  }
  const typedPayload = typedPayloadByType[existingCipher.type];
  if (typedPayload && typedPayload.existing && !typedPayload.present) {
    return errorResponse('This item type requires a newer client. Update the client and try again.', 400);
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
    favorite: cipherData.favorite ?? existingCipher.favorite,
    reprompt: cipherData.reprompt ?? existingCipher.reprompt,
    createdAt: existingCipher.createdAt,
    updatedAt: preserveRevisionDate ? existingCipher.updatedAt : new Date(Math.max(Date.now(), Date.parse(existingCipher.updatedAt) + 1)).toISOString(),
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
  cipher.secureNote = nextType === 2 ? (incomingSecureNote.present ? (incomingSecureNote.value ?? null) : (existingCipher.secureNote ?? null)) : null;
  cipher.card = nextType === 3 ? (incomingCard.present ? (incomingCard.value ?? null) : (existingCipher.card ?? null)) : null;
  cipher.identity = nextType === 4 ? (incomingIdentity.present ? (incomingIdentity.value ?? null) : (existingCipher.identity ?? null)) : null;
  cipher.sshKey = nextType === 5 ? (incomingSshKey.present ? (incomingSshKey.value ?? null) : (existingCipher.sshKey ?? null)) : null;
  cipher.bankAccount = nextType === 6 ? (incomingBankAccount.present ? (incomingBankAccount.value ?? null) : ((existingCipher as any).bankAccount ?? null)) : null;
  cipher.driversLicense = nextType === 7 ? (incomingDriversLicense.present ? (incomingDriversLicense.value ?? null) : ((existingCipher as any).driversLicense ?? null)) : null;
  cipher.passport = nextType === 8 ? (incomingPassport.present ? (incomingPassport.value ?? null) : ((existingCipher as any).passport ?? null)) : null;
  if (incomingPasswordHistory.present) {
    cipher.passwordHistory = incomingPasswordHistory.value ?? null;
  }

  // Nullable fields use replacement semantics on this full-update endpoint.
  // Some clients omit cleared values, so merge fallback must not resurrect them.
  cipher.folderId = normalizeOptionalId(readNullableFullUpdateField<string>(cipherData, ['folderId', 'FolderId']));
  cipher.notes = readNullableFullUpdateField<string>(cipherData, ['notes', 'Notes']);
  cipher.fields = readNullableFullUpdateField<Cipher['fields']>(cipherData, ['fields', 'Fields']);
  // The SDK prefers data over individual fields. A full field-based save replaces the old blob.
  if (cipherData.name != null && cipherData.data == null && parseSealedCipherBlob(existingCipher.data, existingCipher.key)) {
    cipher.data = null;
  }
  normalizeCipherForStorage(cipher);
  const compatibilityError = validateCipherEncryptedFieldsForCompatibility(cipher);
  if (compatibilityError) return errorResponse(compatibilityError, 400);
  const attachmentMetadataError = validateIncomingAttachmentMetadata(cipherData);
  if (attachmentMetadataError) return errorResponse(attachmentMetadataError, 400);

  // Prevent referencing a folder owned by another user.
  if (cipher.folderId) {
    const folderOk = await verifyFolderOwnership(storage, cipher.folderId, userId);
    if (!folderOk) return errorResponse('Folder not found', 404);
  }

  if (!(await storage.updateCipherIfUnchanged(cipher, existingCipher.updatedAt))) {
    return errorResponse('The client copy of this cipher is out of date. Resync the client and try again.', 400);
  }
  // Rejected updates must not modify attachment metadata either.
  await syncIncomingAttachmentMetadata(storage, cipher.id, cipherData, userId);
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);
  const attachments = await storage.getAttachmentsByCipher(cipher.id);
  const responseOptions = cipherResponseOptionsForRequest(request);

  return jsonResponse(
    cipherToResponse(cipher, attachments, responseOptions)
  );
}

// DELETE /api/ciphers/:id
export async function handleDeleteCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  // Soft delete
  const expectedUpdatedAt = cipher.updatedAt;
  cipher.deletedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  cipher.updatedAt = cipher.deletedAt;
  syncCipherComputedAliases(cipher);
  if (!(await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt }))) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherDeleteForRequest(request, env, cipher, revisionDate);
  await writeCipherAudit(storage, request, userId, 'cipher.delete.soft', {
    id: cipher.id,
    type: cipher.type,
    folderId: cipher.folderId ?? null,
  });

  return jsonResponse(
    cipherToResponse(cipher, [], cipherResponseOptionsForRequest(request))
  );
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
    captured.set(cipherId, {
      attachmentIds: attachments.map((attachment) => attachment.id),
      blobKeys: attachments.map((attachment) => getAttachmentObjectKey(cipherId, attachment.id)),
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
  if (!captured.blobKeys.length) return;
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
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (cipher.deletedAt) {
    // Already trashed: idempotent success, no state change.
    return jsonResponse(cipherToResponse(cipher, [], cipherResponseOptionsForRequest(request)));
  }
  return handleDeleteCipher(request, env, userId, id);
}

// DELETE /api/ciphers/:id (permanent)
export async function handlePermanentDeleteCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (!cipher.deletedAt) {
    return errorResponse('Cipher must be in the trash before permanent deletion', 400);
  }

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
    return errorResponse('Cipher is no longer in the trash', 409);
  }
  await deleteCapturedAttachmentBlobs(env, storage, mergeCapturedAttachmentBlobs(capturedByCipher, [id]));
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherDeleteForRequest(request, env, cipher, revisionDate);
  await writeCipherAudit(storage, request, userId, 'cipher.delete.permanent', {
    id,
    type: cipher.type,
    folderId: cipher.folderId ?? null,
  });

  return new Response(null, { status: 204 });
}

// PUT /api/ciphers/:id/restore
export async function handleRestoreCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  const expectedUpdatedAt = cipher.updatedAt;
  cipher.deletedAt = null;
  cipher.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  syncCipherComputedAliases(cipher);
  if (!(await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt }))) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  return jsonResponse(
    cipherToResponse(cipher, [], cipherResponseOptionsForRequest(request))
  );
}

// PUT /api/ciphers/:id/partial - Update only favorite/folderId
export async function handlePartialUpdateCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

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

  if (body.folderId !== undefined) {
    const folderId = normalizeOptionalId(body.folderId);
    if (folderId) {
      const folderOk = await verifyFolderOwnership(storage, folderId, userId);
      if (!folderOk) return errorResponse('Folder not found', 404);
    }
    cipher.folderId = folderId;
  }
  if (body.favorite !== undefined) {
    cipher.favorite = body.favorite;
  }
  cipher.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  syncCipherComputedAliases(cipher);

  if (!(await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt }))) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  return jsonResponse(
    cipherToResponse(cipher, [], cipherResponseOptionsForRequest(request))
  );
}

// POST/PUT /api/ciphers/move - Bulk move to folder
export async function handleBulkMoveCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[]; folderId?: string | null };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids);
  if (!ids) {
    return errorResponse('ids must contain at most 5000 nonempty string IDs of up to 128 characters', 400);
  }

  const folderId = normalizeOptionalId(body.folderId);
  if (folderId) {
    const folderOk = await verifyFolderOwnership(storage, folderId, userId);
    if (!folderOk) return errorResponse('Folder not found', 404);
  }

  const revisionDate = await storage.bulkMoveCiphers(ids, folderId, userId);
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
  }

  return new Response(null, { status: 204 });
}

async function buildCipherListResponse(
  request: Request,
  storage: StorageService,
  userId: string,
  ids: string[]
): Promise<Response> {
  const ciphers = await storage.getCiphersByIds(ids, userId);
  const attachmentsByCipher = await storage.getAttachmentsByCipherIds(ciphers.map((cipher) => cipher.id));

  return jsonResponse({
    data: ciphers.map((cipher) =>
      cipherToResponse(cipher, attachmentsByCipher.get(cipher.id) || [], cipherResponseOptionsForRequest(request))
    ),
    object: 'list',
    continuationToken: null,
  });
}

function parseCipherIdList(body: { ids?: unknown }): string[] | null {
  return parseBulkIds(body?.ids);
}

// PUT/POST /api/ciphers/:id/archive
export async function handleArchiveCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (cipher.deletedAt) {
    return errorResponse('Cannot archive a deleted cipher', 400);
  }

  const expectedUpdatedAt = cipher.updatedAt;
  cipher.archivedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  cipher.updatedAt = cipher.archivedAt;
  normalizeCipherForStorage(cipher);
  if (!(await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt }))) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyCipherUpdateForRequest(request, env, cipher, revisionDate);

  const attachments = await storage.getAttachmentsByCipher(cipher.id);
  return jsonResponse(
    cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
  );
}

// PUT/POST /api/ciphers/:id/unarchive
export async function handleUnarchiveCipher(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(id, userId);

  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  const expectedUpdatedAt = cipher.updatedAt;
  cipher.archivedAt = null;
  cipher.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  normalizeCipherForStorage(cipher);
  if (!(await storage.saveCipher(cipher, { mustExist: true, expectedUpdatedAt }))) {
    return cipherCasFailureResponse(storage, id, userId);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);

  const attachments = await storage.getAttachmentsByCipher(cipher.id);
  return jsonResponse(
    cipherToResponse(cipher, attachments, cipherResponseOptionsForRequest(request))
  );
}

// PUT/POST /api/ciphers/archive
export async function handleBulkArchiveCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: unknown };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseCipherIdList(body);
  if (!ids) {
    return errorResponse('ids must contain at most 5000 nonempty string IDs of up to 128 characters', 400);
  }

  const revisionDate = await storage.bulkArchiveCiphers(ids, userId);
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  }

  return buildCipherListResponse(request, storage, userId, ids);
}

// PUT/POST /api/ciphers/unarchive
export async function handleBulkUnarchiveCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: unknown };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseCipherIdList(body);
  if (!ids) {
    return errorResponse('ids must contain at most 5000 nonempty string IDs of up to 128 characters', 400);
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
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids);
  if (!ids) {
    return errorResponse('ids must contain at most 5000 nonempty string IDs of up to 128 characters', 400);
  }

  const revisionDate = await storage.bulkSoftDeleteCiphers(ids, userId);
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
    await writeCipherAudit(storage, request, userId, 'cipher.delete.soft.bulk', {
      count: ids.length,
    });
  }

  return new Response(null, { status: 204 });
}

// PUT /api/ciphers/restore (POST retained for older NodeWarden clients)
export async function handleBulkRestoreCiphers(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids);
  if (!ids) {
    return errorResponse('ids must contain at most 5000 nonempty string IDs of up to 128 characters', 400);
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
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids);
  if (!ids) {
    return errorResponse('ids must contain at most 5000 nonempty string IDs of up to 128 characters', 400);
  }

  if (!ids.length) {
    return new Response(null, { status: 204 });
  }

  const ownedCiphers = await storage.getCiphersByIds(ids, userId);
  const ownedIds = ownedCiphers.filter((cipher) => cipher.deletedAt).map((cipher) => cipher.id);
  if (!ownedIds.length) {
    return new Response(null, { status: 204 });
  }

  const capturedByCipher = await captureAttachmentBlobsByCipher(storage, ownedIds);
  // Conditional delete re-checks the trash state inside the DELETE;
  // ciphers restored after the read above are excluded from
  // deletedIds, so their rows and attachment blobs both survive.
  const { deletedIds, revisionDate } = await storage.bulkDeleteCiphers(ownedIds, userId);
  await deleteCapturedAttachmentBlobs(env, storage, mergeCapturedAttachmentBlobs(capturedByCipher, deletedIds));
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    notifyUserCiphersSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
    await writeCipherAudit(storage, request, userId, 'cipher.delete.permanent.bulk', {
      count: deletedIds.length,
      requestedCount: ids.length,
    });
  }

  return new Response(null, { status: 204 });
}

// Trash retention: soft-deleted ciphers older than 30 days are purged
// permanently (rows first, then attachment blobs), bounded per sweep.
export const TRASH_RETENTION_DAYS = 30;
export async function purgeExpiredTrash(env: Env, now: Date = new Date()): Promise<number> {
  const cutoff = new Date(now.getTime() - TRASH_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const rows = await env.DB.prepare(
    'SELECT id, user_id FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ? ORDER BY deleted_at ASC LIMIT 200'
  ).bind(cutoff).all<{ id: string; user_id: string }>();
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
    const capturedByCipher = await captureAttachmentBlobsByCipher(storage, ids);
    // The cutoff is re-evaluated inside the DELETE: an item restored
    // (or restored and re-trashed) after the sweep's SELECT no longer
    // matches and is left alone, blobs included.
    const { deletedIds, revisionDate } = await storage.bulkDeleteCiphers(ids, userId, {
      trashedBefore: cutoff,
    });
    await deleteCapturedAttachmentBlobs(env, storage, mergeCapturedAttachmentBlobs(capturedByCipher, deletedIds));
    if (revisionDate) notifyUserCiphersSync(env, userId, revisionDate, null);
    purged += deletedIds.length;
  }
  return purged;
}
