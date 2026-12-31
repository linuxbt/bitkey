import type { Cipher } from '../types';
import { LIMITS } from '../config/limits';

function normalizeOptionalId(value: unknown): string | null {
  if (value == null) return null;
  const normalized = String(value).trim();
  return normalized ? normalized : null;
}

type SafeBind = (stmt: D1PreparedStatement, ...values: any[]) => D1PreparedStatement;
type SqlChunkSize = (fixedBindCount: number) => number;
type UpdateRevisionDate = (userId: string) => Promise<string>;

interface CipherRow {
  id: string;
  user_id: string;
  type: number | null;
  folder_id: string | null;
  name: string | null;
  notes: string | null;
  favorite: number | null;
  data: string;
  reprompt: number | null;
  key: string | null;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
  deleted_at: string | null;
}

const CIPHER_SCALAR_DATA_KEYS = new Set([
  'id',
  'userId',
  'user_id',
  'type',
  'folderId',
  'folder_id',
  'name',
  'notes',
  'favorite',
  'reprompt',
  'key',
  'attachments',
  'Attachments',
  'attachments2',
  'Attachments2',
  'createdAt',
  'created_at',
  'creationDate',
  'updatedAt',
  'updated_at',
  'revisionDate',
  'lastKnownRevisionDate',
  'LastKnownRevisionDate',
  'archivedAt',
  'archived_at',
  'archivedDate',
  'deletedAt',
  'deleted_at',
  'deletedDate',
  // PascalCase spellings of the scalar columns (defense in depth:
  // handlers fold/strip these, but a scalar must never persist in the
  // data payload under either spelling).
  'Id',
  'UserId',
  'Type',
  'FolderId',
  'Name',
  'Notes',
  'Favorite',
  'Reprompt',
  'Key',
  'CreationDate',
  'RevisionDate',
  'ArchivedAt',
  'ArchivedDate',
  'DeletedAt',
  'DeletedDate',
  // deep12240: server-owned org/permission state and snake_case
  // scalar spellings, mirroring normalizeCipherForStorage — none of
  // these may persist in the data payload under any spelling.
  'organizationId',
  'collectionIds',
  'edit',
  'viewPassword',
  'organizationUseTotp',
  'encryptedFor',
  'permissions',
  'OrganizationId',
  'CollectionIds',
  'Edit',
  'ViewPassword',
  'OrganizationUseTotp',
  'EncryptedFor',
  'Permissions',
  'organization_id',
  'collection_ids',
  'view_password',
  'organization_use_totp',
  'encrypted_for',
  'creation_date',
  'revision_date',
  'last_known_revision_date',
  'archived_date',
  'deleted_date',
  // deep19440: PascalCase created/updated stamps and the
  // preserve-revision request flag must never persist in the data
  // payload either (normalizeCipherForStorage deletes them too).
  'CreatedAt',
  'UpdatedAt',
  'preserveRevisionDate',
  'PreserveRevisionDate',
  // deep25440: snake_case typed-payload spellings, mirroring
  // normalizeCipherForStorage / cipherToResponse.
  'secure_note',
  'ssh_key',
  'bank_account',
  'drivers_license',
  'password_history',
]);

// deep31440: nested snake_case aliases (login.user_name,
// uris[].uri_checksum, proof-field snake spellings, ...) mirror
// CIPHER_NESTED_SNAKE_ALIASES in handlers/ciphers.ts — deleted at
// any depth so the stored payload never carries them, whichever
// write path built the cipher object.
const CIPHER_NESTED_SNAKE_ALIASES = new Set([
  'master_password_hash', 'current_totp_token', 'totp_token',
  'recovery_code',
  'user_name', 'fido2_credentials', 'autofill_on_page_load',
  'http_authentication_enabled', 'password_revision_date',
  'uri_checksum', 'credential_id', 'key_type', 'key_algorithm',
  'key_curve', 'key_value', 'rp_id', 'rp_name', 'user_handle',
  'user_display_name', 'creation_date',
  'cardholder_name', 'exp_month', 'exp_year', 'first_name',
  'middle_name', 'last_name', 'postal_code', 'passport_number',
  'license_number',
  'bank_name', 'name_on_account', 'account_type', 'account_number',
  'routing_number', 'branch_number', 'swift_code',
  'bank_contact_phone',
  'date_of_birth', 'issuing_country', 'issuing_state',
  'issue_date', 'expiration_date', 'issuing_authority',
  'license_class', 'given_name', 'birth_place', 'passport_type',
  'national_identification_number',
  'private_key', 'public_key', 'key_fingerprint', 'linked_id',
  'last_used_date', 'file_name', 'file_size', 'size_name',
]);

// deep117840: mirror the dec/proof deep strip from
// handlers/ciphers.ts (stripDecAndProofFieldsDeep) so a stored
// legacy row carrying variant-spelled plaintext/proof fields
// (DecPassword, dec_password, dec-password, master-password-hash,
// ...) is cleaned when archive/unarchive/restore/partial rewrites
// it through buildCipherData, not only on full create/update.
// Same boundary rule: dec (any case) followed by an uppercase
// letter or a separator and a letter; a lowercase continuation
// (decrypted, ...) is an ordinary unknown field and is kept.
// Proof keys match on the normalized name (separators removed,
// lowercased). This is a strip only — no other normalization of
// the stored payload happens here.
const SENSITIVE_PROOF_FIELD_KEYS = new Set([
  'masterpasswordhash', 'currenttotptoken', 'totptoken',
  'recoverycode',
]);

function isDecOrProofFieldKey(key: string): boolean {
  if (SENSITIVE_PROOF_FIELD_KEYS.has(
    key.replace(/[-_]/g, '').toLowerCase())) {
    return true;
  }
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

// deep120240 batchB + deep125040: separator/case variants of
// known cipher fields (folder-id, FOLDER_ID, FOLDERID,
// secure-note, exp-month, ...) strip like their snake spellings,
// mirroring isCipherVariantFieldKey in handlers/ciphers.ts:
// normalized name equal to a known field's and not its canonical
// camel/Pascal spelling, so username/privateKey/fileName and the
// FIDO2 userName are never matched.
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
  'recoveryCode', 'username', 'password', 'totp', 'uri', 'uris',
  'fido2Credentials', 'autofillOnPageLoad',
  'httpAuthenticationEnabled', 'passwordRevisionDate',
  'uriChecksum', 'match', 'credentialId', 'keyType',
  'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'rpName',
  'userHandle', 'userName', 'userDisplayName', 'counter',
  'discoverable', 'cardholderName', 'brand',
  'number', 'expMonth', 'expYear', 'code', 'title', 'firstName',
  'middleName', 'lastName', 'address1', 'address2', 'address3',
  'city', 'state', 'postalCode', 'country', 'company', 'email',
  'phone', 'ssn', 'passportNumber', 'licenseNumber', 'bankName',
  'nameOnAccount', 'accountType', 'accountNumber',
  'routingNumber', 'branchNumber', 'pin', 'swiftCode', 'iban',
  'bankContactPhone', 'dateOfBirth', 'issuingCountry',
  'issuingState', 'issueDate', 'expirationDate',
  'issuingAuthority', 'licenseClass', 'surname', 'givenName',
  'sex', 'birthPlace', 'nationality', 'passportType',
  'nationalIdentificationNumber', 'privateKey', 'publicKey',
  'keyFingerprint', 'fingerprint', 'value', 'linkedId',
  'lastUsedDate', 'fileName', 'fileSize', 'size', 'sizeName',
];
const CIPHER_KNOWN_FIELD_NORMALIZED = new Set(
  CIPHER_KNOWN_FIELD_NAMES.map(
    (field) => field.replace(/[-_]/g, '').toLowerCase()));
const CIPHER_KNOWN_FIELD_CANONICAL = new Set(
  CIPHER_KNOWN_FIELD_NAMES.flatMap((field) => [
    field, field.charAt(0).toUpperCase() + field.slice(1)]));

function isCipherVariantFieldKey(key: string): boolean {
  return !CIPHER_KNOWN_FIELD_CANONICAL.has(key)
    && CIPHER_KNOWN_FIELD_NORMALIZED.has(
      key.replace(/[-_]/g, '').toLowerCase());
}

function stripNestedSnakeAliases(value: unknown, depth = 0): void {
  if (!value || typeof value !== 'object' || depth > 32) return;
  if (Array.isArray(value)) {
    for (const item of value) stripNestedSnakeAliases(item, depth + 1);
    return;
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (CIPHER_NESTED_SNAKE_ALIASES.has(key) || isDecOrProofFieldKey(key)
      || isCipherVariantFieldKey(key)) {
      delete record[key];
    } else {
      // deep125040: the cross-canonical username/userName pair —
      // userName/UserName inside login and username/Username
      // inside a FIDO2 credential are variant spellings there,
      // mirroring normalizeCipherLoginForStorage.
      const inner = record[key];
      if ((key === 'login' || key === 'Login')
        && inner && typeof inner === 'object' && !Array.isArray(inner)) {
        delete (inner as Record<string, unknown>).userName;
        delete (inner as Record<string, unknown>).UserName;
      }
      if ((key === 'fido2Credentials' || key === 'Fido2Credentials')
        && Array.isArray(inner)) {
        for (const entry of inner) {
          if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
            delete (entry as Record<string, unknown>).username;
            delete (entry as Record<string, unknown>).Username;
          }
        }
      }
      stripNestedSnakeAliases(record[key], depth + 1);
    }
  }
}

export function buildCipherData(cipher: Cipher, folderId: string | null): string {
  const payload: Record<string, unknown> = {
    ...structuredClone(cipher),
    folderId,
  };
  for (const key of CIPHER_SCALAR_DATA_KEYS) {
    delete payload[key];
  }
  // Internal corrupt-row marker is never persisted.
  delete payload.__corruptCipherData;
  stripNestedSnakeAliases(payload);
  return JSON.stringify(payload);
}

// deep23040: favorite is a stored boolean flag, not truthiness —
// a legacy 'false'/'yes'/2 must not read as favorited.
function isFavoriteValue(value: unknown): boolean {
  return value === 1 || value === '1' || value === true;
}

function parseCipherRow(row: CipherRow | null | undefined): Cipher | null {
  if (!row?.data) return null;
  try {
    const parsedRaw: unknown = JSON.parse(row.data);
    // deep23040: data that parses to a non-plain-object (array,
    // string, number, boolean, null) is corrupt like unparseable
    // JSON: return null so list/sync drop the row and the
    // delete/bulk paths fall back to the corrupt stub, instead of
    // spreading indices/characters into a phantom cipher.
    if (!parsedRaw || typeof parsedRaw !== 'object' || Array.isArray(parsedRaw)) {
      console.error('Corrupted cipher data, id:', row.id);
      return null;
    }
    const parsed = parsedRaw as Cipher;
    // deep4320: normalize the column first — a legacy empty-string
    // folder_id is not null, so `column ?? json` never fell through
    // to the JSON reference and the item read as unfiled.
    const folderId = normalizeOptionalId(row.folder_id)
      ?? normalizeOptionalId(parsed.folderId)
      ?? normalizeOptionalId((parsed as Record<string, unknown>).folder_id)
      ?? normalizeOptionalId((parsed as Record<string, unknown>).FolderId);
    const { __corruptCipherData: _corruptMarker, ...parsedRest } = parsed as Cipher & Record<string, unknown>;
    return {
      ...parsedRest,
      id: row.id,
      userId: row.user_id,
      type: Number(row.type) || Number(parsed.type) || 1,
      folderId,
      // closeout3: a legacy empty-string column must not shadow the
      // JSON copy (same rule as folder_id above); first non-empty
      // wins, and the response EncString validation still judges it.
      name: [row.name, parsed.name].find((v) => typeof v === 'string' && v.trim() !== '') ?? null,
      notes: [row.notes, parsed.notes].find((v) => typeof v === 'string' && v.trim() !== '') ?? null,
      favorite: row.favorite != null ? isFavoriteValue(row.favorite) : isFavoriteValue(parsed.favorite),
      reprompt: [row.reprompt, parsed.reprompt].find(
        (v) => typeof v === 'number' && Number.isFinite(v)) ?? 0,
      key: [row.key, parsed.key].find((v) => typeof v === 'string' && v.trim() !== '') ?? null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      // deep2160: empty-string stamps are null, not trash/archive.
      archivedAt: [row.archived_at, parsed.archivedAt, parsed.archivedDate]
        .find((v) => typeof v === 'string' && v.trim() !== '') ?? null,
      deletedAt: [row.deleted_at, parsed.deletedAt, parsed.deletedDate]
        .find((v) => typeof v === 'string' && v.trim() !== '') ?? null,
    };
  } catch {
    console.error('Corrupted cipher data, id:', row.id);
    return null;
  }
}

function selectCipherColumns(): string {
  return 'id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at';
}

export async function getCipher(db: D1Database, id: string): Promise<Cipher | null> {
  const row = await db
    .prepare(`SELECT ${selectCipherColumns()} FROM ciphers WHERE id = ?`)
    .bind(id)
    .first<CipherRow>();
  return parseCipherRow(row);
}

export async function getCipherForUser(db: D1Database, id: string, userId: string): Promise<Cipher | null> {
  const row = await db
    .prepare(`SELECT ${selectCipherColumns()} FROM ciphers WHERE id = ? AND user_id = ?`)
    .bind(id, userId)
    .first<CipherRow>();
  return parseCipherRow(row);
}

// deep4800: delete paths must reach a row whose data JSON is corrupt
// (parseCipherRow returns null, so soft/permanent delete answered
// 404 forever and the row could never be removed). Returns the
// parsed cipher normally; for a corrupt row, a column-only stub
// flagged __corruptCipherData so the handler soft-deletes by direct
// column update instead of a CAS save that would overwrite data.
export async function getCipherForDelete(db: D1Database, id: string, userId: string): Promise<Cipher | null> {
  const row = await db
    .prepare(`SELECT ${selectCipherColumns()} FROM ciphers WHERE id = ? AND user_id = ?`)
    .bind(id, userId)
    .first<CipherRow>();
  if (!row) return null;
  const parsed = parseCipherRow(row);
  if (parsed) return parsed;
  return corruptCipherStub(row);
}

function corruptCipherStub(row: CipherRow): Cipher {
  return {
    id: row.id,
    userId: row.user_id,
    type: Number(row.type) || 1,
    folderId: normalizeOptionalId(row.folder_id),
    name: row.name ?? null,
    notes: row.notes ?? null,
    favorite: isFavoriteValue(row.favorite),
    login: null, card: null, identity: null, secureNote: null, sshKey: null,
    fields: null, passwordHistory: null,
    reprompt: row.reprompt ?? 0,
    key: row.key ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    archivedAt: typeof row.archived_at === 'string' && row.archived_at.trim() !== '' ? row.archived_at : null,
    deletedAt: typeof row.deleted_at === 'string' && row.deleted_at.trim() !== '' ? row.deleted_at : null,
    __corruptCipherData: true,
  } as Cipher;
}

export function assertCipherTotalSize(cipher: Cipher, data: string): void {
  const total = new TextEncoder().encode(
    data + String(cipher.name || '') + String(cipher.notes || '') + String(cipher.key || '')
  ).byteLength;
  if (total > LIMITS.request.cipherMaxTotalBytes) {
    throw new Error(`Cipher exceeds the maximum total size of ${LIMITS.request.cipherMaxTotalBytes} bytes`);
  }
}

export async function saveCipher(
  db: D1Database,
  safeBind: SafeBind,
  cipher: Cipher,
  options: { mustExist?: boolean; expectedUpdatedAt?: string } = {}
): Promise<boolean> {
  const folderId = normalizeOptionalId(cipher.folderId);
  const data = buildCipherData(cipher, folderId);
  assertCipherTotalSize(cipher, data);
  if (options.mustExist) {
    // Fail closed when the caller did not supply the version it read.
    if (!options.expectedUpdatedAt) return false;
    const result = await cipherCasSaveStatement(db, safeBind, cipher, options.expectedUpdatedAt).run();
    return result.meta.changes >= 1;
  }
  const result = await cipherSaveStatement(db, safeBind, cipher).run();
  return result.meta.changes >= 1;
}

// Update-only CAS statement for read-modify-write handlers, in
// statement form so soft delete can batch it with the revision bump
// and audit insert (three sequential remote round trips before).
// The guard must bind the updated_at the handler READ, not the new
// timestamp it is about to write: `updated_at <= newUpdatedAt` is
// always true for a stale snapshot, so a late partial update could
// roll back a just-rotated password or resurrect a soft-deleted
// cipher. Exact-match CAS makes any intervening write (or permanent
// delete) fail instead.
// deep4560: effective folder reference (column, else legacy JSON
// spellings), shared by the CAS guard and bulk move. Comparing only
// the column locked JSON-only dangling-folder items out of every
// single-item CAS operation (trash/restore/archive/favorite).
function effectiveFolderExpression(): string {
  return `NULLIF(TRIM(CAST(COALESCE(NULLIF(TRIM(folder_id), ''), ` +
    `${cipherJsonExtract('$.folderId')}, ${cipherJsonExtract('$.folder_id')}, ` +
    `${cipherJsonExtract('$.FolderId')}) AS TEXT)), '')`;
}

export function cipherCasSaveStatement(
  db: D1Database,
  safeBind: SafeBind,
  cipher: Cipher,
  expectedUpdatedAt: string
): D1PreparedStatement {
  const folderId = normalizeOptionalId(cipher.folderId);
  const data = buildCipherData(cipher, folderId);
  assertCipherTotalSize(cipher, data);
  return safeBind(
    db.prepare(
      'UPDATE ciphers SET type=?, folder_id=?, name=?, notes=?, favorite=?, data=?, reprompt=?, key=?, updated_at=?, archived_at=?, deleted_at=? ' +
      // deep1440: folder must still exist (owned) at write time, not
      // only at the handler's earlier ownership check.
      `WHERE id=? AND user_id=? AND updated_at=? AND (? IS NULL OR ${effectiveFolderExpression()} IS ? OR EXISTS (SELECT 1 FROM folders WHERE id = ? AND user_id = ?))`
    ),
    Number(cipher.type) || 1, folderId, cipher.name, cipher.notes, cipher.favorite ? 1 : 0,
    data, cipher.reprompt ?? 0, cipher.key, cipher.updatedAt,
    cipher.archivedAt ?? null, cipher.deletedAt, cipher.id, cipher.userId, expectedUpdatedAt,
    folderId, folderId, folderId, cipher.userId
  );
}

// Prepared upsert for batching with the revision bump: create-cipher
// used to pay save and revision as two sequential remote round trips.
export function cipherSaveStatement(db: D1Database, safeBind: SafeBind, cipher: Cipher): D1PreparedStatement {
  const folderId = normalizeOptionalId(cipher.folderId);
  const data = buildCipherData(cipher, folderId);
  assertCipherTotalSize(cipher, data);
  const stmt = db.prepare(
    'INSERT INTO ciphers(id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at) ' +
    'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? ' +
    'WHERE (? IS NULL OR EXISTS (SELECT 1 FROM folders WHERE id = ? AND user_id = ?)) ' +
    'ON CONFLICT(id) DO UPDATE SET ' +
    'type=excluded.type, folder_id=excluded.folder_id, name=excluded.name, notes=excluded.notes, favorite=excluded.favorite, data=excluded.data, reprompt=excluded.reprompt, key=excluded.key, updated_at=excluded.updated_at, archived_at=excluded.archived_at, deleted_at=excluded.deleted_at ' +
    'WHERE user_id=excluded.user_id AND updated_at<=excluded.updated_at'
  );
  return safeBind(
    stmt,
    cipher.id,
    cipher.userId,
    Number(cipher.type) || 1,
    folderId,
    cipher.name,
    cipher.notes,
    cipher.favorite ? 1 : 0,
    data,
    cipher.reprompt ?? 0,
    cipher.key,
    cipher.createdAt,
    cipher.updatedAt,
    cipher.archivedAt ?? null,
    cipher.deletedAt,
    folderId,
    folderId,
    cipher.userId
  );
}

// Create-path idempotency (dupfix): a client whose create response
// was lost or slow retries with the byte-identical encrypted payload
// (same ciphertext, same passwordRevisionDate). A deliberate second
// create re-encrypts with a fresh IV, so byte-identity is a safe
// replay signal. The INSERT ... WHERE NOT EXISTS makes the dedupe
// atomic in one statement — concurrent retries cannot both land.
function identicalCipherBinds(cipher: Cipher, folderId: string | null, data: string, sinceIso: string): any[] {
  return [
    cipher.userId, Number(cipher.type) || 1, folderId,
    cipher.name ?? null, cipher.notes ?? null, cipher.favorite ? 1 : 0,
    data, cipher.reprompt ?? 0, cipher.key ?? null,
    cipher.archivedAt ?? null, sinceIso,
  ];
}

const IDENTICAL_CIPHER_WHERE =
  'user_id=? AND type=? AND folder_id IS ? AND name IS ? AND notes IS ? ' +
  'AND favorite=? AND data=? AND reprompt IS ? AND key IS ? ' +
  'AND archived_at IS ? AND deleted_at IS NULL AND created_at >= ?';

export function cipherCreateDedupedStatement(
  db: D1Database,
  safeBind: SafeBind,
  cipher: Cipher,
  sinceIso: string,
  expectedSecurityStamp?: string | null
): D1PreparedStatement {
  const folderId = normalizeOptionalId(cipher.folderId);
  const data = buildCipherData(cipher, folderId);
  assertCipherTotalSize(cipher, data);
  const stmt = db.prepare(
    'INSERT INTO ciphers(id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at) ' +
    'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? ' +
    'WHERE (? IS NULL OR EXISTS (SELECT 1 FROM folders WHERE id = ? AND user_id = ?)) ' +
    // Creation stamp predicate (when the caller read the stamp
    // at entry): a cipher created across a user-key rotation
    // must not land wrapped under the old key after the rotation
    // commits. A byte-identical dedup replay inserts nothing
    // either way and still returns the existing row.
    (expectedSecurityStamp
      ? 'AND EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) '
      : '') +
    `AND NOT EXISTS (SELECT 1 FROM ciphers WHERE ${IDENTICAL_CIPHER_WHERE})`
  );
  return safeBind(
    stmt,
    cipher.id,
    cipher.userId,
    Number(cipher.type) || 1,
    folderId,
    cipher.name ?? null,
    cipher.notes ?? null,
    cipher.favorite ? 1 : 0,
    data,
    cipher.reprompt ?? 0,
    cipher.key ?? null,
    cipher.createdAt,
    cipher.updatedAt,
    cipher.archivedAt ?? null,
    cipher.deletedAt ?? null,
    folderId,
    folderId,
    cipher.userId,
    ...(expectedSecurityStamp ? [cipher.userId, expectedSecurityStamp] : []),
    ...identicalCipherBinds(cipher, folderId, data, sinceIso)
  );
}

export async function findIdenticalRecentCipher(
  db: D1Database,
  cipher: Cipher,
  sinceIso: string
): Promise<Cipher | null> {
  const folderId = normalizeOptionalId(cipher.folderId);
  const data = buildCipherData(cipher, folderId);
  const row = await db
    .prepare(
      `SELECT ${selectCipherColumns()} FROM ciphers WHERE ${IDENTICAL_CIPHER_WHERE} ` +
      'ORDER BY created_at ASC LIMIT 1'
    )
    .bind(...identicalCipherBinds(cipher, folderId, data, sinceIso))
    .first<CipherRow>();
  return parseCipherRow(row);
}

// A single conditional UPDATE prevents a competing save or deletion between
// the handler's read and write from being overwritten (or resurrected).
// editfix3: D1 meta.changes counts trigger writes too (the vault-usage
// AFTER UPDATE trigger fires whenever an edit changes the row's byte
// length), so a landed CAS reports changes=2 in production while the
// node:sqlite test harness reports 1. Success is changes >= 1 here and
// in the sibling folder/send/attachment repos; === 1 made every
// length-changing edit land yet report "out of date".
export async function updateCipherIfUnchanged(
  db: D1Database,
  safeBind: SafeBind,
  cipher: Cipher,
  expectedUpdatedAt: string
): Promise<boolean> {
  const folderId = normalizeOptionalId(cipher.folderId);
  assertCipherTotalSize(cipher, buildCipherData(cipher, folderId));
  const result = await safeBind(
    db.prepare(
      'UPDATE ciphers SET type=?, folder_id=?, name=?, notes=?, favorite=?, data=?, reprompt=?, key=?, updated_at=?, archived_at=?, deleted_at=? ' +
      `WHERE id=? AND user_id=? AND updated_at=? AND (? IS NULL OR ${effectiveFolderExpression()} IS ? OR EXISTS (SELECT 1 FROM folders WHERE id = ? AND user_id = ?))`
    ),
    Number(cipher.type) || 1, folderId, cipher.name, cipher.notes, cipher.favorite ? 1 : 0,
    buildCipherData(cipher, folderId), cipher.reprompt ?? 0, cipher.key, cipher.updatedAt,
    cipher.archivedAt ?? null, cipher.deletedAt, cipher.id, cipher.userId, expectedUpdatedAt,
    folderId, folderId, folderId, cipher.userId
  ).run();
  return result.meta.changes >= 1;
}

function sanitizeIds(ids: string[]): string[] {
  return Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
}

// Trashed-state predicate shared by every permanent-delete path. The
// deleted_at column is authoritative for modern writes; the JSON keys
// cover legacy rows trashed before the column existed. A restore clears
// all three, so a permanent delete that loses the race against a
// restore matches nothing instead of deleting a live cipher.
// json_valid guard: a legacy/opaque non-JSON data value must not make
// these predicates throw (SQLite json_extract raises on invalid JSON).
function cipherJsonExtract(path: string): string {
  return `(CASE WHEN json_valid(data) THEN json_extract(data, '${path}') END)`;
}
function cipherJsonRemove(paths: string): string {
  return `CASE WHEN json_valid(data) THEN json_remove(data, ${paths}) ELSE data END`;
}
// deep3000: a JSON stamp counts only when it is TEXT — a numeric /
// boolean / object deletedAt (legacy or planted) compared <> ''
// as true in SQLite and made a live cipher look trashed to every
// bulk predicate.
function jsonTextStamp(path: string): string {
  // deep4560: whitespace-only stamps read as null in parseCipherRow;
  // SQL must agree or bulk predicates fake-succeed / hide the row.
  return `(CASE WHEN typeof(${cipherJsonExtract(path)}) = 'text' ` +
    `AND TRIM(${cipherJsonExtract(path)}, char(9,10,13,32)) <> '' THEN ${cipherJsonExtract(path)} END)`;
}
function columnStamp(column: string): string {
  return `(CASE WHEN TRIM(${column}, char(9,10,13,32)) <> '' THEN ${column} END)`;
}
const TRASHED_CIPHER_PREDICATE =
  `(${columnStamp('deleted_at')} IS NOT NULL ` +
  `OR ${jsonTextStamp('$.deletedAt')} IS NOT NULL ` +
  `OR ${jsonTextStamp('$.deletedDate')} IS NOT NULL)`;
const TRASHED_AT_EXPRESSION =
  `COALESCE(${columnStamp('deleted_at')}, ${jsonTextStamp('$.deletedAt')}, ${jsonTextStamp('$.deletedDate')})`;
// deep2160: empty-string stamps count as null in every predicate.
const ARCHIVED_CIPHER_PREDICATE =
  `(${columnStamp('archived_at')} IS NOT NULL ` +
  `OR ${jsonTextStamp('$.archivedAt')} IS NOT NULL ` +
  `OR ${jsonTextStamp('$.archivedDate')} IS NOT NULL)`;
const NOT_TRASHED_CIPHER_PREDICATE =
  `(${columnStamp('deleted_at')} IS NULL ` +
  `AND ${jsonTextStamp('$.deletedAt')} IS NULL ` +
  `AND ${jsonTextStamp('$.deletedDate')} IS NULL)`;
const NOT_ARCHIVED_CIPHER_PREDICATE =
  `(${columnStamp('archived_at')} IS NULL ` +
  `AND ${jsonTextStamp('$.archivedAt')} IS NULL ` +
  `AND ${jsonTextStamp('$.archivedDate')} IS NULL)`;

export interface DeleteCipherOptions {
  /** Only delete while the cipher is still in the trash. */
  onlyTrashed?: boolean;
  /** Only delete the exact trash entry the caller read (restore +
   *  re-trash between read and delete must not be swept up). */
  expectedDeletedAt?: string;
}

export async function deleteCipher(
  db: D1Database,
  id: string,
  userId: string,
  options: DeleteCipherOptions = {}
): Promise<boolean> {
  let sql = 'DELETE FROM ciphers WHERE id = ? AND user_id = ?';
  const binds: unknown[] = [id, userId];
  if (options.onlyTrashed || options.expectedDeletedAt) {
    sql += ` AND ${TRASHED_CIPHER_PREDICATE}`;
  }
  if (options.expectedDeletedAt) {
    sql += ` AND ${TRASHED_AT_EXPRESSION} = ?`;
    binds.push(options.expectedDeletedAt);
  }
  const result = await db.prepare(sql).bind(...binds).run();
  return (result.meta.changes ?? 0) > 0;
}

// deep4320: rows a bulk UPDATE actually changed, from its RETURNING
// rows — meta.changes also counts quota-trigger writes on D1, so it
// overstates the count the bulk budget refund is computed from. A
// driver that drops RETURNING rows falls back to the capped count:
// D1 run() drops them as an EMPTY results array (not a missing one),
// so an empty array with a positive meta.changes takes the same
// fallback instead of reporting zero changed rows for a landed write.
function countChangedRows(result: any, chunkLength: number): number {
  return Array.isArray(result?.results) && result.results.length > 0
    ? Math.min(result.results.length, chunkLength)
    : Math.min(Math.max(Number(result?.meta?.changes ?? 0), 0), chunkLength);
}

// deep5520: chunked bulk writes commit chunk by chunk. If a later
// chunk fails after earlier ones landed, bump the revision before
// surfacing the error (like bulkDeleteCiphers already does) or
// other clients keep the pre-write snapshot until an unrelated
// write. The original error always wins.
async function bumpRevisionAfterPartialBulk(
  updateRevisionDate: UpdateRevisionDate,
  userId: string,
  changed: number
): Promise<void> {
  if (changed > 0) {
    try { await updateRevisionDate(userId); } catch { /* original error wins */ }
  }
}

// Bulk/targeted cipher writes below stamp updated_at with
// MAX(now, updated_at + 1ms): every intervening write must strictly
// advance the CAS version, or a stale snapshot read at that version
// could still pass exact-match CAS and roll the bulk change back.
export async function bulkSoftDeleteCiphers(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  userId: string,
  // Revision bump + audit insert, built by the caller so they ride
  // the same batch as the chunk updates instead of two more
  // sequential remote round trips after them.
  tailStatements: D1PreparedStatement[] = [],
  // deep4320: filled with the rows actually trashed (as chunks land,
  // so a mid-way failure still reports what changed) for the bulk
  // budget refund.
  changedOut?: { changed: number }
): Promise<{ revisionDate: string | null; tailResults: any[] } | null> {
  if (ids.length === 0) return null;
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return null;

  const now = new Date().toISOString();
  const chunkSize = sqlChunkSize(3);
  const chunkStatements: D1PreparedStatement[] = [];
  const chunkLengths: number[] = [];
  for (let i = 0; i < uniqueIds.length; i += chunkSize) {
    const chunk = uniqueIds.slice(i, i + chunkSize);
    chunkLengths.push(chunk.length);
    const placeholders = chunk.map(() => '?').join(',');
    chunkStatements.push(db
      .prepare(
        `UPDATE ciphers
         SET deleted_at = ?, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
             data = ${cipherJsonRemove("'$.deletedAt', '$.deletedDate', '$.updatedAt', '$.revisionDate'")}
         WHERE user_id = ? AND id IN (${placeholders}) AND ${NOT_TRASHED_CIPHER_PREDICATE}
         RETURNING id`
      )
      .bind(now, now, userId, ...chunk));
  }
  const noteChanged = (results: any[], offset = 0) => {
    if (!changedOut) return;
    results.forEach((result, index) => {
      changedOut.changed += countChangedRows(result, chunkLengths[offset + index] ?? 0);
    });
  };

  const runBatch = async (statements: D1PreparedStatement[]): Promise<any[]> => {
    if (typeof db.batch === 'function') return db.batch(statements);
    const results: any[] = [];
    for (const statement of statements) {
      const all = (statement as any).all;
      results.push(typeof all === 'function' ? await all.call(statement) : await (statement as any).run());
    }
    return results;
  };

  if (!tailStatements.length) {
    const localChanged = changedOut ?? { changed: 0 };
    const note = (results: any[], offset = 0) => {
      results.forEach((result, index) => {
        localChanged.changed += countChangedRows(result, chunkLengths[offset + index] ?? 0);
      });
    };
    try {
      if (chunkStatements.length <= 50) note(await runBatch(chunkStatements));
      else for (const [index, statement] of chunkStatements.entries()) {
        note([await statement.run()], index);
      }
    } catch (error) {
      await bumpRevisionAfterPartialBulk(updateRevisionDate, userId, localChanged.changed);
      throw error;
    }
    // deep4800: no rows changed -> no revision bump.
    return {
      revisionDate: localChanged.changed > 0 ? await updateRevisionDate(userId) : null,
      tailResults: [],
    };
  }
  // One batch for the common small bulk delete; a huge id list keeps
  // chunked execution and batches only the tail.
  if (chunkStatements.length <= 50) {
    const results = await runBatch([...chunkStatements, ...tailStatements]);
    noteChanged(results.slice(0, chunkStatements.length));
    return { revisionDate: null, tailResults: results.slice(chunkStatements.length) };
  }
  try {
    for (const [index, statement] of chunkStatements.entries()) noteChanged([await statement.run()], index);
  } catch (error) {
    // Tail (revision bump + audit) never ran; bump here so the
    // chunks that landed still reach other clients.
    await bumpRevisionAfterPartialBulk(updateRevisionDate, userId, changedOut?.changed ?? 0);
    throw error;
  }
  return { revisionDate: null, tailResults: await runBatch(tailStatements) };
}

export async function bulkRestoreCiphers(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  userId: string
): Promise<string | null> {
  if (ids.length === 0) return null;
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return null;

  const now = new Date().toISOString();
  const chunkSize = sqlChunkSize(2);
  let changed = 0;

  try {
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => '?').join(',');
      // Only rows actually in the trash move; restoring live items is a
      // no-op that must not stamp updated_at or bump the revision.
      const result = await db
        .prepare(
          `UPDATE ciphers
           SET deleted_at = NULL, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
               data = ${cipherJsonRemove("'$.deletedAt', '$.deletedDate', '$.updatedAt', '$.revisionDate'")}
           WHERE user_id = ? AND id IN (${placeholders}) AND ${TRASHED_CIPHER_PREDICATE}`
        )
        .bind(now, userId, ...chunk)
        .run();
      changed += Number(result.meta.changes ?? 0);
    }
  } catch (error) {
    await bumpRevisionAfterPartialBulk(updateRevisionDate, userId, changed);
    throw error;
  }

  return changed ? updateRevisionDate(userId) : null;
}

export interface BulkDeleteTrashedResult {
  /** Ids actually deleted; restored-mid-flight ciphers are excluded so
   *  callers only remove attachment blobs for rows that are gone. */
  deletedIds: string[];
  revisionDate: string | null;
}

// Bulk permanent delete is always conditional: the trashed predicate is
// evaluated inside the DELETE itself (RETURNING reports what really
// went), so a restore racing the caller's earlier read can never lose
// a live cipher. `trashedBefore` additionally pins the retention
// cutoff for the trash purge: an item restored and re-trashed after
// the sweep read it carries a fresh deleted_at and survives.
// deep20640: the cutoff compares instants via unixepoch (offset
// stamps sort wrong lexically); GLOB + date() guards stay.
export async function bulkDeleteCiphers(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  userId: string,
  options: { trashedBefore?: string; expectedDeletedAtById?: ReadonlyMap<string, string> } = {}
): Promise<BulkDeleteTrashedResult> {
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return { deletedIds: [], revisionDate: null };

  // deep4080: when the caller read the trashed rows first (bulk
  // permanent delete), pin each row's exact trashed stamp like the
  // single delete does — an item restored and re-trashed after the
  // read carries a fresh stamp and must survive with its blobs.
  // deep5040: one chunked DELETE per id chunk, with the id->stamp
  // pins carried as one json_each bind. Grouping by stamp issued
  // one DELETE per distinct deletedAt, so a trash full of items
  // deleted at distinct times (the normal case) cost one D1 round
  // trip per item and could blow the request budget mid-batch.
  const deletedIds: string[] = [];
  try {
    if (options.expectedDeletedAtById) {
      const pinned = uniqueIds.flatMap((id) => {
        const stamp = options.expectedDeletedAtById?.get(id);
        return stamp ? [{ id, stamp }] : [];
      });
      for (let i = 0; i < pinned.length; i += 500) {
        const chunk = pinned.slice(i, i + 500);
        let sql =
          `DELETE FROM ciphers WHERE user_id = ? AND ${TRASHED_CIPHER_PREDICATE}` +
          ` AND EXISTS (SELECT 1 FROM json_each(?) AS pin` +
          ` WHERE json_extract(pin.value, '$.id') = ciphers.id` +
          ` AND json_extract(pin.value, '$.stamp') = ${TRASHED_AT_EXPRESSION})`;
        const binds: unknown[] = [userId, JSON.stringify(chunk)];
        if (options.trashedBefore) {
          sql += ` AND typeof(${TRASHED_AT_EXPRESSION}) = 'text' AND (`
            + `(${TRASHED_AT_EXPRESSION} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*' AND date(${TRASHED_AT_EXPRESSION}) IS NOT NULL AND unixepoch(${TRASHED_AT_EXPRESSION}, 'subsec') < unixepoch(?, 'subsec'))`
            + ` OR (${TRASHED_AT_EXPRESSION} GLOB '[0-9]*' AND length(${TRASHED_AT_EXPRESSION}) IN (10, 13) AND ${TRASHED_AT_EXPRESSION} NOT GLOB '*[^0-9]*'`
            + ` AND (CASE WHEN length(${TRASHED_AT_EXPRESSION}) <= 10 THEN CAST(${TRASHED_AT_EXPRESSION} AS INTEGER) * 1000 ELSE CAST(${TRASHED_AT_EXPRESSION} AS INTEGER) END) < unixepoch(?, 'subsec') * 1000))`;
          binds.push(options.trashedBefore, options.trashedBefore);
        }
        sql += ' RETURNING id';
        const res = await db.prepare(sql).bind(...binds).all<{ id: string }>();
        for (const row of res.results ?? []) deletedIds.push(row.id);
      }
    } else {
      const chunkSize = sqlChunkSize(options.trashedBefore ? 3 : 1);
      for (let i = 0; i < uniqueIds.length; i += chunkSize) {
        const chunk = uniqueIds.slice(i, i + chunkSize);
        const placeholders = chunk.map(() => '?').join(',');
        let sql =
          `DELETE FROM ciphers WHERE user_id = ? AND id IN (${placeholders}) AND ${TRASHED_CIPHER_PREDICATE}`;
        const binds: unknown[] = [userId, ...chunk];
        if (options.trashedBefore) {
          // deep2160: purge-due requires a text ISO-prefixed stamp.
          sql += ` AND typeof(${TRASHED_AT_EXPRESSION}) = 'text' AND (`
            + `(${TRASHED_AT_EXPRESSION} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*' AND date(${TRASHED_AT_EXPRESSION}) IS NOT NULL AND unixepoch(${TRASHED_AT_EXPRESSION}, 'subsec') < unixepoch(?, 'subsec'))`
            + ` OR (${TRASHED_AT_EXPRESSION} GLOB '[0-9]*' AND length(${TRASHED_AT_EXPRESSION}) IN (10, 13) AND ${TRASHED_AT_EXPRESSION} NOT GLOB '*[^0-9]*'`
            + ` AND (CASE WHEN length(${TRASHED_AT_EXPRESSION}) <= 10 THEN CAST(${TRASHED_AT_EXPRESSION} AS INTEGER) * 1000 ELSE CAST(${TRASHED_AT_EXPRESSION} AS INTEGER) END) < unixepoch(?, 'subsec') * 1000))`;
          binds.push(options.trashedBefore, options.trashedBefore);
        }
        sql += ' RETURNING id';
        const res = await db.prepare(sql).bind(...binds).all<{ id: string }>();
        for (const row of res.results ?? []) deletedIds.push(row.id);
      }
    }
  } catch (error) {
    // deep5040: chunks that already landed are gone; bump the
    // revision so other clients resync instead of keeping the
    // deleted items until an unrelated write, then surface the
    // failure (the caller still answers an error, not success).
    if (deletedIds.length) {
      try { await updateRevisionDate(userId); } catch { /* original error wins */ }
    }
    throw error;
  }

  return {
    deletedIds,
    revisionDate: deletedIds.length ? await updateRevisionDate(userId) : null,
  };
}

// Statement + row-mapper forms so /api/sync can batch its reads
// into one round trip instead of five parallel queries.
export function allCiphersStatement(db: D1Database, userId: string): D1PreparedStatement {
  return db
    .prepare(`SELECT ${selectCipherColumns()} FROM ciphers WHERE user_id = ? ORDER BY updated_at DESC, id DESC`)
    .bind(userId);
}

export function mapCipherRows(rows: any[] | undefined): Cipher[] {
  return (rows || []).flatMap((row) => {
    const cipher = parseCipherRow(row);
    return cipher ? [cipher] : [];
  });
}

export async function getAllCiphers(db: D1Database, userId: string): Promise<Cipher[]> {
  const res = await allCiphersStatement(db, userId).all<CipherRow>();
  return mapCipherRows(res.results);
}

export async function getCiphersPage(
  db: D1Database,
  userId: string,
  includeDeleted: boolean,
  limit: number,
  offset: number
): Promise<Cipher[]> {
  const whereDeleted = includeDeleted
    ? ''
    : `AND ${NOT_TRASHED_CIPHER_PREDICATE}`;
  const res = await db
    .prepare(
      `SELECT ${selectCipherColumns()} FROM ciphers
       WHERE user_id = ?
       ${whereDeleted}
       ORDER BY updated_at DESC, id DESC
       LIMIT ? OFFSET ?`
    )
    .bind(userId, limit, offset)
    .all<CipherRow>();
  return (res.results || []).flatMap((row) => {
    const cipher = parseCipherRow(row);
    return cipher ? [cipher] : [];
  });
}

// deep2520: page over RAW rows, skipping corrupt ones, until
// `limit` parseable ciphers are collected (plus one sentinel row
// for hasNext). The old limit+1 raw fetch let a corrupt row eat a
// page slot: hasNext read false and every item past the corrupt
// row was unreachable by pagination. nextOffset is the raw offset
// just past the last returned row, so the sentinel is re-read as
// the next page's first row. Raw scan is bounded per request; if
// the bound hits first, nextOffset still advances past every row
// examined, so progress is guaranteed.
const CIPHER_PAGE_MAX_RAW_SCAN = 10_000;
export async function getCiphersPageCursor(
  db: D1Database,
  userId: string,
  includeDeleted: boolean,
  limit: number,
  offset: number
): Promise<{ ciphers: Cipher[]; nextOffset: number | null }> {
  const whereDeleted = includeDeleted
    ? ''
    : `AND ${NOT_TRASHED_CIPHER_PREDICATE}`;
  const ciphers: Cipher[] = [];
  let rawOffset = offset;
  let scanned = 0;
  let exhausted = false;
  while (ciphers.length <= limit && scanned < CIPHER_PAGE_MAX_RAW_SCAN) {
    // deep3840: fetch at least 256 raw rows per round trip. A page
    // full of corrupt rows used to cost one D1 query per limit+1
    // rows (scan amplification); the sentinel/nextOffset semantics
    // below are unchanged, only the fetch width grows.
    const batchSize = Math.min(Math.max(limit + 1, 256), CIPHER_PAGE_MAX_RAW_SCAN - scanned);
    const res = await db
      .prepare(
        `SELECT ${selectCipherColumns()} FROM ciphers
         WHERE user_id = ?
         ${whereDeleted}
         ORDER BY updated_at DESC, id DESC
         LIMIT ? OFFSET ?`
      )
      .bind(userId, batchSize, rawOffset)
      .all<CipherRow>();
    const rows = res.results || [];
    if (!rows.length) { exhausted = true; break; }
    for (const row of rows) {
      scanned += 1;
      rawOffset += 1;
      const cipher = parseCipherRow(row);
      if (!cipher) continue;
      if (ciphers.length === limit) {
        // Sentinel: a further parseable row exists. The next page
        // starts at this row, not past it.
        return { ciphers, nextOffset: rawOffset - 1 };
      }
      ciphers.push(cipher);
    }
    if (rows.length < batchSize) { exhausted = true; break; }
  }
  return { ciphers, nextOffset: exhausted ? null : rawOffset };
}

export async function getCiphersByIds(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  ids: string[],
  userId: string
): Promise<Cipher[]> {
  if (ids.length === 0) return [];
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return [];

  const chunkSize = sqlChunkSize(1);
  const out: Cipher[] = [];
  for (let i = 0; i < uniqueIds.length; i += chunkSize) {
    const chunk = uniqueIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => '?').join(',');
    const stmt = db.prepare(`SELECT ${selectCipherColumns()} FROM ciphers WHERE user_id = ? AND id IN (${placeholders})`);
    const res = await stmt.bind(userId, ...chunk).all<CipherRow>();
    out.push(
      ...(res.results || []).flatMap((row) => {
        const cipher = parseCipherRow(row);
        return cipher ? [cipher] : [];
      })
    );
  }
  return out;
}

// deep5040: bulk move/archive/soft-delete/permanent-delete decide
// affected rows from this read. The plain getCiphersByIds drops a
// corrupt-data row, so the bulk call answered success (204/list)
// while the row never moved. Column-only stubs (same shape as
// getCipherForDelete) let the SQL predicates — which already guard
// json_valid — act on the row by its columns.
export async function getCiphersByIdsIncludingCorrupt(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  ids: string[],
  userId: string
): Promise<Cipher[]> {
  if (ids.length === 0) return [];
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return [];
  const chunkSize = sqlChunkSize(1);
  const out: Cipher[] = [];
  for (let i = 0; i < uniqueIds.length; i += chunkSize) {
    const chunk = uniqueIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => '?').join(',');
    const stmt = db.prepare(`SELECT ${selectCipherColumns()} FROM ciphers WHERE user_id = ? AND id IN (${placeholders})`);
    const res = await stmt.bind(userId, ...chunk).all<CipherRow>();
    for (const row of res.results || []) {
      out.push(parseCipherRow(row) ?? corruptCipherStub(row));
    }
  }
  return out;
}

export async function bulkMoveCiphers(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  folderId: string | null,
  userId: string,
  changedOut?: { changed: number }
): Promise<string | null> {
  if (ids.length === 0) return null;
  const now = new Date().toISOString();
  const normalizedFolderId = normalizeOptionalId(folderId);
  const uniqueIds = sanitizeIds(ids);
  // deep3000: 7 fixed binds (folder, now, user, folder x3, user),
  // not 4 — an oversized chunk could exceed the D1 bind cap.
  const chunkSize = sqlChunkSize(7);

  // deep2520: compare against the EFFECTIVE folder (column, else the
  // legacy JSON reference parseCipherRow falls back to). Comparing
  // only the column made moving a legacy-JSON-filed item to null a
  // silent no-op: column already NULL, JSON reference kept, item
  // stayed filed. The UPDATE strips every JSON spelling.
  const effectiveFolder = effectiveFolderExpression();
  let changed = 0;
  try {
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => '?').join(',');
      const result = await db
        .prepare(
          `UPDATE ciphers
           SET folder_id = ?, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
               data = ${cipherJsonRemove("'$.folderId', '$.folder_id', '$.FolderId', '$.updatedAt', '$.revisionDate'")}
           WHERE user_id = ? AND id IN (${placeholders}) AND ${NOT_TRASHED_CIPHER_PREDICATE}
             AND ${effectiveFolder} IS NOT ?
             AND (? IS NULL OR EXISTS (SELECT 1 FROM folders WHERE folders.id = ? AND folders.user_id = ?))
           RETURNING id`
        )
        .bind(normalizedFolderId, now, userId, ...chunk, normalizedFolderId, normalizedFolderId, normalizedFolderId, userId)
        .run();
      changed += countChangedRows(result, chunk.length);
      if (changedOut) changedOut.changed = changed;
    }

    // deep1320: no-op move does not bump the revision date; the folder
    // EXISTS guard above prevents a dangling folder_id when the folder
    // was deleted after the handler's ownership check.
  } catch (error) {
    await bumpRevisionAfterPartialBulk(updateRevisionDate, userId, changed);
    throw error;
  }

  return changed ? updateRevisionDate(userId) : null;
}

export async function bulkArchiveCiphers(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  userId: string,
  changedOut?: { changed: number }
): Promise<string | null> {
  if (ids.length === 0) return null;
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return null;

  const now = new Date().toISOString();
  const chunkSize = sqlChunkSize(3);
  let changed = 0;

  try {
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => '?').join(',');
      const result = await db
        .prepare(
          `UPDATE ciphers
           SET archived_at = ?, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
               data = ${cipherJsonRemove("'$.archivedAt', '$.archivedDate', '$.updatedAt', '$.revisionDate'")}
           WHERE user_id = ? AND id IN (${placeholders})
             AND ${NOT_TRASHED_CIPHER_PREDICATE}
             AND ${NOT_ARCHIVED_CIPHER_PREDICATE}
           RETURNING id`
        )
        .bind(now, now, userId, ...chunk)
        .run();
      changed += countChangedRows(result, chunk.length);
      if (changedOut) changedOut.changed = changed;
    }
  } catch (error) {
    await bumpRevisionAfterPartialBulk(updateRevisionDate, userId, changed);
    throw error;
  }

  return changed ? updateRevisionDate(userId) : null;
}

export async function bulkUnarchiveCiphers(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  userId: string
): Promise<string | null> {
  if (ids.length === 0) return null;
  const uniqueIds = sanitizeIds(ids);
  if (!uniqueIds.length) return null;

  const now = new Date().toISOString();
  const chunkSize = sqlChunkSize(2);
  let changed = 0;

  try {
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => '?').join(',');
      // Only rows actually archived move; unarchiving live items is a
      // no-op that must not stamp updated_at or bump the revision.
      const result = await db
        .prepare(
          `UPDATE ciphers
           SET archived_at = NULL, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
               data = ${cipherJsonRemove("'$.archivedAt', '$.archivedDate', '$.updatedAt', '$.revisionDate'")}
           WHERE user_id = ? AND id IN (${placeholders}) AND ${ARCHIVED_CIPHER_PREDICATE} AND ${NOT_TRASHED_CIPHER_PREDICATE}`
        )
        .bind(now, userId, ...chunk)
        .run();
      changed += Number(result.meta.changes ?? 0);
    }
  } catch (error) {
    await bumpRevisionAfterPartialBulk(updateRevisionDate, userId, changed);
    throw error;
  }

  return changed ? updateRevisionDate(userId) : null;
}
