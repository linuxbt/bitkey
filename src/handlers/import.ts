import { Env, Cipher, Folder, CipherType } from '../types';
import { notifyUserVaultSync } from '../durable/notifications-hub';
import { StorageService } from '../services/storage';
import { enforceInstanceDailyLimit } from '../services/ratelimit';
import { errorResponse, jsonResponse } from '../utils/response';
import { readActingDeviceIdentifier } from '../utils/device';
import { LIMITS } from '../config/limits';
import { parseSealedCipherBlob } from '../../shared/cipher-blob';
import { normalizeCipherLoginForStorage, normalizeCipherSshKeyForCompatibility, validateCipherEncryptedFieldsForCompatibility } from './ciphers';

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

function bindNull(v: any): any {
  return v === undefined ? null : v;
}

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
  if (value === true) return now;
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    const date = new Date(value >= 1_000_000_000_000 ? value : value * 1000);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  }
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.toLowerCase() === 'false' || trimmed === '0') return null;
  if (trimmed.toLowerCase() === 'true') return now;
  const date = new Date(trimmed);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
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
// The seed is the client's Idempotency-Key header when present (the web
// vault mints one per selected file + import options and reuses it on
// retry, which also covers plaintext imports whose re-encrypted payload
// differs every attempt). Without a header (official Bitwarden clients)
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

async function findExistingImportRows(
  db: D1Database,
  table: 'folders' | 'ciphers',
  ids: string[]
): Promise<Map<string, string>> {
  const owners = new Map<string, string>();
  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);
    if (!chunk.length) continue;
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = await db
      .prepare(`SELECT id, user_id FROM ${table} WHERE id IN (${placeholders})`)
      .bind(...chunk)
      .all<{ id: string; user_id: string }>();
    for (const row of rows.results || []) owners.set(row.id, row.user_id);
  }
  return owners;
}

// POST /api/ciphers/import - Bitwarden client import endpoint
export async function handleCiphersImport(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const url = new URL(request.url);
  const returnCipherMap = url.searchParams.get('returnCipherMap') === '1';

  let importData: CiphersImportRequest;
  try {
    importData = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const folders = Array.isArray(importData.folders) ? importData.folders : [];
  const ciphers = Array.isArray(importData.ciphers) ? importData.ciphers : [];
  const folderRelationships = Array.isArray(importData.folderRelationships) ? importData.folderRelationships : [];

  if (folders.length + ciphers.length > LIMITS.performance.importItemLimit) {
    return errorResponse(`Import exceeds maximum of ${LIMITS.performance.importItemLimit} items`, 400);
  }

  const idempotencyKeyHeader = (request.headers.get('Idempotency-Key') || '').trim();
  if (idempotencyKeyHeader.length > 200 || /[^\x21-\x7e]/.test(idempotencyKeyHeader)) {
    return errorResponse('Invalid Idempotency-Key header', 400);
  }
  const idempotencySeed = idempotencyKeyHeader
    ? `key:${idempotencyKeyHeader}`
    : `body:${await sha256Hex(JSON.stringify({ folders, ciphers, folderRelationships }))}`;

  const now = new Date().toISOString();
  const batchChunkSize = LIMITS.performance.bulkMoveChunkSize;

  // Create folders and build index -> id mapping
  const folderIdMap = new Map<number, string>();
  const folderRows: Folder[] = [];
  
  for (let i = 0; i < folders.length; i++) {
    const importedFolder = folders[i] && typeof folders[i] === 'object' ? folders[i] : null;
    const folderId = await deterministicImportId(userId, idempotencySeed, 'folder', i);
    folderIdMap.set(i, folderId);

    const folder: Folder = {
      id: folderId,
      userId: userId,
      name: typeof importedFolder?.name === 'string' && importedFolder.name ? importedFolder.name : 'Folder',
      createdAt: now,
      updatedAt: now,
    };

    folderRows.push(folder);
  }

  // Build cipher index -> folder id mapping from relationships
  const cipherFolderMap = new Map<number, string>();
  for (const rel of folderRelationships) {
    if (!rel || typeof rel !== 'object') continue;
    const folderId = folderIdMap.get(rel.value);
    if (folderId) {
      cipherFolderMap.set(rel.key, folderId);
    }
  }
  const existingFolderIds = new Set((await storage.getAllFolders(userId)).map((folder) => folder.id));

  // Create ciphers. Every item is prechecked before anything is
  // inserted: an item that is oversized or otherwise unimportable is
  // skipped and counted (reported via the X-Import-Skipped-Items
  // header and the cipherMap response body) instead of failing the
  // whole batch, so the qualified items still import.
  const cipherRows: Cipher[] = [];
  const cipherMapRows: Array<{ index: number; sourceId: string | null; id: string }> = [];
  const skippedCiphers: Array<{ index: number; sourceId: string | null; reason: string }> = [];
  for (let i = 0; i < ciphers.length; i++) {
    const c = ciphers[i] && typeof ciphers[i] === 'object' ? ciphers[i] : {} as CiphersImportRequest['ciphers'][number];
    const importedFolderId = normalizeOptionalId(readAliasedImportProp<string | null>(c, ['folderId', 'FolderId']));
    const folderId = cipherFolderMap.get(i) || (importedFolderId && existingFolderIds.has(importedFolderId) ? importedFolderId : null);
    const sourceIdRaw = String(c?.id ?? '').trim();
    const sourceId = sourceIdRaw || null;
    const login = normalizeCipherLoginForStorage(readAliasedImportProp<any | null>(c, ['login', 'Login']));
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
    const deletedAt = normalizeImportedStateDate(
      readAliasedImportProp(c, ['deletedDate', 'DeletedDate', 'deletedAt', 'DeletedAt', 'deleted', 'trashed']),
      now
    );
    const archivedAt = deletedAt
      ? null
      : normalizeImportedStateDate(
          readAliasedImportProp(c, ['archivedDate', 'ArchivedDate', 'archivedAt', 'ArchivedAt', 'archived']),
          now
        );
    if (c.name == null && !parseSealedCipherBlob(c.data, key)) {
      skippedCiphers.push({ index: i, sourceId, reason: 'Missing encrypted name or invalid sealed data.' });
      continue;
    }
    if (!Number.isInteger(Number(c.type)) || Number(c.type) < 1 || Number(c.type) > 8) {
      skippedCiphers.push({ index: i, sourceId, reason: `Unsupported cipher type ${String(c.type)}.` });
      continue;
    }

    const cipher: Cipher = {
      ...c,
      id: await deterministicImportId(userId, idempotencySeed, 'cipher', i),
      userId: userId,
      type: c.type as CipherType,
      folderId: folderId,
      name: c.name ?? null,
      notes: c.notes ?? null,
      favorite: c.favorite ?? false,
      login: login ? {
        ...login,
        username: login.username ?? null,
        password: login.password ?? null,
        uris: login.uris?.map((u: any) => ({
          ...u,
          uri: u.uri ?? null,
          uriChecksum: u.uriChecksum ?? null,
          match: u.match ?? null,
        })) || null,
        totp: login.totp ?? null,
        autofillOnPageLoad: login.autofillOnPageLoad ?? null,
        fido2Credentials: Array.isArray(login.fido2Credentials) ? login.fido2Credentials : null,
        uri: login.uri ?? null,
        passwordRevisionDate: login.passwordRevisionDate ?? null,
      } : null,
      card: card ? {
        ...card,
        cardholderName: card.cardholderName ?? null,
        brand: card.brand ?? null,
        number: card.number ?? null,
        expMonth: card.expMonth ?? null,
        expYear: card.expYear ?? null,
        code: card.code ?? null,
      } : null,
      identity: identity ? {
        ...identity,
        title: identity.title ?? null,
        firstName: identity.firstName ?? null,
        middleName: identity.middleName ?? null,
        lastName: identity.lastName ?? null,
        address1: identity.address1 ?? null,
        address2: identity.address2 ?? null,
        address3: identity.address3 ?? null,
        city: identity.city ?? null,
        state: identity.state ?? null,
        postalCode: identity.postalCode ?? null,
        country: identity.country ?? null,
        company: identity.company ?? null,
        email: identity.email ?? null,
        phone: identity.phone ?? null,
        ssn: identity.ssn ?? null,
        username: identity.username ?? null,
        passportNumber: identity.passportNumber ?? null,
        licenseNumber: identity.licenseNumber ?? null,
      } : null,
      secureNote: secureNote ?? null,
      fields: fields?.map((f: any) => ({
        ...f,
        name: f.name ?? null,
        value: f.value ?? null,
        type: f.type,
        linkedId: f.linkedId ?? null,
      })) || null,
      passwordHistory: passwordHistory ?? null,
      reprompt: c.reprompt ?? 0,
      sshKey: normalizeCipherSshKeyForCompatibility(sshKey ?? null),
      bankAccount: bankAccount ?? null,
      driversLicense: driversLicense ?? null,
      passport: passport ?? null,
      key: key ?? null,
      createdAt: now,
      updatedAt: now,
      archivedAt,
      deletedAt,
      // Keep the Bitwarden-shaped dates in the stored payload consistent
      // with the columns, whatever alias the client sent.
      deletedDate: deletedAt,
      archivedDate: archivedAt,
    };
    delete cipher.Login;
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
  }

  // A batch where every cipher was precheck-skipped imports nothing:
  // fail loudly (and write no folders) instead of reporting success.
  // Mixed batches import the qualified items and report the skips.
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
    for (const ownerId of owners.values()) {
      if (ownerId !== userId) return errorResponse('Import idempotency conflict', 409);
    }
  }
  const missingFolders = folderRows.filter((folder) => !existingFolderOwners.has(folder.id));
  const missingCiphers = cipherRows.filter((cipher) => !existingCipherOwners.has(cipher.id));
  const missingItems = missingFolders.length + missingCiphers.length;
  const replayedItems = folderRows.length + cipherRows.length - missingItems;
  if (missingItems > 0) {
    // Reserve the whole request before any folder or cipher batch can commit.
    const denied = await enforceInstanceDailyLimit(env.DB, 'imports');
    if (denied) return denied;
    const overLimit = await enforceInstanceDailyLimit(env.DB, 'importItems', missingItems);
    if (overLimit) return overLimit;
  }

  if (missingFolders.length > 0) {
    const folderStatements = missingFolders.map(folder =>
      env.DB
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
      const data = JSON.stringify(cipher);
      return env.DB
        .prepare(
          'INSERT INTO ciphers(id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at) ' +
          'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
          'ON CONFLICT(id) DO NOTHING'
        )
        .bind(
          cipher.id,
          cipher.userId,
          Number(cipher.type) || 1,
          bindNull(cipher.folderId),
          bindNull(cipher.name),
          bindNull(cipher.notes),
          cipher.favorite ? 1 : 0,
          data,
          bindNull(cipher.reprompt ?? 0),
          bindNull(cipher.key),
          cipher.createdAt,
          cipher.updatedAt,
          bindNull(cipher.archivedAt),
          bindNull(cipher.deletedAt)
        );
    });
    await runBatchInChunks(env.DB, cipherStatements, batchChunkSize);
  }

  // Update revision date
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));

  const replayHeaders = {
    'X-Import-Replayed-Items': String(replayedItems),
    'X-Import-Inserted-Items': String(missingItems),
    'X-Import-Skipped-Items': String(skippedCiphers.length),
  };
  if (returnCipherMap) {
    const response = jsonResponse({
      object: 'import-result',
      cipherMap: cipherMapRows,
      skipped: skippedCiphers,
    });
    for (const [name, value] of Object.entries(replayHeaders)) response.headers.set(name, value);
    return response;
  }

  return new Response(null, { status: 200, headers: replayHeaders });
}
