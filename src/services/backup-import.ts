import type { Env } from '../types';
import { KV_MAX_OBJECT_BYTES, deleteBlobObject, getAttachmentObjectKey, getBlobObject, getBlobStorageKind, getSendFileObjectKey, putBlobObject } from './blob-store';
import { BACKUP_SETTINGS_CONFIG_KEY, isBackupConfigKey, normalizeImportedBackupSettingsValue } from './backup-config';
import {
  type BackupManifestAttachmentBlob,
  type BackupPayload,
  isSafeBackupAttachmentBlobName,
  parseBackupArchive,
  validateBackupPayloadContents,
} from './backup-archive';
import { sealAccountSecret } from './account-secret-crypto';
import { createPasswordVerifier, isLegacyClientHash } from './password-verifier';
import { assertPlaintextRestoreSignature } from './backup-v4';

// CONTRACT:
// Restore is intentionally whitelist-based. Old backups may contain retired
// fields, but only the columns listed here are imported. Keep this file in sync
// with src/services/backup-archive.ts whenever backup contents change.
//
// WHEN CHANGING THIS:
// - Update BackupTableName, BACKUP_TABLES, reset statements, prepared payloads,
//   shadow-table count validation, insert column lists, and frontend import
//   count types together.
// - Do not import users.api_key, even if an older backup contains it.
// - Do not import runtime authentication state such as devices, sessions,
//   or auth requests. Sends and remembered 2FA device tokens are not
//   imported either, and a whole-instance restore clears the live ones in
//   the swap batch: restored users get fresh security stamps, so a
//   pre-restore send link or device trust must not survive into the
//   restored instance. The swap batch likewise clears live devices,
//   invites and auth requests: a pre-restore invite code must not register
//   a new account into the restored instance, and a pending auth request
//   (which carries a wrapped user key) must not be approvable afterwards.
type SqlRow = Record<string, string | number | null>;
type BackupTableName =
  | 'config'
  | 'users'
  | 'domain_settings'
  | 'user_revisions'
  | 'webauthn_credentials'
  | 'folders'
  | 'ciphers'
  | 'attachments';

const BACKUP_TABLES: BackupTableName[] = [
  'config',
  'users',
  'domain_settings',
  'user_revisions',
  'webauthn_credentials',
  'folders',
  'ciphers',
  'attachments',
];

function shadowTableName(table: BackupTableName): string {
  return `${table}__restore`;
}

export interface BackupImportResultBody {
  object: 'instance-backup-import';
  /**
   * A restore re-imports the backed-up wrapped user key unchanged: it is
   * NOT an account-encryption-key rotation. If the user key itself may
   * have leaked, restoring (even to a fresh instance, even with a new
   * master password, which only re-wraps the same user key) does not
   * revoke it; the stopgap is a new account/instance with client-side
   * export/import so a fresh user key is generated. Surfaced explicitly
   * so UIs and runbooks cannot mistake restore for rotation.
   */
  userKeyPreserved: true;
  imported: {
    config: number;
    users: number;
    domainSettings: number;
    userRevisions: number;
    webauthnCredentials: number;
    folders: number;
    ciphers: number;
    attachments: number;
    attachmentFiles: number;
  };
  skipped: {
    reason: string | null;
    attachments: number;
    items: Array<{
      kind: 'attachment';
      path: string;
      sizeBytes: number;
    }>;
  };
}

export interface BackupImportExecutionResult {
  result: BackupImportResultBody;
  auditActorUserId: string | null;
}

async function queryRows(db: D1Database, sql: string, ...values: unknown[]): Promise<SqlRow[]> {
  const response = await db.prepare(sql).bind(...values).all<SqlRow>();
  return (response.results || []).map((row) => ({ ...row }));
}

async function getTableCreateSql(db: D1Database, table: BackupTableName): Promise<string> {
  const row = await db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?")
    .bind(table)
    .first<{ sql: string | null }>();
  const sql = String(row?.sql || '').trim();
  if (!sql) {
    throw new Error(`Restore shadow schema is missing table definition for ${table}`);
  }
  return sql;
}

// Live tables may have been upgraded with ALTER TABLE ADD COLUMN, so their
// actual column set can differ from the CREATE TABLE text in sqlite_master.
// Enumerate real columns instead of relying on positional SELECT * copies.
async function getTableColumnNames(db: D1Database, table: BackupTableName): Promise<string[]> {
  const response = await db.prepare(`PRAGMA table_info("${table}")`).all<{ name: string }>();
  const columns = (response.results || []).map((row) => String(row.name || '')).filter(Boolean);
  if (!columns.length) {
    throw new Error(`Restore shadow schema is missing column information for ${table}`);
  }
  return columns;
}

// Static literal patterns per allowlisted table: no runtime string (and
// therefore no user input) ever becomes a regex source.
const CREATE_TABLE_PATTERNS: Record<BackupTableName, RegExp> = {
  config: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"config"|config)(?=\s*\()/i,
  users: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"users"|users)(?=\s*\()/i,
  domain_settings: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"domain_settings"|domain_settings)(?=\s*\()/i,
  user_revisions: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"user_revisions"|user_revisions)(?=\s*\()/i,
  webauthn_credentials: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"webauthn_credentials"|webauthn_credentials)(?=\s*\()/i,
  folders: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"folders"|folders)(?=\s*\()/i,
  ciphers: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"ciphers"|ciphers)(?=\s*\()/i,
  attachments: /^CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(?:"attachments"|attachments)(?=\s*\()/i,
};
const REFERENCE_PATTERNS: Record<BackupTableName, RegExp> = {
  config: /\bREFERENCES\s+(?:"config"|config)(?=\s*\()/gi,
  users: /\bREFERENCES\s+(?:"users"|users)(?=\s*\()/gi,
  domain_settings: /\bREFERENCES\s+(?:"domain_settings"|domain_settings)(?=\s*\()/gi,
  user_revisions: /\bREFERENCES\s+(?:"user_revisions"|user_revisions)(?=\s*\()/gi,
  webauthn_credentials: /\bREFERENCES\s+(?:"webauthn_credentials"|webauthn_credentials)(?=\s*\()/gi,
  folders: /\bREFERENCES\s+(?:"folders"|folders)(?=\s*\()/gi,
  ciphers: /\bREFERENCES\s+(?:"ciphers"|ciphers)(?=\s*\()/gi,
  attachments: /\bREFERENCES\s+(?:"attachments"|attachments)(?=\s*\()/gi,
};

function buildShadowTableCreateSql(createSql: string, table: BackupTableName): string {
  let next = createSql.replace(CREATE_TABLE_PATTERNS[table], `CREATE TABLE "${shadowTableName(table)}"`);
  if (next === createSql) {
    throw new Error(`Restore shadow schema could not rewrite CREATE TABLE statement for ${table}`);
  }
  for (const currentTable of BACKUP_TABLES) {
    next = next.replace(
      REFERENCE_PATTERNS[currentTable],
      `REFERENCES "${shadowTableName(currentTable)}"`
    );
  }
  return next;
}

async function resetRestoreArtifacts(db: D1Database): Promise<void> {
  const dropStatements = BACKUP_TABLES
    .slice()
    .reverse()
    .map((table) => db.prepare(`DROP TABLE IF EXISTS ${shadowTableName(table)}`));
  if (dropStatements.length) {
    await db.batch(dropStatements);
  }
}

// Restore quiesce: while a whole-instance restore runs, the router rejects
// mutating API/identity requests (503) so a phone still syncing cannot have
// its edits silently swallowed by the table swap, and attachment blobs are
// staged under a restore-only prefix and only promoted to their live keys
// after the swap commits — a failure before the swap therefore leaves the
// live database and live blobs mutually consistent instead of silently
// mismatched. The lease row lives in config; the shadow config carries it
// across the swap (see prepareImportedConfigRows) so the gate never drops
// mid-restore, and it is deleted when promotion finishes. If the worker
// dies mid-restore the lease simply expires and writes resume.
export const RESTORE_QUIESCE_CONFIG_KEY = 'restore.quiesce.v1';
const RESTORE_QUIESCE_LEASE_MS = 10 * 60 * 1000;
const RESTORE_QUIESCE_RENEW_AFTER_MS = 2 * 60 * 1000;

export interface RestoreQuiesce {
  token: string;
  stagingPrefix: string;
  lastRenewedAt: number;
}

function restoreQuiesceValue(token: string, expiresAt: number): string {
  return `${token}:${expiresAt}`;
}

export async function isRestoreQuiesceActive(db: D1Database): Promise<boolean> {
  try {
    const row = await db
      .prepare('SELECT value FROM config WHERE key = ?')
      .bind(RESTORE_QUIESCE_CONFIG_KEY)
      .first<{ value: string }>();
    if (!row?.value) return false;
    const expiresAt = Number(String(row.value).split(':').pop());
    return Number.isFinite(expiresAt) && expiresAt > Date.now();
  } catch {
    // Config table not initialized yet: no restore can be running.
    return false;
  }
}

async function acquireRestoreQuiesce(db: D1Database): Promise<RestoreQuiesce> {
  const token = crypto.randomUUID();
  const now = Date.now();
  const row = await db
    .prepare(
      'INSERT INTO config(key, value) VALUES(?, ?) ' +
        'ON CONFLICT(key) DO UPDATE SET value = excluded.value ' +
        "WHERE CAST(substr(config.value, instr(config.value, ':') + 1) AS INTEGER) <= ? " +
        'RETURNING value'
    )
    .bind(RESTORE_QUIESCE_CONFIG_KEY, restoreQuiesceValue(token, now + RESTORE_QUIESCE_LEASE_MS), now)
    .first<{ value: string }>();
  if (!row || !String(row.value).startsWith(`${token}:`)) {
    throw new Error('Another instance restore is already in progress');
  }
  return { token, stagingPrefix: `restore-staging/${token}/`, lastRenewedAt: now };
}

export async function renewRestoreQuiesce(db: D1Database, quiesce: RestoreQuiesce, force = false): Promise<void> {
  const now = Date.now();
  if (!force && now - quiesce.lastRenewedAt < RESTORE_QUIESCE_RENEW_AFTER_MS) return;
  // The expiry predicate matters: once the lease has lapsed the write
  // gate is open again, so silently extending it would let this restore
  // swap tables over writes that landed after expiry. An expired lease
  // is lost, even if nobody else has claimed it yet.
  const result = await db
    .prepare(
      'UPDATE config SET value = ? WHERE key = ? AND value LIKE ? ' +
        "AND CAST(substr(value, instr(value, ':') + 1) AS INTEGER) > ?"
    )
    .bind(restoreQuiesceValue(quiesce.token, now + RESTORE_QUIESCE_LEASE_MS), RESTORE_QUIESCE_CONFIG_KEY, `${quiesce.token}:%`, now)
    .run();
  if (Number(result.meta.changes || 0) <= 0) {
    throw new Error('Restore quiesce lease was lost; aborting restore');
  }
  quiesce.lastRenewedAt = now;
}

async function releaseRestoreQuiesce(db: D1Database, quiesce: RestoreQuiesce): Promise<void> {
  await db
    .prepare('DELETE FROM config WHERE key = ? AND value LIKE ?')
    .bind(RESTORE_QUIESCE_CONFIG_KEY, `${quiesce.token}:%`)
    .run()
    .catch(() => undefined);
}

/**
 * The shadow config row carrying the quiesce lease across the swap is
 * written when the import payload is prepared — potentially long before
 * staging finishes. Refresh both the live lease and the shadow row right
 * before the swap so the swapped-in lease starts with a full window;
 * otherwise promotion runs after the gate has already expired and
 * concurrent writes can land on the restored instance mid-promotion.
 */
async function refreshRestoreQuiesceForSwap(db: D1Database, quiesce: RestoreQuiesce): Promise<void> {
  await renewRestoreQuiesce(db, quiesce, true);
  const value = restoreQuiesceValue(quiesce.token, Date.now() + RESTORE_QUIESCE_LEASE_MS);
  const updated = await db
    .prepare(`UPDATE ${shadowTableName('config')} SET value = ? WHERE key = ?`)
    .bind(value, RESTORE_QUIESCE_CONFIG_KEY)
    .run();
  if (Number(updated.meta.changes || 0) <= 0) {
    await db
      .prepare(`INSERT INTO ${shadowTableName('config')} (key, value) VALUES (?, ?)`)
      .bind(RESTORE_QUIESCE_CONFIG_KEY, value)
      .run();
  }
}

interface StagedBlob {
  stagedKey: string;
  liveKey: string;
  size: number;
}

async function promoteStagedBlobs(env: Env, stagedBlobs: StagedBlob[], quiesce?: RestoreQuiesce): Promise<void> {
  for (const staged of stagedBlobs) {
    // Promotion can outlive one lease window on many/large attachments;
    // keep the write gate up for the whole promotion, not just staging.
    if (quiesce) await renewRestoreQuiesce(env.DB, quiesce);
    const object = await getBlobObject(env, staged.stagedKey);
    if (!object?.body) {
      throw new Error(`Staged attachment blob is missing: ${staged.stagedKey}`);
    }
    await putBlobObject(env, staged.liveKey, object.body, {
      size: staged.size,
      contentType: 'application/octet-stream',
    });
  }
}

async function deleteStagedBlobs(env: Env, stagedBlobs: StagedBlob[]): Promise<void> {
  for (const staged of stagedBlobs) {
    await deleteBlobObject(env, staged.stagedKey).catch(() => undefined);
  }
}

async function createShadowTables(db: D1Database): Promise<void> {
  const createStatements: D1PreparedStatement[] = [];
  for (const table of BACKUP_TABLES) {
    const createSql = await getTableCreateSql(db, table);
    createStatements.push(db.prepare(buildShadowTableCreateSql(createSql, table)));
  }
  await db.batch(createStatements);
}

async function validateShadowTableCounts(
  db: D1Database,
  expectedCounts: Partial<Record<BackupTableName, number>>
): Promise<void> {
  await Promise.all(BACKUP_TABLES.map(async (table) => {
    const expected = expectedCounts[table] ?? 0;
    const row = await db.prepare(`SELECT COUNT(*) AS count FROM ${shadowTableName(table)}`).first<{ count: number }>();
    const actual = Number(row?.count || 0);
    if (actual !== expected) {
      throw new Error(`Restore shadow validation failed for ${table}: expected ${expected}, received ${actual}`);
    }
  }));
}

// Backup trust anchors live outside the exported tables, so an archive
// carries no signer/pin/recovery-public-key state to roll back to. A
// whole-instance restore must therefore clear the live ones in the swap
// batch: otherwise a signer, pinned signer, or recovery public key set
// after the archive was taken (e.g. by whoever the restore is rolling
// back from) silently survives into the restored instance. After the
// restore the admin re-registers the recovery public key and re-pins /
// regenerates the signer explicitly — fail-closed instead of inherited.
const BACKUP_TRUST_ANCHOR_TABLES = [
  'backup_signer_key',
  'backup_trusted_signer_keys',
  'backup_public_keys',
] as const;

async function swapShadowTablesIntoPlace(db: D1Database): Promise<void> {
  const statements: D1PreparedStatement[] = [];
  // The anchor tables are created lazily and may not exist on a fresh
  // instance; only delete from the ones present so the batch cannot fail
  // on a missing table.
  const existing = await db
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${BACKUP_TRUST_ANCHOR_TABLES.map(() => '?').join(', ')})`
    )
    .bind(...BACKUP_TRUST_ANCHOR_TABLES)
    .all<{ name: string }>();
  const existingNames = new Set((existing.results || []).map((row) => String(row.name || '')));
  for (const table of BACKUP_TRUST_ANCHOR_TABLES) {
    if (existingNames.has(table)) statements.push(db.prepare(`DELETE FROM ${table}`));
  }
  // Commit by replacing live table contents from validated shadow tables.
  // This avoids D1 schema-rename edge cases while keeping current data intact
  // until the final batch succeeds.
  for (const sql of buildResetImportTargetStatements(db)) {
    statements.push(sql);
  }
  for (const table of BACKUP_TABLES) {
    const columns = await getTableColumnNames(db, table);
    const columnList = columns.map((column) => `"${column}"`).join(', ');
    statements.push(
      db.prepare(`INSERT INTO ${table} (${columnList}) SELECT ${columnList} FROM ${shadowTableName(table)}`)
    );
  }
  await db.batch(statements);
}

async function ensureImportTargetIsFresh(db: D1Database): Promise<void> {
  const counts = await Promise.all([
    db.prepare('SELECT COUNT(*) AS count FROM ciphers').first<{ count: number }>(),
    db.prepare('SELECT COUNT(*) AS count FROM folders').first<{ count: number }>(),
    db.prepare('SELECT COUNT(*) AS count FROM attachments').first<{ count: number }>(),
    db.prepare('SELECT COUNT(*) AS count FROM sends').first<{ count: number }>(),
  ]);
  const total = counts.reduce((sum, row) => sum + Number(row?.count || 0), 0);
  if (total > 0) {
    throw new Error('Backup import requires a fresh instance with no vault or send data');
  }
}

function buildResetImportTargetStatements(db: D1Database): D1PreparedStatement[] {
  return [
    'DELETE FROM attachments',
    'DELETE FROM ciphers',
    'DELETE FROM folders',
    'DELETE FROM webauthn_credentials',
    'DELETE FROM domain_settings',
    'DELETE FROM user_revisions',
    // Sends and remembered-device trust belong to the pre-restore
    // instance: clearing them in the same swap batch keeps a public send
    // link or a 30-day/permanent device trust from outliving the restore
    // (restored users carry fresh security stamps, and sends are never
    // part of a backup).
    'DELETE FROM sends',
    'DELETE FROM trusted_two_factor_device_tokens',
    // Runtime authentication state of the pre-restore instance. These rows
    // reference users, so clear them before the users swap rather than
    // relying on FK cascade (D1 does not guarantee enforcement): a live
    // invite code would otherwise still register a new account into the
    // restored instance, a pending auth request carries a wrapped user
    // key approvable after the restore, and device rows carry per-device
    // wrapped user keys / session stamps for the old instance. None of
    // these tables is part of a backup, so nothing re-inserts them.
    'DELETE FROM auth_requests',
    'DELETE FROM devices',
    'DELETE FROM invites',
    'DELETE FROM users',
    'DELETE FROM config',
  ].map((sql) => db.prepare(sql));
}

async function collectCurrentBlobKeys(db: D1Database): Promise<Set<string>> {
  const keys = new Set<string>();
  const attachmentRows = await queryRows(
    db,
    `SELECT a.id, a.cipher_id
     FROM attachments a
     INNER JOIN ciphers c ON c.id = a.cipher_id`
  );
  for (const row of attachmentRows) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) continue;
    keys.add(getAttachmentObjectKey(cipherId, attachmentId));
  }
  // File-send blobs are cleared with their send rows in the swap; collect
  // their keys here so the post-swap orphan cleanup removes the objects
  // too instead of leaving pre-restore send files in blob storage.
  const sendRows = await queryRows(db, 'SELECT id, data FROM sends WHERE type = 1');
  for (const row of sendRows) {
    const sendId = String(row.id || '').trim();
    if (!sendId) continue;
    try {
      const data = JSON.parse(String(row.data || '')) as { id?: unknown };
      const fileId = typeof data.id === 'string' ? data.id.trim() : '';
      if (fileId) keys.add(getSendFileObjectKey(sendId, fileId));
    } catch {
      // Unparseable send data has no reachable file blob to clean up.
    }
  }
  return keys;
}

const KV_BLOB_SKIP_REASON = 'Cloudflare KV object size limit (25 MB)';
const BLOB_STORAGE_UNAVAILABLE_SKIP_REASON = 'Attachment storage is not configured';
const ATTACHMENT_RESTORE_FAILED_REASON = 'Some attachments could not be restored and were skipped';

interface BackupImportSkipSummary {
  reason: string | null;
  attachments: number;
  items: Array<{
    kind: 'attachment';
    path: string;
    sizeBytes: number;
  }>;
}

interface PreparedBackupImportPayload {
  payload: BackupPayload;
  skipped: BackupImportSkipSummary;
}

interface AttachmentRestoreResult {
  imported: number;
  restoredAttachments: SqlRow[];
  stagedBlobs: StagedBlob[];
  skipped: BackupImportSkipSummary;
}

interface RemoteAttachmentSource {
  loadAttachment(blobName: string): Promise<Uint8Array | null>;
}

export interface BackupRestoreProgressEvent {
  source: 'local' | 'remote';
  step: string;
  fileName: string;
  stageTitle: string;
  stageDetail: string;
  replaceExisting: boolean;
  done?: boolean;
  ok?: boolean;
  error?: string | null;
}

export type BackupRestoreProgressReporter = (event: BackupRestoreProgressEvent) => Promise<void> | void;

function attachmentRowKey(row: SqlRow): string {
  const attachmentId = String(row.id || '').trim();
  const cipherId = String(row.cipher_id || '').trim();
  return `${cipherId}/${attachmentId}`;
}

function cloneRows(rows: SqlRow[]): SqlRow[] {
  return rows.map((row) => ({ ...row }));
}

function normalizeAccountPasskeyPurpose(value: unknown): 'login' | 'twoFactor' {
  return value == null ? 'login' : String(value).trim() === 'twoFactor' ? 'twoFactor' : 'login';
}

function upsertConfigRow(rows: SqlRow[], key: string, value: string): SqlRow[] {
  let replaced = false;
  const nextRows = rows.map((row) => {
    if (String(row.key || '').trim() !== key) return { ...row };
    replaced = true;
    return { ...row, key, value };
  });
  if (!replaced) {
    nextRows.push({ key, value });
  }
  return nextRows;
}

async function prepareImportedConfigRows(
  env: Env,
  configRows: SqlRow[],
  userRows: SqlRow[],
  quiesce?: RestoreQuiesce
): Promise<SqlRow[]> {
  let nextConfigRows = cloneRows(configRows || []).filter(
    (row) => isBackupConfigKey(String(row.key || ''))
  );
  const rawBackupSettings = nextConfigRows.find((row) => String(row.key || '').trim() === BACKUP_SETTINGS_CONFIG_KEY);
  const normalizedBackupSettings = await normalizeImportedBackupSettingsValue(
    typeof rawBackupSettings?.value === 'string' ? rawBackupSettings.value : null,
    env,
    'UTC',
    true
  );
  // Drop the imported row unless it normalized to a value this instance can
  // read; unreadable settings are re-entered manually after restore.
  nextConfigRows = nextConfigRows.filter((row) => String(row.key || '').trim() !== BACKUP_SETTINGS_CONFIG_KEY);
  if (normalizedBackupSettings !== null) {
    nextConfigRows = upsertConfigRow(nextConfigRows, BACKUP_SETTINGS_CONFIG_KEY, normalizedBackupSettings);
  }
  nextConfigRows = upsertConfigRow(nextConfigRows, 'registered', 'true');
  if (quiesce) {
    // Carry the quiesce lease across the table swap so the write gate stays
    // up until staged blobs are promoted; released explicitly afterwards.
    nextConfigRows = upsertConfigRow(
      nextConfigRows,
      RESTORE_QUIESCE_CONFIG_KEY,
      restoreQuiesceValue(quiesce.token, Date.now() + RESTORE_QUIESCE_LEASE_MS)
    );
  }
  return nextConfigRows;
}

const IMPORT_ALLOWED_USER_ROLES = new Set(['admin', 'user']);
const IMPORT_ALLOWED_USER_STATUSES = new Set(['active', 'banned']);

// Restore is a trust boundary: a forged backup must not be able to write
// privilege-relevant user fields. Whitelist role/status to the known enum
// values; anything else means the archive was not produced by Bitkey and the
// whole import is rejected.
function assertImportedUserFieldsAreKnown(payloadUsers: SqlRow[]): void {
  for (const row of payloadUsers) {
    const role = String(row.role ?? '').trim();
    const status = String(row.status ?? '').trim();
    if (!IMPORT_ALLOWED_USER_ROLES.has(role)) {
      throw new Error('Backup user row has an invalid role; import rejected');
    }
    if (!IMPORT_ALLOWED_USER_STATUSES.has(status)) {
      throw new Error('Backup user row has an invalid status; import rejected');
    }
  }
}

async function importPreparedBackupRows(db: D1Database, payload: BackupPayload['db'], env: Env, quiesce?: RestoreQuiesce): Promise<BackupPayload['db']> {
  assertImportedUserFieldsAreKnown(payload.users || []);
  const preparedDb: BackupPayload['db'] = {
    config: await prepareImportedConfigRows(env, payload.config || [], payload.users || [], quiesce),
    users: cloneRows(payload.users || []).map((row) => ({
      ...row,
      security_stamp: crypto.randomUUID(),
      verify_devices: row.verify_devices ?? 0,
      yubikey_nfc: row.yubikey_nfc ?? 0,
    })),
    domain_settings: cloneRows(payload.domain_settings || []),
    user_revisions: cloneRows(payload.user_revisions || []),
    webauthn_credentials: cloneRows(payload.webauthn_credentials || []).map((row) => ({
      ...row,
      purpose: normalizeAccountPasskeyPurpose(row.purpose),
    })),
    folders: cloneRows(payload.folders || []),
    ciphers: cloneRows(payload.ciphers || []).map((row) => ({
      ...row,
      archived_at: row.archived_at ?? null,
    })),
    attachments: cloneRows(payload.attachments || []),
  };
  for (const row of preparedDb.users) {
    if (isLegacyClientHash(row.master_password_hash)) {
      row.master_password_hash = await createPasswordVerifier(row.master_password_hash);
    }
    for (const field of ['totp_secret', 'totp_recovery_code'] as const) {
      row[field] = await sealAccountSecret(row[field] as string | null, env.ACCOUNT_ENCRYPTION_KEY, String(row.id), field);
    }
  }
  await importBackupRows(db, preparedDb, true);
  return preparedDb;
}

function prepareImportPayloadForTarget(env: Env, payload: BackupPayload, files: Record<string, Uint8Array>): PreparedBackupImportPayload {
  const storageKind = getBlobStorageKind(env);
  if (storageKind === 'r2') {
    return {
      payload,
      skipped: {
        reason: null,
        attachments: 0,
        items: [],
      },
    };
  }

  if (storageKind === null) {
    const skippedItems = (payload.db.attachments || []).map((row) => {
      const cipherId = String(row.cipher_id || '').trim();
      const attachmentId = String(row.id || '').trim();
      return {
        kind: 'attachment' as const,
        path: `attachments/${cipherId}/${attachmentId}.bin`,
        sizeBytes: Number(row.size || 0) || 0,
      };
    });

    const result = {
      payload: {
        ...payload,
        db: {
          ...payload.db,
          attachments: [],
        },
      },
      skipped: {
        reason: skippedItems.length ? BLOB_STORAGE_UNAVAILABLE_SKIP_REASON : null,
        attachments: skippedItems.length,
        items: skippedItems,
      },
    };
    return result;
  }

  const oversizedAttachmentPaths = new Set<string>();
  const skippedItems: BackupImportSkipSummary['items'] = [];

  for (const entry of Object.keys(files)) {
    if (!entry.endsWith('.bin')) continue;
    const sizeBytes = files[entry].byteLength;
    if (sizeBytes <= KV_MAX_OBJECT_BYTES) continue;
    if (entry.startsWith('attachments/')) {
      oversizedAttachmentPaths.add(entry);
      skippedItems.push({ kind: 'attachment', path: entry, sizeBytes });
    }
  }

  const nextAttachments = (payload.db.attachments || []).filter((row) => {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) return false;
    return !oversizedAttachmentPaths.has(`attachments/${cipherId}/${attachmentId}.bin`);
  });

  const nextPayload: BackupPayload = {
    ...payload,
    db: {
      ...payload.db,
      attachments: nextAttachments,
    },
  };

  const needsKvBlobStorage = nextAttachments.length > 0;

  if (needsKvBlobStorage && !env.ATTACHMENTS_KV) {
    throw new Error('Backup restore requires ATTACHMENTS_KV when using KV blob storage');
  }

  const result = {
    payload: nextPayload,
    skipped: {
      reason: skippedItems.length ? KV_BLOB_SKIP_REASON : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
  return result;
}

function buildInsertStatements(db: D1Database, table: string, columns: string[], rows: SqlRow[], upsert = false): D1PreparedStatement[] {
  if (!rows.length) return [];
  const placeholders = `(${columns.map(() => '?').join(', ')})`;
  const sql = `INSERT ${upsert ? 'OR REPLACE ' : ''}INTO ${table} (${columns.join(', ')}) VALUES ${placeholders}`;
  return rows.map((row) => db.prepare(sql).bind(...columns.map((column) => row[column] ?? null)));
}

async function runInsertBatch(db: D1Database, table: string, statements: D1PreparedStatement[]): Promise<void> {
  if (!statements.length) return;
  try {
    await db.batch(statements);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Restore insert failed for ${table}: ${message}`);
  }
}

async function restoreBlobFiles(env: Env, db: BackupPayload['db'], files: Record<string, Uint8Array>, quiesce: RestoreQuiesce): Promise<AttachmentRestoreResult> {
  const restoredAttachments: SqlRow[] = [];
  const stagedBlobs: StagedBlob[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];

  for (const row of db.attachments || []) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) continue;
    const key = `attachments/${cipherId}/${attachmentId}.bin`;
    const bytes = files[key];
    if (!bytes) {
      skippedItems.push({
        kind: 'attachment',
        path: key,
        sizeBytes: Number(row.size || 0) || 0,
      });
      continue;
    }
    try {
      await renewRestoreQuiesce(env.DB, quiesce);
      const liveKey = getAttachmentObjectKey(cipherId, attachmentId);
      const stagedKey = `${quiesce.stagingPrefix}${liveKey}`;
      await putBlobObject(env, stagedKey, bytes, {
        size: bytes.byteLength,
        contentType: 'application/octet-stream',
      });
      stagedBlobs.push({ stagedKey, liveKey, size: bytes.byteLength });
      restoredAttachments.push(row);
    } catch (error) {
      if (error instanceof Error && error.message.includes('quiesce lease was lost')) throw error;
      skippedItems.push({
        kind: 'attachment',
        path: key,
        sizeBytes: bytes.byteLength,
      });
    }
  }

  return {
    imported: restoredAttachments.length,
    restoredAttachments,
    stagedBlobs,
    skipped: {
      reason: skippedItems.length ? ATTACHMENT_RESTORE_FAILED_REASON : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
}

function buildAttachmentBlobLookup(manifest: BackupPayload['manifest']): Map<string, BackupManifestAttachmentBlob> {
  const lookup = new Map<string, BackupManifestAttachmentBlob>();
  for (const item of manifest.attachmentBlobs || []) {
    const cipherId = String(item.cipherId || '').trim();
    const attachmentId = String(item.attachmentId || '').trim();
    const blobName = String(item.blobName || '').trim();
    if (!cipherId || !attachmentId || !isSafeBackupAttachmentBlobName(blobName)) continue;
    // Archives exported before the manifest carried blob hashes have no
    // sha256Hex: those external blobs can only be size-checked (legacy
    // compatibility). A present-but-malformed hash is never silently
    // downgraded to size-only — that would defeat the signed binding.
    const sha256Hex = item.sha256Hex == null ? undefined : String(item.sha256Hex).trim().toLowerCase();
    if (sha256Hex !== undefined && !/^[0-9a-f]{64}$/.test(sha256Hex)) {
      throw new Error(`Backup manifest attachment blob hash is invalid: ${blobName}`);
    }
    lookup.set(`${cipherId}/${attachmentId}`, {
      ...item,
      cipherId,
      attachmentId,
      blobName,
      sha256Hex,
    });
  }
  return lookup;
}

async function prepareRemoteAttachmentPayload(
  env: Env,
  payload: BackupPayload,
  files: Record<string, Uint8Array>,
  source: RemoteAttachmentSource
): Promise<PreparedBackupImportPayload> {
  const manifestLookup = buildAttachmentBlobLookup(payload.manifest);
  const storageKind = getBlobStorageKind(env);
  const nextAttachments: SqlRow[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];

  for (const row of payload.db.attachments || []) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    const lookupKey = `${cipherId}/${attachmentId}`;
    const ref = manifestLookup.get(lookupKey);
    const sizeBytes = ref?.sizeBytes || Number(row.size || 0) || 0;
    const path = ref ? `attachments/${ref.blobName}` : `attachments/${lookupKey}`;
    const inlinePath = `attachments/${cipherId}/${attachmentId}.bin`;

    if (files[inlinePath]) {
      nextAttachments.push(row);
      continue;
    }
    if (!ref) {
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    if (storageKind === 'kv' && sizeBytes > KV_MAX_OBJECT_BYTES) {
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    if (storageKind === null) {
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    nextAttachments.push(row);
  }

  const result = {
    payload: {
      ...payload,
      db: {
        ...payload.db,
        attachments: nextAttachments,
      },
    },
    skipped: {
      reason: skippedItems.length ? 'Some remote attachments were unavailable and were skipped' : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
  return result;
}

async function removeAttachmentRows(db: D1Database, attachmentRows: SqlRow[], useShadowTable: boolean = false): Promise<void> {
  if (!attachmentRows.length) return;
  const tableName = useShadowTable ? shadowTableName('attachments') : 'attachments';
  const statements = attachmentRows
    .map((row) => {
      const attachmentId = String(row.id || '').trim();
      const cipherId = String(row.cipher_id || '').trim();
      if (!attachmentId || !cipherId) return null;
      return db.prepare(`DELETE FROM ${tableName} WHERE id = ? AND cipher_id = ?`).bind(attachmentId, cipherId);
    })
    .filter((statement): statement is D1PreparedStatement => !!statement);
  if (!statements.length) return;
  await db.batch(statements);
}

async function restoreRemoteAttachmentFiles(
  env: Env,
  payload: BackupPayload,
  files: Record<string, Uint8Array>,
  source: RemoteAttachmentSource,
  quiesce: RestoreQuiesce
): Promise<{
  imported: number;
  skipped: BackupImportSkipSummary;
  restoredAttachments: SqlRow[];
  stagedBlobs: StagedBlob[];
}> {
  const manifestLookup = buildAttachmentBlobLookup(payload.manifest);
  const restoredAttachments: SqlRow[] = [];
  const stagedBlobs: StagedBlob[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];

  for (const row of payload.db.attachments || []) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    const inlinePath = `attachments/${cipherId}/${attachmentId}.bin`;
    const ref = manifestLookup.get(`${cipherId}/${attachmentId}`);
    if (!ref && !files[inlinePath]) {
      skippedItems.push({
        kind: 'attachment',
        path: `attachments/${cipherId}/${attachmentId}`,
        sizeBytes: Number(row.size || 0) || 0,
      });
      continue;
    }
    const inlineBytes = files[inlinePath];
    const bytes = inlineBytes || (ref ? await source.loadAttachment(ref.blobName) : null);
    if (!bytes) {
      skippedItems.push({
        kind: 'attachment',
        path: ref ? `attachments/${ref.blobName}` : inlinePath,
        sizeBytes: ref?.sizeBytes || Number(row.size || 0) || 0,
      });
      continue;
    }
    if (bytes.byteLength !== row.size) {
      throw new Error(`Backup attachment size does not match metadata: ${inlinePath}`);
    }
    // External blobs are not part of the signed ZIP (the manifest is), so the
    // manifest must carry their hash; otherwise a write-only storage attacker
    // could swap the blob bytes without invalidating the signature.
    if (!inlineBytes && ref?.sha256Hex) {
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      const actual = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (actual !== ref.sha256Hex.toLowerCase()) {
        throw new Error(`Backup attachment content does not match the signed manifest: ${inlinePath}`);
      }
    }
    try {
      await renewRestoreQuiesce(env.DB, quiesce);
      const liveKey = getAttachmentObjectKey(cipherId, attachmentId);
      const stagedKey = `${quiesce.stagingPrefix}${liveKey}`;
      await putBlobObject(env, stagedKey, bytes, {
        size: bytes.byteLength,
        contentType: 'application/octet-stream',
      });
      stagedBlobs.push({ stagedKey, liveKey, size: bytes.byteLength });
      restoredAttachments.push(row);
    } catch (error) {
      if (error instanceof Error && error.message.includes('quiesce lease was lost')) throw error;
      skippedItems.push({
        kind: 'attachment',
        path: ref ? `attachments/${ref.blobName}` : inlinePath,
        sizeBytes: bytes.byteLength,
      });
    }
  }

  return {
    imported: restoredAttachments.length,
    restoredAttachments,
    stagedBlobs,
    skipped: {
      reason: skippedItems.length ? ATTACHMENT_RESTORE_FAILED_REASON : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
}

async function cleanupOrphanedBlobFiles(env: Env, beforeKeys: Set<string>, afterKeys: Set<string>): Promise<void> {
  const staleKeys = Array.from(beforeKeys).filter((key) => !afterKeys.has(key));
  for (const key of staleKeys) {
    await deleteBlobObject(env, key);
  }
}

async function importBackupRows(db: D1Database, payload: BackupPayload['db'], useShadowTables: boolean = false): Promise<void> {
  const tableName = (table: BackupTableName): string => (useShadowTables ? shadowTableName(table) : table);
  await runInsertBatch(
    db,
    tableName('config'),
    buildInsertStatements(db, tableName('config'), ['key', 'value'], payload.config || [], true)
  );
  await runInsertBatch(
    db,
    tableName('users'),
    buildInsertStatements(
      db,
      tableName('users'),
      ['id', 'email', 'name', 'master_password_hint', 'master_password_hash', 'key', 'private_key', 'public_key', 'account_signatures', 'kdf_type', 'kdf_iterations', 'kdf_memory', 'kdf_parallelism', 'security_stamp', 'role', 'status', 'verify_devices', 'totp_secret', 'totp_recovery_code', 'yubikey_key1', 'yubikey_key2', 'yubikey_key3', 'yubikey_key4', 'yubikey_key5', 'yubikey_nfc', 'created_at', 'updated_at'],
      payload.users || []
    )
  );
  await runInsertBatch(
    db,
    tableName('user_revisions'),
    buildInsertStatements(db, tableName('user_revisions'), ['user_id', 'revision_date'], payload.user_revisions || [], true)
  );
  await runInsertBatch(
    db,
    tableName('domain_settings'),
    buildInsertStatements(
      db,
      tableName('domain_settings'),
      ['user_id', 'equivalent_domains', 'custom_equivalent_domains', 'excluded_global_equivalent_domains', 'updated_at'],
      payload.domain_settings || [],
      true
    )
  );
  await runInsertBatch(
    db,
    tableName('webauthn_credentials'),
    buildInsertStatements(
      db,
      tableName('webauthn_credentials'),
      ['id', 'user_id', 'purpose', 'name', 'public_key', 'credential_id', 'counter', 'type', 'aa_guid', 'transports', 'encrypted_user_key', 'encrypted_public_key', 'encrypted_private_key', 'encrypted_direct_user_key', 'mlkem_public_key', 'mlkem_encrypted_private_key', 'mlkem_encrypted_user_key', 'supports_prf', 'created_at', 'updated_at'],
      payload.webauthn_credentials || []
    )
  );
  await runInsertBatch(
    db,
    tableName('folders'),
    buildInsertStatements(db, tableName('folders'), ['id', 'user_id', 'name', 'created_at', 'updated_at'], payload.folders || [])
  );
  await runInsertBatch(
    db,
    tableName('ciphers'),
    buildInsertStatements(
      db,
      tableName('ciphers'),
      ['id', 'user_id', 'type', 'folder_id', 'name', 'notes', 'favorite', 'data', 'reprompt', 'key', 'created_at', 'updated_at', 'archived_at', 'deleted_at'],
      payload.ciphers || []
    )
  );
  await runInsertBatch(
    db,
    tableName('attachments'),
    buildInsertStatements(db, tableName('attachments'), ['id', 'cipher_id', 'file_name', 'size', 'size_name', 'key'], payload.attachments || [])
  );
}

export async function importBackupArchiveBytes(
  archiveBytes: Uint8Array,
  env: Env,
  actorUserId: string,
  replaceExisting: boolean,
  progress?: BackupRestoreProgressReporter,
  fileName: string = 'bitkey_backup.zip'
): Promise<BackupImportExecutionResult> {
  const quiesce = await acquireRestoreQuiesce(env.DB);
  let stagedBlobs: StagedBlob[] = [];
  let swapped = false;
  try {
  const parsed = await parseBackupArchive(archiveBytes, env);
  validateBackupPayloadContents(parsed.payload, parsed.files);
  await assertPlaintextRestoreSignature(env, parsed.files);
  const prepared = prepareImportPayloadForTarget(env, parsed.payload, parsed.files);
  await renewRestoreQuiesce(env.DB, quiesce, true);

  try {
    await ensureImportTargetIsFresh(env.DB);
  } catch (error) {
    if (!replaceExisting) {
      throw error instanceof Error ? error : new Error('Backup import requires a fresh instance');
    }
  }

  await resetRestoreArtifacts(env.DB);
  const previousBlobKeys = replaceExisting ? await collectCurrentBlobKeys(env.DB) : new Set<string>();
  try {
    await progress?.({
      source: 'local',
      step: 'local_create_shadow',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_shadow_title',
      stageDetail: 'txt_backup_restore_progress_local_shadow_detail',
      replaceExisting,
    });
    await createShadowTables(env.DB);
    await progress?.({
      source: 'local',
      step: 'local_import_data',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_data_title',
      stageDetail: 'txt_backup_restore_progress_local_data_detail',
      replaceExisting,
    });
    const db = await importPreparedBackupRows(env.DB, prepared.payload.db, env, quiesce);
    await validateShadowTableCounts(env.DB, {
      config: (db.config || []).length,
      users: (db.users || []).length,
      domain_settings: (db.domain_settings || []).length,
      user_revisions: (db.user_revisions || []).length,
      webauthn_credentials: (db.webauthn_credentials || []).length,
      folders: (db.folders || []).length,
      ciphers: (db.ciphers || []).length,
      attachments: (db.attachments || []).length,
    });

    await progress?.({
      source: 'local',
      step: 'local_restore_files',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_files_title',
      stageDetail: 'txt_backup_restore_progress_local_files_detail',
      replaceExisting,
    });
    const restored = await restoreBlobFiles(env, db, parsed.files, quiesce);
    stagedBlobs = restored.stagedBlobs;
    const restoredAttachmentKeys = new Set((restored.restoredAttachments || []).map(attachmentRowKey));
    const failedRestoreRows = (db.attachments || []).filter((row) => !restoredAttachmentKeys.has(attachmentRowKey(row)));
    await removeAttachmentRows(env.DB, failedRestoreRows, true).catch(() => undefined);
    await validateShadowTableCounts(env.DB, {
      config: (db.config || []).length,
      users: (db.users || []).length,
      domain_settings: (db.domain_settings || []).length,
      user_revisions: (db.user_revisions || []).length,
      webauthn_credentials: (db.webauthn_credentials || []).length,
      folders: (db.folders || []).length,
      ciphers: (db.ciphers || []).length,
      attachments: restored.restoredAttachments.length,
    });
    await progress?.({
      source: 'local',
      step: 'local_finalize',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_finalize_title',
      stageDetail: 'txt_backup_restore_progress_local_finalize_detail',
      replaceExisting,
    });
    await refreshRestoreQuiesceForSwap(env.DB, quiesce);
    await swapShadowTablesIntoPlace(env.DB);
    swapped = true;
    // Live keys are only overwritten now that the restored database is in
    // place; until promotion finishes the quiesce gate stays up. Renew
    // against the swapped-in lease row, then keep renewing through
    // promotion so the gate cannot lapse mid-promotion.
    await renewRestoreQuiesce(env.DB, quiesce, true);
    await promoteStagedBlobs(env, stagedBlobs, quiesce);
    await deleteStagedBlobs(env, stagedBlobs);
    stagedBlobs = [];
    await resetRestoreArtifacts(env.DB).catch(() => undefined);
    // Orphan cleanup deletes blobs, so it only runs while the quiesce
    // lease is still ours; a lost lease means writes have resumed and a
    // "stale" key may belong to a fresh upload.
    const leaseAliveForCleanup = await renewRestoreQuiesce(env.DB, quiesce)
      .then(() => true)
      .catch(() => false);
    if (leaseAliveForCleanup && replaceExisting && previousBlobKeys.size) {
      const nextBlobKeys = await collectCurrentBlobKeys(env.DB).catch(() => null);
      if (nextBlobKeys) {
        await cleanupOrphanedBlobFiles(env, previousBlobKeys, nextBlobKeys).catch(() => undefined);
      }
    }

    await progress?.({
      source: 'local',
      step: 'local_complete',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_finalize_title',
      stageDetail: 'txt_backup_restore_progress_local_finalize_detail',
      replaceExisting,
      done: true,
      ok: true,
    });
    return {
      auditActorUserId: (db.users || []).some((row) => String(row.id || '').trim() === actorUserId) ? actorUserId : null,
      result: {
        object: 'instance-backup-import',
        userKeyPreserved: true,
        imported: {
          // Excludes the quiesce lease row carried across the swap.
          config: Math.max(0, (db.config || []).length - 1),
          users: (db.users || []).length,
          domainSettings: (db.domain_settings || []).length,
          userRevisions: (db.user_revisions || []).length,
          webauthnCredentials: (db.webauthn_credentials || []).length,
          folders: (db.folders || []).length,
          ciphers: (db.ciphers || []).length,
          attachments: restored.restoredAttachments.length,
          attachmentFiles: restored.imported,
        },
        skipped: {
          reason: restored.skipped.reason || prepared.skipped.reason,
          attachments: prepared.skipped.attachments + restored.skipped.attachments,
          items: [...prepared.skipped.items, ...restored.skipped.items],
        },
      },
    };
  } catch (error) {
    await progress?.({
      source: 'local',
      step: 'local_failed',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_finalize_title',
      stageDetail: 'txt_backup_restore_progress_local_finalize_detail',
      replaceExisting,
      done: true,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    });
    await resetRestoreArtifacts(env.DB).catch(() => undefined);
    if (!swapped) {
      // Live database and live blobs were never touched; drop the staging
      // copies so a failed restore leaves no residue.
      await deleteStagedBlobs(env, stagedBlobs);
      throw error;
    }
    // The database swap committed but promotion did not finish: keep the
    // staged blobs (the only copy of the restored attachments) and say so
    // explicitly instead of leaving a silent mismatch. Re-running the
    // restore completes it.
    throw new Error(
      `Restore database was swapped in but attachment promotion failed; staged blobs kept under ${quiesce.stagingPrefix} — re-run the restore to finish: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  } finally {
    await releaseRestoreQuiesce(env.DB, quiesce);
  }
}

export async function importRemoteBackupArchiveBytes(
  archiveBytes: Uint8Array,
  env: Env,
  actorUserId: string,
  replaceExisting: boolean,
  source: RemoteAttachmentSource,
  progress?: BackupRestoreProgressReporter,
  fileName: string = 'bitkey_backup.zip'
): Promise<BackupImportExecutionResult> {
  const quiesce = await acquireRestoreQuiesce(env.DB);
  let stagedBlobs: StagedBlob[] = [];
  let swapped = false;
  try {
  const parsed = await parseBackupArchive(archiveBytes, env, { allowExternalAttachmentBlobs: true });
  const preparedRemote = await prepareRemoteAttachmentPayload(env, parsed.payload, parsed.files, source);
  validateBackupPayloadContents(preparedRemote.payload, parsed.files, { allowExternalAttachmentBlobs: true });
  await assertPlaintextRestoreSignature(env, parsed.files);
  await renewRestoreQuiesce(env.DB, quiesce, true);

  try {
    await ensureImportTargetIsFresh(env.DB);
  } catch (error) {
    if (!replaceExisting) {
      throw error instanceof Error ? error : new Error('Backup import requires a fresh instance');
    }
  }

  await resetRestoreArtifacts(env.DB);
  const previousBlobKeys = replaceExisting ? await collectCurrentBlobKeys(env.DB) : new Set<string>();
  try {
    await progress?.({
      source: 'remote',
      step: 'remote_create_shadow',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_shadow_title',
      stageDetail: 'txt_backup_restore_progress_remote_shadow_detail',
      replaceExisting,
    });
    await createShadowTables(env.DB);
    await progress?.({
      source: 'remote',
      step: 'remote_import_data',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_data_title',
      stageDetail: 'txt_backup_restore_progress_remote_data_detail',
      replaceExisting,
    });
    const db = await importPreparedBackupRows(env.DB, preparedRemote.payload.db, env, quiesce);
    await validateShadowTableCounts(env.DB, {
      config: (db.config || []).length,
      users: (db.users || []).length,
      domain_settings: (db.domain_settings || []).length,
      user_revisions: (db.user_revisions || []).length,
      webauthn_credentials: (db.webauthn_credentials || []).length,
      folders: (db.folders || []).length,
      ciphers: (db.ciphers || []).length,
      attachments: (db.attachments || []).length,
    });

    await progress?.({
      source: 'remote',
      step: 'remote_restore_files',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_files_title',
      stageDetail: 'txt_backup_restore_progress_remote_files_detail',
      replaceExisting,
    });
    const restored = await restoreRemoteAttachmentFiles(env, preparedRemote.payload, parsed.files, source, quiesce);
    stagedBlobs = restored.stagedBlobs;
    const restoredAttachmentKeys = new Set((restored.restoredAttachments || []).map(attachmentRowKey));
    const failedRestoreRows = (db.attachments || []).filter((row) => !restoredAttachmentKeys.has(attachmentRowKey(row)));
    await removeAttachmentRows(env.DB, failedRestoreRows, true).catch(() => undefined);
    await validateShadowTableCounts(env.DB, {
      config: (db.config || []).length,
      users: (db.users || []).length,
      domain_settings: (db.domain_settings || []).length,
      user_revisions: (db.user_revisions || []).length,
      webauthn_credentials: (db.webauthn_credentials || []).length,
      folders: (db.folders || []).length,
      ciphers: (db.ciphers || []).length,
      attachments: restored.restoredAttachments.length,
    });
    await progress?.({
      source: 'remote',
      step: 'remote_finalize',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_finalize_title',
      stageDetail: 'txt_backup_restore_progress_remote_finalize_detail',
      replaceExisting,
    });
    await refreshRestoreQuiesceForSwap(env.DB, quiesce);
    await swapShadowTablesIntoPlace(env.DB);
    swapped = true;
    await renewRestoreQuiesce(env.DB, quiesce, true);
    await promoteStagedBlobs(env, stagedBlobs, quiesce);
    await deleteStagedBlobs(env, stagedBlobs);
    stagedBlobs = [];
    await resetRestoreArtifacts(env.DB).catch(() => undefined);

    // Orphan cleanup deletes blobs, so it only runs while the quiesce
    // lease is still ours; a lost lease means writes have resumed and a
    // "stale" key may belong to a fresh upload.
    const leaseAliveForCleanup = await renewRestoreQuiesce(env.DB, quiesce)
      .then(() => true)
      .catch(() => false);
    if (leaseAliveForCleanup && replaceExisting && previousBlobKeys.size) {
      const nextBlobKeys = await collectCurrentBlobKeys(env.DB).catch(() => null);
      if (nextBlobKeys) {
        await cleanupOrphanedBlobFiles(env, previousBlobKeys, nextBlobKeys).catch(() => undefined);
      }
    }

    await progress?.({
      source: 'remote',
      step: 'remote_complete',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_finalize_title',
      stageDetail: 'txt_backup_restore_progress_remote_finalize_detail',
      replaceExisting,
      done: true,
      ok: true,
    });
    const finalSkippedItems = [...preparedRemote.skipped.items, ...restored.skipped.items];
    const finalSkippedReason = finalSkippedItems.length
      ? restored.skipped.reason || preparedRemote.skipped.reason
      : null;

    return {
      auditActorUserId: (db.users || []).some((row) => String(row.id || '').trim() === actorUserId) ? actorUserId : null,
      result: {
        object: 'instance-backup-import',
        userKeyPreserved: true,
        imported: {
          // Excludes the quiesce lease row carried across the swap.
          config: Math.max(0, (db.config || []).length - 1),
          users: (db.users || []).length,
          domainSettings: (db.domain_settings || []).length,
          userRevisions: (db.user_revisions || []).length,
          webauthnCredentials: (db.webauthn_credentials || []).length,
          folders: (db.folders || []).length,
          ciphers: (db.ciphers || []).length,
          attachments: restored.restoredAttachments.length,
          attachmentFiles: restored.imported,
        },
        skipped: {
          reason: finalSkippedReason,
          attachments: finalSkippedItems.length,
          items: finalSkippedItems,
        },
      },
    };
  } catch (error) {
    await progress?.({
      source: 'remote',
      step: 'remote_failed',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_finalize_title',
      stageDetail: 'txt_backup_restore_progress_remote_finalize_detail',
      replaceExisting,
      done: true,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    });
    await resetRestoreArtifacts(env.DB).catch(() => undefined);
    if (!swapped) {
      await deleteStagedBlobs(env, stagedBlobs);
      throw error;
    }
    throw new Error(
      `Restore database was swapped in but attachment promotion failed; staged blobs kept under ${quiesce.stagingPrefix} — re-run the restore to finish: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  } finally {
    await releaseRestoreQuiesce(env.DB, quiesce);
  }
}
