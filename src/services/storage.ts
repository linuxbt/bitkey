import { User, Cipher, Folder, Attachment, Device, Invite, AuditLog, Send, TrustedDeviceTokenSummary, RefreshTokenRecord, CustomEquivalentDomain, AccountPasskeyChallenge, AccountPasskeyChallengeScope, AccountPasskeyCredential } from '../types';
import { LIMITS } from '../config/limits';
import { migratePushInstallationCredentials } from './push-relay';
import {
  ensureStorageSchema,
  STORAGE_SCHEMA_ALTER_COLUMNS,
  STORAGE_SCHEMA_TABLES,
} from './storage-schema';
import { migrateAccountCredentials } from './account-secret-crypto';
import {
  getConfigValue as getStoredConfigValue,
  isRegistered as getRegisteredFlag,
  setConfigValue as saveConfigValue,
  compareAndSwapConfigValue as compareAndSwapStoredConfigValue,
} from './storage-config-repo';
import {
  createFirstUser as createFirstStoredUser,
  createInvitedUser as createInvitedStoredUser,
  createUser as createStoredUser,
  deleteUserById as deleteStoredUserById,
  getAllUsers as listStoredUsers,
  listAdminUserSummaries as listStoredAdminUserSummaries,
  getUser as findStoredUserByEmail,
  getUserById as findStoredUserById,
  getUserCount as countStoredUsers,
  saveUser as saveStoredUser,
  setUserKeyId as setStoredUserKeyId,
  replaceUserKeyId as replaceStoredUserKeyId,
  clearUserKeyId as clearStoredUserKeyId,
  upgradePasswordVerifier as upgradeStoredPasswordVerifier,
  applyTwoFactorRecovery as applyStoredTwoFactorRecovery,
  USER_SELECT_COLUMNS,
  mapUserRow,
} from './storage-user-repo';
import {
  type AuditLogListOptions,
  type AuditPruneConfigGuard,
  createAuditLog as createStoredAuditLog,
  createAuditLogStatement as buildStoredAuditLogStatement,
  clearAuditLogs as clearStoredAuditLogs,
  assignInviteUsedBy as assignStoredInviteUsedBy,
  createInvite as createStoredInvite,
  deleteInvite as deleteStoredInvite,
  deleteExpiredActiveInvites as deleteStoredExpiredActiveInvites,
  deleteInvalidInvites as deleteStoredInvalidInvites,
  deleteAllInvites as deleteStoredInvites,
  getInvite as findStoredInvite,
  listAuditLogs as listStoredAuditLogs,
  listInvites as listStoredInvites,
  markInviteUsed as markStoredInviteUsed,
  pruneAuditLogs as pruneStoredAuditLogs,
  pruneAuditLogsToMax as pruneStoredAuditLogsToMax,
  pruneAuditLogsWithStatus as pruneStoredAuditLogsWithStatus,
  pruneAuditLogsToMaxWithStatus as pruneStoredAuditLogsToMaxWithStatus,
  type PruneAuditLogsResult,
  revertInviteUsed as revertStoredInviteUsed,
} from './storage-admin-repo';
import {
  bulkDeleteFolders as deleteStoredFolders,
  clearFolderFromCiphers as clearStoredFolderFromCiphers,
  deleteFolder as deleteStoredFolder,
  deleteFolderAtomic as deleteStoredFolderAtomic,
  getAllFolders as listStoredFolders,
  getFolder as findStoredFolder,
  getFolderForUser as findStoredFolderForUser,
  getFoldersByIds as listStoredFoldersByIds,
  getFoldersPage as listStoredFoldersPage,
  saveFolder as saveStoredFolder,
  allFoldersStatement,
  mapFolderRows,
} from './storage-folder-repo';
import {
  bulkArchiveCiphers as archiveStoredCiphers,
  bulkDeleteCiphers as deleteStoredCiphers,
  type BulkDeleteTrashedResult,
  type DeleteCipherOptions,
  bulkMoveCiphers as moveStoredCiphers,
  bulkRestoreCiphers as restoreStoredCiphers,
  bulkSoftDeleteCiphers as softDeleteStoredCiphers,
  bulkUnarchiveCiphers as unarchiveStoredCiphers,
  getAllCiphers as listStoredCiphers,
  getCipher as findStoredCipher,
  getCipherForUser as findStoredCipherForUser,
  getCipherForDelete as findStoredCipherForDelete,
  getCiphersByIds as listStoredCiphersByIds,
  getCiphersByIdsIncludingCorrupt as listStoredCiphersByIdsIncludingCorrupt,
  getCiphersPage as listStoredCiphersPage,
  getCiphersPageCursor as listStoredCiphersPageCursor,
  allCiphersStatement,
  cipherCasSaveStatement,
  cipherCreateDedupedStatement,
  findIdenticalRecentCipher,
  mapCipherRows,
  saveCipher as saveStoredCipher,
  updateCipherIfUnchanged as updateStoredCipherIfUnchanged,
  deleteCipher as deleteStoredCipher,
} from './storage-cipher-repo';
import {
  addAttachmentToCipher as attachStoredAttachmentToCipher,
  bulkDeleteAttachmentsByIds as deleteStoredAttachmentsByIds,
  claimAttachmentUpload,
  createAttachmentForUpload,
  deleteAllAttachmentsByCipher as deleteStoredAttachmentsByCipher,
  deleteAttachment as deleteStoredAttachment,
  deleteAttachmentForUser as deleteStoredAttachmentForUser,
  deletePendingAttachmentForUser as deleteStoredPendingAttachmentForUser,
  getAttachment as findStoredAttachment,
  getAttachmentForUser as findStoredAttachmentForUser,
  getAttachmentsByCipher as listStoredAttachmentsByCipher,
  getAttachmentsByCipherIds as listStoredAttachmentsByCipherIds,
  attachmentsByUserStatement,
  getAttachmentsByUserId as listStoredAttachmentsByUserId,
  groupAttachmentRows,
  retryAttachmentUpload,
  completeClaimedAttachmentUpload,
  saveAttachment as saveStoredAttachment,
  updateCipherRevisionDate as updateStoredCipherRevisionDate,
  type ExpectedAttachmentMetadata,
} from './storage-attachment-repo';
import {
  bulkDeleteSends as deleteStoredSends,
  countSends as countStoredSends,
  deleteSend as deleteStoredSend,
  getAllSends as listStoredSends,
  getSend as findStoredSend,
  getSendForUser as findStoredSendForUser,
  getSendsByIds as listStoredSendsByIds,
  getSendsPage as listStoredSendsPage,
  claimSendFileUpload,
  completeClaimedSendFileUpload,
  incrementSendAccessCount as incrementStoredSendAccessCount,
  retrySendFileUpload,
  saveSend as saveStoredSend,
  allSendsStatement,
  protectLegacySends,
} from './storage-send-repo';
import {
  bindRefreshTokenDeviceStamp as bindStoredRefreshTokenDeviceStamp,
  rebindRefreshTokenDeviceStamp as rebindStoredRefreshTokenDeviceStamp,
  bindRefreshTokenSecurityStamp as bindStoredRefreshTokenSecurityStamp,
  deleteRefreshToken as deleteStoredRefreshToken,
  deleteRefreshTokensByDevice as deleteStoredRefreshTokensByDevice,
  deleteRefreshTokensByUserId as deleteStoredRefreshTokensByUserId,
  rejectSpentRefreshToken as rejectStoredSpentRefreshToken,
  rejectSpentRefreshTokenDetailed as rejectStoredSpentRefreshTokenDetailed,
  rotateRefreshToken as rotateStoredRefreshToken,
  getRefreshTokenRecord as findStoredRefreshTokenRecord,
  getSpentRefreshTokenRecord as findStoredSpentRefreshTokenRecord,
  saveRefreshToken as saveStoredRefreshToken,
  buildSaveRefreshTokenStatement,
} from './storage-refresh-token-repo';
import {
  deleteDevice as deleteStoredDevice,
  deleteDevicesByUserId as deleteStoredDevicesByUserId,
  clearDevicePushToken as clearStoredDevicePushToken,
  restoreDevicePushTokenIfCurrent as restoreStoredDevicePushTokenIfCurrent,
  clearDeviceKeys as clearStoredDeviceKeys,
  deleteTrustedTwoFactorTokensByDevice as deleteStoredTrustedTokensByDevice,
  hasDeviceDeleteTargets as hasStoredDeviceDeleteTargets,
  hasExtendableTrustedTwoFactorTokenByDevice as hasStoredExtendableTrustedTokenByDevice,
  deleteTrustedTwoFactorTokensByUserId as deleteStoredTrustedTokensByUserId,
  getDevice as findStoredDevice,
  getDevicePushUuid as findStoredDevicePushUuid,
  getDevicesByUserId as listStoredDevicesByUserId,
  getAuthorizedDevicePage as listStoredAuthorizedDevicePage,
  type AuthorizedDevicePageRow,
  getTrustedDeviceTokenSummariesByUserId as listStoredTrustedTokenSummaries,
  getTrustedTwoFactorDeviceTokenUserId as findStoredTrustedTokenUserId,
  saveTrustedTwoFactorDeviceToken as saveStoredTrustedDeviceToken,
  rotateDeviceSessionStamp as rotateStoredDeviceSessionStamp,
  touchDeviceLastSeen as touchStoredDeviceLastSeen,
  upsertDevice as saveStoredDevice,
  updateDeviceName as updateStoredDeviceName,
  updateDeviceKeys as updateStoredDeviceKeys,
  updateDevicePushToken as updateStoredDevicePushToken,
  updateTrustedTwoFactorTokensExpiryByDevice as updateStoredTrustedTokensExpiryByDevice,
  userHasPushDevice as getUserHasPushDevice,
  buildUpsertDeviceStatement,
  DEVICE_SELECT_COLUMNS,
  mapDeviceRow,
} from './storage-device-repo';
import { pruneExpiredAuthRequests as pruneStoredExpiredAuthRequests } from './storage-auth-request-repo';
import {
  ensureUsedAttachmentDownloadTokenTable as ensureStoredAttachmentTokenTable,
  consumeAttachmentDownloadToken as consumeStoredAttachmentDownloadToken,
  isAttachmentDownloadTokenUsed as isStoredAttachmentDownloadTokenUsed,
} from './storage-attachment-token-repo';
import {
  consumeTotpLoginCounter as consumeStoredTotpLoginCounter,
} from './storage-totp-replay-repo';
import {
  getRevisionDate as getStoredRevisionDate,
  revisionBumpStatement,
  updateRevisionDate as updateStoredRevisionDate,
} from './storage-revision-repo';
import {
  getUserDomainSettings as getStoredUserDomainSettings,
  mapUserDomainSettingsRow,
  saveUserDomainSettings as saveStoredUserDomainSettings,
  userDomainSettingsStatement,
} from './storage-domain-rules-repo';
import {
  consumeAccountPasskeyChallenge as consumeStoredAccountPasskeyChallenge,
  peekAccountPasskeyChallenge as peekStoredAccountPasskeyChallenge,
  countAccountPasskeyCredentialsByUserId as countStoredAccountPasskeyCredentialsByUserId,
  deleteAccountPasskeyCredential as deleteStoredAccountPasskeyCredential,
  getAccountPasskeyCredentialByCredentialId as findStoredAccountPasskeyCredentialByCredentialId,
  getAccountPasskeyCredentialById as findStoredAccountPasskeyCredentialById,
  listAccountPasskeyCredentialsByUserId as listStoredAccountPasskeyCredentialsByUserId,
  listAllAccountPasskeyCredentialsByUserId as listAllStoredAccountPasskeyCredentialsByUserId,
  saveAccountPasskeyChallenge as saveStoredAccountPasskeyChallenge,
  saveAccountPasskeyCredential as saveStoredAccountPasskeyCredential,
  updateAccountPasskeyCounter as updateStoredAccountPasskeyCounter,
  updateAccountPasskeyEncryption as updateStoredAccountPasskeyEncryption,
  ensureAccountPasskeySchema,
  mapCredentialRow,
} from './storage-account-passkey-repo';
import { primaryConsistentDb } from './primary-db';

export { primaryConsistentDb } from './primary-db';

const TWO_FACTOR_REMEMBER_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const STORAGE_SCHEMA_VERSION_KEY = 'schema.version';
// IMPORTANT:
// Bump this whenever src/services/storage-schema.ts,
// src/services/storage-quota.ts (its quota triggers/indexes are part of
// the schema ensureStorageSchema() installs), migrations/0001_init.sql,
// or a src/config/limits.ts value baked into that DDL (the storage
// quotas storage-quota.ts interpolates into its triggers) changes.
// Existing D1 installs only rerun ensureStorageSchema() when this value
// differs from config.schema.version, so an unbumped change there
// never reaches them.
const STORAGE_SCHEMA_VERSION = '2026-12-31-closeout3'; // closeout3: fresh CREATEs for custom_equivalent_domains/favorite are nullable like the legacy ALTERs, so NULL rows restore into fresh instances; existing DBs rerun the idempotent schema ensure once (harmless)
// deep115440 batch10: probe every table the schema ensure creates
// and every ALTER-added column, not a hand-picked subset — a reused
// D1 missing e.g. folders or ciphers.notes kept a current version
// and died later with "no such table/column" instead of self-healing.
const REQUIRED_SCHEMA_TABLES = STORAGE_SCHEMA_TABLES;
// credential_id is a CREATE column, not an ALTER one; it stays
// probed explicitly as before (the login path selects it).
const REQUIRED_ALTER_COLUMNS: Readonly<Record<string, readonly string[]>> = {
  ...STORAGE_SCHEMA_ALTER_COLUMNS,
  webauthn_credentials: [
    ...(STORAGE_SCHEMA_ALTER_COLUMNS.webauthn_credentials ?? []),
    'credential_id',
  ],
};
const ALTER_PROBE_TABLES = Object.keys(REQUIRED_ALTER_COLUMNS);

// D1-backed storage.
// Contract:
// - All methods are scoped by userId where applicable.
// - Uses SQL constraints (PK/unique/FK) to avoid KV-style index race conditions.
// - Revision date is maintained per user for Bitwarden sync.

export class StorageService {
  private static attachmentTokenTableReady = false;
  private static schemaVerified = false;
  // Cleanup clocks start at isolate birth so the first request in a
  // cold isolate does not pay cleanup DELETEs (remote D1 round trips)
  // before its own work; cron and later requests drain the backlog.
  private static lastRefreshTokenCleanupAt = Date.now();
  private static lastAuthRequestPruneAt = Date.now();
  private static readonly AUTH_REQUEST_PRUNE_INTERVAL_MS = 60 * 60 * 1000;
  private static lastAttachmentTokenCleanupAt = Date.now();
  private static lastTotpReplayCleanupAt = Date.now();
  private static readonly MAX_D1_SQL_VARIABLES = 100;

  private static readonly REFRESH_TOKEN_CLEANUP_INTERVAL_MS = LIMITS.cleanup.refreshTokenCleanupIntervalMs;
  private static readonly ATTACHMENT_TOKEN_CLEANUP_INTERVAL_MS = LIMITS.cleanup.attachmentTokenCleanupIntervalMs;
  private static readonly TOTP_REPLAY_CLEANUP_INTERVAL_MS = 10 * 60 * 1000;
  private static readonly TOTP_REPLAY_MARKER_TTL_MS = 5 * 60 * 1000;

  constructor(private db: D1Database, private accountEncryptionKey?: string) {}

  /**
   * D1 .bind() throws on `undefined` values. This helper converts every
   * `undefined` in the argument list to `null` so we never hit that runtime
   * error - especially important after the opaque-passthrough change where
   * client-supplied JSON may omit fields we later reference as columns.
   */
  private safeBind(stmt: D1PreparedStatement, ...values: any[]): D1PreparedStatement {
    return stmt.bind(...values.map(v => v === undefined ? null : v));
  }

  private async coldSchemaCheck(): Promise<[string | null, boolean]> {
    const placeholders = REQUIRED_SCHEMA_TABLES.map(() => '?').join(', ');
    // deep31440: anchor the cold check (and, in initializeDatabase,
    // the schema ensure + version stamp) to the primary: a lagging
    // replica could report a current version/tables the primary
    // does not have, or stamp over a half-applied schema.
    const db = primaryConsistentDb(this.db);
    // deep31440: required triggers + singleton rows. A dropped
    // quota trigger or a lost singleton row left the version
    // current and the schema never reran.
    const requiredTriggers = [
      'record_refresh_rotation',
      'quota_attachments_insert', 'quota_attachments_update',
      'quota_sends_insert', 'quota_sends_update', 'quota_cipher_owner',
      'instance_users_insert', 'instance_files_limit',
      'instance_attachments_insert', 'instance_attachments_delete',
      'instance_attachments_update', 'instance_sends_insert',
      'instance_sends_delete', 'instance_sends_update',
      ...['ciphers', 'folders', 'sends', 'domain_settings'].flatMap((table) => [
        `quota_vault_${table}_insert`, `quota_vault_${table}_update`,
        `quota_vault_usage_${table}_insert`,
        `quota_vault_usage_${table}_delete`,
        `quota_vault_usage_${table}_update`,
      ]),
    ];
    const triggerPlaceholders = requiredTriggers.map(() => '?').join(', ');
    // A reused D1 can carry a current schema.version marker while
    // columns added later are still missing; getUser then dies with
    // "no such column" and login returns a generic 500 before the
    // 2FA challenge. Verify the columns the login path selects.
    // Version + tables + columns ride one batch: one round trip.
    try {
      // All shape probes ride the same batch (one round trip):
      // version, required tables, and the columns the login /
      // rate-limit paths select unconditionally.
      const [versionResult, tableResult,
        triggerResult, singletonResult, counterResult, uniqueIndexResult, vaultUsageResult,
        ...alterColumnResults] =
        await this.batchStatements([
          db.prepare('SELECT value FROM config WHERE key = ?').bind(STORAGE_SCHEMA_VERSION_KEY),
          db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${placeholders})`)
            .bind(...REQUIRED_SCHEMA_TABLES),
          db.prepare(`SELECT name FROM sqlite_master WHERE type = 'trigger' AND name IN (${triggerPlaceholders})`)
            .bind(...requiredTriggers),
          // deep49440 G7: the singleton row must also carry sane
          // values — a text/negative bytes or objects counter
          // (legacy drift, partial restore) left the version
          // current while every instance-quota decision read
          // garbage. Failing the probe reruns the schema ensure,
          // whose reconcile rewrites the singleton from the real
          // attachment/Send rows.
          db.prepare(
            'SELECT typeof(id) AS id_type, typeof(bytes) AS bytes_type, bytes, ' +
            'typeof(objects) AS objects_type, objects FROM instance_file_usage WHERE id = 1'),
          // deep55440 J6: counter rows must also carry sane values
          // (see the vault-usage probe below); presence alone left
          // a text/negative row_count current forever.
          db.prepare(
            "SELECT name, typeof(row_count) AS row_count_type, row_count " +
            "FROM rate_limit_counters WHERE name IN ('login', 'strict')"),
          // deep49440 G7: the two unique indexes the schema ensure
          // treats as critical (refresh-token family singularity,
          // WebAuthn credential-id singularity) — a dropped or
          // downgraded-to-plain index left the version current and
          // the guarantee silently gone. Name + UNIQUE in the
          // stored DDL, not name alone.
          db.prepare(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' " +
            "AND name IN ('idx_refresh_tokens_family', 'idx_webauthn_credentials_credential_id')"),
          // deep55440 J6: per-user vault-usage counters must carry
          // sane values too — a text/negative/fractional counter
          // (legacy drift, partial restore) left the version
          // current while quota triggers read garbage. Failing the
          // probe reruns the schema ensure, whose reconcile
          // rewrites every counter from the real vault rows and
          // deletes stale ones. Count-only probe: one aggregate,
          // no rows shipped.
          db.prepare(
            'SELECT COUNT(*) AS bad FROM user_vault_usage WHERE ' +
            "typeof(user_id) <> 'text' " +
            "OR typeof(bytes) <> 'integer' OR bytes < 0 " +
            "OR typeof(cipher_rows) <> 'integer' OR cipher_rows < 0 " +
            "OR typeof(folder_rows) <> 'integer' OR folder_rows < 0 " +
            "OR typeof(send_rows) <> 'integer' OR send_rows < 0 " +
            "OR typeof(domain_rows) <> 'integer' OR domain_rows < 0"),
          // deep115440 batch10: one PRAGMA per ALTER-bearing table,
          // same batch (still one round trip). A missing table
          // PRAGMAs to zero rows and fails the column check below.
          ...ALTER_PROBE_TABLES.map((table) => db.prepare(`PRAGMA table_info(${table})`)),
        ], db);
      const versionRow = versionResult.results?.[0] ?? null;
      const schemaVersion = typeof versionRow?.value === 'string' ? versionRow.value : null;
      const found = new Set((tableResult.results || []).map((row: any) => row.name));
      if (!REQUIRED_SCHEMA_TABLES.every((table) => found.has(table))) return [schemaVersion, false];
      const columnNames = (result: any) =>
        new Set((result?.results || []).map((row: any) => row.name));
      const alterColumnsPresent = ALTER_PROBE_TABLES.every((table, index) => {
        const present = columnNames(alterColumnResults[index]);
        return REQUIRED_ALTER_COLUMNS[table].every((column) => present.has(column));
      });
      const foundTriggers = new Set((triggerResult.results || []).map((row: any) => row.name));
      const foundCounters = new Set((counterResult.results || []).map((row: any) => row.name));
      // deep55440 J6: both counters present AND integer >= 0. The
      // ensure rerun repairs an insane row from the live table
      // count (storage-quota.ts) and seeds a missing one.
      const countersSane = foundCounters.has('login') && foundCounters.has('strict')
        && (counterResult.results || []).every((row: any) =>
          row.row_count_type === 'integer'
          && Number.isFinite(Number(row.row_count)) && Number(row.row_count) >= 0);
      const vaultUsageSane = Number((vaultUsageResult.results || [])[0]?.bad ?? 1) === 0;
      const uniqueIndexes = new Map<string, string>((uniqueIndexResult.results || [])
        .map((row: any) => [row.name, String(row.sql || '')]));
      const singleton = (singletonResult.results || [])[0] as any;
      const singletonSane = (singletonResult.results || []).length === 1
        && singleton.id_type === 'integer'
        && (singleton.bytes_type === 'integer' || singleton.bytes_type === 'real')
        && Number.isFinite(Number(singleton.bytes)) && Number(singleton.bytes) >= 0
        && (singleton.objects_type === 'integer' || singleton.objects_type === 'real')
        && Number.isFinite(Number(singleton.objects)) && Number(singleton.objects) >= 0;
      const hasRequiredTables = alterColumnsPresent
        && requiredTriggers.every((trigger) => foundTriggers.has(trigger))
        && singletonSane
        && ['idx_refresh_tokens_family', 'idx_webauthn_credentials_credential_id']
          .every((name) => /^create unique index\b/i.test(uniqueIndexes.get(name) || ''))
        && countersSane
        && vaultUsageSane;
      return [schemaVersion, hasRequiredTables];
    } catch {
      return [null, false];
    }
  }

  private sqlChunkSize(fixedBindCount: number, bindCountPerItem = 1): number {
    const safeFixedBindCount = Math.max(0, Math.floor(fixedBindCount));
    const safeBindCountPerItem = Math.max(1, Math.floor(bindCountPerItem));
    return Math.max(
      1,
      Math.min(
        LIMITS.performance.bulkMoveChunkSize,
        Math.floor((StorageService.MAX_D1_SQL_VARIABLES - safeFixedBindCount) / safeBindCountPerItem)
      )
    );
  }

  private async sha256Hex(input: string): Promise<string> {
    const bytes = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  private async refreshTokenKey(token: string): Promise<string> {
    const digest = await this.sha256Hex(token);
    return `sha256:${digest}`;
  }

  private shouldRunPeriodicCleanup(lastRunAt: number, intervalMs: number): boolean {
    const now = Date.now();
    return now - lastRunAt >= intervalMs;
  }

  private async maybeCleanupExpiredRefreshTokens(nowMs: number): Promise<void> {
    if (!this.shouldRunPeriodicCleanup(StorageService.lastRefreshTokenCleanupAt, StorageService.REFRESH_TOKEN_CLEANUP_INTERVAL_MS)) {
      return;
    }

    await this.db.prepare('DELETE FROM refresh_tokens WHERE expires_at < ?').bind(nowMs).run();
    StorageService.lastRefreshTokenCleanupAt = nowMs;
  }

  // --- Database initialization ---
  // Strategy:
  // - Run only once per isolate.
  // - Execute idempotent schema SQL on first request in each isolate.
  // - Keep statements idempotent so updates are safe.
  // Login-approval auth requests are permanently disabled (the RSA key
  // exchange they needed was deleted), but legacy rows can still sit in
  // the table. Prune expired ones at startup and at most hourly after
  // that: initializeDatabase runs on every fetch and on the scheduled
  // sweep, so this is both the startup and the periodic wiring.
  // Best-effort: a prune failure must never take the vault down.
  private async maybePruneExpiredAuthRequests(force = false): Promise<void> {
    const now = Date.now();
    if (!force && now - StorageService.lastAuthRequestPruneAt < StorageService.AUTH_REQUEST_PRUNE_INTERVAL_MS) {
      return;
    }
    // Claim the slot before awaiting so concurrent isolates/requests in
    // this isolate do not stampede the same DELETE.
    StorageService.lastAuthRequestPruneAt = now;
    try {
      await pruneStoredExpiredAuthRequests(this.db, now);
    } catch (error) {
      console.error('Failed to prune expired auth requests:', error);
    }
  }

  async initializeDatabase(): Promise<void> {
    if (StorageService.schemaVerified) {
      await this.maybePruneExpiredAuthRequests();
      return;
    }

    // Cold isolate: version read and schema-shape check in one D1
    // batch (one remote round trip; a missing config table reads as
    // no version and the schema bootstrap below creates it).
    const [schemaVersion, hasRequiredTables] = await this.coldSchemaCheck();
    const schemaMissingRequiredTables = schemaVersion === STORAGE_SCHEMA_VERSION
      ? !hasRequiredTables
      : true;
    const schemaReran = schemaVersion !== STORAGE_SCHEMA_VERSION || schemaMissingRequiredTables;
    let criticalSchemaFailures: string[] = [];
    // deep31440: schema ensure, migrations and the version stamp
    // all anchor to the primary (see coldSchemaCheck).
    const primaryDb = primaryConsistentDb(this.db);
    if (schemaReran) {
      const ensured = await ensureStorageSchema(primaryDb);
      criticalSchemaFailures = ensured.criticalFailures;
      if (criticalSchemaFailures.length) {
        // A unique index / trigger could not be built. Do not stamp
        // schema.version: the next cold isolate must retry instead of
        // running forever without the guarantee. This isolate still
        // serves (schemaVerified below) so one bad legacy row cannot
        // brick every request.
        console.error(
          'Critical schema statements failed; schema.version not stamped:',
          criticalSchemaFailures.map((stmt) => stmt.slice(0, 80))
        );
      }
    }
    // Local-only sealing of any pre-existing plaintext push installation
    // credentials. Registration with Bitwarden happens only when the
    // push relay is explicitly enabled (ENABLE_PUSH_RELAY=1), on first
    // push use — never unconditionally at startup.
    // Independent tables: run concurrently so a cold isolate pays one
    // D1 round-trip instead of three sequential ones before the first
    // response (first-visit bootstrap felt stuck for seconds).
    // Credential sealing is best-effort at init: a bad/mismatched
    // ACCOUNT_ENCRYPTION_KEY must not 500 bootstrap and every login
    // with a generic error. Login surfaces the config error verbatim
    // when it actually opens a stored secret.
    // Legacy-plaintext migrations are one-time: once the schema
    // version is current they have already run, and new writes seal
    // on the way in. Running their scans on every cold isolate put
    // ~6 serial remote-D1 round trips in front of the first login.
    if (schemaReran) {
      const [pushMigration, accountMigration] = await Promise.allSettled([
        migratePushInstallationCredentials(primaryDb, this.accountEncryptionKey),
        migrateAccountCredentials(primaryDb, this.accountEncryptionKey),
        // Schema (and the auth_requests table) exists by now; clear any
        // legacy login-approval rows left from before the feature removal.
        this.maybePruneExpiredAuthRequests(true),
      ]);
      const migrationFailed = [pushMigration, accountMigration]
        .some((result) => result.status === 'rejected');
      for (const result of [pushMigration, accountMigration]) {
        if (result.status === 'rejected') {
          console.error('Credential sealing migration failed:', result.reason);
        }
      }
      // Stamp the version only after the schema fully applied AND the
      // plaintext-sealing migrations succeeded; otherwise the next
      // cold isolate retries both instead of skipping them forever
      // behind a current version marker.
      if (!criticalSchemaFailures.length && !migrationFailed) {
        await saveConfigValue(primaryDb, STORAGE_SCHEMA_VERSION_KEY, STORAGE_SCHEMA_VERSION);
      }
    }

    StorageService.schemaVerified = true;
  }

  // --- Config / setup ---

  async isRegistered(): Promise<boolean> {
    return getRegisteredFlag(this.db);
  }

  async getConfigValue(key: string): Promise<string | null> {
    return getStoredConfigValue(this.db, key);
  }

  async setConfigValue(key: string, value: string): Promise<void> {
    await saveConfigValue(this.db, key, value);
  }

  async compareAndSwapConfigValue(key: string, expected: string | null, value: string): Promise<boolean> {
    return compareAndSwapStoredConfigValue(this.db, key, expected, value);
  }

  // --- Users ---

  async getUser(email: string): Promise<User | null> {
    return findStoredUserByEmail(this.db, email, this.accountEncryptionKey);
  }

  // One D1 batch = one remote round trip; partial test doubles may
  // not implement batch, so fall back to sequential execution there.
  // deep19440: the batch must run on the same handle that prepared
  // the statements — preparing on a primary-anchored session and
  // batching on the base handle would drop the session constraint.
  async batchStatements(
    statements: D1PreparedStatement[],
    db: D1Database = this.db
  ): Promise<any[]> {
    if (typeof db.batch === 'function') return db.batch(statements);
    const results: any[] = [];
    for (const statement of statements) {
      const all = (statement as any).all;
      results.push(typeof all === 'function' ? await all.call(statement) : await (statement as any).run());
    }
    return results;
  }

  // Password-login lookup in ONE round trip: user row, two-factor
  // passkey credentials and the presenting device row (both keyed by
  // email subquery, so no serial dependency on the user id). Over
  // remote D1 the three serial/concurrent queries this replaces cost
  // up to three trips before verification could even start.
  async getLoginLookup(email: string, deviceIdentifier: string | null): Promise<{
    user: User | null;
    twoFactorCredentials: AccountPasskeyCredential[];
    device: Device | null;
    deviceCount: number;
  }> {
    // deep19440: anchor the login lookup to the primary — a lagging
    // read replica could miss a just-changed password/2FA/device row
    // (or resurrect a revoked one) at the exact moment it is checked.
    const db = primaryConsistentDb(this.db);
    await ensureAccountPasskeySchema(db);
    const normalizedEmail = email.toLowerCase();
    const [userResult, credentialResult, deviceResult, deviceCountResult] = await this.batchStatements([
      db.prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE email = ?`).bind(normalizedEmail),
      db.prepare(
        'SELECT * FROM webauthn_credentials WHERE purpose = ? ' +
        'AND user_id = (SELECT id FROM users WHERE email = ?) ORDER BY created_at ASC'
      ).bind('twoFactor', normalizedEmail),
      db.prepare(
        `SELECT ${DEVICE_SELECT_COLUMNS} FROM devices WHERE device_identifier = ? ` +
        'AND user_id = (SELECT id FROM users WHERE email = ?) LIMIT 1'
      ).bind(deviceIdentifier ?? '', normalizedEmail),
      db.prepare(
        'SELECT COUNT(*) AS count FROM devices WHERE user_id = (SELECT id FROM users WHERE email = ?)'
      ).bind(normalizedEmail),
    ], db);
    const userRow = userResult.results?.[0] ?? null;
    return {
      user: userRow ? await mapUserRow(userRow, this.accountEncryptionKey) : null,
      twoFactorCredentials: (credentialResult.results || []).map(mapCredentialRow),
      device: deviceResult.results?.[0] ? mapDeviceRow(deviceResult.results[0]) : null,
      deviceCount: Number(deviceCountResult.results?.[0]?.count || 0),
    };
  }

  // Statement form of upsertDevice for the login final batch.
  deviceUpsertStatement(
    existingDevice: Device | null,
    userId: string,
    deviceIdentifier: string,
    name: string,
    type: number,
    sessionStamp: string
  ): D1PreparedStatement {
    return buildUpsertDeviceStatement(
      this.db, existingDevice, userId, deviceIdentifier, name, type, sessionStamp,
      { knownExisting: existingDevice }
    );
  }

  async getUserById(
    id: string,
    options: { primaryConsistent?: boolean } = {}
  ): Promise<User | null> {
    // deep19440: only callers re-checking a just-proven actor opt
    // into the primary anchor; ordinary reads stay unanchored.
    const db = options.primaryConsistent ? primaryConsistentDb(this.db) : this.db;
    return findStoredUserById(db, id, this.accountEncryptionKey);
  }

  // Access-token verification lookup in ONE batch round trip: user
  // row + presenting device row. Every authenticated request (the
  // official client's delete included) paid these as two separate
  // queries before; over remote D1 each costs hundreds of ms.
  async getAuthContext(userId: string, deviceIdentifier: string | null): Promise<{
    user: User | null;
    device: Device | null;
  }> {
    // deep19440: anchor token verification to the primary — a
    // lagging replica could keep honoring a just-revoked device or
    // a just-rotated security stamp.
    const db = primaryConsistentDb(this.db);
    const [userResult, deviceResult] = await this.batchStatements([
      db.prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE id = ?`).bind(userId),
      db.prepare(
        `SELECT ${DEVICE_SELECT_COLUMNS} FROM devices WHERE user_id = ? AND device_identifier = ? LIMIT 1`
      ).bind(userId, deviceIdentifier ?? ''),
    ], db);
    const userRow = userResult.results?.[0] ?? null;
    return {
      user: userRow ? await mapUserRow(userRow, this.accountEncryptionKey) : null,
      device: deviceResult.results?.[0] ? mapDeviceRow(deviceResult.results[0]) : null,
    };
  }

  // /api/sync bootstrap in ONE batch: revision date + account
  // passkey credentials (the cache-key inputs). These were two
  // parallel queries; over remote D1 parallel queries still queue
  // behind each other often enough that a few-item sync took 5-8s.
  async getSyncBootstrap(userId: string): Promise<{
    revisionDate: string;
    allPasskeys: AccountPasskeyCredential[];
  }> {
    await ensureAccountPasskeySchema(this.db);
    const [revisionResult, passkeyResult] = await this.batchStatements([
      this.db.prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?').bind(userId),
      this.db.prepare('SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC').bind(userId),
    ]);
    const revisionDate = revisionResult.results?.[0]?.revision_date
      ?? await this.getRevisionDate(userId);
    return {
      revisionDate,
      allPasskeys: (passkeyResult.results || []).map(mapCredentialRow),
    };
  }

  // /api/sync vault payload in ONE batch: ciphers + folders +
  // sends + attachments + domain settings were five parallel
  // queries. Excluded sends/domains simply omit their statement.
  async getSyncVaultData(
    userId: string,
    options: { excludeSends: boolean; excludeDomains: boolean }
  ): Promise<{
    ciphers: Cipher[];
    folders: Folder[];
    sends: Send[];
    attachmentsByCipher: Map<string, Attachment[]>;
    domainSettings: ReturnType<typeof mapUserDomainSettingsRow> | null;
  }> {
    const snapshot = await this.getSyncSnapshot(userId, options);
    const { revisionDate: _revisionDate, allPasskeys: _allPasskeys, user: _user, ...vaultData } = snapshot;
    return vaultData;
  }

  // deep2160: revision + passkeys ride the SAME D1 batch as the
  // vault payload, so the revision stamp and the body are one
  // snapshot. Two parallel batches could pair a pre-write revision
  // with a post-write body (or vice versa). No extra round trip:
  // the bootstrap statements join the vault batch.
  async getSyncSnapshot(
    userId: string,
    options: { excludeSends: boolean; excludeDomains: boolean }
  ): Promise<{
    revisionDate: string;
    user: User | null;
    allPasskeys: AccountPasskeyCredential[];
    ciphers: Cipher[];
    folders: Folder[];
    sends: Send[];
    attachmentsByCipher: Map<string, Attachment[]>;
    domainSettings: ReturnType<typeof mapUserDomainSettingsRow> | null;
  }> {
    await ensureAccountPasskeySchema(this.db);
    // deep18240: ensure the revision row exists as the FIRST
    // statement of the same batch. With no row, the old code read
    // the body in the batch and only then inserted/re-read the
    // revision (getRevisionDate), so a write landing between the
    // batch and that insert paired its newer revision stamp with
    // the older body — the client then believed itself current
    // and never resynced the missed write. Inserting inside the
    // batch (not a pre-batch round trip: sync speed matters, and
    // the batch is one snapshot) makes stamp and body atomic.
    // The EXISTS guard keeps a vanished user from FK-failing the
    // whole snapshot; that case falls back to the epoch stamp
    // below, which forces a resync instead of inventing a
    // post-body revision.
    const statements: D1PreparedStatement[] = [
      this.db.prepare(
        'INSERT INTO user_revisions(user_id, revision_date) ' +
        'SELECT ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id = ?) ' +
        'ON CONFLICT(user_id) DO NOTHING'
      ).bind(userId, new Date().toISOString(), userId),
      this.db.prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?').bind(userId),
      this.db.prepare('SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC').bind(userId),
      // The profile row rides the same batch: profile (key/stamp/
      // status) and body must describe one generation — a rotation
      // or disable landing between a separate profile read and the
      // body snapshot paired new-key profile with old-key ciphers.
      this.db.prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE id = ?`).bind(userId),
      allCiphersStatement(this.db, userId),
      allFoldersStatement(this.db, userId),
    ];
    if (!options.excludeSends) statements.push(allSendsStatement(this.db, userId));
    statements.push(attachmentsByUserStatement(this.db, userId, { completedOnly: true }));
    if (!options.excludeDomains) statements.push(userDomainSettingsStatement(this.db, userId));
    const results = await this.batchStatements(statements);
    let index = 0;
    index++; // revision-row ensure insert; the SELECT below reads it back
    const revisionResult = results[index++];
    const passkeyResult = results[index++];
    const userRow = results[index++]?.results?.[0];
    const user = userRow ? await mapUserRow(userRow, this.accountEncryptionKey) : null;
    const storedRevisionDate = revisionResult?.results?.[0]?.revision_date;
    const revisionDate = typeof storedRevisionDate === 'string' && storedRevisionDate
      ? storedRevisionDate
      : '1970-01-01T00:00:00.000Z';
    const ciphers = mapCipherRows(results[index++]?.results);
    const folders = mapFolderRows(results[index++]?.results);
    const sends = options.excludeSends
      ? []
      : await protectLegacySends(this.db, results[index++]?.results || []);
    const attachmentsByCipher = groupAttachmentRows(results[index++]?.results);
    const domainSettings = options.excludeDomains
      ? null
      : mapUserDomainSettingsRow(userId, results[index++]?.results?.[0] ?? null);
    return {
      revisionDate,
      user,
      allPasskeys: (passkeyResult?.results || []).map(mapCredentialRow),
      ciphers, folders, sends, attachmentsByCipher, domainSettings,
    };
  }

  async getUserCount(): Promise<number> {
    return countStoredUsers(this.db);
  }

  async listAdminUserSummaries() {
    await ensureAccountPasskeySchema(this.db);
    return listStoredAdminUserSummaries(this.db);
  }

  async getAllUsers(): Promise<User[]> {
    return listStoredUsers(this.db, this.accountEncryptionKey);
  }

  async saveUser(user: User): Promise<void> {
    await saveStoredUser(this.db, this.safeBind.bind(this), user, this.accountEncryptionKey);
  }

  async createUser(user: User): Promise<void> {
    await createStoredUser(this.db, this.safeBind.bind(this), user, this.accountEncryptionKey);
  }

  async upgradePasswordVerifier(userId: string, expectedVerifier: string, securityStamp: string, newVerifier: string): Promise<boolean> {
    return upgradeStoredPasswordVerifier(this.db, userId, expectedVerifier, securityStamp, newVerifier);
  }

  async setUserKeyId(userId: string, userKeyId: string, expectedSecurityStamp?: string): Promise<boolean> {
    return setStoredUserKeyId(this.db, userId, userKeyId, expectedSecurityStamp);
  }

  async replaceUserKeyId(userId: string, expectedUserKeyId: string, userKeyId: string): Promise<boolean> {
    return replaceStoredUserKeyId(this.db, userId, expectedUserKeyId, userKeyId);
  }

  async clearUserKeyId(userId: string): Promise<boolean> {
    return clearStoredUserKeyId(this.db, userId);
  }

  async createFirstUser(user: User): Promise<boolean> {
    return createFirstStoredUser(this.db, this.safeBind.bind(this), user, this.accountEncryptionKey);
  }

  async createInvitedUser(user: User, inviteCode: string): Promise<boolean> {
    return createInvitedStoredUser(this.db, this.safeBind.bind(this), user, inviteCode, this.accountEncryptionKey);
  }

  async deleteUserById(
    id: string,
    options: { requireAdminContinuity?: boolean; forbidAdminTarget?: boolean } = {}
  ): Promise<boolean> {
    return deleteStoredUserById(this.db, id, options);
  }

  // Single-batch two-factor recovery; see storage-user-repo. The passkey
  // read first only ensures the credentials table exists on old databases.
  async applyTwoFactorRecovery(user: User, previousSecurityStamp: string): Promise<void> {
    await this.getAccountPasskeyCredentialsByUserId(user.id, 'twoFactor');
    await applyStoredTwoFactorRecovery(this.db, user, previousSecurityStamp, this.accountEncryptionKey);
  }

  async createInvite(invite: Invite): Promise<boolean> {
    return createStoredInvite(this.db, invite);
  }

  async getInvite(code: string): Promise<Invite | null> {
    return findStoredInvite(this.db, code);
  }

  async listInvites(includeInactive: boolean = false, limit?: number, offset: number = 0): Promise<Invite[]> {
    return listStoredInvites(this.db, includeInactive, limit, offset);
  }

  async markInviteUsed(code: string, userId: string): Promise<boolean> {
    return markStoredInviteUsed(this.db, code, userId);
  }

  async assignInviteUsedBy(code: string, userId: string): Promise<boolean> {
    return assignStoredInviteUsedBy(this.db, code, userId);
  }

  async revertInviteUsed(code: string, userId: string): Promise<boolean> {
    return revertStoredInviteUsed(this.db, code, userId);
  }

  async deleteInvite(code: string): Promise<boolean> {
    return deleteStoredInvite(this.db, code);
  }

  async deleteExpiredActiveInvites(): Promise<number> {
    return deleteStoredExpiredActiveInvites(this.db);
  }

  async deleteInvalidInvites(): Promise<number> {
    return deleteStoredInvalidInvites(this.db);
  }

  async deleteAllInvites(): Promise<number> {
    return deleteStoredInvites(this.db);
  }

  async createAuditLog(log: AuditLog): Promise<void> {
    await createStoredAuditLog(this.db, log);
  }

  async listAuditLogs(options: AuditLogListOptions): Promise<{ logs: AuditLog[]; total: number; hasMore: boolean }> {
    return listStoredAuditLogs(this.db, options);
  }

  async pruneAuditLogs(beforeIso: string, guard?: AuditPruneConfigGuard): Promise<number> {
    return pruneStoredAuditLogs(this.db, beforeIso, guard);
  }

  async pruneAuditLogsToMax(maxEntries: number, guard?: AuditPruneConfigGuard): Promise<number> {
    return pruneStoredAuditLogsToMax(this.db, maxEntries, guard);
  }

  // deep122640 H1: status forms surface the batch-cap
  // truncation the count-only forms cannot express.
  async pruneAuditLogsWithStatus(
    beforeIso: string, guard?: AuditPruneConfigGuard
  ): Promise<PruneAuditLogsResult> {
    return pruneStoredAuditLogsWithStatus(this.db, beforeIso, guard);
  }

  async pruneAuditLogsToMaxWithStatus(
    maxEntries: number, guard?: AuditPruneConfigGuard
  ): Promise<PruneAuditLogsResult> {
    return pruneStoredAuditLogsToMaxWithStatus(this.db, maxEntries, guard);
  }

  async clearAuditLogs(): Promise<number> {
    return clearStoredAuditLogs(this.db);
  }

  // --- Domain rules ---

  async getUserDomainSettings(userId: string) {
    return getStoredUserDomainSettings(this.db, userId);
  }

  async saveUserDomainSettings(
    userId: string,
    equivalentDomains: string[][],
    customEquivalentDomains: CustomEquivalentDomain[],
    excludedGlobalEquivalentDomains: number[]
  ): Promise<void> {
    await saveStoredUserDomainSettings(
      this.db,
      userId,
      equivalentDomains,
      customEquivalentDomains,
      excludedGlobalEquivalentDomains,
      new Date().toISOString()
    );
    await this.updateRevisionDate(userId);
  }

  // --- Account passkeys / WebAuthn login credentials ---

  async saveAccountPasskeyCredential(credential: AccountPasskeyCredential & { expectedSecurityStamp?: string }): Promise<boolean> {
    return saveStoredAccountPasskeyCredential(this.db, this.safeBind.bind(this), credential);
  }

  async getAccountPasskeyCredentialsByUserId(
    userId: string,
    purpose: AccountPasskeyCredential['purpose'] = 'login'
  ): Promise<AccountPasskeyCredential[]> {
    return listStoredAccountPasskeyCredentialsByUserId(this.db, userId, purpose);
  }

  async getAllAccountPasskeyCredentialsByUserId(userId: string): Promise<AccountPasskeyCredential[]> {
    return listAllStoredAccountPasskeyCredentialsByUserId(this.db, userId);
  }

  async getAccountPasskeyCredentialById(userId: string, id: string): Promise<AccountPasskeyCredential | null> {
    return findStoredAccountPasskeyCredentialById(this.db, userId, id);
  }

  async getAccountPasskeyCredentialByCredentialId(credentialId: string): Promise<AccountPasskeyCredential | null> {
    return findStoredAccountPasskeyCredentialByCredentialId(this.db, credentialId);
  }

  async countAccountPasskeyCredentialsByUserId(
    userId: string,
    purpose: AccountPasskeyCredential['purpose'] = 'login'
  ): Promise<number> {
    return countStoredAccountPasskeyCredentialsByUserId(this.db, userId, purpose);
  }

  async updateAccountPasskeyCounter(
    userId: string,
    credentialId: string,
    counter: number,
    updatedAt: string = new Date().toISOString()
  ): Promise<void> {
    await updateStoredAccountPasskeyCounter(this.db, userId, credentialId, counter, updatedAt);
  }

  async updateAccountPasskeyEncryption(
    userId: string,
    credentialId: string,
    encryptedUserKey: string | null,
    encryptedPublicKey: string | null,
    encryptedPrivateKey: string | null,
    encryptedDirectUserKey: string | null,
    mlkemPublicKey: string | null,
    mlkemEncryptedPrivateKey: string | null,
    mlkemEncryptedUserKey: string | null,
    updatedAt: string = new Date().toISOString(),
    expectedUpdatedAt?: string | null
  ): Promise<boolean> {
    return updateStoredAccountPasskeyEncryption(
      this.db,
      userId,
      credentialId,
      encryptedUserKey,
      encryptedPublicKey,
      encryptedPrivateKey,
      encryptedDirectUserKey,
      mlkemPublicKey,
      mlkemEncryptedPrivateKey,
      mlkemEncryptedUserKey,
      updatedAt,
      expectedUpdatedAt
    );
  }

  async deleteAccountPasskeyCredential(
    userId: string,
    id: string,
    purpose: AccountPasskeyCredential['purpose'] = 'login'
  ): Promise<boolean> {
    return deleteStoredAccountPasskeyCredential(this.db, userId, id, purpose);
  }

  async saveAccountPasskeyChallenge(challenge: AccountPasskeyChallenge): Promise<boolean> {
    return saveStoredAccountPasskeyChallenge(this.db, challenge);
  }

  async peekAccountPasskeyChallenge(
    challengeHash: string,
    scope: AccountPasskeyChallengeScope,
    userId: string | null,
    nowMs: number
  ): Promise<AccountPasskeyChallenge | null> {
    return peekStoredAccountPasskeyChallenge(this.db, challengeHash, scope, userId, nowMs);
  }

  async consumeAccountPasskeyChallenge(
    challengeHash: string,
    scope: AccountPasskeyChallengeScope,
    userId: string | null,
    nowMs: number = Date.now()
  ): Promise<AccountPasskeyChallenge | null> {
    return consumeStoredAccountPasskeyChallenge(this.db, challengeHash, scope, userId, nowMs);
  }

  // --- Ciphers ---

  async getCipher(id: string): Promise<Cipher | null> {
    return findStoredCipher(this.db, id);
  }

  async getCipherForUser(id: string, userId: string): Promise<Cipher | null> {
    return findStoredCipherForUser(this.db, id, userId);
  }

  async getCipherForDelete(id: string, userId: string): Promise<Cipher | null> {
    return findStoredCipherForDelete(this.db, id, userId);
  }

  // deep4800: column-only soft delete for a corrupt-data row; never
  // rewrites the data payload.
  async softDeleteCorruptCipher(id: string, userId: string, expectedUpdatedAt: string, deletedAt: string): Promise<boolean> {
    const result = await this.db
      .prepare('UPDATE ciphers SET deleted_at = ?, updated_at = ? WHERE id = ? AND user_id = ? AND updated_at = ?')
      .bind(deletedAt, deletedAt, id, userId, expectedUpdatedAt)
      .run();
    return Number(result.meta?.changes ?? 0) >= 1;
  }

  async saveCipher(cipher: Cipher, options: { mustExist?: boolean; expectedUpdatedAt?: string } = {}): Promise<boolean> {
    return saveStoredCipher(this.db, this.safeBind.bind(this), cipher, options);
  }

  // Create path: deduped cipher insert + revision bump in ONE batch
  // round trip (atomic, so the revision never becomes visible before
  // the cipher it announces). A byte-identical replay inside the
  // dedupe window (client retry after a lost/slow response) inserts
  // nothing, bumps nothing, and returns the original item; a
  // deliberate second create re-encrypts, so it never collides.
  // cipher is null only when the folder vanished mid-create.
  async saveCipherAndBumpRevision(
    cipher: Cipher,
    expectedSecurityStamp?: string | null
  ): Promise<{
    cipher: Cipher | null;
    created: boolean;
    revisionDate: string | null;
  }> {
    const date = new Date().toISOString();
    const sinceIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const [saveResult, revisionResult] = await this.batchStatements([
      cipherCreateDedupedStatement(
        this.db, this.safeBind.bind(this), cipher, sinceIso, expectedSecurityStamp),
      this.db.prepare(
        'INSERT INTO user_revisions(user_id, revision_date) ' +
        'SELECT ?, ? WHERE EXISTS(SELECT 1 FROM ciphers WHERE id = ? AND user_id = ?) ' +
        'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
        'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
        "THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date) " +
        'ELSE excluded.revision_date END ' +
        'RETURNING revision_date'
      ).bind(cipher.userId, date, cipher.id, cipher.userId),
    ]);
    if (Number(saveResult?.meta?.changes ?? 0) >= 1) {
      return {
        cipher,
        created: true,
        revisionDate: revisionResult?.results?.[0]?.revision_date ?? date,
      };
    }
    const existing = await findIdenticalRecentCipher(this.db, cipher, sinceIso);
    return { cipher: existing, created: false, revisionDate: null };
  }

  async updateCipherIfUnchanged(cipher: Cipher, expectedUpdatedAt: string): Promise<boolean> {
    return updateStoredCipherIfUnchanged(this.db, this.safeBind.bind(this), cipher, expectedUpdatedAt);
  }

  async deleteCipher(id: string, userId: string, options: DeleteCipherOptions = {}): Promise<boolean> {
    return deleteStoredCipher(this.db, id, userId, options);
  }

  // Soft delete in ONE batch round trip: CAS cipher update +
  // revision bump + audit insert. The revision and audit statements
  // are conditional on the cipher row carrying exactly the trash
  // timestamps this request wrote, evaluated after the CAS inside
  // the same batch — a lost CAS race leaves neither a sync signal
  // nor an audit event for a delete that never happened. Before
  // this, the official client's delete paid save, revision and
  // audit as three sequential remote round trips.
  async softDeleteCipherWithRevisionAndAudit(
    cipher: Cipher,
    expectedUpdatedAt: string,
    auditLog: AuditLog | null
  ): Promise<{ saved: boolean; revisionDate: string | null }> {
    const date = new Date().toISOString();
    const trashedCondition = {
      existsSql: 'SELECT 1 FROM ciphers WHERE id = ? AND user_id = ? AND deleted_at = ? AND updated_at = ?',
      binds: [cipher.id, cipher.userId, cipher.deletedAt, cipher.updatedAt],
    };
    const statements: D1PreparedStatement[] = [
      cipherCasSaveStatement(this.db, this.safeBind.bind(this), cipher, expectedUpdatedAt),
      this.db.prepare(
        'INSERT INTO user_revisions(user_id, revision_date) ' +
        'SELECT ?, ? WHERE EXISTS(SELECT 1 FROM ciphers WHERE id = ? AND user_id = ? AND deleted_at = ? AND updated_at = ?) ' +
        'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
        'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
        "THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date) " +
        'ELSE excluded.revision_date END ' +
        'RETURNING revision_date'
      ).bind(cipher.userId, date, ...trashedCondition.binds),
    ];
    if (auditLog) {
      statements.push(buildStoredAuditLogStatement(this.db, auditLog, trashedCondition));
    }
    const [saveResult, revisionResult] = await this.batchStatements(statements);
    const saved = Number(saveResult?.meta?.changes ?? 0) >= 1;
    return {
      saved,
      revisionDate: saved ? (revisionResult?.results?.[0]?.revision_date ?? date) : null,
    };
  }

  // Revision bump + audit insert in one batch (permanent delete
  // paid them as two sequential round trips after the row delete).
  async bumpRevisionAndAudit(userId: string, auditLog: AuditLog | null): Promise<string> {
    const date = new Date().toISOString();
    const statements: D1PreparedStatement[] = [revisionBumpStatement(this.db, userId, date)];
    if (auditLog) statements.push(buildStoredAuditLogStatement(this.db, auditLog));
    const [revisionResult] = await this.batchStatements(statements);
    return revisionResult?.results?.[0]?.revision_date ?? date;
  }

  async bulkSoftDeleteCiphers(
    ids: string[],
    userId: string,
    auditLog: AuditLog | null = null,
    changedOut?: { changed: number }
  ): Promise<string | null> {
    // deep4800: revision/audit only when rows actually changed. The
    // old same-batch tail bumped revision (and audited) even when
    // every id was already trashed/gone by the time chunks ran.
    const localChanged = changedOut ?? { changed: 0 };
    let result;
    try {
      result = await softDeleteStoredCiphers(
        this.db, this.sqlChunkSize.bind(this), async () => '', ids, userId, [], localChanged
      );
    } catch (error) {
      // deep5760: chunked partial success — the dummy bump above
      // swallowed the repo's partial-failure bump and the tail below
      // never runs, so landed chunks never reached other clients.
      // Bump here on the error path only; success path unchanged.
      if (localChanged.changed > 0) {
        try { await this.updateRevisionDate(userId); } catch { /* original error wins */ }
      }
      throw error;
    }
    if (!result || localChanged.changed === 0) return null;
    const date = new Date().toISOString();
    const tail: D1PreparedStatement[] = [revisionBumpStatement(this.db, userId, date)];
    if (auditLog) tail.push(buildStoredAuditLogStatement(this.db, auditLog));
    const tailResults = await this.batchStatements(tail);
    return tailResults[0]?.results?.[0]?.revision_date ?? date;
  }

  async bulkRestoreCiphers(ids: string[], userId: string): Promise<string | null> {
    return restoreStoredCiphers(this.db, this.sqlChunkSize.bind(this), this.updateRevisionDate.bind(this), ids, userId);
  }

  async bulkArchiveCiphers(ids: string[], userId: string, changedOut?: { changed: number }): Promise<string | null> {
    return archiveStoredCiphers(this.db, this.sqlChunkSize.bind(this), this.updateRevisionDate.bind(this), ids, userId, changedOut);
  }

  async bulkUnarchiveCiphers(ids: string[], userId: string): Promise<string | null> {
    return unarchiveStoredCiphers(this.db, this.sqlChunkSize.bind(this), this.updateRevisionDate.bind(this), ids, userId);
  }

  async bulkDeleteCiphers(
    ids: string[],
    userId: string,
    options: { trashedBefore?: string; expectedDeletedAtById?: ReadonlyMap<string, string> } = {}
  ): Promise<BulkDeleteTrashedResult> {
    return deleteStoredCiphers(
      this.db, this.sqlChunkSize.bind(this), this.updateRevisionDate.bind(this), ids, userId, options
    );
  }

  async getAllCiphers(userId: string): Promise<Cipher[]> {
    return listStoredCiphers(this.db, userId);
  }

  async getCiphersPage(userId: string, includeDeleted: boolean, limit: number, offset: number): Promise<Cipher[]> {
    return listStoredCiphersPage(this.db, userId, includeDeleted, limit, offset);
  }

  async getCiphersPageCursor(userId: string, includeDeleted: boolean, limit: number, offset: number) {
    return listStoredCiphersPageCursor(this.db, userId, includeDeleted, limit, offset);
  }

  async getCiphersByIds(ids: string[], userId: string): Promise<Cipher[]> {
    return listStoredCiphersByIds(this.db, this.sqlChunkSize.bind(this), ids, userId);
  }

  // deep5040: bulk-action affected-row reads include corrupt-data
  // rows as column-only stubs (see repo).
  async getCiphersByIdsIncludingCorrupt(ids: string[], userId: string): Promise<Cipher[]> {
    return listStoredCiphersByIdsIncludingCorrupt(this.db, this.sqlChunkSize.bind(this), ids, userId);
  }

  async bulkMoveCiphers(ids: string[], folderId: string | null, userId: string, changedOut?: { changed: number }): Promise<string | null> {
    return moveStoredCiphers(this.db, this.sqlChunkSize.bind(this), this.updateRevisionDate.bind(this), ids, folderId, userId, changedOut);
  }

  // --- Folders ---

  async getFolder(id: string): Promise<Folder | null> {
    return findStoredFolder(this.db, id);
  }

  async getFolderForUser(id: string, userId: string): Promise<Folder | null> {
    return findStoredFolderForUser(this.db, id, userId);
  }

  async getFoldersByIds(ids: string[], userId: string): Promise<Folder[]> {
    return listStoredFoldersByIds(this.db, ids, userId);
  }

  async saveFolder(folder: Folder, options: { mustExist?: boolean; expectedUpdatedAt?: string } = {}): Promise<boolean> {
    return saveStoredFolder(this.db, folder, options);
  }

  async deleteFolder(id: string, userId: string): Promise<void> {
    await deleteStoredFolder(this.db, id, userId);
  }

  // Clear + delete + revision bump in one atomic batch; returns the
  // stored revision date.
  async deleteFolderAtomic(id: string, userId: string): Promise<{ revisionDate: string | null; deletedCount: number }> {
    const date = new Date().toISOString();
    return deleteStoredFolderAtomic(this.db, id, userId, date);
  }

  async bulkDeleteFolders(ids: string[], userId: string): Promise<{ revisionDate: string | null; deletedCount: number }> {
    return deleteStoredFolders(
      this.db,
      userId,
      ids,
      this.updateRevisionDate.bind(this)
    );
  }

  // Clear folder references from all ciphers owned by the user.
  // Without this, deleting a folder leaves stale folderId values in cipher JSON.
  async clearFolderFromCiphers(userId: string, folderId: string): Promise<void> {
    await clearStoredFolderFromCiphers(this.db, userId, folderId);
  }

  async getAllFolders(userId: string): Promise<Folder[]> {
    return listStoredFolders(this.db, userId);
  }

  async getFoldersPage(userId: string, limit: number, offset: number): Promise<Folder[]> {
    return listStoredFoldersPage(this.db, userId, limit, offset);
  }

  // --- Attachments ---

  async getAttachment(id: string): Promise<Attachment | null> {
    return findStoredAttachment(this.db, id);
  }

  async getAttachmentForUser(id: string, userId: string): Promise<Attachment | null> {
    return findStoredAttachmentForUser(this.db, id, userId);
  }

  async saveAttachment(
    attachment: Attachment,
    options: { mustExist?: boolean; userId?: string; expected?: ExpectedAttachmentMetadata } = {}
  ): Promise<boolean> {
    return saveStoredAttachment(this.db, this.safeBind.bind(this), attachment, options);
  }

  async createAttachmentForUpload(
    attachment: Attachment,
    userId: string,
    maxPerCipher: number,
    expectedSecurityStamp?: string | null
  ): Promise<boolean> {
    return createAttachmentForUpload(
      this.db, attachment, userId, maxPerCipher, expectedSecurityStamp);
  }

  async claimAttachmentUpload(attachment: Attachment, userId: string): Promise<boolean> {
    return claimAttachmentUpload(this.db, attachment, userId);
  }

  async retryAttachmentUpload(attachment: Attachment, userId: string): Promise<void> {
    await retryAttachmentUpload(this.db, attachment, userId);
  }

  async completeClaimedAttachmentUpload(attachmentId: string): Promise<boolean> {
    return completeClaimedAttachmentUpload(this.db, attachmentId);
  }

  async deleteAttachment(id: string): Promise<void> {
    await deleteStoredAttachment(this.db, id);
  }

  async deleteAttachmentForUser(id: string, userId: string): Promise<void> {
    await deleteStoredAttachmentForUser(this.db, id, userId);
  }

  async deletePendingAttachmentForUser(id: string, userId: string): Promise<boolean> {
    return deleteStoredPendingAttachmentForUser(this.db, id, userId);
  }

  async bulkDeleteAttachmentsByIds(ids: string[]): Promise<void> {
    await deleteStoredAttachmentsByIds(this.db, this.sqlChunkSize.bind(this), ids);
  }

  async getAttachmentsByCipher(
    cipherId: string,
    options: { completedOnly?: boolean } = {}
  ): Promise<Attachment[]> {
    return listStoredAttachmentsByCipher(this.db, cipherId, options);
  }

  async getAttachmentsByCipherIds(
    cipherIds: string[],
    options: { completedOnly?: boolean } = {}
  ): Promise<Map<string, Attachment[]>> {
    return listStoredAttachmentsByCipherIds(this.db, this.sqlChunkSize.bind(this), cipherIds, options);
  }

  async getAttachmentsByUserId(userId: string): Promise<Map<string, Attachment[]>> {
    return listStoredAttachmentsByUserId(this.db, userId);
  }

  async addAttachmentToCipher(cipherId: string, attachmentId: string): Promise<void> {
    await attachStoredAttachmentToCipher(this.db, cipherId, attachmentId);
  }

  async deleteAllAttachmentsByCipher(cipherId: string): Promise<void> {
    await deleteStoredAttachmentsByCipher(this.db, cipherId);
  }

  async updateCipherRevisionDate(cipherId: string): Promise<{ userId: string; revisionDate: string } | null> {
    return updateStoredCipherRevisionDate(
      this.getCipher.bind(this),
      (cipher: Cipher, expectedUpdatedAt: string) =>
        this.saveCipher(cipher, { mustExist: true, expectedUpdatedAt }),
      this.updateRevisionDate.bind(this),
      cipherId
    );
  }

  // --- Refresh tokens ---

  async saveRefreshToken(
    token: string,
    userId: string,
    expiresAtMs?: number,
    deviceIdentifier?: string | null,
    deviceSessionStamp?: string | null,
    securityStamp?: string | null,
    clientType?: string | null,
    absoluteExpiresAtMs?: number | null
  ): Promise<void> {
    const now = Date.now();
    const expiresAt = expiresAtMs ?? (now + LIMITS.auth.refreshTokenDefaultSlidingTtlMs);
    await saveStoredRefreshToken(
      this.db,
      this.refreshTokenKey.bind(this),
      this.maybeCleanupExpiredRefreshTokens.bind(this),
      token,
      userId,
      expiresAt,
      deviceIdentifier,
      deviceSessionStamp,
      securityStamp,
      clientType,
      absoluteExpiresAtMs ?? (now + LIMITS.auth.refreshTokenAbsoluteTtlMs)
    );
  }

  // Statement form of saveRefreshToken for the login final batch.
  // Expired-token cleanup stays on the save/lookup paths and cron;
  // it must not add a round trip to login.
  async refreshTokenStatement(
    token: string,
    userId: string,
    expiresAtMs: number,
    deviceIdentifier?: string | null,
    deviceSessionStamp?: string | null,
    securityStamp?: string | null,
    clientType?: string | null,
    absoluteExpiresAtMs?: number | null
  ): Promise<D1PreparedStatement> {
    return buildSaveRefreshTokenStatement(
      this.db, await this.refreshTokenKey(token), userId, expiresAtMs,
      deviceIdentifier, deviceSessionStamp, securityStamp, clientType, absoluteExpiresAtMs
    );
  }

  async getRefreshTokenRecord(token: string): Promise<RefreshTokenRecord | null> {
    return findStoredRefreshTokenRecord(
      this.db,
      this.refreshTokenKey.bind(this),
      this.maybeCleanupExpiredRefreshTokens.bind(this),
      this.deleteRefreshToken.bind(this),
      token
    );
  }

  async getSpentRefreshTokenRecord(token: string): Promise<{ userId: string; deviceIdentifier: string | null } | null> {
    return findStoredSpentRefreshTokenRecord(this.db, this.refreshTokenKey.bind(this), token);
  }

  async getRefreshTokenUserId(token: string): Promise<string | null> {
    const record = await this.getRefreshTokenRecord(token);
    return record?.userId ?? null;
  }

  async deleteRefreshToken(token: string): Promise<void> {
    await deleteStoredRefreshToken(this.db, this.refreshTokenKey.bind(this), token);
  }

  // --- Sends ---

  async getSend(id: string): Promise<Send | null> {
    return findStoredSend(this.db, id);
  }

  async getSendForUser(id: string, userId: string): Promise<Send | null> {
    return findStoredSendForUser(this.db, id, userId);
  }

  async saveSend(send: Send, options: { mustExist?: boolean; expectedUpdatedAt?: string; expectedSecurityStamp?: string } = {}): Promise<boolean> {
    return saveStoredSend(this.db, this.safeBind.bind(this), send, options);
  }

  async claimSendFileUpload(sendId: string, userId: string, fileId: string): Promise<boolean> {
    return claimSendFileUpload(this.db, sendId, userId, fileId);
  }

  async retrySendFileUpload(sendId: string, userId: string, fileId: string): Promise<void> {
    await retrySendFileUpload(this.db, sendId, userId, fileId);
  }

  async completeClaimedSendFileUpload(sendId: string, userId: string, fileId: string): Promise<boolean> {
    return completeClaimedSendFileUpload(this.db, sendId, userId, fileId);
  }

  /**
   * Atomically increment access_count and update updated_at.
   * Returns true if the row was updated (send still available),
   * false if max_access_count has already been reached.
   */
  async incrementSendAccessCount(sendId: string): Promise<boolean> {
    return incrementStoredSendAccessCount(this.db, sendId);
  }

  async deleteSend(id: string, userId: string): Promise<boolean> {
    return deleteStoredSend(this.db, id, userId);
  }

  async getSendsByIds(ids: string[], userId: string): Promise<Send[]> {
    return listStoredSendsByIds(this.db, this.sqlChunkSize.bind(this), ids, userId);
  }

  async bulkDeleteSends(ids: string[], userId: string): Promise<{ revisionDate: string | null; deletedIds: string[] }> {
    return deleteStoredSends(this.db, this.sqlChunkSize.bind(this), this.updateRevisionDate.bind(this), ids, userId);
  }

  async getAllSends(userId: string): Promise<Send[]> {
    return listStoredSends(this.db, userId);
  }

  async countSends(userId: string): Promise<number> {
    return countStoredSends(this.db, userId);
  }

  async getSendsPage(userId: string, limit: number, offset: number): Promise<Send[]> {
    return listStoredSendsPage(this.db, userId, limit, offset);
  }

  async deleteRefreshTokensByUserId(userId: string): Promise<number> {
    return deleteStoredRefreshTokensByUserId(this.db, userId);
  }

  async deleteRefreshTokensByDevice(userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<number> {
    return deleteStoredRefreshTokensByDevice(this.db, userId, deviceIdentifier, expectedSecurityStamp);
  }

  async rotateRefreshToken(token: string, next: string, requestedExpiresAtMs: number, nowMs: number): Promise<boolean> {
    return rotateStoredRefreshToken(this.db, this.refreshTokenKey.bind(this), token, next, requestedExpiresAtMs, nowMs);
  }

  async rejectSpentRefreshToken(token: string) {
    return rejectStoredSpentRefreshToken(this.db, await this.refreshTokenKey(token));
  }

  async rejectSpentRefreshTokenDetailed(token: string) {
    return rejectStoredSpentRefreshTokenDetailed(this.db, await this.refreshTokenKey(token));
  }

  async refreshTokenBudgetKey(token: string): Promise<string> {
    const key = await this.refreshTokenKey(token);
    const row = await this.db.prepare(
      'SELECT family_id FROM refresh_tokens WHERE token = ? ' +
      'UNION ALL SELECT family_id FROM used_refresh_tokens WHERE token = ? LIMIT 1'
    ).bind(key, key).first<{ family_id: string | null }>();
    return row?.family_id ?? key;
  }

  async bindRefreshTokenSecurityStamp(token: string, securityStamp: string): Promise<void> {
    await bindStoredRefreshTokenSecurityStamp(this.db, this.refreshTokenKey.bind(this), token, securityStamp);
  }

  async bindRefreshTokenDeviceStamp(token: string, deviceSessionStamp: string): Promise<void> {
    await bindStoredRefreshTokenDeviceStamp(this.db, this.refreshTokenKey.bind(this), token, deviceSessionStamp);
  }

  async rebindRefreshTokenDeviceStamp(
    token: string,
    expectedDeviceSessionStamp: string,
    deviceSessionStamp: string
  ): Promise<boolean> {
    return rebindStoredRefreshTokenDeviceStamp(
      this.db, this.refreshTokenKey.bind(this), token,
      expectedDeviceSessionStamp, deviceSessionStamp);
  }

  private async trustedTwoFactorTokenKey(token: string, webSession: boolean): Promise<string> {
    const digest = await this.sha256Hex(token);
    return `${webSession ? 'web' : 'client'}:sha256:${digest}`;
  }

  // --- Devices ---

  async upsertDevice(
    userId: string,
    deviceIdentifier: string,
    name: string,
    type: number,
    sessionStamp?: string,
    keys?: {
      encryptedUserKey?: string | null;
      encryptedPublicKey?: string | null;
      encryptedPrivateKey?: string | null;
      knownExisting?: Device | null;
    }
  ): Promise<boolean> {
    return saveStoredDevice(this.db, this.getDevice.bind(this), userId, deviceIdentifier, name, type, sessionStamp, keys);
  }

  async getDevicesByUserId(userId: string, limit?: number, offset?: number): Promise<Device[]> {
    return listStoredDevicesByUserId(this.db, userId, limit, offset);
  }

  async getDevice(userId: string, deviceIdentifier: string): Promise<Device | null> {
    return findStoredDevice(this.db, userId, deviceIdentifier);
  }

  async rotateDeviceSessionStamp(userId: string, deviceIdentifier: string, sessionStamp: string): Promise<boolean> {
    return rotateStoredDeviceSessionStamp(this.db, userId, deviceIdentifier, sessionStamp);
  }

  async updateDeviceKeys(
    userId: string,
    deviceIdentifier: string,
    keys: {
      encryptedUserKey?: string | null;
      encryptedPublicKey?: string | null;
      encryptedPrivateKey?: string | null;
    },
    expected?: {
      encryptedUserKey?: string | null;
      encryptedPublicKey?: string | null;
      encryptedPrivateKey?: string | null;
    }
  ): Promise<boolean> {
    return updateStoredDeviceKeys(this.db, userId, deviceIdentifier, keys, expected);
  }

  async updateDeviceName(userId: string, deviceIdentifier: string, name: string, expectedSecurityStamp?: string): Promise<boolean> {
    return updateStoredDeviceName(this.db, userId, deviceIdentifier, name, expectedSecurityStamp);
  }

  async touchDeviceLastSeen(userId: string, deviceIdentifier: string): Promise<boolean> {
    return touchStoredDeviceLastSeen(this.db, userId, deviceIdentifier);
  }

  async updateDevicePushToken(
    userId: string,
    deviceIdentifier: string,
    pushUuid: string,
    pushToken: string,
    expectedCreatedAt?: string | null
  ): Promise<boolean> {
    return updateStoredDevicePushToken(
      this.db, userId, deviceIdentifier, pushUuid, pushToken, expectedCreatedAt);
  }

  async restoreDevicePushTokenIfCurrent(
    userId: string,
    deviceIdentifier: string,
    pushUuid: string,
    failedPushToken: string,
    previousPushToken: string | null,
    expectedCreatedAt?: string | null
  ): Promise<boolean> {
    return restoreStoredDevicePushTokenIfCurrent(
      this.db, userId, deviceIdentifier, pushUuid, failedPushToken,
      previousPushToken, expectedCreatedAt);
  }

  async clearDevicePushToken(userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<{ pushUuid: string | null; cleared: boolean } | null> {
    return clearStoredDevicePushToken(this.db, userId, deviceIdentifier, expectedSecurityStamp);
  }

  async getDevicePushUuid(userId: string, deviceIdentifier: string): Promise<string | null> {
    return findStoredDevicePushUuid(this.db, userId, deviceIdentifier);
  }

  async userHasPushDevice(userId: string): Promise<boolean> {
    return getUserHasPushDevice(this.db, userId);
  }

  async clearDeviceKeys(userId: string, deviceIdentifiers: string[], expectedSecurityStamp?: string): Promise<number> {
    return clearStoredDeviceKeys(this.db, userId, deviceIdentifiers, expectedSecurityStamp);
  }

  async deleteDevice(userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<boolean> {
    return deleteStoredDevice(this.db, userId, deviceIdentifier, expectedSecurityStamp);
  }

  async deleteDevicesByUserId(userId: string): Promise<number> {
    return deleteStoredDevicesByUserId(this.db, userId);
  }

  async pruneExpiredAuthRequests(): Promise<number> {
    return pruneStoredExpiredAuthRequests(this.db);
  }

  async getTrustedDeviceTokenSummariesByUserId(userId: string, limit?: number): Promise<TrustedDeviceTokenSummary[]> {
    return listStoredTrustedTokenSummaries(this.db, userId, limit);
  }

  async getAuthorizedDevicePage(userId: string, limit?: number, offset?: number): Promise<AuthorizedDevicePageRow[]> {
    return listStoredAuthorizedDevicePage(this.db, userId, limit, offset);
  }

  async hasExtendableTrustedTwoFactorTokenByDevice(userId: string, deviceIdentifier: string): Promise<boolean> {
    return hasStoredExtendableTrustedTokenByDevice(this.db, userId, deviceIdentifier);
  }

  async hasDeviceDeleteTargets(userId: string, deviceIdentifier: string): Promise<boolean> {
    return hasStoredDeviceDeleteTargets(this.db, userId, deviceIdentifier);
  }

  async deleteTrustedTwoFactorTokensByDevice(userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<number> {
    return deleteStoredTrustedTokensByDevice(this.db, userId, deviceIdentifier, expectedSecurityStamp);
  }

  async deleteTrustedTwoFactorTokensByUserId(userId: string, expectedSecurityStamp?: string): Promise<number> {
    return deleteStoredTrustedTokensByUserId(this.db, userId, expectedSecurityStamp);
  }

  async updateTrustedTwoFactorTokensExpiryByDevice(userId: string, deviceIdentifier: string, expiresAtMs: number, expectedSecurityStamp?: string): Promise<number> {
    return updateStoredTrustedTokensExpiryByDevice(this.db, userId, deviceIdentifier, expiresAtMs, expectedSecurityStamp);
  }

  // --- Trusted 2FA remember tokens (device-bound) ---

  async saveTrustedTwoFactorDeviceToken(
    token: string,
    userId: string,
    deviceIdentifier: string,
    expiresAtMs?: number,
    webSession = false
  ): Promise<boolean> {
    const expiresAt = expiresAtMs ?? (Date.now() + TWO_FACTOR_REMEMBER_TTL_MS);
    const key = await this.trustedTwoFactorTokenKey(token, webSession);
    return saveStoredTrustedDeviceToken(this.db, key, userId, deviceIdentifier, expiresAt);
  }

  async getTrustedTwoFactorDeviceTokenUserId(token: string, deviceIdentifier: string, webSession = false): Promise<string | null> {
    const key = await this.trustedTwoFactorTokenKey(token, webSession);
    return findStoredTrustedTokenUserId(this.db, key, deviceIdentifier);
  }

  // deep25440 A-L2: delete exactly the presented remember token's
  // row, keyed by its stored digest. Presenting the token proves
  // possession, so this only ever revokes that one token.
  async deleteTrustedTwoFactorDeviceToken(token: string, webSession = false): Promise<void> {
    const key = await this.trustedTwoFactorTokenKey(token, webSession);
    await this.db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE token = ?').bind(key).run();
  }

  async revokeWebDeviceTrust(token: string): Promise<void> {
    return this.deleteTrustedTwoFactorDeviceToken(token, true);
  }

  async consumeTotpLoginCounter(userId: string, timeCounter: number, consumedAtMs: number = Date.now()): Promise<boolean> {
    if (!Number.isSafeInteger(timeCounter) || timeCounter < 0) return false;
    const result = await consumeStoredTotpLoginCounter(
      this.db,
      this.shouldRunPeriodicCleanup.bind(this),
      StorageService.lastTotpReplayCleanupAt,
      StorageService.TOTP_REPLAY_CLEANUP_INTERVAL_MS,
      userId,
      timeCounter,
      consumedAtMs,
      StorageService.TOTP_REPLAY_MARKER_TTL_MS
    );
    if (result.cleanedUpAt !== null) {
      StorageService.lastTotpReplayCleanupAt = result.cleanedUpAt;
    }
    return result.consumed;
  }

  // --- Revision dates ---

  async getRevisionDate(userId: string): Promise<string> {
    return getStoredRevisionDate(this.db, userId);
  }

  async updateRevisionDate(userId: string): Promise<string> {
    return updateStoredRevisionDate(this.db, userId);
  }

  // --- One-time attachment download tokens ---

  private async ensureUsedAttachmentDownloadTokenTable(): Promise<void> {
    if (StorageService.attachmentTokenTableReady) return;
    await ensureStoredAttachmentTokenTable(this.db);

    StorageService.attachmentTokenTableReady = true;
  }

  // Marks an attachment download token JTI as consumed.
  // Returns true only on first use. Reuse returns false.
  async isAttachmentDownloadTokenUsed(jti: string): Promise<boolean> {
    await this.ensureUsedAttachmentDownloadTokenTable();
    return isStoredAttachmentDownloadTokenUsed(this.db, jti);
  }

  async consumeAttachmentDownloadToken(jti: string, expUnixSeconds: number): Promise<boolean> {
    await this.ensureUsedAttachmentDownloadTokenTable();
    const result = await consumeStoredAttachmentDownloadToken(
      this.db,
      this.shouldRunPeriodicCleanup.bind(this),
      StorageService.lastAttachmentTokenCleanupAt,
      StorageService.ATTACHMENT_TOKEN_CLEANUP_INTERVAL_MS,
      jti,
      expUnixSeconds
    );
    if (result.cleanedUpAt !== null) {
      StorageService.lastAttachmentTokenCleanupAt = result.cleanedUpAt;
    }
    return result.consumed;
  }
}
