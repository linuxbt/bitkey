// @ts-ignore -- tsconfig types are Workers-only; node:async_hooks resolves
// at runtime in Node tests and in Workers under nodejs_compat.
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Env } from '../types';
import { KV_MAX_OBJECT_BYTES, deleteBlobObject, getAttachmentObjectKey, getBlobObject, getBlobStorageKind, getSendFileObjectKey, putBlobObject } from './blob-store';
import { BACKUP_SETTINGS_CONFIG_KEY, isBackupConfigKey } from './backup-config';
import {
  type BackupManifestAttachmentBlob,
  type BackupPayload,
  isSafeBackupAttachmentBlobName,
  parseBackupArchive,
  validateBackupPayloadContents,
} from './backup-archive';
import { sealAccountSecret } from './account-secret-crypto';
import { createPasswordVerifier, isLegacyClientHash } from './password-verifier';
import { assertPlaintextRestoreSignature, tombstoneAllBackupTrustAnchors } from './backup-v4';
import { primaryConsistentDb } from './primary-db';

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
  /**
   * Explicit downgrade/recovery warnings the operator must see (e.g.
   * legacy external attachment blobs restored with size-only checks
   * because the signed manifest carries no blob hash). Never silent.
   */
  warnings?: string[];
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
// every mutating request (503, default-deny by method; only the restore
// endpoints themselves are exempt) so a phone still syncing cannot have
// its edits silently swallowed by the table swap, and attachment blobs are
// staged under a restore-only prefix and only promoted to their live keys
// after the swap commits — a failure before the swap therefore leaves the
// live database and live blobs mutually consistent instead of silently
// mismatched. The lease row lives in config; the shadow config carries it
// across the swap (see prepareImportedConfigRows) so the gate never drops
// mid-restore, and it is deleted when promotion finishes. If the worker
// dies mid-restore the lease simply expires and writes resume.
export const RESTORE_QUIESCE_CONFIG_KEY = 'restore.quiesce.v1';
const RESTORE_SWAP_MARKER_CONFIG_KEY = 'restore.swap-marker.v1';
const RESTORE_QUIESCE_LEASE_MS = 10 * 60 * 1000;
const RESTORE_QUIESCE_RENEW_AFTER_MS = 2 * 60 * 1000;

export interface RestoreQuiesce {
  token: string;
  stagingPrefix: string;
  lastRenewedAt: number;
  /** deep4560: lease acquisition time, for the false-cache window. */
  acquiredAt: number;
  /** Set by the heartbeat when renewal fails; checkpoints rethrow it. */
  heartbeatError?: Error | null;
}

function restoreQuiesceValue(token: string, expiresAt: number): string {
  return `${token}:${expiresAt}`;
}

// Remote D1 round trips cost hundreds of ms from some regions, and
// this check sits in front of every mutating statement: uncached, a
// single login paid it 10-35 times (token 17s in the field). Cache
// the settled answer per database for 1s. The lease is acquired long
// before the swap (staging runs under it), so a write slipping
// through inside the 1s staleness window still lands before the swap
// and is refused by the next check; it cannot resurrect rows after it.
const QUIESCE_CACHE_TTL_MS = 1_000;
const quiesceCache = new WeakMap<D1Database, { at: number; active: boolean }>();

// Request-scoped memo: one login crosses this gate at 6+ sequential
// stages ~0.7s apart over remote D1, so the 1s global cache expired
// mid-request and re-paid the SELECT at later stages (token was 8-9
// sequential stages, not 6). Inside one request the answer is reused
// for 5s; across requests nothing is shared beyond the old 1s cache,
// so a newly acquired lease is seen by the next request as before.
const QUIESCE_REQUEST_MEMO_TTL_MS = 5_000;
const quiesceRequestMemo = new AsyncLocalStorage<{ at: number; active: boolean }>();

export function runWithQuiesceRequestMemo<T>(fn: () => Promise<T>): Promise<T> {
  return quiesceRequestMemo.run({ at: 0, active: false }, fn);
}

export async function isRestoreQuiesceActive(db: D1Database): Promise<boolean> {
  // No database binding at all cannot be mid-restore; every other layer
  // fails on its own. A present-but-erroring D1 still fails closed below.
  if (!db) return false;
  const memo = quiesceRequestMemo.getStore();
  // deep3480: a memoised "not quiesced" answer must not outlive the
  // 1s global cache — a write admitted on a 5s-old false could land
  // after the restore swap and be silently overwritten. True stays
  // memoised for the request (fail-closed direction).
  const memoTtl = memo?.active ? QUIESCE_REQUEST_MEMO_TTL_MS : QUIESCE_CACHE_TTL_MS;
  if (memo && memo.at > 0 && Date.now() - memo.at < memoTtl) return memo.active;
  const cached = quiesceCache.get(db);
  if (cached && Date.now() - cached.at < QUIESCE_CACHE_TTL_MS) {
    if (memo) { memo.at = cached.at; memo.active = cached.active; }
    return cached.active;
  }
  const active = await readRestoreQuiesceActive(db);
  const at = Date.now();
  quiesceCache.set(db, { at, active });
  if (memo) { memo.at = at; memo.active = active; }
  return active;
}

async function readRestoreQuiesceActive(db: D1Database): Promise<boolean> {
  try {
    // deep49440 G5: anchor the quiesce read to the primary — a
    // lagging replica reporting "no lease" admitted writes the
    // swap then silently overwrote. (The 1s cache above still
    // bounds the read rate; this only fixes which copy answers.)
    const row = await primaryConsistentDb(db)
      .prepare('SELECT value FROM config WHERE key = ?')
      .bind(RESTORE_QUIESCE_CONFIG_KEY)
      .first<{ value: string }>();
    if (!row?.value) return false;
    const expiresAt = Number(String(row.value).split(':').pop());
    return Number.isFinite(expiresAt) && expiresAt > Date.now();
  } catch (error) {
    // Only a provably uninitialized instance (no config table yet, so no
    // restore can be running) reads as "no quiesce". Every other D1
    // failure fails CLOSED: treating a transient read error as "gate
    // open" would let writes land mid-swap and be silently swallowed.
    const message = error instanceof Error ? error.message : String(error);
    if (/no such table:\s*config/i.test(message)) return false;
    return true;
  }
}

/** Thrown when a gated write reaches D1 while a restore quiesce is live. */
export class RestoreQuiesceWriteBlockedError extends Error {
  constructor() {
    super('Instance restore in progress; retry shortly');
    this.name = 'RestoreQuiesceWriteBlockedError';
  }
}

function isMutatingSql(sql: string): boolean {
  // Strip leading comments/parens so the statement keyword decides.
  let text = String(sql || '');
  for (;;) {
    const stripped = text.replace(/^\s*(?:--[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/|\(\s*)/, '');
    if (stripped === text) break;
    text = stripped;
  }
  if (/^\s*(?:insert|update|delete|replace|create|drop|alter|reindex)\b/i.test(text)) return true;
  // CTE-prefixed writes: WITH ... INSERT/UPDATE/DELETE. A plain SELECT
  // whose literals merely mention those words stays a read.
  if (/^\s*with\b/i.test(text)) {
    return /\b(?:insert\s+into|replace\s+into|delete\s+from|update\s+[A-Za-z_"])/i.test(text);
  }
  return false;
}

const GATED_STATEMENT_ORIGINAL = Symbol('restore-quiesce-gated-statement');

/**
 * Wrap a D1 handle so every mutating statement re-checks the restore
 * quiesce immediately before it executes.
 *
 * The router's entry check alone cannot stop a request that entered
 * before the quiesce was acquired and then does slow work (body upload,
 * crypto, remote calls) before its first write: that write would land
 * after the table swap and resurrect pre-restore rows into the restored
 * instance. Checking at the write itself closes the window to the gap
 * between this SELECT and the statement — and the lease is acquired
 * long before the swap (staging happens under it), so any write that
 * starts after acquisition is refused, never swallowed.
 *
 * Reads pass through untouched. The restore endpoints themselves must
 * NOT use the gated handle (they own the lease). The check itself is
 * cached for 1s per database (see isRestoreQuiesceActive): one config
 * SELECT per mutating statement made login take 17s over remote D1.
 */
const gatedDbCache = new WeakMap<D1Database, D1Database>();

export function gateD1WritesDuringRestoreQuiesce(db: D1Database): D1Database {
  if (!db) return db;
  // Stable wrapper identity per database: downstream per-DB caches
  // (table-ready flags, schema state) must not reset every request.
  const cached = gatedDbCache.get(db);
  if (cached) return cached;
  const assertWriteAllowed = async (): Promise<void> => {
    if (await isRestoreQuiesceActive(db)) {
      throw new RestoreQuiesceWriteBlockedError();
    }
  };
  const wrapStatement = (statement: D1PreparedStatement, mutating: boolean): D1PreparedStatement => {
    const wrapped: Record<string | symbol, unknown> = {
      [GATED_STATEMENT_ORIGINAL]: statement,
      __restoreQuiesceMutating: mutating,
      bind: (...values: unknown[]) =>
        wrapStatement((statement as any).bind(...values), mutating),
    };
    for (const method of ['run', 'first', 'all', 'raw'] as const) {
      wrapped[method] = async (...args: unknown[]) => {
        if (mutating) await assertWriteAllowed();
        return (statement as any)[method](...args);
      };
    }
    return wrapped as unknown as D1PreparedStatement;
  };
  const unwrapStatement = (statement: D1PreparedStatement): D1PreparedStatement =>
    (statement as any)[GATED_STATEMENT_ORIGINAL] ?? statement;
  const isGatedMutating = (statement: D1PreparedStatement): boolean =>
    Boolean((statement as any).__restoreQuiesceMutating);

  const gatedPrepare = (sql: string): D1PreparedStatement =>
    wrapStatement(db.prepare(sql), isMutatingSql(sql));
  const gatedBatch = async (statements: D1PreparedStatement[]): Promise<unknown> => {
    if (statements.some(isGatedMutating)) await assertWriteAllowed();
    return (db as any).batch(statements.map(unwrapStatement));
  };

  const gated = new Proxy(db, {
    get(target, prop) {
      if (prop === 'prepare') return gatedPrepare;
      if (prop === 'batch') return gatedBatch;
      if (prop === 'exec') {
        return async (sql: string) => {
          if (isMutatingSql(sql) || /;\s*(?:insert|update|delete|replace|create|drop|alter)\b/i.test(sql)) {
            await assertWriteAllowed();
          }
          return (target as any).exec(sql);
        };
      }
      if (prop === 'withSession') {
        return (...args: unknown[]) => {
          const session = (target as any).withSession(...args);
          return new Proxy(session, {
            get(sessionTarget, sessionProp) {
              if (sessionProp === 'prepare') {
                return (sql: string) =>
                  wrapStatement(sessionTarget.prepare(sql), isMutatingSql(sql));
              }
              if (sessionProp === 'batch') {
                return async (statements: D1PreparedStatement[]) => {
                  if (statements.some(isGatedMutating)) await assertWriteAllowed();
                  return sessionTarget.batch(statements.map(unwrapStatement));
                };
              }
              const value = Reflect.get(sessionTarget, sessionProp, sessionTarget);
              return typeof value === 'function' ? value.bind(sessionTarget) : value;
            },
          });
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  gatedDbCache.set(db, gated);
  return gated;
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
  return { token, stagingPrefix: `restore-staging/${token}/`, lastRenewedAt: now, acquiredAt: now };
}

export async function renewRestoreQuiesce(db: D1Database, quiesce: RestoreQuiesce, force = false): Promise<void> {
  if (quiesce.heartbeatError) throw quiesce.heartbeatError;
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

/**
 * For cron/maintenance callers (deep360 #9): refuse to start — and,
 * when called between batches, to continue — destructive purge work
 * while a restore quiesce is live. Checking once at cron start is not
 * enough: a restore can begin mid-purge and the purge would delete
 * rows/blobs the restore just swapped in. Callers must await this
 * immediately before each delete batch.
 */
export async function assertRestoreQuiesceInactive(db: D1Database, operation = 'maintenance purge'): Promise<void> {
  if (await isRestoreQuiesceActive(db)) {
    throw new RestoreQuiesceWriteBlockedError();
  }
  void operation;
}

export const RESTORE_QUIESCE_HEARTBEAT_MS = 60 * 1000;

/**
 * Quiesce heartbeat (deep360 #6): checkpoint renewals only run between
 * steps, so one long step (a 100 MiB promotion put, orphan cleanup,
 * the swap batch) could outlive the 10-minute lease and reopen the
 * write gate mid-restore. The interval renews during long awaits; a
 * renewal failure is recorded on the quiesce and rethrown by the next
 * checkpoint renewal instead of silently letting the gate lapse.
 * Returns the stop function; call it before releasing the lease.
 */
export function startRestoreQuiesceHeartbeat(
  db: D1Database,
  quiesce: RestoreQuiesce,
  intervalMs: number = RESTORE_QUIESCE_HEARTBEAT_MS
): () => void {
  const timer = setInterval(() => {
    void renewRestoreQuiesce(db, quiesce, true).catch((error) => {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes('quiesce lease was lost')) {
        quiesce.heartbeatError = error instanceof Error ? error : new Error(message);
      } else {
        // Transient D1 failure: the lease still has minutes left and
        // the next heartbeat retries; only a lost lease is fatal.
        console.warn('Restore quiesce heartbeat renewal failed; will retry', { error: message });
      }
    });
  }, Math.max(10, intervalMs));
  // Node test processes must not be kept alive by the heartbeat.
  (timer as unknown as { unref?: () => void }).unref?.();
  return () => clearInterval(timer);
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
  // deep4560: a write admitted on a cached "not quiesced" answer
  // (1s TTL) just before acquisition must land before the swap, not
  // be silently overwritten by it. Staging normally far exceeds 1s;
  // only a tiny archive can reach here inside the window.
  const falseCacheRemainingMs = quiesce.acquiredAt + QUIESCE_CACHE_TTL_MS - Date.now();
  if (falseCacheRemainingMs > 0) {
    await new Promise((resolve) => setTimeout(resolve, falseCacheRemainingMs));
  }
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
    if (object.size !== staged.size) {
      throw new Error(`Staged attachment blob size mismatch: ${staged.stagedKey}`);
    }
    await putBlobObject(env, staged.liveKey, object.body, {
      size: staged.size,
      contentType: 'application/octet-stream',
    });
  }
}

/**
 * deep49440 C4: per-blob delete failures are collected and
 * returned (count + first message) instead of swallowed, so
 * post-promotion callers can surface them as warnings; the
 * callers' own .catch could never fire while this swallowed
 * internally. Every blob is still attempted. Pre-swap failure
 * cleanup ignores the return, preserving the original error.
 */
async function deleteStagedBlobs(
  env: Env, stagedBlobs: StagedBlob[], quiesce?: RestoreQuiesce
): Promise<{ failures: number; firstError: string | null }> {
  let failures = 0;
  let firstError: string | null = null;
  for (const staged of stagedBlobs) {
    if (quiesce) await renewRestoreQuiesce(env.DB, quiesce).catch(() => undefined);
    await deleteBlobObject(env, staged.stagedKey).catch((error) => {
      failures += 1;
      firstError ??= error instanceof Error ? error.message : String(error);
    });
  }
  return { failures, firstError };
}

/**
 * Pending-promotion record: written when the database swap committed but
 * attachment promotion failed. It names the staged blobs (kept, not
 * deleted) so a re-run can retrieve any attachment whose original source
 * is no longer reachable, and so the staged copies can be cleaned up
 * once a re-run completes. The row is not a backup config key, so it is
 * never exported; a re-run reads it before its own swap replaces config.
 */
const RESTORE_PENDING_PROMOTION_CONFIG_KEY = 'restore.pending-promotion.v1';
// deep360 #8: the record used to be a single config row that read-back
// voided above 10,000 blobs, whose write errors were swallowed, and
// which the next failed restore overwrote — each silently losing the
// only pointer to staged attachment copies. It is now sharded across
// config rows (2,000 blobs per shard, main row carries the shard
// count), merged with any previous record instead of replacing it,
// and write failures are reported to the caller, never swallowed.
const PENDING_PROMOTION_SHARD_SIZE = 2_000;
const PENDING_PROMOTION_MAX_BLOBS = 200_000;
const PENDING_PROMOTION_MAX_SHARDS = Math.ceil(PENDING_PROMOTION_MAX_BLOBS / PENDING_PROMOTION_SHARD_SIZE);

export interface PendingPromotion {
  stagingPrefix: string;
  stagedBlobs: StagedBlob[];
}

function parsePendingStagedBlobs(raw: unknown): StagedBlob[] | null {
  if (!Array.isArray(raw) || raw.length > PENDING_PROMOTION_MAX_BLOBS) return null;
  const stagedBlobs: StagedBlob[] = [];
  for (const item of raw) {
    const stagedKey = String((item as StagedBlob)?.stagedKey || '');
    const liveKey = String((item as StagedBlob)?.liveKey || '');
    const size = (item as StagedBlob)?.size; // deep1080: no coercion
    // Merged records span several staging prefixes; each staged key
    // must still be a restore-staging key, never an arbitrary blob.
    if (!/^restore-staging\/[A-Za-z0-9-]+\//.test(stagedKey) || stagedKey.length > 512) return null;
    // deep2520: liveKey must be exactly an attachment key
    // (<cipherId>/<attachmentId>) or a Send file key
    // (sends/<sendId>/<fileId>) with safe segments, and the staged
    // key must be that live key under a staging prefix. Promotion
    // writes staged bytes to liveKey, so a crafted record must not
    // aim it at an arbitrary blob key.
    // deep25440 E3: segment rule identical to the blob store
    // (assertBlobKeySegment): alphanumeric first char, <=128 chars,
    // no '..' — a looser record could name a live key promotion
    // can never write.
    const segmentOk = (segment: string) =>
      /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(segment) && !segment.includes('..');
    const liveParts = liveKey.split('/');
    const liveKeyShapeOk = (liveParts.length === 2 && liveParts.every(segmentOk))
      || (liveParts.length === 3 && liveParts[0] === 'sends' && liveParts.slice(1).every(segmentOk));
    if (!liveKeyShapeOk || liveKey.length > 512) return null;
    if (!stagedKey.endsWith(`/${liveKey}`)) return null;
    if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) return null;
    stagedBlobs.push({ stagedKey, liveKey, size });
  }
  return stagedBlobs;
}

export async function readPendingPromotion(db: D1Database): Promise<PendingPromotion | null> {
  try {
    const row = await db
      .prepare('SELECT value FROM config WHERE key = ?')
      .bind(RESTORE_PENDING_PROMOTION_CONFIG_KEY)
      .first<{ value: string }>();
    if (!row?.value) return null;
    const parsed = JSON.parse(row.value) as Partial<PendingPromotion> & { shards?: unknown };
    const stagingPrefix = String(parsed.stagingPrefix || '');
    if (!/^restore-staging\/[A-Za-z0-9-]+\/$/.test(stagingPrefix)) {
      console.warn('Pending-promotion record is malformed and cannot be used');
      return null;
    }
    if (Array.isArray(parsed.stagedBlobs)) {
      // Legacy single-row record.
      const stagedBlobs = parsePendingStagedBlobs(parsed.stagedBlobs);
      if (!stagedBlobs) console.warn('Pending-promotion record is malformed and cannot be used');
      return stagedBlobs ? { stagingPrefix, stagedBlobs } : null;
    }
    const shardCount = Number(parsed.shards);
    if (!Number.isSafeInteger(shardCount) || shardCount < 1 || shardCount > PENDING_PROMOTION_MAX_SHARDS) {
      console.warn('Pending-promotion record has an invalid shard count and cannot be used');
      return null;
    }
    const stagedBlobs: StagedBlob[] = [];
    for (let i = 0; i < shardCount; i += 1) {
      const shard = await db
        .prepare('SELECT value FROM config WHERE key = ?')
        .bind(`${RESTORE_PENDING_PROMOTION_CONFIG_KEY}.${i}`)
        .first<{ value: string }>();
      const blobs = shard?.value ? parsePendingStagedBlobs(JSON.parse(shard.value)) : null;
      if (!blobs) {
        console.warn('Pending-promotion shard is missing/malformed; record cannot be used', { shard: i });
        return null;
      }
      stagedBlobs.push(...blobs);
      if (stagedBlobs.length > PENDING_PROMOTION_MAX_BLOBS) return null;
    }
    return { stagingPrefix, stagedBlobs };
  } catch (error) {
    console.warn('Pending-promotion record could not be read', {
      error: error instanceof Error ? error.message : String(error),
    });
    return null;
  }
}

/**
 * Persist the pending-promotion record, merged with any previous one
 * (a second failed restore must not erase the first attempt's staged
 * copies). Returns an error message on failure instead of swallowing
 * it: the caller surfaces it, because without this record the staged
 * blobs are only findable by their staging prefix.
 */
export async function writePendingPromotion(
  db: D1Database,
  quiesce: RestoreQuiesce,
  stagedBlobs: StagedBlob[],
  previous?: PendingPromotion | null,
  // closeout3: pre-swap writes also land in the shadow config so
  // the record survives the table swap itself.
  table: string = 'config'
): Promise<string | null> {
  const merged = new Map<string, StagedBlob>();
  for (const staged of previous?.stagedBlobs || []) merged.set(staged.liveKey, staged);
  for (const staged of stagedBlobs) merged.set(staged.liveKey, staged);
  const all = Array.from(merged.values());
  if (!all.length) return null;
  if (all.length > PENDING_PROMOTION_MAX_BLOBS) {
    return `pending-promotion record exceeds ${PENDING_PROMOTION_MAX_BLOBS} staged blobs; staged copies remain under ${quiesce.stagingPrefix}`;
  }
  const shards: StagedBlob[][] = [];
  for (let i = 0; i < all.length; i += PENDING_PROMOTION_SHARD_SIZE) {
    shards.push(all.slice(i, i + PENDING_PROMOTION_SHARD_SIZE));
  }
  let lastError: string | null = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      // Shards + main row in one batch (D1 batch is transactional):
      // sequential writes let a crash leave the old main row pointing
      // at a mixed old/new shard set. Bounded: at most
      // PENDING_PROMOTION_MAX_SHARDS (100) shard statements + main row.
      const statements = shards.map((shard, i) => db
        .prepare(`INSERT INTO ${table}(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
        .bind(`${RESTORE_PENDING_PROMOTION_CONFIG_KEY}.${i}`, JSON.stringify(shard)));
      statements.push(db
        .prepare(`INSERT INTO ${table}(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
        .bind(RESTORE_PENDING_PROMOTION_CONFIG_KEY, JSON.stringify({
          stagingPrefix: quiesce.stagingPrefix,
          shards: shards.length,
          total: all.length,
        })));
      await db.batch(statements);
      return null;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
  }
  console.error('Pending-promotion record could not be written', { error: lastError });
  return `pending-promotion record could not be written (${lastError}); staged copies remain under ${quiesce.stagingPrefix}`;
}

/** Delete the pending-promotion record (main + shards) from a config table. */
export async function deletePendingPromotion(
  db: D1Database, table: string = 'config'
): Promise<void> {
  await db.prepare(
    `DELETE FROM ${table === 'config' ? 'config' : 'config__restore'} WHERE key = ? OR key LIKE ?`
  ).bind(RESTORE_PENDING_PROMOTION_CONFIG_KEY,
    `${RESTORE_PENDING_PROMOTION_CONFIG_KEY}.%`).run();
}

/**
 * closeout3: pre-write the pending-promotion record BEFORE the swap
 * (live config + shadow config, so it survives the swap), instead
 * of only writing it in the post-swap failure catch — a DO death
 * mid-promotion previously left staged blobs with no record at
 * all. Returns an error message on failure (caller aborts pre-swap,
 * staged copies are cleaned up and any previous record restored).
 */
async function preWritePendingPromotion(
  db: D1Database,
  quiesce: RestoreQuiesce,
  stagedBlobs: StagedBlob[],
  previous: PendingPromotion | null
): Promise<string | null> {
  if (!stagedBlobs.length && !previous?.stagedBlobs.length) return null;
  const liveError = await writePendingPromotion(db, quiesce, stagedBlobs, previous);
  if (liveError) return liveError;
  return writePendingPromotion(
    db, quiesce, stagedBlobs, previous, shadowTableName('config'));
}

/** Undo a pre-write after a pre-swap failure: restore the previous record. */
async function rollbackPreWrittenPendingPromotion(
  db: D1Database,
  quiesce: RestoreQuiesce,
  previous: PendingPromotion | null
): Promise<void> {
  try {
    await deletePendingPromotion(db);
    if (previous?.stagedBlobs.length) {
      await writePendingPromotion(db, quiesce, [], previous);
    }
  } catch { /* best-effort; staged cleanup still proceeds */ }
}

/** liveKey -> stagedKey map a re-run may retrieve attachments from. */
function pendingPromotionFallback(pending: PendingPromotion | null): Map<string, string> {
  const fallback = new Map<string, string>();
  for (const staged of pending?.stagedBlobs || []) {
    fallback.set(staged.liveKey, staged.stagedKey);
  }
  return fallback;
}

async function loadPendingStagedBytes(
  env: Env,
  fallback: Map<string, string>,
  liveKey: string,
  expectedSize: number
): Promise<Uint8Array | null> {
  const stagedKey = fallback.get(liveKey);
  if (!stagedKey) return null;
  if (!Number.isSafeInteger(expectedSize) || expectedSize < 0) return null;
  const object = await getBlobObject(env, stagedKey).catch(() => null);
  if (!object?.body) return null;
  // Compare the recorded size before buffering the body — a swapped
  // oversized staged blob must not be read into memory. expectedSize
  // 0 means the attachment row is exactly empty, not "any size".
  if (object.size > 0 && object.size !== expectedSize) {
    await object.body.cancel?.().catch(() => undefined);
    return null;
  }
  // Read at most expectedSize + 1 bytes: the recorded size can lie
  // (or be 0 for unknown), and one extra byte already proves this is
  // not the exact blob the row being restored expects.
  const reader = object.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total <= expectedSize) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > expectedSize) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (total !== expectedSize) return null;
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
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
// whole-instance restore must therefore clear the live ones once
// promotion succeeds: otherwise a signer, pinned signer, or recovery public key set
// after the archive was taken (e.g. by whoever the restore is rolling
// back from) silently survives into the restored instance. After the
// restore the admin re-registers the recovery public key and re-pins /
// regenerates the signer explicitly — fail-closed instead of inherited.
const BACKUP_TRUST_ANCHOR_TABLES = [
  'backup_signer_key',
  // deep25440 E4: clear the v2 signer table with the v1 anchor.
  'backup_signer_key_v2',
  'backup_signer_slh_key',
  'backup_trusted_signer_keys',
  'backup_public_keys',
] as const;

/**
 * Clear the live backup trust anchors. This runs only AFTER staged-blob
 * promotion succeeds (still under the quiesce gate), never inside the
 * swap batch: if promotion fails, the signer/pins must still be there so
 * re-running the restore can verify the archive signature and finish.
 * Clearing them in the swap made a failed promotion unrecoverable —
 * every re-run was rejected for lack of a trusted signer.
 */
async function clearBackupTrustAnchors(env: Env): Promise<void> {
  const db = env.DB;
  // deep2160: tombstone every anchor (epoch+1, subject '') BEFORE
  // deleting rows, so a replayed pre-restore anchor row no longer
  // matches the recorded state and cannot resurrect trust.
  await tombstoneAllBackupTrustAnchors(env);
  // The anchor tables are created lazily and may not exist on a fresh
  // instance; only delete from the ones present.
  const existing = await db
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${BACKUP_TRUST_ANCHOR_TABLES.map(() => '?').join(', ')})`
    )
    .bind(...BACKUP_TRUST_ANCHOR_TABLES)
    .all<{ name: string }>();
  const existingNames = new Set((existing.results || []).map((row) => String(row.name || '')));
  const statements = BACKUP_TRUST_ANCHOR_TABLES
    .filter((table) => existingNames.has(table))
    .map((table) => db.prepare(`DELETE FROM ${table}`));
  if (statements.length) await db.batch(statements);
}

async function backupTrustAnchorsCleared(db: D1Database): Promise<boolean> {
  for (const table of BACKUP_TRUST_ANCHOR_TABLES) {
    try {
      const row = await db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).first<{ count: number }>();
      if (Number(row?.count || 0) > 0) return false;
    } catch (error) {
      if (/no such table/i.test(error instanceof Error ? error.message : String(error))) continue;
      throw error;
    }
  }
  return true;
}

/**
 * Clear trust anchors with uncertain-commit handling (deep360 #7): a
 * batch that cleared the anchors but reported an error must not be
 * treated as "promotion failed, re-run" — the signer is gone, so the
 * re-run could never verify the archive and the restore would be
 * stuck. Probe after an error; success is anchors actually empty.
 */
async function clearBackupTrustAnchorsVerified(env: Env): Promise<void> {
  try {
    await clearBackupTrustAnchors(env);
  } catch {
    // One retry: a transient D1 failure should not strand the restore
    // after promotion already succeeded. Tombstone-first makes the
    // retry safe even when the first attempt actually committed but
    // reported an error (epoch bumps again, delete is a no-op) — and
    // unlike the old empty-rows probe, a tombstone failure can never
    // be mistaken for success just because the rows are gone.
    await clearBackupTrustAnchors(env);
  }
  if (!await backupTrustAnchorsCleared(env.DB)) {
    throw new Error('Backup trust anchors could not be cleared after restore');
  }
}

/** True when the live config carries this restore's swap marker. */
async function restoreSwapCommitted(db: D1Database, quiesce: RestoreQuiesce): Promise<boolean> {
  try {
    // deep49440 G5: primary-anchored, like the quiesce read — a
    // lagging replica missing the marker would report "not
    // committed" for a swap that did commit.
    const row = await primaryConsistentDb(db)
      .prepare('SELECT value FROM config WHERE key = ?')
      .bind(RESTORE_SWAP_MARKER_CONFIG_KEY)
      .first<{ value: string }>();
    return row?.value === quiesce.token;
  } catch {
    return false;
  }
}

/**
 * Swap with uncertain-commit probe: if the batch throws but the
 * marker is live, the swap committed and the caller must continue to
 * promotion (never delete staged blobs as if nothing happened).
 */
async function swapShadowTablesVerified(db: D1Database, quiesce: RestoreQuiesce): Promise<void> {
  try {
    await swapShadowTablesIntoPlace(db);
  } catch (error) {
    if (await restoreSwapCommitted(db, quiesce)) {
      console.warn('Restore swap batch reported an error but the swap committed; continuing to promotion', {
        error: error instanceof Error ? error.message : String(error),
      });
      return;
    }
    throw error;
  }
}

async function swapShadowTablesIntoPlace(db: D1Database): Promise<void> {
  const statements: D1PreparedStatement[] = [];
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

/**
 * deep31440: phase marker for restore failures BEFORE the swap
 * committed. The DO runner passes error messages through, so the
 * handler can tell a pre-swap failure (daily restores quota is
 * refunded — nothing was restored) from a post-swap one (quota
 * stands). The marker is stripped before the message reaches the
 * user. Only this module (and the backup wrappers' pre-import
 * steps) may mint it; archive-controlled text is never marked.
 */
export const RESTORE_PRE_SWAP_MARKER = '[restore-phase:pre-swap] ';

export function markRestorePreSwapError(error: unknown): Error {
  const message = error instanceof Error ? error.message : String(error);
  return new Error(
    message.startsWith(RESTORE_PRE_SWAP_MARKER) ? message : RESTORE_PRE_SWAP_MARKER + message);
}

export function isRestorePreSwapErrorMessage(message: string): boolean {
  return message.startsWith(RESTORE_PRE_SWAP_MARKER);
}

export function stripRestorePreSwapMarker(message: string): string {
  return message.startsWith(RESTORE_PRE_SWAP_MARKER)
    ? message.slice(RESTORE_PRE_SWAP_MARKER.length)
    : message;
}

/**
 * deep31440: every successful restore clears the backup trust
 * anchors and does not restore backup destination settings; say
 * so on the result (and therefore the audit) instead of leaving
 * the operator to discover it at the next backup.
 */
export const RESTORE_TRUST_ANCHOR_WIPE_WARNING =
  'Backup trust anchors were cleared and backup destination settings were not restored: ' +
  'before the next backup, re-register the recovery key, re-pin/regenerate the backup signer, ' +
  'and re-enter backup destinations.';

// Exported for the deep18240 regression test; swap-internal.
export function buildResetImportTargetStatements(db: D1Database): D1PreparedStatement[] {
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
// deep18240: the swap batch likewise clears backup-key PoP
// challenges — a pre-restore challenge bound to the old admin id
// must not be consumable to register a recovery key afterwards.
    'DELETE FROM auth_requests',
    // deep18240: pre-restore backup-key PoP challenges must not
    // survive the swap (consumable to register a recovery key
    // into the restored instance). The table is created lazily
    // and may not exist yet; create-then-delete in the same batch
    // keeps a missing table from failing the whole swap. Schema
    // matches ensureBackupKeyPopChallengeTable in backup-v4.ts.
    'CREATE TABLE IF NOT EXISTS backup_key_pop_challenges (' +
      'challenge_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, ' +
      'key_id TEXT NOT NULL, challenge_hash TEXT NOT NULL, ' +
      'expires_at INTEGER NOT NULL, created_at TEXT NOT NULL)',
    'DELETE FROM backup_key_pop_challenges',
    // deep840: pre-restore passkey challenges must not survive the swap.
    'DELETE FROM webauthn_challenges',
    'DELETE FROM devices',
    'DELETE FROM invites',
    // deep31440: user-bound auth runtime state of the pre-restore
    // instance must not survive into the restored one: live refresh
    // tokens would keep old sessions valid, and the replay guards
    // (used refresh / TOTP / user-verification tokens) reference
    // users being swapped out. Audit logs, rate limits and used
    // attachment-download tokens stay: audit/rate-limit history is
    // instance history and download-token replay protection must
    // outlive the swap. (The derived vault-usage counter is
    // cleared at the end of this list — see deep37440 G-ML2.)
    'DELETE FROM used_refresh_tokens',
    'DELETE FROM refresh_tokens',
    'DELETE FROM totp_login_replays',
    'DELETE FROM used_user_verification_tokens',
    'DELETE FROM users',
    'DELETE FROM config',
    // deep37440 G-ML2: derived vault-usage counters must not carry
    // residue into the restored instance. The vault-row deletes
    // above already fired the AFTER DELETE triggers debiting the
    // counter, so clearing it here — after those deletes, before
    // the restored rows insert and credit it via the AFTER INSERT
    // triggers — removes only drift/residue (e.g. a pre-restore
    // user absent from the backup, or a counter that had drifted
    // high) without double-counting: restored rows credit from
    // zero exactly once. Create-then-delete keeps a database
    // predating the counter table from failing the whole swap.
    'CREATE TABLE IF NOT EXISTS user_vault_usage (user_id TEXT PRIMARY KEY, bytes INTEGER NOT NULL DEFAULT 0, cipher_rows INTEGER NOT NULL DEFAULT 0, folder_rows INTEGER NOT NULL DEFAULT 0, send_rows INTEGER NOT NULL DEFAULT 0, domain_rows INTEGER NOT NULL DEFAULT 0)',
    'DELETE FROM user_vault_usage',
    // deep49440 G1: same for the instance file-usage singleton.
    // The attachment/Send deletes above fired the AFTER DELETE
    // triggers debiting it (clamped at zero), so resetting here —
    // after those deletes, before the restored rows insert and
    // credit it via the AFTER INSERT triggers — removes only
    // drift/residue without double-counting. REPLACE (not UPDATE)
    // also recreates a lost singleton and never trips the
    // instance_files_limit BEFORE UPDATE trigger. Create-then-
    // replace keeps a database predating the table from failing
    // the whole swap.
    'CREATE TABLE IF NOT EXISTS instance_file_usage (id INTEGER PRIMARY KEY CHECK(id = 1), bytes INTEGER NOT NULL, objects INTEGER NOT NULL)',
    'INSERT OR REPLACE INTO instance_file_usage(id, bytes, objects) VALUES(1, 0, 0)',
  ].map((sql) => db.prepare(sql));
}

async function collectCurrentBlobKeys(db: D1Database): Promise<Set<string>> {
  const keys = new Set<string>();
  // deep3600: LEFT JOIN, not INNER — an attachment row whose cipher
  // is already gone still owns a blob, and overwrite-restore orphan
  // cleanup must collect its key or the object leaks forever.
  const attachmentRows = await queryRows(
    db,
    `SELECT a.id, a.cipher_id
     FROM attachments a
     LEFT JOIN ciphers c ON c.id = a.cipher_id`
  );
  for (const row of attachmentRows) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) continue;
    try {
      keys.add(getAttachmentObjectKey(cipherId, attachmentId));
    } catch {
      // Same as the send branch below: a row whose ids cannot form a
      // valid blob key has no reachable object to clean up, and must
      // not abort collection (or the whole overwrite restore).
      continue;
    }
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
  warnings: string[];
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
  _userRows: SqlRow[],
  quiesce?: RestoreQuiesce
): Promise<SqlRow[]> {
  let nextConfigRows = cloneRows(configRows || []).filter(
    (row) => isBackupConfigKey(String(row.key || ''))
  );
  // deep2640: export never writes backup.settings (provider
  // credentials are re-entered after restore), so an archive
  // carrying the row is foreign/legacy — never seed destinations
  // from it, plaintext or decryptable envelope alike. Audit-log
  // settings likewise stay with the receiving instance (an archive
  // must not shrink retention so logs vanish faster).
  nextConfigRows = nextConfigRows.filter((row) => {
    const key = String(row.key || '').trim();
    return key !== BACKUP_SETTINGS_CONFIG_KEY && key !== 'audit.logs.settings.v1';
  });
  nextConfigRows = upsertConfigRow(nextConfigRows, 'registered', 'true');
  // Carry remote-attachment-index anti-rollback state across the swap:
  // clearing it would let an older signed index replay after restore.
  try {
    // deep3000: the receiving instance's audit-log settings row is
    // carried across the swap (the archive's row is filtered above);
    // dropping it silently reset retention to the default.
    const auditRows = await queryRows(
      env.DB,
      "SELECT key, value FROM config WHERE key = 'audit.logs.settings.v1'"
    );
    for (const row of auditRows) {
      nextConfigRows = upsertConfigRow(nextConfigRows, String(row.key), String(row.value));
    }
    const stateRows = await queryRows(
      env.DB,
      "SELECT key, value FROM config WHERE key LIKE 'backup.remote-attachment-index-state.v1.%'"
    );
    for (const row of stateRows) {
      nextConfigRows = upsertConfigRow(nextConfigRows, String(row.key), String(row.value));
    }
  } catch (error) {
    // deep5280: only a missing config table (fresh instance) means
    // nothing to carry. Any other read failure used to swallow the
    // anti-rollback state (and audit settings) silently, so the
    // restore swapped in a config that lets an older signed remote
    // index replay. Fail the restore instead; nothing has swapped
    // yet at this point.
    const message = error instanceof Error ? error.message : String(error);
    if (!/no such table: config/i.test(message)) throw error;
  }
  if (quiesce) {
    // Carry the quiesce lease across the table swap so the write gate stays
    // up until staged blobs are promoted; released explicitly afterwards.
    nextConfigRows = upsertConfigRow(
      nextConfigRows,
      RESTORE_QUIESCE_CONFIG_KEY,
      restoreQuiesceValue(quiesce.token, Date.now() + RESTORE_QUIESCE_LEASE_MS)
    );
    // Swap-commit marker (deep360 #7): only the shadow config carries
    // this token, so after an uncertain swap-batch outcome the live
    // config proves whether the swap committed. Without it, a batch
    // that committed but reported an error was treated as "not
    // swapped" and the staged blobs were deleted under a restored DB.
    nextConfigRows = upsertConfigRow(
      nextConfigRows,
      RESTORE_SWAP_MARKER_CONFIG_KEY,
      quiesce.token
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

// deep5040: a prepared payload that drops attachment rows (KV
// oversize / no blob storage / remote unavailable) must carry a
// matching manifest tableCounts.attachments, or the post-prepare
// validateBackupPayloadContents table-count check kills the whole
// restore for rows that were deliberately skipped.
function withPreparedAttachments(payload: BackupPayload, attachments: SqlRow[]): BackupPayload {
  return {
    ...payload,
    manifest: {
      ...payload.manifest,
      tableCounts: {
        ...(payload.manifest.tableCounts || {}),
        attachments: attachments.length,
      },
    },
    db: {
      ...payload.db,
      attachments,
    },
  };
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
      const path = `attachments/${cipherId}/${attachmentId}.bin`;
      return {
        kind: 'attachment' as const,
        path,
        // deep49440 C5: report the inline bytes actually present,
        // not the declared row size.
        sizeBytes: files[path]?.byteLength ?? (Number(row.size || 0) || 0),
      };
    });

    const result = {
      payload: withPreparedAttachments(payload, []),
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

  const nextPayload: BackupPayload = withPreparedAttachments(payload, nextAttachments);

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
  // deep1440: chunk shadow-table inserts so a large restore does not
  // hand D1 one unbounded batch. Shadow tables are validated by
  // count before the swap, so a mid-way failure still aborts safely.
  const CHUNK = 100;
  for (let i = 0; i < statements.length; i += CHUNK) {
    try {
      await db.batch(statements.slice(i, i + CHUNK));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(`Restore insert failed for ${table}: ${message}`);
    }
  }
}

function legacySizeOnlyWarning(count: number): string {
  return `${count} external attachment blob(s) were restored with size-only verification: ` +
    'the signed manifest of this legacy archive carries no attachment SHA-256, so a same-size replacement ' +
    'blob on the backup destination would not have been detected';
}

export async function restoreBlobFiles(
  env: Env,
  db: BackupPayload['db'],
  files: Record<string, Uint8Array>,
  quiesce: RestoreQuiesce,
  pendingFallback: Map<string, string> = new Map(),
  manifest?: BackupPayload['manifest']
): Promise<AttachmentRestoreResult> {
  const restoredAttachments: SqlRow[] = [];
  const stagedBlobs: StagedBlob[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];
  let recoveredFromPending = 0;
  // Legacy external blobs merged inline (recovery CLI) carry the same
  // size-only downgrade as the remote path: count and warn identically
  // instead of restoring them silently.
  const manifestLookup = manifest ? buildAttachmentBlobLookup(manifest) : null;
  let legacySizeOnlyCount = 0;

  for (const row of db.attachments || []) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) continue;
    const key = `attachments/${cipherId}/${attachmentId}.bin`;
    let bytes = files[key];
    if (!bytes) {
      // Re-run after a failed promotion: retrieve the staged copy from
      // the previous attempt when this archive no longer carries it.
      const pendingBytes = await loadPendingStagedBytes(
        env, pendingFallback, getAttachmentObjectKey(cipherId, attachmentId), Number(row.size || 0) || 0);
      if (pendingBytes) {
        bytes = pendingBytes;
        recoveredFromPending += 1;
      }
    }
    if (!bytes) {
      skippedItems.push({
        kind: 'attachment',
        path: key,
        sizeBytes: Number(row.size || 0) || 0,
      });
      continue;
    }
    // deep1200: re-verify size and (when the signed manifest carries
    // one) SHA-256 at restore time, like the remote path. Payload
    // validation checked inline bytes earlier, but pending-staged
    // fallback bytes were only size-checked (and not at all for a
    // zero-size row), so a swapped staged blob restored silently.
    if (bytes.byteLength !== Number(row.size)) {
      throw new Error(`Backup attachment size does not match metadata: ${key}`);
    }
    const manifestRef = manifestLookup?.get(`${cipherId}/${attachmentId}`);
    if (manifestRef?.sha256Hex) {
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      const actual = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (actual !== manifestRef.sha256Hex.toLowerCase()) {
        throw new Error(`Backup attachment content does not match the signed manifest: ${key}`);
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
      const ref = manifestLookup?.get(`${cipherId}/${attachmentId}`);
      if (ref && !ref.sha256Hex) legacySizeOnlyCount += 1;
    } catch (error) {
      if (error instanceof Error && error.message.includes('quiesce lease was lost')) throw error;
      skippedItems.push({
        kind: 'attachment',
        path: key,
        sizeBytes: bytes.byteLength,
      });
    }
  }

  const warnings: string[] = [];
  if (legacySizeOnlyCount) warnings.push(legacySizeOnlyWarning(legacySizeOnlyCount));
  if (recoveredFromPending) {
    warnings.push(
      `${recoveredFromPending} attachment(s) were retrieved from the staged copies of a previous failed restore attempt`);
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
    warnings,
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
  _source: RemoteAttachmentSource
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

    const inlineBytes = files[inlinePath];
    if (inlineBytes) {
      // deep49440 C5: CLI-merged inline blobs bypassed the
      // storage-kind precheck below, so a KV-oversized (or
      // storage-less) inline attachment was kept, failed only at
      // staging, and counted under the generic restore-failed
      // reason. Precheck on the actual byteLength — the declared
      // row/manifest size can understate it — and count the skip
      // here like the external branch.
      if (storageKind === null
        || (storageKind === 'kv' && inlineBytes.byteLength > KV_MAX_OBJECT_BYTES)) {
        skippedItems.push({
          kind: 'attachment', path: inlinePath, sizeBytes: inlineBytes.byteLength,
        });
        continue;
      }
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
    payload: withPreparedAttachments(payload, nextAttachments),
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
  // deep6240: chunk like runInsertBatch — a restore with many failed
  // attachments must not hand D1 one unbounded batch.
  const CHUNK = 100;
  for (let i = 0; i < statements.length; i += CHUNK) {
    await db.batch(statements.slice(i, i + CHUNK));
  }
}

async function restoreRemoteAttachmentFiles(
  env: Env,
  payload: BackupPayload,
  files: Record<string, Uint8Array>,
  source: RemoteAttachmentSource,
  quiesce: RestoreQuiesce,
  pendingFallback: Map<string, string> = new Map()
): Promise<{
  imported: number;
  skipped: BackupImportSkipSummary;
  restoredAttachments: SqlRow[];
  stagedBlobs: StagedBlob[];
  warnings: string[];
}> {
  const manifestLookup = buildAttachmentBlobLookup(payload.manifest);
  const restoredAttachments: SqlRow[] = [];
  const stagedBlobs: StagedBlob[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];
  let legacySizeOnlyCount = 0;
  let recoveredFromPending = 0;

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
    let bytes = inlineBytes || (ref ? await source.loadAttachment(ref.blobName) : null);
    if (!bytes) {
      // Re-run after a failed promotion: the staged copy from the
      // previous attempt is a valid source when the remote blob is gone.
      const pendingBytes = await loadPendingStagedBytes(
        env, pendingFallback, getAttachmentObjectKey(cipherId, attachmentId), Number(row.size || 0) || 0);
      if (pendingBytes) {
        bytes = pendingBytes;
        recoveredFromPending += 1;
      }
    }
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
    // could swap the blob bytes without invalidating the signature. The
    // hash is checked however the bytes arrived (downloaded, CLI-merged
    // inline, or pending-staged fallback).
    if (ref?.sha256Hex) {
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      const actual = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (actual !== ref.sha256Hex.toLowerCase()) {
        throw new Error(`Backup attachment content does not match the signed manifest: ${inlinePath}`);
      }
    } else if (ref && !ref.sha256Hex) {
      // Legacy archive: the signed manifest carries no blob hash, so this
      // external blob can only be size-checked. Counted whether the bytes
      // arrived from the destination or were merged inline by the
      // recovery CLI, matching the pre-restore integrity count — the
      // downgrade is surfaced as an explicit warning, never silent.
      legacySizeOnlyCount += 1;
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

  const warnings: string[] = [];
  if (legacySizeOnlyCount) {
    warnings.push(legacySizeOnlyWarning(legacySizeOnlyCount));
  }
  if (recoveredFromPending) {
    warnings.push(
      `${recoveredFromPending} attachment(s) were retrieved from the staged copies of a previous failed restore attempt`);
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
    warnings,
  };
}

async function cleanupOrphanedBlobFiles(
  env: Env, beforeKeys: Set<string>, afterKeys: Set<string>, quiesce?: RestoreQuiesce
): Promise<{ failures: number; firstError: string | null }> {
  const staleKeys = Array.from(beforeKeys).filter((key) => !afterKeys.has(key));
  // deep49440 C4: collect per-blob delete failures and keep
  // deleting the rest; one failure used to abort the remaining
  // orphans and the caller swallowed it, leaving residue with no
  // warning. A lost quiesce lease still aborts (throw) before any
  // further delete.
  let failures = 0;
  let firstError: string | null = null;
  for (const key of staleKeys) {
    // Deleting blobs after the gate lapses could delete a fresh
    // upload that reused the key; renew (and abort on loss) per blob.
    if (quiesce) await renewRestoreQuiesce(env.DB, quiesce);
    await deleteBlobObject(env, key).catch((error) => {
      failures += 1;
      firstError ??= error instanceof Error ? error.message : String(error);
    });
  }
  return { failures, firstError };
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
  const stopHeartbeat = startRestoreQuiesceHeartbeat(env.DB, quiesce);
  const pendingPromotion = await readPendingPromotion(env.DB);
  let stagedBlobs: StagedBlob[] = [];
  let swapped = false;
  let promoted = false;
  let pendingPreWritten = false;
  // deep31440: post-promotion housekeeping failures collect here
  // and ride the success result as warnings.
  const postPromotionWarnings: string[] = [];
  try {
  const parsed = await parseBackupArchive(archiveBytes, env);
  validateBackupPayloadContents(parsed.payload, parsed.files);
  // closeout3: surface the legacy single-signature warning in the
  // restore result instead of discarding it.
  const signatureWarning = await assertPlaintextRestoreSignature(env, parsed.files);
  if (signatureWarning) postPromotionWarnings.push(signatureWarning);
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
    const restored = await restoreBlobFiles(env, db, parsed.files, quiesce, pendingPromotionFallback(pendingPromotion), prepared.payload.manifest);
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
    // closeout3: pre-write the pending-promotion record before the
    // swap (see preWritePendingPromotion); failure aborts pre-swap.
    const preWriteError = await preWritePendingPromotion(
      env.DB, quiesce, stagedBlobs, pendingPromotion);
    if (preWriteError) throw new Error(preWriteError);
    pendingPreWritten = true;
    await refreshRestoreQuiesceForSwap(env.DB, quiesce);
    // Set swapped before the batch: swapShadowTablesVerified only
    // returns on a committed swap (probed via the marker on error),
    // and a throw from it means not committed. If anything between
    // here and promotion throws, staged blobs must be kept.
    swapped = true;
    try {
      await swapShadowTablesVerified(env.DB, quiesce);
    } catch (error) {
      swapped = await restoreSwapCommitted(env.DB, quiesce);
      throw error;
    }
    // Live keys are only overwritten now that the restored database is in
    // place; until promotion finishes the quiesce gate stays up. Renew
    // against the swapped-in lease row, then keep renewing through
    // promotion so the gate cannot lapse mid-promotion.
    await renewRestoreQuiesce(env.DB, quiesce, true);
    await promoteStagedBlobs(env, stagedBlobs, quiesce);
    // deep4560: promotion is done — from here a failure must never be
    // reported as "re-run the restore", because anchor clearing
    // tombstones the signer first and a re-run could no longer verify.
    promoted = true;
    // closeout3: promotion finished; the pre-written record has
    // served its purpose.
    await deletePendingPromotion(env.DB).catch(() => undefined);
    // Trust anchors are cleared only now that promotion succeeded; had
    // promotion failed, the signer/pins would still be present so the
    // restore could be re-run to completion.
    try {
      await clearBackupTrustAnchorsVerified(env);
    } catch (error) {
      // deep31440: the restore HAS completed; report success with
      // a warning (and let the wrapper write its audit) instead of
      // a failure that invites a dangerous re-run.
      postPromotionWarnings.push(
        'Restore completed, but clearing the old backup trust anchors did not finish; ' +
        'do not re-run the restore — reset the backup signer and re-register the recovery key instead: ' +
        (error instanceof Error ? error.message : String(error)));
    }
    await env.DB.prepare('DELETE FROM config WHERE key = ?')
      .bind(RESTORE_SWAP_MARKER_CONFIG_KEY).run().catch(() => undefined);
    // deep49440 C4: delete failures collect into warnings
    // (deleteStagedBlobs returns them; it no longer swallows).
    const stagedDelete = await deleteStagedBlobs(env, stagedBlobs);
    if (stagedDelete.failures) {
      postPromotionWarnings.push(
        `Restore completed, but ${stagedDelete.failures} staged attachment blob(s) ` +
        `could not be deleted: ${stagedDelete.firstError}`);
    }
    stagedBlobs = [];
    if (pendingPromotion) {
      const earlierDelete = await deleteStagedBlobs(env, pendingPromotion.stagedBlobs);
      if (earlierDelete.failures) {
        postPromotionWarnings.push(
          `Restore completed, but ${earlierDelete.failures} earlier staged attachment ` +
          `blob(s) could not be deleted: ${earlierDelete.firstError}`);
      }
    }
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
        // deep49440 C4: orphan-delete failures (and a lease lost
        // mid-cleanup) surface as a warning, not silence.
        const orphanCleanup = await cleanupOrphanedBlobFiles(
          env, previousBlobKeys, nextBlobKeys, quiesce)
          .catch((error) => ({
            failures: 1,
            firstError: error instanceof Error ? error.message : String(error),
          }));
        if (orphanCleanup.failures) {
          postPromotionWarnings.push(
            `Restore completed, but ${orphanCleanup.failures} orphaned pre-restore ` +
            `blob(s) could not be deleted: ${orphanCleanup.firstError}`);
        }
      }
    }

    await Promise.resolve(progress?.({
      source: 'local',
      step: 'local_complete',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_finalize_title',
      stageDetail: 'txt_backup_restore_progress_local_finalize_detail',
      replaceExisting,
      done: true,
      ok: true,
    })).catch(() => undefined);
    return {
      auditActorUserId: (db.users || []).some((row) => String(row.id || '').trim() === actorUserId) ? actorUserId : null,
      result: {
        object: 'instance-backup-import',
        userKeyPreserved: true,
        imported: {
          // Excludes the quiesce lease + swap marker rows carried across.
          config: Math.max(0, (db.config || []).length - 2),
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
          attachments: new Map(
            [...prepared.skipped.items, ...restored.skipped.items]
              .map((item) => [item.path, item] as const)).size,
          items: [...new Map(
            [...prepared.skipped.items, ...restored.skipped.items]
              .map((item) => [item.path, item] as const)).values()],
        },
        warnings: [
          ...parsed.warnings, ...restored.warnings,
          ...postPromotionWarnings, RESTORE_TRUST_ANCHOR_WIPE_WARNING,
        ],
      },
    };
  } catch (error) {
    // Progress reporting is best-effort here: a callback failure must
    // not mask the original error or skip the cleanup below.
    await Promise.resolve(progress?.({
      source: 'local',
      step: 'local_failed',
      fileName,
      stageTitle: 'txt_backup_restore_progress_local_finalize_title',
      stageDetail: 'txt_backup_restore_progress_local_finalize_detail',
      replaceExisting,
      done: true,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    })).catch(() => undefined);
    await resetRestoreArtifacts(env.DB).catch(() => undefined);
    if (!swapped) {
      // Live database and live blobs were never touched; drop the staging
      // copies so a failed restore leaves no residue.
      await deleteStagedBlobs(env, stagedBlobs);
      // closeout3: undo the pre-written record (restore any previous).
      if (pendingPreWritten) {
        await rollbackPreWrittenPendingPromotion(env.DB, quiesce, pendingPromotion);
      }
      throw error;
    }
    // The database swap committed but promotion did not finish: keep the
    // staged blobs (the only copy of the restored attachments), record
    // them for retrieval, and say so explicitly instead of leaving a
    // silent mismatch. Trust anchors were not cleared, so re-running
    // the restore can still verify the signature and complete it.
    if (promoted) {
      // Promotion and anchor clearing already succeeded; a late
      // cleanup/progress failure must not be reported as a failed
      // restore (that would invite a needless, signer-less re-run).
      console.warn('Restore completed but a post-promotion step failed', {
        error: error instanceof Error ? error.message : String(error),
      });
      throw error;
    }
    const pendingError = await writePendingPromotion(env.DB, quiesce, stagedBlobs, pendingPromotion);
    throw new Error(
      `Restore database was swapped in but attachment promotion failed; staged blobs kept under ${quiesce.stagingPrefix} — re-run the restore to finish: ${error instanceof Error ? error.message : String(error)}` +
      (pendingError ? `; WARNING: ${pendingError}` : '')
    );
  }
  } catch (error) {
    // deep31440: anything thrown before the swap committed is a
    // pre-swap failure; mark it so the handler refunds the daily
    // restores quota. Post-swap/promoted errors keep the quota.
    if (!swapped) throw markRestorePreSwapError(error);
    throw error;
  } finally {
    stopHeartbeat();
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
  const stopHeartbeat = startRestoreQuiesceHeartbeat(env.DB, quiesce);
  const pendingPromotion = await readPendingPromotion(env.DB);
  let stagedBlobs: StagedBlob[] = [];
  let swapped = false;
  let promoted = false;
  let pendingPreWritten = false;
  // deep31440: post-promotion housekeeping failures collect here
  // and ride the success result as warnings.
  const postPromotionWarnings: string[] = [];
  try {
  const parsed = await parseBackupArchive(archiveBytes, env, { allowExternalAttachmentBlobs: true });
  // deep3120: validate the ORIGINAL payload before prepare filters
  // anything out — rows prepare would drop (oversized/duplicate
  // attachments) must not smuggle an otherwise-invalid payload
  // (counts, shapes) past validation. The prepared payload is
  // re-validated after filtering as before.
  validateBackupPayloadContents(parsed.payload, parsed.files, { allowExternalAttachmentBlobs: true });
  const preparedRemote = await prepareRemoteAttachmentPayload(env, parsed.payload, parsed.files, source);
  validateBackupPayloadContents(preparedRemote.payload, parsed.files, { allowExternalAttachmentBlobs: true });
  // closeout3: surface the legacy single-signature warning in the
  // restore result instead of discarding it.
  const signatureWarning = await assertPlaintextRestoreSignature(env, parsed.files);
  if (signatureWarning) postPromotionWarnings.push(signatureWarning);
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
    const restored = await restoreRemoteAttachmentFiles(env, preparedRemote.payload, parsed.files, source, quiesce, pendingPromotionFallback(pendingPromotion));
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
    // closeout3: pre-write the pending-promotion record before the
    // swap (see preWritePendingPromotion); failure aborts pre-swap.
    const preWriteError = await preWritePendingPromotion(
      env.DB, quiesce, stagedBlobs, pendingPromotion);
    if (preWriteError) throw new Error(preWriteError);
    pendingPreWritten = true;
    await refreshRestoreQuiesceForSwap(env.DB, quiesce);
    // Set swapped before the batch: swapShadowTablesVerified only
    // returns on a committed swap (probed via the marker on error),
    // and a throw from it means not committed. If anything between
    // here and promotion throws, staged blobs must be kept.
    swapped = true;
    try {
      await swapShadowTablesVerified(env.DB, quiesce);
    } catch (error) {
      swapped = await restoreSwapCommitted(env.DB, quiesce);
      throw error;
    }
    await renewRestoreQuiesce(env.DB, quiesce, true);
    await promoteStagedBlobs(env, stagedBlobs, quiesce);
    // deep4560: promotion is done — from here a failure must never be
    // reported as "re-run the restore", because anchor clearing
    // tombstones the signer first and a re-run could no longer verify.
    promoted = true;
    // closeout3: promotion finished; the pre-written record has
    // served its purpose.
    await deletePendingPromotion(env.DB).catch(() => undefined);
    // Trust anchors are cleared only now that promotion succeeded; had
    // promotion failed, the signer/pins would still be present so the
    // restore could be re-run to completion.
    try {
      await clearBackupTrustAnchorsVerified(env);
    } catch (error) {
      // deep31440: the restore HAS completed; report success with
      // a warning (and let the wrapper write its audit) instead of
      // a failure that invites a dangerous re-run.
      postPromotionWarnings.push(
        'Restore completed, but clearing the old backup trust anchors did not finish; ' +
        'do not re-run the restore — reset the backup signer and re-register the recovery key instead: ' +
        (error instanceof Error ? error.message : String(error)));
    }
    await env.DB.prepare('DELETE FROM config WHERE key = ?')
      .bind(RESTORE_SWAP_MARKER_CONFIG_KEY).run().catch(() => undefined);
    // deep49440 C4: delete failures collect into warnings
    // (deleteStagedBlobs returns them; it no longer swallows).
    const stagedDelete = await deleteStagedBlobs(env, stagedBlobs);
    if (stagedDelete.failures) {
      postPromotionWarnings.push(
        `Restore completed, but ${stagedDelete.failures} staged attachment blob(s) ` +
        `could not be deleted: ${stagedDelete.firstError}`);
    }
    stagedBlobs = [];
    if (pendingPromotion) {
      const earlierDelete = await deleteStagedBlobs(env, pendingPromotion.stagedBlobs);
      if (earlierDelete.failures) {
        postPromotionWarnings.push(
          `Restore completed, but ${earlierDelete.failures} earlier staged attachment ` +
          `blob(s) could not be deleted: ${earlierDelete.firstError}`);
      }
    }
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
        // deep49440 C4: orphan-delete failures (and a lease lost
        // mid-cleanup) surface as a warning, not silence.
        const orphanCleanup = await cleanupOrphanedBlobFiles(
          env, previousBlobKeys, nextBlobKeys, quiesce)
          .catch((error) => ({
            failures: 1,
            firstError: error instanceof Error ? error.message : String(error),
          }));
        if (orphanCleanup.failures) {
          postPromotionWarnings.push(
            `Restore completed, but ${orphanCleanup.failures} orphaned pre-restore ` +
            `blob(s) could not be deleted: ${orphanCleanup.firstError}`);
        }
      }
    }

    await Promise.resolve(progress?.({
      source: 'remote',
      step: 'remote_complete',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_finalize_title',
      stageDetail: 'txt_backup_restore_progress_remote_finalize_detail',
      replaceExisting,
      done: true,
      ok: true,
    })).catch(() => undefined);
    // deep1080: prepare+restore can both report the same attachment;
    // count each skipped path once.
    const finalSkippedItems = [...new Map(
      [...preparedRemote.skipped.items, ...restored.skipped.items]
        .map((item) => [item.path, item] as const)).values()];
    const finalSkippedReason = finalSkippedItems.length
      ? restored.skipped.reason || preparedRemote.skipped.reason
      : null;

    return {
      auditActorUserId: (db.users || []).some((row) => String(row.id || '').trim() === actorUserId) ? actorUserId : null,
      result: {
        object: 'instance-backup-import',
        userKeyPreserved: true,
        imported: {
          // Excludes the quiesce lease + swap marker rows carried across.
          config: Math.max(0, (db.config || []).length - 2),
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
        warnings: [
          ...parsed.warnings, ...restored.warnings,
          ...postPromotionWarnings, RESTORE_TRUST_ANCHOR_WIPE_WARNING,
        ],
      },
    };
  } catch (error) {
    // Progress reporting is best-effort here: a callback failure must
    // not mask the original error or skip the cleanup below.
    await Promise.resolve(progress?.({
      source: 'remote',
      step: 'remote_failed',
      fileName,
      stageTitle: 'txt_backup_restore_progress_remote_finalize_title',
      stageDetail: 'txt_backup_restore_progress_remote_finalize_detail',
      replaceExisting,
      done: true,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    })).catch(() => undefined);
    await resetRestoreArtifacts(env.DB).catch(() => undefined);
    if (!swapped) {
      await deleteStagedBlobs(env, stagedBlobs);
      // closeout3: undo the pre-written record (restore any previous).
      if (pendingPreWritten) {
        await rollbackPreWrittenPendingPromotion(env.DB, quiesce, pendingPromotion);
      }
      throw error;
    }
    // Swap committed, promotion did not: keep staged blobs + record them
    // for retrieval; trust anchors remain so a re-run can verify and finish.
    if (promoted) {
      // Promotion and anchor clearing already succeeded; a late
      // cleanup/progress failure must not be reported as a failed
      // restore (that would invite a needless, signer-less re-run).
      console.warn('Restore completed but a post-promotion step failed', {
        error: error instanceof Error ? error.message : String(error),
      });
      throw error;
    }
    const pendingError = await writePendingPromotion(env.DB, quiesce, stagedBlobs, pendingPromotion);
    throw new Error(
      `Restore database was swapped in but attachment promotion failed; staged blobs kept under ${quiesce.stagingPrefix} — re-run the restore to finish: ${error instanceof Error ? error.message : String(error)}` +
      (pendingError ? `; WARNING: ${pendingError}` : '')
    );
  }
  } catch (error) {
    // deep31440: anything thrown before the swap committed is a
    // pre-swap failure; mark it so the handler refunds the daily
    // restores quota. Post-swap/promoted errors keep the quota.
    if (!swapped) throw markRestorePreSwapError(error);
    throw error;
  } finally {
    stopHeartbeat();
    await releaseRestoreQuiesce(env.DB, quiesce);
  }
}
