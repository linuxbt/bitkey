/*
 * Bitkey Backup V4 service.
 *
 * The Worker only ever holds the hybrid recipient public keys
 * (ML-KEM-1024 + P-384). New backup payloads are encrypted to both legs
 * (hybrid KEM-DEM), so a stolen backup object or a read-only copy of
 * D1/KV/R2 cannot be decrypted without the user's recovery file. Pure
 * ML-KEM backup keys/containers are not accepted.
 */
import type { Env } from '../types';
import { StorageService } from './storage';
import {
  generateBackupSignerKey,
  buildAttachmentsDigestInput,
  signBackupDigest,
  verifyBackupSignature,
  normalizeBackupDsa,
  resolveSignatureDsa,
  normalizeBackupSlh,
  generateBackupSlhSignerKey,
  signBackupDualDigestMlDsa,
  signBackupDualDigestSlh,
  verifyBackupDualSignatureMlDsa,
  verifyBackupDualSignatureSlh,
  BACKUP_DSA_PARAMS,
  BACKUP_SLH_ALG,
  BACKUP_SLH_PARAMS,
  BACKUP_SIGNATURE_SCHEME,
  BACKUP_SIGNATURE_SCHEME_V5,
  BACKUP_SIGNATURE_SUITE,
  type BackupDsaAlg,
  type BackupSignature,
  type BackupSignerKey,
  type BackupSlhSignerKey,
} from '../crypto/backup-signing.js';
import {
  BACKUP_V4,
  encryptBackup,
  decryptBackup,
  generateRecoveryKey,
  verifyRecoveryFile,
  importPublicKey,
  exportPublicKey,
  decryptRecoveryPrivateKeys,
  parseRecoveryFile,
  type V4Manifest,
  type GenerateRecoveryResult,
  type VerifyRecoveryResult,
  type ImportPublicKeyResult,
  type ExportPublicKeyResult,
} from '../crypto/backup-v4/index.js';
import { base64UrlToBytes, bytesToBase64Url } from '../crypto/backup-v4/base64.js';
import { writeAuditEvent } from './audit-events';
import { assertManifestAttachmentBlobsShape } from '../../shared/backup-schema.js';
import {
  isLowEntropyServerKey,
  serverSecretsShareBytes,
} from '../config/known-dummy-secrets';

const BACKUP_PUBLIC_KEY_TABLE = 'backup_public_keys';

/**
 * Trust-anchor row authentication (deep480 #1). The recovery public key
 * row and the Worker-held signer row live in D1; a D1 write primitive
 * must not be able to swap either trust anchor wholesale (future
 * backups encrypted to an attacker's recovery key, or forged archives
 * verifying against an attacker's signer). Both rows therefore carry
 * an HMAC keyed by a Worker secret (ACCOUNT_ENCRYPTION_KEY, falling
 * back to JWT_SECRET — the same root the signer pins use) over every
 * stored field. Rows with a missing/invalid MAC are never trusted.
 *
 * Legacy upgrade policy (deliberately no silent TOFU migration):
 * - Recovery public key: a pre-MAC row is indistinguishable from an
 *   injected one, so it is refused until the admin re-registers the
 *   exact same key through the normal flow (master password + step-up
 *   + proof of possession), which authenticates the row in place; or
 *   retires it (step-up) and registers a fresh key. Backups fail
 *   closed with an explicit error until then.
 * - Signer: a pre-MAC row can prove itself — the private key is
 *   sealed under ACCOUNT_ENCRYPTION_KEY (AES-GCM authenticated), so
 *   unsealing it and verifying a test signature against the stored
 *   public key proves the pair belongs to this instance. Only then is
 *   a MAC written. A swapped public key cannot pass that proof.
 */
/**
 * deep120240 L1: the root secret behind the trust-anchor MACs and
 * the destination binding goes through the same low-entropy gate
 * as every encrypt path. A configured ACCOUNT_ENCRYPTION_KEY must
 * be (after trim) a canonical 32-byte standard-Base64 key, clear
 * the low-entropy floor, and share no bytes with the other four
 * server secrets — a hand-typed, constant-byte or reused value
 * made every anchor MAC forgeable by guessing/reuse, yet was
 * accepted here while sealing refused it. An invalid account key
 * fails closed (null) instead of silently falling back to
 * JWT_SECRET; the JWT fallback applies only when no account key
 * is configured at all, and then needs >= 32 trimmed characters
 * clearing the same floor. A normal configuration (independent
 * random keys, no stray whitespace) derives byte-identical MACs
 * and bindings to before.
 */
function trimmedSecret(value: string | undefined): string {
  return typeof value === 'string' ? value.trim() : '';
}

function isCanonicalAccountKey(accountKey: string): boolean {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(accountKey)) return false;
  try {
    const bytes = Uint8Array.from(atob(accountKey), (char) => char.charCodeAt(0));
    const canonical = bytes.length === 32
      && btoa(String.fromCharCode(...bytes)) === accountKey;
    bytes.fill(0);
    return canonical;
  } catch {
    return false;
  }
}

/** True when the account key shares no bytes with the other four secrets. */
function accountKeyIndependent(env: Env, accountKey: string): boolean {
  return ![
    env.JWT_SECRET,
    env.BACKUP_SETTINGS_ENCRYPTION_KEY,
    env.BACKUP_ENCRYPTION_KEY,
    env.ADMIN_SETUP_KEY,
  ].some((other) => {
    const trimmed = trimmedSecret(other);
    return trimmed.length > 0
      && (trimmed === accountKey || serverSecretsShareBytes(other, accountKey));
  });
}

function trustAnchorRootSecret(env: Env): string | null {
  const accountKey = trimmedSecret(env.ACCOUNT_ENCRYPTION_KEY);
  if (accountKey) {
    return isCanonicalAccountKey(accountKey)
      && !isLowEntropyServerKey(accountKey)
      && accountKeyIndependent(env, accountKey)
      ? accountKey
      : null;
  }
  const jwtSecret = trimmedSecret(env.JWT_SECRET);
  return jwtSecret.length >= 32 && !isLowEntropyServerKey(jwtSecret)
    ? jwtSecret
    : null;
}

async function trustAnchorMac(env: Env, domain: string, fields: string[]): Promise<string | null> {
  const secret = trustAnchorRootSecret(env);
  if (!secret) return null;
  const keyMaterial = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(`${domain}\0${secret}`));
  const key = await crypto.subtle.importKey('raw', keyMaterial, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(fields.join('\n')));
  return Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function trustAnchorMacAuthenticated(
  env: Env, domain: string, fields: string[], stored: string
): Promise<boolean> {
  const expected = await trustAnchorMac(env, domain, fields);
  return !!expected && timingSafeEqualHex(String(stored || ''), expected);
}

/**
 * Anti-rollback epoch/tombstone state (deep600 #14). A row MAC proves
 * a row was once written by this Worker, not that it is still the
 * current row: replaying a whole pre-reset signer row, a pre-retire
 * active recovery-key row, or a pre-unpin pin row used to undo the
 * revocation. Each anchor therefore carries a monotonic `epoch`
 * (bound into its MAC), and this MAC-authenticated state table
 * records the current epoch + subject (keyId, or '' for a
 * retire/unpin tombstone) per anchor. A replayed row's epoch/subject
 * no longer matches the state and is refused. State is written
 * BEFORE the anchor row on every mutation, so an interrupted
 * mutation fails closed (old row no longer matches) and an admin
 * retry — which bumps the epoch again — repairs it. A missing state
 * row only authenticates legacy epoch-0 rows (pre-epoch migration);
 * epoch>=1 rows with no state are refused, so deleting the state
 * cannot re-enable rollback. (Replaying the entire D1 database,
 * state included, remains indistinguishable from a DB restore and
 * needs an external monotonic store, which D1 alone cannot provide.)
 */
const BACKUP_TRUST_ANCHOR_STATE_TABLE = 'backup_trust_anchor_state';
const TRUST_ANCHOR_STATE_SIGNER = 'signer';
const TRUST_ANCHOR_STATE_RECOVERY = 'recovery';
const trustAnchorStatePinKey = (keyId: string): string => `pin:${keyId.toLowerCase()}`;

interface TrustAnchorState {
  epoch: number;
  subject: string;
  /** False when the stored state MAC does not verify (tamper or both secrets rotated). */
  authenticated: boolean;
}

async function ensureTrustAnchorStateTable(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ${BACKUP_TRUST_ANCHOR_STATE_TABLE} (
      state_key TEXT PRIMARY KEY,
      epoch INTEGER NOT NULL,
      subject TEXT NOT NULL DEFAULT '',
      mac TEXT NOT NULL DEFAULT ''
    )`
  ).run();
}

async function readTrustAnchorState(env: Env, stateKey: string): Promise<TrustAnchorState | null> {
  await ensureTrustAnchorStateTable(env);
  const row = await env.DB.prepare(
    `SELECT epoch, subject, mac FROM ${BACKUP_TRUST_ANCHOR_STATE_TABLE} WHERE state_key = ?`
  ).bind(stateKey).first<{ epoch: number; subject: string; mac: string }>();
  if (!row) return null;
  const epoch = Number(row.epoch);
  const subject = String(row.subject || '');
  const authenticated = Number.isSafeInteger(epoch) && epoch >= 0
    && await trustAnchorMacAuthenticated(
      env, 'bitkey.trust-anchor-state.v1', [stateKey, String(epoch), subject], String(row.mac || ''));
  return { epoch: Number.isSafeInteger(epoch) ? epoch : 0, subject, authenticated };
}

/** Next epoch for an anchor: strictly above both the row and the recorded state. */
async function nextTrustAnchorEpoch(
  env: Env, stateKey: string, rowEpoch: number
): Promise<number> {
  const state = await readTrustAnchorState(env, stateKey);
  const current = Math.max(
    Number.isSafeInteger(rowEpoch) ? rowEpoch : 0,
    state && Number.isSafeInteger(state.epoch) ? state.epoch : 0
  );
  return current + 1;
}

async function writeTrustAnchorState(
  env: Env, stateKey: string, epoch: number, subject: string
): Promise<void> {
  await ensureTrustAnchorStateTable(env);
  const mac = await trustAnchorMac(
    env, 'bitkey.trust-anchor-state.v1', [stateKey, String(epoch), subject]);
  if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate backup trust anchors');
  // deep1200: CAS guard — two concurrent mutations both compute
  // epoch = current + 1; the unconditional upsert let the loser's
  // state overwrite the winner's after the winner's anchor row was
  // already written, bricking the signer/pin/recovery anchor
  // (state subject no longer matched any row). Only a strictly
  // newer epoch may replace the recorded state; an identical
  // epoch+subject rewrite stays allowed (legacy signer upgrade
  // re-records the state it just matched). The loser fails here,
  // before touching its anchor row, and a retry recomputes a
  // fresh epoch.
  const result = await env.DB.prepare(
    `INSERT INTO ${BACKUP_TRUST_ANCHOR_STATE_TABLE} (state_key, epoch, subject, mac) VALUES (?, ?, ?, ?)
     ON CONFLICT(state_key) DO UPDATE SET epoch = excluded.epoch,
       subject = excluded.subject, mac = excluded.mac
     WHERE ${BACKUP_TRUST_ANCHOR_STATE_TABLE}.epoch < excluded.epoch
        OR (${BACKUP_TRUST_ANCHOR_STATE_TABLE}.epoch = excluded.epoch
            AND ${BACKUP_TRUST_ANCHOR_STATE_TABLE}.subject = excluded.subject)`
  ).bind(stateKey, epoch, subject, mac).run();
  if (Number(result.meta?.changes ?? 0) === 0) {
    throw new Error('Backup trust anchor changed concurrently; retry the operation');
  }
}

/**
 * deep1200: PRAGMA-then-ALTER races a concurrent isolate doing the
 * same migration — the loser used to throw "duplicate column name"
 * and brick initialization. A duplicate column means the column
 * now exists, which is exactly the postcondition wanted.
 */
async function addColumnIfMissing(env: Env, alterSql: string): Promise<void> {
  try {
    await env.DB.prepare(alterSql).run();
  } catch (error) {
    const message = error instanceof Error ? error.message.toLowerCase() : String(error);
    if (!message.includes('duplicate column')) throw error;
  }
}

/**
 * True when a stored anchor row is the current generation: state MAC
 * valid, epoch and subject exactly as recorded. Legacy epoch-0 rows
 * with no state yet are the one migration exception.
 */
async function trustAnchorStateMatches(
  env: Env, stateKey: string, rowEpoch: number, subject: string
): Promise<boolean> {
  const state = await readTrustAnchorState(env, stateKey);
  if (!state) return rowEpoch === 0;
  return state.authenticated && state.epoch === rowEpoch && state.subject === subject;
}

interface BackupPublicKeyRow {
  key_id: string;
  kem: string;
  public_key: string;
  ecdh_public_key: string;
  format_version: number;
  status: 'active' | 'retired';
  created_at: string;
  updated_at: string;
  mac: string;
  epoch: number;
}

async function backupPublicKeyRowMac(env: Env, row: Omit<BackupPublicKeyRow, 'mac'>): Promise<string | null> {
  return trustAnchorMac(env, 'bitkey.backup-public-key.v1', [
    row.key_id, row.kem, row.public_key, row.ecdh_public_key || '',
    String(row.format_version), row.status, row.created_at, row.updated_at,
    String(Number(row.epoch) || 0),
  ]);
}

async function backupPublicKeyRowAuthenticated(env: Env, row: BackupPublicKeyRow): Promise<boolean> {
  const fields = [
    row.key_id, row.kem, row.public_key, row.ecdh_public_key || '',
    String(row.format_version), row.status, row.created_at, row.updated_at,
    String(Number(row.epoch) || 0),
  ];
  if (await trustAnchorMacAuthenticated(
    env, 'bitkey.backup-public-key.v1', fields, String(row.mac || ''))) return true;
  // Legacy pre-epoch MAC (epoch 0 rows only): fields without the epoch.
  if ((Number(row.epoch) || 0) === 0) {
    return trustAnchorMacAuthenticated(
      env, 'bitkey.backup-public-key.v1', fields.slice(0, -1), String(row.mac || ''));
  }
  return false;
}

/** MAC + anti-rollback state: the row must be the current generation. */
async function backupPublicKeyRowCurrent(env: Env, row: BackupPublicKeyRow): Promise<boolean> {
  return await backupPublicKeyRowAuthenticated(env, row)
    && await trustAnchorStateMatches(
      env, TRUST_ANCHOR_STATE_RECOVERY, Number(row.epoch) || 0, row.key_id);
}

export const UNAUTHENTICATED_BACKUP_PUBLIC_KEY_ERROR =
  'Active backup recovery public key is not authenticated (missing/invalid MAC): ' +
  'it may predate row authentication or have been tampered with in D1. ' +
  'Re-register the same recovery key (proof of possession) to authenticate it, ' +
  'or retire it and register a new key. Backups are refused until then.';
const MAX_MANIFEST_JSON_BYTES = 16 * 1024 * 1024;

/**
 * Single source of truth for the backup database size caps, shared by the
 * server export/restore path (backup-archive.ts) and the offline recovery
 * CLI (scripts/bitkey-recovery.ts). The CLI imports these from here rather
 * than restating its own numbers: its previous private cap
 * (db.json limit + 28 B) rejected near-limit db.enc archives this same
 * code had just exported, because a V4 container is not db.json plus a
 * token tag.
 *
 * db.enc overhead: fixed header 1889 B (magic/suite/keyId slots,
 * ML-KEM-1024 ciphertext 1568 B, P-384 ephemeral SPKI 120 B) + manifest
 * block (8 B framing + 16 B tag + 24 B nonce + manifest JSON with one
 * SHA-256 per chunk) + per-chunk framing (8 + 16 + 24 B). Measured
 * overhead is ~3.5 KiB. The allowance is a formula over the chunk count
 * at the db.json limit plus a generous manifest budget, and the export
 * path checks the produced db.enc against the same cap, so export,
 * server restore and CLI decrypt can never disagree.
 */
export const MAX_BACKUP_DB_JSON_BYTES = 32 * 1024 * 1024;
const BACKUP_V4_HEADER_BYTES = 1889;
const BACKUP_V4_BLOCK_FRAMING_BYTES = 8 + 16 + 24;
const BACKUP_V4_MANIFEST_ALLOWANCE_BYTES = 8192;
const BACKUP_V4_CHUNK_BYTES = 4 * 1024 * 1024;
export function backupV4ContainerOverheadBytes(dbJsonBytes: number): number {
  const chunkCount = Math.max(1, Math.ceil(dbJsonBytes / BACKUP_V4_CHUNK_BYTES));
  return BACKUP_V4_HEADER_BYTES + BACKUP_V4_MANIFEST_ALLOWANCE_BYTES
    + BACKUP_V4_BLOCK_FRAMING_BYTES * (chunkCount + 1);
}
export const MAX_BACKUP_DB_ENC_BYTES =
  MAX_BACKUP_DB_JSON_BYTES + backupV4ContainerOverheadBytes(MAX_BACKUP_DB_JSON_BYTES);

export interface BackupPublicKeyRecord {
  keyId: string;
  kem: string;
  publicKey: string; // base64url ML-KEM public key
  ecdhPublicKey: string; // base64url P-384 SPKI
  formatVersion: number;
  status: 'active' | 'retired';
  createdAt: string;
  updatedAt: string;
}

/**
 * Create the backup public key table when the deployment has none yet.
 */
export async function ensureBackupPublicKeysTable(env: Env): Promise<void> {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS ${BACKUP_PUBLIC_KEY_TABLE} (
      key_id TEXT PRIMARY KEY,
      kem TEXT NOT NULL,
      public_key TEXT NOT NULL,
      format_version INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      ecdh_public_key TEXT NOT NULL DEFAULT '',
      mac TEXT NOT NULL DEFAULT '',
      epoch INTEGER NOT NULL DEFAULT 0
    )
  `).run();
  // Additive migration for deployments created before the hybrid backup KEM.
  const columns = await env.DB.prepare(`PRAGMA table_info(${BACKUP_PUBLIC_KEY_TABLE})`)
    .all<{ name: string }>();
  if (!(columns.results || []).some((column) => column.name === 'ecdh_public_key')) {
    await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_PUBLIC_KEY_TABLE} ADD COLUMN ecdh_public_key TEXT NOT NULL DEFAULT ''`);
  }
  if (!(columns.results || []).some((column) => column.name === 'mac')) {
    await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_PUBLIC_KEY_TABLE} ADD COLUMN mac TEXT NOT NULL DEFAULT ''`);
  }
  if (!(columns.results || []).some((column) => column.name === 'epoch')) {
    await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_PUBLIC_KEY_TABLE} ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0`);
  }
  await env.DB.prepare(
    `CREATE INDEX IF NOT EXISTS idx_backup_public_keys_status ON ${BACKUP_PUBLIC_KEY_TABLE}(status)`
  ).run();
  // Enforce "at most one active key" at the database level. The check-then-insert
  // in registerBackupPublicKey covers the common case; this partial unique index
  // makes a concurrent second insert fail atomically instead of leaving two
  // active keys (which would strand backups the user cannot restore).
  // deep115440 batch10: a legacy table that already holds two active
  // rows cannot build the index; throwing here bricked every backup
  // key read/register on such an install. Log and continue without
  // deleting or retiring either row — which key is authoritative is
  // the admin's call (retire one, then the next ensure builds the
  // index; creation is retried on every ensure until then).
  try {
    await env.DB.prepare(
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_public_keys_single_active ON ${BACKUP_PUBLIC_KEY_TABLE}(status) WHERE status = 'active'`
    ).run();
  } catch (error) {
    console.error(
      'Backup public key single-active index could not be created ' +
      '(legacy table may hold multiple active keys); continuing without it, no rows changed',
      error
    );
  }
}

async function readActiveBackupPublicKeyRow(env: Env): Promise<BackupPublicKeyRow | null> {
  await ensureBackupPublicKeysTable(env);
  const row = await env.DB.prepare(
    `SELECT key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at, mac, epoch
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`
  ).first<BackupPublicKeyRow>();
  return row || null;
}

/**
 * Get the active backup public key, if any. Fails closed when the row
 * is not MAC-authenticated (legacy pre-MAC row or D1 tampering): the
 * row decides who future backups are encrypted to, so an
 * unauthenticated row must never be used silently.
 */
export async function getActiveBackupPublicKey(env: Env): Promise<BackupPublicKeyRecord | null> {
  const row = await readActiveBackupPublicKeyRow(env);
  if (!row) return null;
  if (!await backupPublicKeyRowCurrent(env, row)) {
    throw new Error(UNAUTHENTICATED_BACKUP_PUBLIC_KEY_ERROR);
  }
  return {
    keyId: row.key_id,
    kem: row.kem,
    publicKey: row.public_key,
    ecdhPublicKey: row.ecdh_public_key || '',
    formatVersion: row.format_version,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** Read-only eligibility precheck: throws the same errors registration
 * would, before any step-up/PoP is consumed. Registration re-checks. */
export async function assertBackupKeyRegistrationEligible(env: Env, publicKeyJson: string): Promise<void> {
  await ensureBackupPublicKeysTable(env);
  const { publicKey, ecdhPublicKey, keyId } = await importPublicKey(publicKeyJson);
  const existing = await env.DB.prepare(
    `SELECT key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at, mac, epoch
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id = ?`
  ).bind(keyId).first<BackupPublicKeyRow>();
  const sameMaterial = !!existing
    && existing.public_key === bytesToBase64Url(publicKey)
    && (existing.ecdh_public_key || '') === bytesToBase64Url(ecdhPublicKey);
  if (existing?.status === 'active') {
    if (!sameMaterial) {
      throw new Error('Backup public key already registered with different key material');
    }
    // Re-registering the exact active key is the legacy-row upgrade
    // path (deep480 #1): eligible only while the row is still
    // unauthenticated; registration authenticates it in place after
    // the handler's step-up + proof of possession.
    if (await backupPublicKeyRowCurrent(env, existing)) {
      throw new Error('Backup public key already registered');
    }
    return;
  }
  const active = await readActiveBackupPublicKeyRow(env);
  if (active) {
    throw new Error(await backupPublicKeyRowCurrent(env, active)
      ? 'An active backup key already exists: retire or reset it first'
      : 'An unauthenticated active backup key exists: retire it first, then register');
  }
  if (existing) {
    if (!sameMaterial && await backupPublicKeyRowAuthenticated(env, existing)) {
      throw new Error('Backup public key already registered with different key material');
    }
    const successor = await env.DB.prepare(
      `SELECT key_id FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id != ? AND created_at >= ? LIMIT 1`
    ).bind(keyId, existing.updated_at).first();
    if (successor) throw new Error('This backup key was retired and superseded by a newer key; it cannot be reactivated');
  }
}

export interface RegisterBackupPublicKeyResult extends ImportPublicKeyResult {
  /** True when a previously retired key was reactivated instead of inserted. */
  reactivated: boolean;
  /** True when an unauthenticated (legacy/tampered-MAC) active row for
   * this exact key was authenticated in place (deep480 #1 upgrade). */
  reauthenticated?: boolean;
}

/**
 * Register a new backup public key, or reactivate a retired one.
 * The caller must have already completed re-authentication and consumed a
 * proof-of-possession challenge for this exact key
 * (issueBackupKeyPopChallenge / verifyAndConsumeBackupKeyPopChallenge);
 * the HTTP handler enforces both. Direct service callers are trusted
 * in-process code (tests, fixtures).
 *
 * Retirement is reversible: re-registering the exact public key of a
 * retired row reactivates it (the Web Vault does this by importing the
 * existing recovery file and answering the PoP challenge), provided no
 * other key is active and no newer key has superseded it since it was
 * retired. Once a successor has been registered, the old key stays
 * retired for good: silently resurrecting a superseded recipient would
 * redirect future backups to a key the rotation meant to replace.
 */
export async function registerBackupPublicKey(
  env: Env,
  publicKeyJson: string,
  userId: string
): Promise<RegisterBackupPublicKeyResult> {
  await ensureBackupPublicKeysTable(env);
  const { publicKey, ecdhPublicKey, formatVersion, keyId, kem } = await importPublicKey(publicKeyJson);
  const publicKeyB64 = bytesToBase64Url(publicKey);
  const ecdhPublicKeyB64 = bytesToBase64Url(ecdhPublicKey);

  const existing = await env.DB.prepare(
    `SELECT key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at, mac, epoch
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id = ?`
  ).bind(keyId).first<BackupPublicKeyRow>();
  const sameMaterial = !!existing
    && existing.public_key === publicKeyB64
    && (existing.ecdh_public_key || '') === ecdhPublicKeyB64;
  const now = new Date().toISOString();

  if (existing?.status === 'active') {
    if (!sameMaterial) {
      throw new Error('Backup public key already registered with different key material');
    }
    if (await backupPublicKeyRowCurrent(env, existing)) {
      throw new Error('Backup public key already registered');
    }
    // Legacy/tampered-MAC upgrade (deep480 #1): the caller proved
    // possession of this exact key (handler step-up + PoP), so the
    // row can now be authenticated in place. Material is unchanged;
    // only updated_at + mac move, CAS-guarded on the old mac so a
    // concurrent swap cannot ride along.
    const epoch = await nextTrustAnchorEpoch(
      env, TRUST_ANCHOR_STATE_RECOVERY, Number(existing.epoch) || 0);
    const mac = await backupPublicKeyRowMac(env, { ...existing, updated_at: now, epoch });
    if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup public key');
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_RECOVERY, epoch, keyId);
    const result = await env.DB.prepare(
      `UPDATE ${BACKUP_PUBLIC_KEY_TABLE} SET updated_at = ?, mac = ?, epoch = ?
       WHERE key_id = ? AND status = 'active' AND mac = ?`
    ).bind(now, mac, epoch, keyId, String(existing.mac || '')).run();
    if (!result.meta.changes) {
      throw new Error('Backup public key changed concurrently; retry registration');
    }
    await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
      actorUserId: userId,
      action: 'backup_public_key_reauthenticated',
      category: 'security',
      level: 'security',
      targetType: 'backup_public_key',
      targetId: keyId,
      metadata: { keyId, kem, publicKeyBytes: publicKey.length },
    });
    return { publicKey, ecdhPublicKey, formatVersion, keyId, kem, reactivated: false, reauthenticated: true };
  }

  // Only one active key at a time: a new key must follow the explicit
  // rotation/reset flow, never a silent overwrite. An unauthenticated
  // active row blocks too — it must be retired explicitly (step-up),
  // never silently replaced.
  const active = await readActiveBackupPublicKeyRow(env);
  if (active) {
    throw new Error(await backupPublicKeyRowCurrent(env, active)
      ? 'An active backup key already exists: retire or reset it first'
      : 'An unauthenticated active backup key exists: retire it first, then register');
  }

  let reactivated = false;
  if (existing) {
    // A retired row whose MAC does not verify and whose material was
    // swapped in D1 must not brick re-registration of the genuine
    // key under its own keyId (deep480 #1 escape hatch): the caller
    // proved possession of the candidate, the row is not active, and
    // its stored material is unauthenticated garbage. An authenticated
    // row with different material still conflicts.
    const replaceUnauthenticatedMaterial = !sameMaterial
      && !await backupPublicKeyRowAuthenticated(env, existing);
    if (!sameMaterial && !replaceUnauthenticatedMaterial) {
      throw new Error('Backup public key already registered with different key material');
    }
    const successor = await env.DB.prepare(
      `SELECT key_id FROM ${BACKUP_PUBLIC_KEY_TABLE}
       WHERE key_id != ? AND created_at >= ? LIMIT 1`
    ).bind(keyId, existing.updated_at).first<{ key_id: string }>();
    if (successor) {
      throw new Error(
        'This backup key was retired and superseded by a newer key; it cannot be reactivated'
      );
    }
    // Reactivation rewrites the MAC (status/updated_at change). A
    // retired row whose MAC was tampered with is safe to reactivate
    // only because the material is byte-identical to the candidate
    // the caller proved possession of.
    const epoch = await nextTrustAnchorEpoch(
      env, TRUST_ANCHOR_STATE_RECOVERY, Number(existing.epoch) || 0);
    const mac = await backupPublicKeyRowMac(env, {
      ...existing,
      kem, public_key: publicKeyB64, ecdh_public_key: ecdhPublicKeyB64,
      format_version: formatVersion, status: 'active', updated_at: now, epoch,
    });
    if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup public key');
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_RECOVERY, epoch, keyId);
    try {
      const result = await env.DB.prepare(
        `UPDATE ${BACKUP_PUBLIC_KEY_TABLE}
         SET kem = ?, public_key = ?, ecdh_public_key = ?, format_version = ?,
             status = 'active', updated_at = ?, mac = ?, epoch = ?
         WHERE key_id = ? AND status = 'retired'`
      ).bind(kem, publicKeyB64, ecdhPublicKeyB64, formatVersion, now, mac, epoch, keyId).run();
      if (!result.meta.changes) {
        throw new Error('Backup public key already registered');
      }
    } catch (error) {
      if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
        throw new Error('An active backup key already exists: retire or reset it first');
      }
      throw error;
    }
    reactivated = true;
  } else {
    const epoch = await nextTrustAnchorEpoch(env, TRUST_ANCHOR_STATE_RECOVERY, 0);
    const mac = await backupPublicKeyRowMac(env, {
      key_id: keyId, kem, public_key: publicKeyB64, ecdh_public_key: ecdhPublicKeyB64,
      format_version: formatVersion, status: 'active', created_at: now, updated_at: now, epoch,
    });
    if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup public key');
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_RECOVERY, epoch, keyId);
    try {
      await env.DB.prepare(
        `INSERT INTO ${BACKUP_PUBLIC_KEY_TABLE} (key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at, mac, epoch)
         VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`
      ).bind(keyId, kem, publicKeyB64, ecdhPublicKeyB64, formatVersion, now, now, mac, epoch).run();
    } catch (error) {
      // The partial unique index rejects a concurrent second active insert. Surface
      // it with the same clean error the pre-check above produces.
      if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
        throw new Error('An active backup key already exists: retire or reset it first');
      }
      throw error;
    }
  }

  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
    actorUserId: userId,
    action: reactivated ? 'backup_public_key_reactivated' : 'backup_public_key_registered',
    category: 'security',
    level: 'security',
    targetType: 'backup_public_key',
    targetId: keyId,
    metadata: { keyId, kem, publicKeyBytes: publicKey.length },
  });

  return { publicKey, ecdhPublicKey, formatVersion, keyId, kem, reactivated };
}

/**
 * Retire the active backup public key (key rotation / reset).
 */
export async function retireBackupPublicKey(env: Env, keyId: string, userId: string): Promise<void> {
  await ensureBackupPublicKeysTable(env);
  const row = await env.DB.prepare(
    `SELECT key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at, mac, epoch
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id = ? AND status = 'active'`
  ).bind(keyId).first<BackupPublicKeyRow>();
  if (!row) {
    throw new Error('No active backup public key found to retire');
  }
  // Retiring is the safe direction and must stay possible for an
  // unauthenticated (legacy/injected) row — it is the escape hatch
  // that lets the admin remove a swapped anchor. The retired row is
  // re-MACed over its new status so later reactivation checks see a
  // consistent row.
  const now = new Date().toISOString();
  // Only an authenticated row is re-MACed: re-MACing a tampered row
  // would legitimize the swapped material and brick re-registration
  // of the genuine key. An unauthenticated row stays mac='' so the
  // register path can replace its material after proof of possession.
  const epoch = await nextTrustAnchorEpoch(
    env, TRUST_ANCHOR_STATE_RECOVERY, Number(row.epoch) || 0);
  const mac = await backupPublicKeyRowCurrent(env, row)
    ? await backupPublicKeyRowMac(env, { ...row, status: 'retired', updated_at: now, epoch })
    : null;
  // Tombstone first (deep600 #14): replaying the pre-retire active
  // row afterwards mismatches epoch+subject and is refused.
  await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_RECOVERY, epoch, '');
  const result = await env.DB.prepare(
    `UPDATE ${BACKUP_PUBLIC_KEY_TABLE} SET status = 'retired', updated_at = ?, mac = ?, epoch = ?
     WHERE key_id = ? AND status = 'active'`
  ).bind(now, mac || '', epoch, keyId).run();
  if (!result.meta.changes) {
    throw new Error('No active backup public key found to retire');
  }
  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
    actorUserId: userId,
    action: 'backup_public_key_retired',
    category: 'security',
    level: 'security',
    targetType: 'backup_public_key',
    targetId: keyId,
    metadata: { keyId },
  });
}

/**
 * Generate a recovery key pair and passphrase-protected recovery file.
 * Used by the browser and CLI; the private key never leaves the local device.
 */
export async function generateBackupRecoveryKey(passphrase: string): Promise<GenerateRecoveryResult> {
  return generateRecoveryKey({ passphrase });
}

/**
 * Verify a recovery file and passphrase, returning the private key for local
 * decryption only. Never call this with data uploaded by a client.
 */
export async function verifyBackupRecoveryFile(
  recoveryFile: string,
  passphrase: string
): Promise<VerifyRecoveryResult> {
  const parsed = parseRecoveryFile(recoveryFile);
  return verifyRecoveryFile({ recoveryFile: parsed, passphrase });
}

/**
 * Export the active backup public key as backup-public.json.
 */
export async function getBackupPublicKeyExport(env: Env): Promise<ExportPublicKeyResult> {
  const record = await getActiveBackupPublicKey(env);
  if (!record) throw new Error('No active backup public key registered');
  if (!record.ecdhPublicKey) {
    throw new Error('Active backup key is not a hybrid ML-KEM-1024+P-384 key');
  }
  return exportPublicKey({
    publicKey: base64UrlToBytes(record.publicKey),
    ecdhPublicKey: base64UrlToBytes(record.ecdhPublicKey),
  });
}

/**
 * Worker-held backup source-authentication signer (Option A). Generated on the
 * first backup and stored server-side so unattended automatic backups keep
 * working. Storing the private key here means a full Cloudflare compromise can
 * forge signatures; it does stop an attacker with only remote-storage write
 * access.
 */
const BACKUP_SIGNER_KEY_TABLE = 'backup_signer_key';
const SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX = 'aesgcm:v2:';
// aad-binding: new seals are aesgcm:v3 with AAD binding the envelope
// to its signer leg (algorithm + key id), so a sealed private key
// transplanted into another leg/row cannot unseal there. Legacy
// v2/v1 envelopes still open and are lazily resealed as v3 on load.
const SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX_V3 = 'aesgcm:v3:';

function signerSealContext(alg: string, keyId: string): string {
  return `bitkey.backup-signer-seal.v3:${alg}:${keyId.toLowerCase()}`;
}
const SIGNER_PRIVATE_KEY_LEGACY_ENVELOPE_PREFIX = 'aesgcm:v1:';

async function deriveSignerKeyEncryptionKey(rootSecret: string | undefined, salt: string): Promise<CryptoKey> {
  if (!rootSecret) throw new Error('A root secret is required to protect the backup signer key');
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(rootSecret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode(salt),
      info: new TextEncoder().encode('aes-256-gcm'),
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// The signer key is sealed with the stable ACCOUNT_ENCRYPTION_KEY, not
// JWT_SECRET: the README allows rotating JWT_SECRET after migration, and a
// rotation must not make the stored signer key unreadable.
async function sealSignerPrivateKey(
  env: Env, privateKey: Uint8Array,
  options: { salt?: string; alg: string; keyId: string },
): Promise<string> {
  const salt = options.salt || 'bitkey.backup-signer.private-key.v2';
  // deep49440 F1: sealing (encrypt direction) requires the same
  // canonical, non-low-entropy ACCOUNT_ENCRYPTION_KEY every other
  // encrypt path demands — HKDF over a hand-typed or constant-byte
  // value made the signer envelope guessable. Unsealing stays
  // tolerant (openSignerPrivateKey tries the trimmed value, then
  // the raw one), so an envelope sealed before this gate still
  // opens; only writing a new one is refused.
  // deep120240 L1: independence from the other four server
  // secrets too (the error always promised it), and derive from
  // the trimmed key that was just validated — deriving from the
  // raw value sealed under a whitespace spelling no other path
  // recognizes. Normal configurations derive identically.
  const accountKey = trimmedSecret(env.ACCOUNT_ENCRYPTION_KEY);
  if (!isCanonicalAccountKey(accountKey)
    || isLowEntropyServerKey(accountKey)
    || !accountKeyIndependent(env, accountKey)) {
    throw new Error(
      'ACCOUNT_ENCRYPTION_KEY must be an independent random 32-byte key encoded as standard Base64 ' +
      'with sufficient entropy before the backup signer key can be sealed. ' +
      'Existing sealed signer keys stay readable; replace the key and reset the signer ' +
      'via POST /api/admin/backup/signer-key/reset.');
  }
  const key = await deriveSignerKeyEncryptionKey(accountKey, salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM', iv,
      additionalData: new TextEncoder().encode(signerSealContext(options.alg, options.keyId)),
    },
    key,
    privateKey
  );
  return SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX_V3 + bytesToBase64Url(iv) + '.' + bytesToBase64Url(new Uint8Array(ciphertext));
}

/** Test-only helper: let audit fixtures seed a signer row that unseals with the real code path. */
// Test-only helper, gated on a test flag so it is inert in production builds.
export async function sealSignerPrivateKeyForTest(
  env: Env, privateKey: Uint8Array, keyId = '0'.repeat(64),
): Promise<string> {
  if (!(env as Env & { BACKUP_SIGNER_TEST_HOOKS?: string }).BACKUP_SIGNER_TEST_HOOKS) {
    throw new Error('sealSignerPrivateKeyForTest is only available in tests');
  }
  return sealSignerPrivateKey(env, privateKey, { alg: 'ML-DSA-87', keyId });
}

async function openSignerPrivateKey(
  env: Env,
  stored: string,
  options: { salt?: string; privateKeyBytes?: number; alg: string; keyId: string },
): Promise<{ privateKey: Uint8Array; needsRewrap: boolean }> {
  const legacy = stored.startsWith(SIGNER_PRIVATE_KEY_LEGACY_ENVELOPE_PREFIX);
  const v3 = stored.startsWith(SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX_V3);
  const prefix = legacy
    ? SIGNER_PRIVATE_KEY_LEGACY_ENVELOPE_PREFIX
    : v3 ? SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX_V3 : SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX;
  if (!stored.startsWith(prefix)) throw new Error('Backup signer key envelope is malformed');
  const envelopeParts = stored.slice(prefix.length).split('.');
  if (envelopeParts.length !== 2) throw new Error('Backup signer key envelope is malformed'); // deep1080: exactly iv.ciphertext
  const [ivPart, ciphertextPart] = envelopeParts;
  if (!ivPart || !ciphertextPart) throw new Error('Backup signer key envelope is malformed');
  // deep1440: exact IV/ciphertext lengths before decrypting
  // (ML-DSA-87 private key + GCM tag).
  let ivBytes: Uint8Array;
  let ciphertextBytes: Uint8Array;
  try {
    ivBytes = base64UrlToBytes(ivPart);
    ciphertextBytes = base64UrlToBytes(ciphertextPart);
  } catch {
    throw new Error('Backup signer key envelope is malformed');
  }
  if (ivBytes.length !== 12
    || ciphertextBytes.length !== (options.privateKeyBytes ?? BACKUP_DSA_PARAMS['ML-DSA-87'].privateKeyBytes) + 16) {
    throw new Error('Backup signer key envelope is malformed');
  }
  // deep120240 L1: sealing now derives from the trimmed secret,
  // so unsealing tries the trimmed value first and falls back to
  // the raw configured value for envelopes sealed under a
  // whitespace spelling before this change. No entropy or
  // independence gate here: existing envelopes stay readable.
  const rawSecret = legacy ? env.JWT_SECRET : env.ACCOUNT_ENCRYPTION_KEY;
  const salt = legacy
    ? 'bitkey.backup-signer.private-key.v1'
    : (options.salt || 'bitkey.backup-signer.private-key.v2');
  const candidates: string[] = [];
  if (typeof rawSecret === 'string') {
    const trimmed = rawSecret.trim();
    if (trimmed) candidates.push(trimmed);
    if (rawSecret && rawSecret !== trimmed) candidates.push(rawSecret);
  }
  if (candidates.length === 0) {
    // Preserve the original missing-secret error.
    await deriveSignerKeyEncryptionKey(rawSecret, salt);
  }
  let plaintext: ArrayBuffer | null = null;
  for (const candidate of candidates) {
    try {
      const key = await deriveSignerKeyEncryptionKey(candidate, salt);
      plaintext = await crypto.subtle.decrypt(
        v3
          ? {
            name: 'AES-GCM', iv: ivBytes,
            additionalData: new TextEncoder().encode(
              signerSealContext(options.alg, options.keyId)),
          }
          : { name: 'AES-GCM', iv: ivBytes },
        key,
        ciphertextBytes
      );
      break;
    } catch {
      // Try the next spelling; total failure is reported below.
    }
  }
  if (!plaintext) {
    // Deterministic authentication failure: the sealing secret changed
    // (ACCOUNT_ENCRYPTION_KEY rotated for v2 envelopes, JWT_SECRET for
    // legacy v1). Name the recovery path instead of surfacing a raw
    // WebCrypto error that leaves backups deadlocked with no remedy.
    throw new Error(
      'Backup signer private key cannot be unsealed: the sealing secret ' +
      '(ACCOUNT_ENCRYPTION_KEY, or JWT_SECRET for a legacy envelope) has changed. ' +
      'Restore the previous secret, or reset the signer key via ' +
      'POST /api/admin/backup/signer-key/reset (master password + step-up) ' +
      'and pin the previous signer public key if old archives must still restore.'
    );
  }
  return { privateKey: new Uint8Array(plaintext), needsRewrap: !v3 };
}

const BACKUP_SIGNER_KEY_TABLE_V2 = `${BACKUP_SIGNER_KEY_TABLE}_v2`;

async function readSignerTableSql(env: Env): Promise<string | null> {
  const row = await env.DB.prepare(
    `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`
  ).bind(BACKUP_SIGNER_KEY_TABLE).first<{ sql: string | null }>();
  return row?.sql ?? null;
}

function createSignerTableSql(table: string): string {
  return `CREATE TABLE IF NOT EXISTS ${table} (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    key_id TEXT NOT NULL,
    alg TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL,
    private_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '',
    epoch INTEGER NOT NULL DEFAULT 0
  )`;
}

/** Infer the signer algorithm from a stored public key length. */
function dsaForPublicKeyLength(length: number): BackupDsaAlg | null {
  for (const [alg, params] of Object.entries(BACKUP_DSA_PARAMS) as Array<[BackupDsaAlg, { publicKeyBytes: number }]>) {
    if (params.publicKeyBytes === length) return alg;
  }
  return null;
}

/** Only ML-DSA-87 signers exist; a stored key of any other size/alg fails closed. */
function resolveStoredDsa(stored: unknown, publicKeyBytes: number): BackupDsaAlg {
  const alg = normalizeBackupDsa(stored) ?? dsaForPublicKeyLength(publicKeyBytes);
  if (alg !== 'ML-DSA-87') {
    throw new Error('Stored backup signer key is not ML-DSA-87; refusing to use a downgraded signer');
  }
  return alg;
}

/**
 * Migrate known older layouts to the singleton layout. Only a confirmed
 * schema is touched; any unexpected table definition fails closed so a
 * transient database error can never delete an existing signer key.
 */
async function ensureSignerTableLayout(env: Env): Promise<void> {
  const sql = await readSignerTableSql(env);
  if (!sql) {
    // A previous migration may have been interrupted between DROP and RENAME;
    // adopt the migrated table instead of silently creating an empty one.
    const leftover = await env.DB.prepare(
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`
    ).bind(BACKUP_SIGNER_KEY_TABLE_V2).first<{ sql: string | null }>();
    if (leftover?.sql) {
      try {
        await env.DB.prepare(`ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE_V2} RENAME TO ${BACKUP_SIGNER_KEY_TABLE}`).run();
      } catch (error) {
        // deep1200: a concurrent isolate adopted/created the table
        // first; proceed only if the singleton table now exists.
        if (!await readSignerTableSql(env)) throw error;
      }
      const columns = await env.DB.prepare(`PRAGMA table_info(${BACKUP_SIGNER_KEY_TABLE})`)
        .all<{ name: string }>();
      if (!(columns.results || []).some((column) => column.name === 'epoch')) {
        await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE} ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0`);
      }
      if (!(columns.results || []).some((column) => column.name === 'mac')) {
        await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE} ADD COLUMN mac TEXT NOT NULL DEFAULT ''`);
      }
      return;
    }
    await env.DB.prepare(createSignerTableSql(BACKUP_SIGNER_KEY_TABLE)).run();
    return;
  }
  const normalized = sql.replace(/\s+/g, ' ').toLowerCase();
  if (normalized.includes('singleton')) {
    // Additive migration for deployments created before algorithm agility.
    if (!normalized.includes('alg')) {
      await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE} ADD COLUMN alg TEXT NOT NULL DEFAULT ''`);
    }
    // Additive migration for trust-anchor row authentication (deep480
    // #1). Legacy rows get mac='' and must prove themselves via the
    // sealed private key before a MAC is written (see loadSignerRow).
    const columns = await env.DB.prepare(`PRAGMA table_info(${BACKUP_SIGNER_KEY_TABLE})`)
      .all<{ name: string }>();
    if (!(columns.results || []).some((column) => column.name === 'mac')) {
      await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE} ADD COLUMN mac TEXT NOT NULL DEFAULT ''`);
    }
    if (!(columns.results || []).some((column) => column.name === 'epoch')) {
      await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE} ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0`);
    }
    return;
  }

  const isLegacyEcdsa = normalized.includes('public_jwk') || normalized.includes('private_jwk');
  const isMlDsaUnsigned = normalized.includes('public_key') && normalized.includes('private_key');
  if (!isLegacyEcdsa && !isMlDsaUnsigned) {
    throw new Error('Unrecognized backup signer key table layout; refusing to migrate');
  }

  await env.DB.prepare(createSignerTableSql(BACKUP_SIGNER_KEY_TABLE_V2)).run();
  if (isMlDsaUnsigned) {
    // Copy ML-DSA rows as the singleton. Legacy ECDSA rows are intentionally
    // not copied: they cannot verify ML-DSA-87 signatures.
    await env.DB.prepare(`
      INSERT OR IGNORE INTO ${BACKUP_SIGNER_KEY_TABLE_V2} (singleton, key_id, alg, public_key, private_key, created_at)
      SELECT 1, key_id, '', public_key, private_key, created_at FROM ${BACKUP_SIGNER_KEY_TABLE} LIMIT 1
    `).run();
  }
  // deep1200: re-check immediately before the destructive step — a
  // concurrent migration may already have swapped in the singleton
  // table, and dropping that would delete the migrated signer.
  const currentSql = await readSignerTableSql(env);
  if (currentSql && currentSql.replace(/\s+/g, ' ').toLowerCase().includes('singleton')) return;
  // deep115440 batch10: DROP + RENAME ride one D1 batch (atomic), so
  // no crash/concurrent reader can observe the signer table missing
  // between the two statements; the leftover-adoption path above
  // only remains for migrations interrupted by older code.
  try {
    await env.DB.batch([
      env.DB.prepare(`DROP TABLE ${BACKUP_SIGNER_KEY_TABLE}`),
      env.DB.prepare(`ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE_V2} RENAME TO ${BACKUP_SIGNER_KEY_TABLE}`),
    ]);
  } catch (error) {
    if (!await readSignerTableSql(env)) throw error;
  }
}

interface BackupSignerRow {
  key_id: string;
  alg: string;
  public_key: string;
  private_key: string;
  created_at: string;
  mac: string;
  epoch: number;
}

async function signerRowMac(env: Env, row: Omit<BackupSignerRow, 'mac'>): Promise<string | null> {
  return trustAnchorMac(env, 'bitkey.backup-signer-key.v1', [
    row.key_id, row.alg || '', row.public_key, row.private_key, row.created_at,
    String(Number(row.epoch) || 0),
  ]);
}

async function signerRowAuthenticated(env: Env, row: BackupSignerRow): Promise<boolean> {
  const fields = [
    row.key_id, row.alg || '', row.public_key, row.private_key, row.created_at,
    String(Number(row.epoch) || 0),
  ];
  if (await trustAnchorMacAuthenticated(
    env, 'bitkey.backup-signer-key.v1', fields, String(row.mac || ''))) return true;
  if ((Number(row.epoch) || 0) === 0) {
    return trustAnchorMacAuthenticated(
      env, 'bitkey.backup-signer-key.v1', fields.slice(0, -1), String(row.mac || ''));
  }
  return false;
}


const UNAUTHENTICATED_SIGNER_ERROR =
  'Backup signer key row is not authenticated (invalid MAC): the stored signer ' +
  'may have been tampered with in D1. Refusing to sign or trust it. ' +
  'Reset the signer key via POST /api/admin/backup/signer-key/reset ' +
  '(master password + step-up); pin the previous signer public key only if ' +
  'you can confirm it out of band.';

/**
 * Prove a legacy (pre-MAC) signer row belongs to this instance: the
 * private key unseals under ACCOUNT_ENCRYPTION_KEY (AES-GCM
 * authenticated, so a D1 writer cannot forge the envelope) and a test
 * signature verifies against the stored public key whose fingerprint
 * is the stored keyId. A swapped public key fails this proof.
 */
async function proveLegacySignerRow(
  row: BackupSignerRow,
  privateKey: Uint8Array
): Promise<boolean> {
  let publicKey: Uint8Array;
  try {
    publicKey = base64UrlToBytes(row.public_key);
  } catch {
    return false;
  }
  if (await sha256Hex(publicKey) !== row.key_id.toLowerCase()) return false;
  let alg: BackupDsaAlg;
  try {
    alg = resolveStoredDsa(row.alg, publicKey.byteLength);
  } catch {
    return false;
  }
  const fields: BackupSignature['signedFields'] = {
    keyId: 'signer-row-proof',
    signerKeyId: row.key_id,
    exportedAt: row.created_at,
    dbJsonHash: '',
    archiveManifestHash: '',
    attachmentsHash: '',
  };
  try {
    const signature = signBackupDigest(privateKey, fields, alg);
    return verifyBackupSignature(publicKey, signature, fields, alg);
  } catch {
    return false;
  }
}

/**
 * Load and authenticate the singleton signer row (deep480 #1).
 * - MAC present: must verify, else fail closed (tampering).
 * - MAC absent (legacy): the sealed-private-key proof above must
 *   pass; on success the row is upgraded in place with a MAC (and a
 *   legacy v1 envelope is rewrapped first, so the MAC covers the new
 *   envelope). Proof failure fails closed.
 * Returns the signer with its unsealed private key.
 */
/**
 * closeout P1-3: epoch-0 upgrade crash window. The legacy upgrade
 * writes the trust-anchor state (epoch N, subject = keyId) BEFORE
 * updating the signer row; a crash between the two left state
 * authenticated for this keyId while the row still reads epoch 0,
 * and every later load refused it as rolled back — bricking the
 * signer. When the recorded state is MAC-authenticated, its
 * subject is exactly this row's keyId, and the row is still
 * epoch 0, the row may prove itself (pre-epoch MAC or sealed-pair
 * proof) and then be backfilled to the state epoch. Anti-rollback
 * is intact: after a reset the subject is the NEW keyId, so a
 * replayed epoch-0 row of the old key never matches.
 */
async function signerEpochZeroHealEpoch(
  env: Env, row: BackupSignerRow
): Promise<number | null> {
  if ((Number(row.epoch) || 0) !== 0 || !row.key_id) return null;
  const state = await readTrustAnchorState(env, TRUST_ANCHOR_STATE_SIGNER);
  if (!state?.authenticated || state.subject !== row.key_id
      || !(state.epoch > 0)) return null;
  return state.epoch;
}

async function loadAuthenticatedSigner(env: Env, row: BackupSignerRow): Promise<BackupSignerKey> {
  // Anti-rollback (deep600 #14): a replayed pre-reset row carries a
  // valid MAC and a provable sealed pair, but its epoch/subject no
  // longer matches the recorded state. Refuse before any proof.
  const healEpoch = await signerEpochZeroHealEpoch(env, row);
  if (healEpoch === null && !await trustAnchorStateMatches(
    env, TRUST_ANCHOR_STATE_SIGNER, Number(row.epoch) || 0, row.key_id)) {
    throw new Error(UNAUTHENTICATED_SIGNER_ERROR);
  }
  const hasMac = !!String(row.mac || '').trim();
  if (hasMac && !await signerRowAuthenticated(env, row)) {
    throw new Error(UNAUTHENTICATED_SIGNER_ERROR);
  }
  const opened = await openSignerPrivateKey(env, row.private_key, {
    alg: 'ML-DSA-87', keyId: row.key_id,
  });
  // deep49440 F11: a load that fails after unsealing (proof,
  // rewrap, upgrade CAS, alg resolution) wipes the unsealed copy;
  // only a successful return transfers ownership to the caller.
  try {
    if (!hasMac && !await proveLegacySignerRow(row, opened.privateKey)) {
      throw new Error(UNAUTHENTICATED_SIGNER_ERROR);
    }
    let privateKeyEnvelope = row.private_key;
    if (opened.needsRewrap) {
      privateKeyEnvelope = await sealSignerPrivateKey(env, opened.privateKey, {
        alg: 'ML-DSA-87', keyId: row.key_id,
      });
    }
    // Upgrade legacy rows in place: assign an epoch + MAC (and record
    // the state) once the pair has proved itself.
    if (!hasMac || opened.needsRewrap || (Number(row.epoch) || 0) === 0) {
      // Heal path backfills exactly the recorded state epoch; a
      // fresh legacy upgrade (no state yet) takes the next epoch.
      const epoch = healEpoch ?? ((Number(row.epoch) || 0) > 0
        ? Number(row.epoch)
        : await nextTrustAnchorEpoch(env, TRUST_ANCHOR_STATE_SIGNER, 0));
      const mac = await signerRowMac(env, { ...row, private_key: privateKeyEnvelope, epoch });
      if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup signer key');
      await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_SIGNER, epoch, row.key_id);
      const upgrade = await env.DB.prepare(
        `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET private_key = ?, mac = ?, epoch = ?
         WHERE singleton = 1 AND key_id = ? AND mac = ?`
      ).bind(privateKeyEnvelope, mac, epoch, row.key_id, String(row.mac || '')).run();
      if (Number(upgrade.meta?.changes ?? 0) === 0) {
        // CAS lost: a concurrent request upgraded (or replaced) the row
        // first. Accept only if the stored row is the same key, now
        // MAC-authenticated; anything else is a signer swap — fail closed
        // instead of signing with a key the row no longer holds.
        const current = await env.DB.prepare(
          `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
        ).first<BackupSignerRow>();
        if (!current || current.key_id !== row.key_id
          || current.public_key !== row.public_key
          || !String(current.mac || '').trim()
          || !await signerRowAuthenticated(env, current)) {
          throw new Error(UNAUTHENTICATED_SIGNER_ERROR);
        }
      }
    }
    const publicKey = base64UrlToBytes(row.public_key);
    return {
      keyId: row.key_id,
      alg: resolveStoredDsa(row.alg, publicKey.byteLength),
      publicKey,
      privateKey: opened.privateKey,
    };
  } catch (error) {
    opened.privateKey.fill(0);
    throw error;
  }
}

export async function ensureBackupSignerKey(env: Env): Promise<BackupSignerKey> {
  await ensureSignerTableLayout(env);
  // Reserve the singleton row first so concurrent first backups converge on
  // one key: only the request that wins the conditional UPDATE keeps its key.
  await env.DB.prepare(
    `INSERT OR IGNORE INTO ${BACKUP_SIGNER_KEY_TABLE} (singleton, key_id, alg, public_key, private_key, created_at, mac) VALUES (1, '', '', '', '', ?, '')`
  ).bind(new Date().toISOString()).run();
  const existing = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<BackupSignerRow>();
  if (!existing) throw new Error('Backup signer key row is missing after initialization');
  if (existing.key_id) {
    return loadAuthenticatedSigner(env, existing);
  }
  const signer = await generateBackupSignerKey();
  const createdAt = new Date().toISOString();
  let sealed: string;
  let epoch: number;
  let mac: string | null;
  try {
    sealed = await sealSignerPrivateKey(env, signer.privateKey, {
      alg: signer.alg, keyId: signer.keyId,
    });
    epoch = await nextTrustAnchorEpoch(
      env, TRUST_ANCHOR_STATE_SIGNER, Number(existing.epoch) || 0);
    mac = await signerRowMac(env, {
      key_id: signer.keyId, alg: signer.alg,
      public_key: bytesToBase64Url(signer.publicKey),
      private_key: sealed, created_at: createdAt, epoch,
    });
  } catch (error) {
    // deep49440 F11: generated-but-never-stored signer is wiped.
    signer.privateKey.fill(0);
    throw error;
  }
  if (!mac) {
    signer.privateKey.fill(0);
    throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup signer key');
  }
  // State first, like every other trust anchor: claiming the row
  // before recording the state left a crash window where the row
  // existed but no state matched it, bricking the signer for every
  // later load. State-first is recoverable — a crash before the row
  // claim just makes the next ensure recompute a higher epoch. The
  // state CAS also elects the winner: concurrent first backups
  // compute the same epoch, only one state write lands.
  let stateError: unknown = null;
  try {
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_SIGNER, epoch, signer.keyId);
  } catch (error) {
    stateError = error;
  }
  if (!stateError) {
    const update = await env.DB.prepare(
      `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET key_id = ?, alg = ?, public_key = ?, private_key = ?, created_at = ?, mac = ?, epoch = ? WHERE singleton = 1 AND key_id = ''`
    ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, createdAt, mac, epoch).run()
      .catch((error) => { signer.privateKey.fill(0); throw error; });
    if (Number(update.meta?.changes ?? 0) !== 0) return signer;
  }
  // deep43440 D10: our generated signer lost / will not be
  // returned; wipe its private key (the sealed copy, if the row
  // was claimed by us, is unaffected — that path returned above).
  signer.privateKey.fill(0);
  // A concurrent request won the state (or claimed the row); use the
  // winner, authenticated the same way as any stored row. The winner
  // may not have claimed the row yet, so wait for it to appear
  // instead of failing on that window.
  let lastError: unknown = stateError;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const winner = await env.DB.prepare(
      `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
    ).first<BackupSignerRow>();
    if (winner?.key_id) {
      try {
        return await loadAuthenticatedSigner(env, winner);
      } catch (error) {
        lastError = error;
      }
    }
    if (attempt < 39) await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw lastError instanceof Error ? lastError : new Error('Backup signer key initialization did not converge');
}


/**
 * SLH-DSA leg of the dual backup signer (slh-dual). Independent
 * keypair in its own singleton table with the SAME protections as
 * the ML-DSA signer: sealed private key (distinct HKDF salt), row
 * MAC over every field, anti-rollback epoch/state anchor
 * ('signer-slh'), CAS claim so concurrent first backups converge.
 * Generated lazily on the first dual-signed backup after upgrade;
 * existing instances need no manual step.
 */
const BACKUP_SIGNER_SLH_KEY_TABLE = 'backup_signer_slh_key';
const TRUST_ANCHOR_STATE_SIGNER_SLH = 'signer-slh';
const SLH_SIGNER_SEAL_SALT = 'bitkey.backup-signer-slh.private-key.v1';

async function ensureSlhSignerTable(env: Env): Promise<void> {
  await env.DB.prepare(createSignerTableSql(BACKUP_SIGNER_SLH_KEY_TABLE)).run();
}

async function slhSignerRowMac(env: Env, row: Omit<BackupSignerRow, 'mac'>): Promise<string | null> {
  return trustAnchorMac(env, 'bitkey.backup-signer-slh-key.v1', [
    row.key_id, row.alg || '', row.public_key, row.private_key, row.created_at,
    String(Number(row.epoch) || 0),
  ]);
}

async function slhSignerRowAuthenticated(env: Env, row: BackupSignerRow): Promise<boolean> {
  return trustAnchorMacAuthenticated(env, 'bitkey.backup-signer-slh-key.v1', [
    row.key_id, row.alg || '', row.public_key, row.private_key, row.created_at,
    String(Number(row.epoch) || 0),
  ], String(row.mac || ''));
}

const UNAUTHENTICATED_SLH_SIGNER_ERROR =
  'Backup SLH-DSA signer key row is not authenticated (invalid MAC): the stored signer '
  + 'may have been tampered with in D1. Refusing to sign or trust it. '
  + 'Reset the signer key via POST /api/admin/backup/signer-key/reset '
  + '(master password + step-up); pin the previous signer public keys only if '
  + 'you can confirm them out of band.';

async function loadAuthenticatedSlhSigner(env: Env, row: BackupSignerRow): Promise<BackupSlhSignerKey> {
  if (!await trustAnchorStateMatches(
    env, TRUST_ANCHOR_STATE_SIGNER_SLH, Number(row.epoch) || 0, row.key_id)) {
    throw new Error(UNAUTHENTICATED_SLH_SIGNER_ERROR);
  }
  if (!String(row.mac || '').trim() || !await slhSignerRowAuthenticated(env, row)) {
    throw new Error(UNAUTHENTICATED_SLH_SIGNER_ERROR);
  }
  const publicKey = base64UrlToBytes(row.public_key);
  if (normalizeBackupSlh(row.alg) !== BACKUP_SLH_ALG
      || publicKey.byteLength !== BACKUP_SLH_PARAMS.publicKeyBytes
      || await sha256Hex(publicKey) !== row.key_id.toLowerCase()) {
    throw new Error(UNAUTHENTICATED_SLH_SIGNER_ERROR);
  }
  const opened = await openSignerPrivateKey(env, row.private_key, {
    salt: SLH_SIGNER_SEAL_SALT,
    privateKeyBytes: BACKUP_SLH_PARAMS.privateKeyBytes,
    alg: BACKUP_SLH_ALG,
    keyId: row.key_id,
  });
  try {
    if (opened.needsRewrap) {
      // Lazy reseal of a pre-AAD envelope, CAS on the old MAC so a
      // concurrent reset wins and this copy is discarded.
      const resealed = await sealSignerPrivateKey(env, opened.privateKey, {
        salt: SLH_SIGNER_SEAL_SALT, alg: BACKUP_SLH_ALG, keyId: row.key_id,
      });
      const epoch = Number(row.epoch) || 0;
      const mac = await slhSignerRowMac(env, { ...row, private_key: resealed, epoch });
      if (mac) {
        await env.DB.prepare(
          `UPDATE ${BACKUP_SIGNER_SLH_KEY_TABLE} SET private_key = ?, mac = ?
           WHERE singleton = 1 AND key_id = ? AND mac = ?`
        ).bind(resealed, mac, row.key_id, String(row.mac || '')).run()
          .catch(() => null);
      }
    }
  } catch {
    // Reseal is best-effort migration; the opened key stays usable.
  }
  return {
    keyId: row.key_id,
    alg: BACKUP_SLH_ALG,
    publicKey,
    privateKey: opened.privateKey,
  };
}

export async function ensureBackupSlhSignerKey(env: Env): Promise<BackupSlhSignerKey> {
  await ensureSlhSignerTable(env);
  await env.DB.prepare(
    `INSERT OR IGNORE INTO ${BACKUP_SIGNER_SLH_KEY_TABLE} (singleton, key_id, alg, public_key, private_key, created_at, mac) VALUES (1, '', '', '', '', ?, '')`
  ).bind(new Date().toISOString()).run();
  const existing = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_SLH_KEY_TABLE} WHERE singleton = 1`
  ).first<BackupSignerRow>();
  if (!existing) throw new Error('Backup SLH-DSA signer key row is missing after initialization');
  if (existing.key_id) return loadAuthenticatedSlhSigner(env, existing);
  const signer = await generateBackupSlhSignerKey();
  const createdAt = new Date().toISOString();
  let sealed: string;
  let epoch: number;
  let mac: string | null;
  try {
    sealed = await sealSignerPrivateKey(env, signer.privateKey, {
      salt: SLH_SIGNER_SEAL_SALT, alg: signer.alg, keyId: signer.keyId,
    });
    epoch = await nextTrustAnchorEpoch(
      env, TRUST_ANCHOR_STATE_SIGNER_SLH, Number(existing.epoch) || 0);
    mac = await slhSignerRowMac(env, {
      key_id: signer.keyId, alg: signer.alg,
      public_key: bytesToBase64Url(signer.publicKey),
      private_key: sealed, created_at: createdAt, epoch,
    });
  } catch (error) {
    signer.privateKey.fill(0);
    throw error;
  }
  if (!mac) {
    signer.privateKey.fill(0);
    throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup signer key');
  }
  let stateError: unknown = null;
  try {
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_SIGNER_SLH, epoch, signer.keyId);
  } catch (error) {
    stateError = error;
  }
  if (!stateError) {
    const update = await env.DB.prepare(
      `UPDATE ${BACKUP_SIGNER_SLH_KEY_TABLE} SET key_id = ?, alg = ?, public_key = ?, private_key = ?, created_at = ?, mac = ?, epoch = ? WHERE singleton = 1 AND key_id = ''`
    ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, createdAt, mac, epoch).run()
      .catch((error) => { signer.privateKey.fill(0); throw error; });
    if (Number(update.meta?.changes ?? 0) !== 0) return signer;
  }
  signer.privateKey.fill(0);
  let lastError: unknown = stateError;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const winner = await env.DB.prepare(
      `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_SLH_KEY_TABLE} WHERE singleton = 1`
    ).first<BackupSignerRow>();
    if (winner?.key_id) {
      try {
        return await loadAuthenticatedSlhSigner(env, winner);
      } catch (error) {
        lastError = error;
      }
    }
    if (attempt < 39) await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw lastError instanceof Error ? lastError : new Error('Backup SLH-DSA signer key initialization did not converge');
}

/** Read-only SLH signer public key; null when not created yet or unauthenticated. */
export async function readExistingSlhSignerPublicKey(
  env: Env
): Promise<{ keyId: string; publicKey: string } | null> {
  const table = await env.DB.prepare(
    `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`
  ).bind(BACKUP_SIGNER_SLH_KEY_TABLE).first<{ sql: string | null }>().catch(() => null);
  if (!table?.sql) return null;
  const row = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_SLH_KEY_TABLE} WHERE singleton = 1`
  ).first<BackupSignerRow>().catch(() => null);
  const keyId = String(row?.key_id || '').trim();
  const publicKey = String(row?.public_key || '').trim();
  if (!row || !keyId || !publicKey) return null;
  if (!await trustAnchorStateMatches(
    env, TRUST_ANCHOR_STATE_SIGNER_SLH, Number(row.epoch) || 0, keyId)) {
    console.warn('Ignoring rolled-back backup SLH-DSA signer row (stale epoch); pin the signer key or reset it', { keyId });
    return null;
  }
  if (!await slhSignerRowAuthenticated(env, row)) {
    console.warn('Ignoring unauthenticated backup SLH-DSA signer row (invalid MAC); pin the signer key or reset it', { keyId });
    return null;
  }
  try {
    const publicKeyBytes = base64UrlToBytes(publicKey);
    if (normalizeBackupSlh(row.alg) !== BACKUP_SLH_ALG
        || publicKeyBytes.byteLength !== BACKUP_SLH_PARAMS.publicKeyBytes
        || await sha256Hex(publicKeyBytes) !== keyId.toLowerCase()) return null;
  } catch {
    return null;
  }
  return { keyId, publicKey };
}

/**
 * Dual-sign one archive's signed fields with both signer legs.
 * Callers must run this inside the BackupTransferRunner Durable
 * Object (free-plan CPU budget); see handlers/backup.ts delegation.
 */
export async function signBackupArchiveDual(
  env: Env,
  baseFields: {
    keyId: string;
    exportedAt: string;
    dbJsonHash: string;
    archiveManifestHash: string;
    attachmentsHash: string;
  }
): Promise<{ signature: BackupSignature; signerKeyId: string; slhSignerKeyId: string }> {
  const signer = await ensureBackupSignerKey(env);
  try {
    const slhSigner = await ensureBackupSlhSignerKey(env);
    try {
      // Pin gate (deep125040, extended to both legs): with pins
      // configured, restore is pins-only, so an archive whose ML-DSA
      // or SLH-DSA signer is unpinned could never restore. Refuse to
      // produce it. Both signers exist by now, so the admin can
      // export and pin the missing leg, then retry.
      const pins = await listTrustedBackupSignerKeys(env);
      if (pins.length) {
        const pinnedIds = new Set(pins.map((pin) => pin.keyId.toLowerCase()));
        const missing = [signer.keyId, slhSigner.keyId]
          .filter((id) => !pinnedIds.has(id.toLowerCase()));
        if (missing.length) {
          throw new Error(
            'Trusted backup signer pins are configured, but the current backup signer '
            + `(${missing.join(', ')}) is not pinned: a restore would reject every archive it signs. `
            + 'Export the current signer public keys and pin both signer legs before running a backup');
        }
      }
      const signedFields: BackupSignature['signedFields'] = {
        ...baseFields,
        signerKeyId: signer.keyId,
        signatureSuite: BACKUP_SIGNATURE_SUITE,
        slhSignerKeyId: slhSigner.keyId,
      };
      const signature: BackupSignature = {
        scheme: BACKUP_SIGNATURE_SCHEME_V5,
        alg: signer.alg,
        signerKeyId: signer.keyId,
        signature: signBackupDualDigestMlDsa(signer.privateKey, signedFields),
        secondSignature: {
          alg: slhSigner.alg,
          signerKeyId: slhSigner.keyId,
          signature: signBackupDualDigestSlh(slhSigner.privateKey, signedFields),
        },
        signedFields,
      };
      // closeout3: self-verify both legs inside the DO before the
      // signature leaves; a leg that does not verify against its
      // own public key must never produce an archive (it would be
      // unrestorable and retention could prune the good ones).
      if (!verifyBackupDualSignatureMlDsa(signer.publicKey, signature.signature, signedFields)
          || !verifyBackupDualSignatureSlh(
            slhSigner.publicKey, signature.secondSignature!.signature, signedFields)) {
        throw new Error('Backup dual signature self-verification failed; archive not produced');
      }
      return { signature, signerKeyId: signer.keyId, slhSignerKeyId: slhSigner.keyId };
    } finally {
      slhSigner.privateKey.fill(0);
    }
  } finally {
    signer.privateKey.fill(0);
  }
}

/**
 * Public export only, for the admin to pin locally before restores.
 * Read-only: returns null when no signer exists yet instead of creating
 * one — signer creation happens on the explicit backup path
 * (ensureBackupSignerKey during archive creation), never as a side effect
 * of a GET.
 */
export interface BackupSignerResetResult {
  keyId: string;
  publicKey: string;
  alg: BackupDsaAlg;
  previousKeyId: string | null;
  previousPublicKey: string | null;
  pinnedPreviousSigner: boolean;
  // SLH-DSA leg (slh-dual), reset together with the ML-DSA leg.
  slhKeyId: string;
  slhPublicKey: string;
  slhAlg: string;
  previousSlhKeyId: string | null;
  previousSlhPublicKey: string | null;
  pinnedPreviousSlhSigner: boolean;
}

/**
 * Reset the SLH-DSA signer leg. Same proof discipline as the ML-DSA
 * reset: the previous key is returned/pinned only when its row is
 * MAC-authenticated, state-matched, and fingerprint-bound.
 */
async function resetBackupSlhSignerKey(
  env: Env,
  options: { pinPreviousSigner?: boolean } = {}
): Promise<{
  slhKeyId: string; slhPublicKey: string; slhAlg: string;
  previousSlhKeyId: string | null; previousSlhPublicKey: string | null;
  pinnedPreviousSlhSigner: boolean;
}> {
  await ensureSlhSignerTable(env);
  const existing = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_SLH_KEY_TABLE} WHERE singleton = 1`
  ).first<BackupSignerRow>();
  let previousSlhKeyId: string | null = null;
  let previousSlhPublicKey: string | null = null;
  if (existing?.key_id && existing.public_key) {
    const proven = await trustAnchorStateMatches(
      env, TRUST_ANCHOR_STATE_SIGNER_SLH, Number(existing.epoch) || 0, existing.key_id)
      && await slhSignerRowAuthenticated(env, existing)
      && normalizeBackupSlh(existing.alg) === BACKUP_SLH_ALG
      && await sha256Hex(base64UrlToBytes(existing.public_key)).catch(() => '')
        === existing.key_id.toLowerCase();
    if (proven) {
      previousSlhKeyId = existing.key_id;
      previousSlhPublicKey = existing.public_key;
    }
  }
  const signer = await generateBackupSlhSignerKey();
  try {
    const sealed = await sealSignerPrivateKey(env, signer.privateKey, {
      salt: SLH_SIGNER_SEAL_SALT, alg: signer.alg, keyId: signer.keyId,
    });
    const now = new Date().toISOString();
    const epoch = await nextTrustAnchorEpoch(
      env, TRUST_ANCHOR_STATE_SIGNER_SLH, Number(existing?.epoch) || 0);
    const mac = await slhSignerRowMac(env, {
      key_id: signer.keyId, alg: signer.alg,
      public_key: bytesToBase64Url(signer.publicKey),
      private_key: sealed, created_at: now, epoch,
    });
    if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup signer key');
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_SIGNER_SLH, epoch, signer.keyId);
    let changes: number;
    if (existing) {
      const update = await env.DB.prepare(
        `UPDATE ${BACKUP_SIGNER_SLH_KEY_TABLE} SET key_id = ?, alg = ?, public_key = ?, private_key = ?, created_at = ?, mac = ?, epoch = ?
         WHERE singleton = 1 AND key_id = ?`
      ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, now, mac, epoch,
        String(existing.key_id || '')).run();
      changes = Number(update.meta?.changes ?? 0);
    } else {
      const insert = await env.DB.prepare(
        `INSERT OR IGNORE INTO ${BACKUP_SIGNER_SLH_KEY_TABLE} (singleton, key_id, alg, public_key, private_key, created_at, mac, epoch)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, now, mac, epoch).run();
      changes = Number(insert.meta?.changes ?? 0);
    }
    if (changes !== 1) {
      throw new Error('Backup SLH-DSA signer key changed concurrently; retry the reset');
    }
    let pinnedPreviousSlhSigner = false;
    if (options.pinPreviousSigner && previousSlhKeyId && previousSlhPublicKey
        && previousSlhKeyId !== signer.keyId) {
      try {
        await addTrustedBackupSignerKey(env, previousSlhKeyId, previousSlhPublicKey);
        pinnedPreviousSlhSigner = true;
      } catch (error) {
        if (!(error instanceof Error && /UNIQUE constraint failed/i.test(error.message))) {
          throw new Error(
            `SLH-DSA signer key was reset to ${signer.keyId}, but pinning the previous SLH-DSA signer failed: ${
              error instanceof Error ? error.message : String(error)}. `
            + `Previous SLH-DSA signer keyId=${previousSlhKeyId} publicKey=${previousSlhPublicKey} — pin it manually to keep old archives restorable`);
        }
        pinnedPreviousSlhSigner = true;
      }
    }
    return {
      slhKeyId: signer.keyId,
      slhPublicKey: bytesToBase64Url(signer.publicKey),
      slhAlg: signer.alg,
      previousSlhKeyId,
      previousSlhPublicKey,
      pinnedPreviousSlhSigner,
    };
  } finally {
    signer.privateKey.fill(0);
  }
}

/**
 * Reset (replace) the Worker-held signer key. This is the escape hatch for
 * the sealing-key deadlock: after ACCOUNT_ENCRYPTION_KEY (or, for a legacy
 * envelope, JWT_SECRET) rotation the stored private key can no longer be
 * unsealed and every backup fails. The caller must already have verified
 * master password + step-up. A fresh ML-DSA-87 signer is generated and
 * sealed under the current secret; the previous public key is returned so
 * the admin can pin it (pinPreviousSigner) and keep restoring archives the
 * old signer produced. Pinning is explicit and off by default: if the reset
 * is because the old signer may be compromised, its signatures must stop
 * being trusted. The replacement is CAS-guarded on the previous keyId so a
 * concurrent reset cannot silently interleave.
 */
// deep37440 C-L2: the signer replacement commits before its audit
// row; an audit failure (including constructing the storage
// handle) must never mask that committed result as a failed reset
// — the admin would retry against a signer that already changed.
async function writeSignerResetAuditBestEffort(
  env: Env,
  event: Parameters<typeof writeAuditEvent>[1]
): Promise<void> {
  try {
    await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), event);
  } catch (error) {
    console.warn('Backup signer reset audit write failed', {
      error: error instanceof Error ? error.message : String(error),
    });
  }
}

export async function resetBackupSignerKey(
  env: Env,
  userId: string,
  options: { pinPreviousSigner?: boolean } = {}
): Promise<BackupSignerResetResult> {
  await ensureSignerTableLayout(env);
  const existing = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<BackupSignerRow>();
  let previousKeyId = String(existing?.key_id || '').trim() || null;
  let previousPublicKey = String(existing?.public_key || '').trim() || null;
  // Previous-signer trust (deep480 #1 + deep600 #5/#14): the previous
  // key may be pinned/returned ONLY when the stored row proves itself
  // — current-generation state match plus a valid MAC, or the sealed-pair proof
  // for a legacy pre-MAC row. An envelope that no longer unseals is
  // NOT proof: a D1-injected signer row (attacker public key, garbage
  // private envelope) looks exactly like secret rotation, and the old
  // keep-on-unseal-failure path laundered it into a trusted pin.
  // Unprovable previous keys are dropped; the admin can still pin a
  // signer key they confirm out of band via the trusted-signer flow.
  if (existing?.key_id && previousKeyId && previousPublicKey) {
    let proven = false;
    // closeout P1-3: same epoch-0 heal window — the recorded
    // state vouches for this keyId, so the previous key may still
    // prove itself (MAC / sealed pair) for pinning before reset
    // moves the subject to the new key.
    if (await trustAnchorStateMatches(
      env, TRUST_ANCHOR_STATE_SIGNER, Number(existing.epoch) || 0, existing.key_id)
      || await signerEpochZeroHealEpoch(env, existing) !== null) {
      if (await signerRowAuthenticated(env, existing)) {
        proven = true;
      } else if (!String(existing.mac || '').trim()) {
        try {
          const opened = await openSignerPrivateKey(env, existing.private_key, {
            alg: 'ML-DSA-87', keyId: existing.key_id,
          });
          try {
            proven = await proveLegacySignerRow(existing, opened.privateKey);
          } finally {
            opened.privateKey.fill(0);
          }
        } catch {
          proven = false;
        }
      }
    }
    if (proven) {
      try {
        proven = await sha256Hex(base64UrlToBytes(previousPublicKey))
          === previousKeyId.toLowerCase();
      } catch {
        proven = false;
      }
    }
    if (!proven) {
      previousKeyId = null;
      previousPublicKey = null;
    }
  }

  const signer = await generateBackupSignerKey();
  // deep49440 F11: the reset result carries only the public key;
  // the generated private key is wiped on every path (sealed copy
  // in D1 is unaffected).
  try {
    const sealed = await sealSignerPrivateKey(env, signer.privateKey, {
      alg: signer.alg, keyId: signer.keyId,
    });
    const now = new Date().toISOString();
    const epoch = await nextTrustAnchorEpoch(
      env, TRUST_ANCHOR_STATE_SIGNER, Number(existing?.epoch) || 0);
    const mac = await signerRowMac(env, {
      key_id: signer.keyId, alg: signer.alg,
      public_key: bytesToBase64Url(signer.publicKey),
      private_key: sealed, created_at: now, epoch,
    });
    if (!mac) throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate the backup signer key');
    // State first (deep600 #14): replaying the pre-reset row afterwards
    // mismatches epoch+subject even though its MAC still verifies.
    await writeTrustAnchorState(env, TRUST_ANCHOR_STATE_SIGNER, epoch, signer.keyId);
    let changes: number;
    if (existing) {
      const update = await env.DB.prepare(
        `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET key_id = ?, alg = ?, public_key = ?, private_key = ?, created_at = ?, mac = ?, epoch = ?
         WHERE singleton = 1 AND key_id = ?`
      ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, now, mac, epoch,
        String(existing.key_id || '')).run();
      changes = Number(update.meta?.changes ?? 0);
    } else {
      const insert = await env.DB.prepare(
        `INSERT OR IGNORE INTO ${BACKUP_SIGNER_KEY_TABLE} (singleton, key_id, alg, public_key, private_key, created_at, mac, epoch)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, now, mac, epoch).run();
      changes = Number(insert.meta?.changes ?? 0);
    }
    if (changes !== 1) {
      throw new Error('Backup signer key changed concurrently; retry the reset');
    }

    let pinnedPreviousSigner = false;
    if (options.pinPreviousSigner && previousKeyId && previousPublicKey
        && previousKeyId !== signer.keyId) {
      try {
        await addTrustedBackupSignerKey(env, previousKeyId, previousPublicKey);
        pinnedPreviousSigner = true;
      } catch (error) {
        // Already pinned is fine; anything else must not hide that the reset
        // itself succeeded. deep3600: the throw below used to skip the
        // audit write entirely, so a completed reset left no trail —
        // record it here, marked pinFailed, then throw as before.
        if (!(error instanceof Error && /UNIQUE constraint failed/i.test(error.message))) {
          await writeSignerResetAuditBestEffort(env, {
            actorUserId: userId,
            action: 'backup_signer_key_reset',
            category: 'security',
            level: 'security',
            targetType: 'backup_signer_key',
            targetId: signer.keyId,
            // pinFailed is the explicit marker; reason duplicates it
            // under a key the audit metadata allowlist already keeps.
            metadata: {
              keyId: signer.keyId, previousKeyId,
              pinnedPreviousSigner: false, pinFailed: true,
              reason: 'previous_signer_pin_failed',
            },
          });
          throw new Error(
            `Signer key was reset to ${signer.keyId}, but pinning the previous signer failed: ${
              error instanceof Error ? error.message : String(error)}. `
            + `Previous signer keyId=${previousKeyId} publicKey=${previousPublicKey} — pin it manually to keep old archives restorable`
          );
        }
        pinnedPreviousSigner = true;
      }
    }

    await writeSignerResetAuditBestEffort(env, {
      actorUserId: userId,
      action: 'backup_signer_key_reset',
      category: 'security',
      level: 'security',
      targetType: 'backup_signer_key',
      targetId: signer.keyId,
      metadata: { keyId: signer.keyId, previousKeyId, pinnedPreviousSigner },
    });
    // Reset the SLH-DSA leg together with the ML-DSA leg so a reset
    // never leaves one leg on the old (possibly compromised) key.
    const slhReset = await resetBackupSlhSignerKey(env, options);
    return {
      keyId: signer.keyId,
      publicKey: bytesToBase64Url(signer.publicKey),
      alg: signer.alg,
      previousKeyId,
      previousPublicKey,
      pinnedPreviousSigner,
      ...slhReset,
    };
  } finally {
    signer.privateKey.fill(0);
  }
}

export async function getBackupSignerPublicKeyExport(
  env: Env
): Promise<{
  keyId: string; publicKey: string; alg: BackupDsaAlg;
  slhKeyId: string | null; slhPublicKey: string | null; slhAlg: string;
} | null> {
  const existing = await readExistingSignerPublicKey(env);
  if (!existing) return null;
  const alg = resolveStoredDsa(null, base64UrlToBytes(existing.publicKey).byteLength);
  const slh = await readExistingSlhSignerPublicKey(env);
  return {
    keyId: existing.keyId, publicKey: existing.publicKey, alg,
    slhKeyId: slh?.keyId ?? null,
    slhPublicKey: slh?.publicKey ?? null,
    slhAlg: BACKUP_SLH_ALG,
  };
}

// Locally pinned signer public keys. When pins exist, matching ANY pinned
// key is sufficient (OR logic): a fresh instance that generated its own
// signer before the old archive is restored must not be locked out when the
// admin correctly pinned the archive's signer offline. With no pins, the
// instance signer itself must verify.
const BACKUP_TRUSTED_SIGNER_KEYS_TABLE = 'backup_trusted_signer_keys';

/**
 * Pin authentication (deep360 #34): the pin table lives in the same D1
 * database an attacker with a D1 write primitive can reach, so a bare
 * (key_id, public_key) row is not a trust anchor — it can be injected
 * wholesale and then "verify" a forged archive signed by the injected
 * key. Every pin therefore carries an HMAC keyed by a Worker secret
 * (ACCOUNT_ENCRYPTION_KEY, falling back to JWT_SECRET) over the pin
 * contents. Rows without a valid MAC — including every pin registered
 * before this change — are NOT trusted and are excluded from listing
 * and verification; the admin re-registers (re-pins) the signer public
 * key, which rewrites the row with a MAC. There is deliberately no
 * silent migration of legacy rows: a legacy row is indistinguishable
 * from an injected one.
 */
async function trustedSignerPinMac(
  env: Env, keyId: string, publicKey: string, createdAt: string, epoch: number
): Promise<string | null> {
  return trustAnchorMac(env, 'bitkey.trusted-signer-pin.v1', [
    keyId, publicKey, createdAt, String(Number(epoch) || 0),
  ]);
}

async function trustedSignerPinAuthenticated(
  env: Env, keyId: string, publicKey: string, createdAt: string, epoch: number, mac: string
): Promise<boolean> {
  if (await trustAnchorMacAuthenticated(env, 'bitkey.trusted-signer-pin.v1', [
    keyId, publicKey, createdAt, String(Number(epoch) || 0),
  ], mac)) return true;
  if ((Number(epoch) || 0) === 0) {
    return trustAnchorMacAuthenticated(env, 'bitkey.trusted-signer-pin.v1', [
      keyId, publicKey, createdAt,
    ], mac);
  }
  return false;
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function ensureTrustedSignerKeysTable(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} (
      key_id TEXT PRIMARY KEY,
      public_key TEXT NOT NULL,
      created_at TEXT NOT NULL,
      mac TEXT NOT NULL DEFAULT '',
      epoch INTEGER NOT NULL DEFAULT 0
    )`
  ).run();
  const columns = await env.DB.prepare(`PRAGMA table_info(${BACKUP_TRUSTED_SIGNER_KEYS_TABLE})`)
    .all<{ name: string }>();
  if (!(columns.results || []).some((column) => column.name === 'mac')) {
    await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} ADD COLUMN mac TEXT NOT NULL DEFAULT ''`);
  }
  if (!(columns.results || []).some((column) => column.name === 'epoch')) {
    await addColumnIfMissing(env, `ALTER TABLE ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0`);
  }
}

export async function listTrustedBackupSignerKeys(
  env: Env
): Promise<Array<{ keyId: string; publicKey: string; createdAt: string }>> {
  await ensureTrustedSignerKeysTable(env);
  const rows = await env.DB.prepare(
    `SELECT key_id, public_key, created_at, mac, epoch FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} ORDER BY created_at ASC`
  ).all<{ key_id: string; public_key: string; created_at: string; mac: string; epoch: number }>();
  const authenticated: Array<{ keyId: string; publicKey: string; createdAt: string }> = [];
  for (const row of rows.results || []) {
    const keyId = String(row.key_id || '');
    const publicKey = String(row.public_key || '');
    const createdAt = String(row.created_at || '');
    const epoch = Number(row.epoch) || 0;
    // MAC + anti-rollback state (deep600 #14): a pin replayed after
    // unpin mismatches the tombstone epoch/subject and stays untrusted
    // even though its MAC still verifies.
    if (!await trustedSignerPinAuthenticated(env, keyId, publicKey, createdAt, epoch, String(row.mac || ''))
        || !await trustAnchorStateMatches(env, trustAnchorStatePinKey(keyId), epoch, keyId)) {
      // Legacy (pre-MAC), injected/tampered, or rolled-back pin: never
      // trusted. The admin must re-pin explicitly to restore trust.
      console.warn('Ignoring unauthenticated trusted signer pin (missing/invalid MAC or stale epoch); re-pin the signer key', { keyId });
      continue;
    }
    authenticated.push({ keyId, publicKey, createdAt });
  }
  return authenticated;
}

/** Exact public-key sizes for the two pin slots (closeout P0-2). */
export const BACKUP_SIGNER_PIN_MAIN_PUBLIC_KEY_BYTES =
  BACKUP_DSA_PARAMS['ML-DSA-87'].publicKeyBytes;
export const BACKUP_SIGNER_PIN_SLH_PUBLIC_KEY_BYTES =
  BACKUP_SLH_PARAMS.publicKeyBytes;

/**
 * Pure pin-payload validation (no DB): the handler runs this before
 * consuming the single-use step-up proof, addTrustedBackupSignerKey
 * re-runs it before writing.
 */
export async function validateTrustedBackupSignerPin(
  keyId: string,
  publicKey: string,
  expectedPublicKeyBytes?: number
): Promise<{ fingerprint: string; normalizedPublicKey: string }> {
  const normalizedKeyId = String(keyId || '').trim();
  const normalizedPublicKey = String(publicKey || '').trim();
  if (!normalizedKeyId || !normalizedPublicKey) {
    throw new Error('Signer key id and public key are required');
  }
  if (!/^[0-9a-f]{64}$/i.test(normalizedKeyId)) {
    throw new Error('Signer key id must be a 64-character hex fingerprint');
  }
  let publicKeyBytes: Uint8Array;
  try {
    publicKeyBytes = base64UrlToBytes(normalizedPublicKey);
  } catch {
    throw new Error('Signer public key is not valid base64url');
  }
  const dsa = dsaForPublicKeyLength(publicKeyBytes.byteLength);
  if (!dsa && publicKeyBytes.byteLength !== BACKUP_SLH_PARAMS.publicKeyBytes) {
    const allowed = Object.entries(BACKUP_DSA_PARAMS).map(([alg, p]) => `${alg}=${p.publicKeyBytes}`).join(', ');
    throw new Error(`Signer public key must be one of: ${allowed}, ${BACKUP_SLH_ALG}=${BACKUP_SLH_PARAMS.publicKeyBytes} bytes`);
  }
  // closeout P0-2: slot discipline. A pin request carries two
  // named slots (ML-DSA main, SLH-DSA second); a 64-byte key in
  // the main slot (or a 2592-byte key in the SLH slot) pins the
  // wrong leg and silently leaves the other leg unpinned, so
  // dual archives then fail restore — or worse, a single-leg pin
  // set reads as dual coverage. Enforce the exact slot size.
  if (expectedPublicKeyBytes !== undefined
      && publicKeyBytes.byteLength !== expectedPublicKeyBytes) {
    throw new Error(
      `Signer public key for this slot must be exactly ${expectedPublicKeyBytes} bytes`);
  }
  // The keyId is defined as the SHA-256 fingerprint of the public key and
  // is recomputed server-side: a pin whose keyId does not bind to its key
  // could never verify (verification matches on keyId first) and would
  // silently lock restores out, so reject it at registration time.
  const fingerprint = await sha256Hex(publicKeyBytes);
  if (fingerprint !== normalizedKeyId.toLowerCase()) {
    throw new Error('Signer key id does not match the SHA-256 fingerprint of the public key');
  }
  return { fingerprint, normalizedPublicKey };
}

export async function addTrustedBackupSignerKey(
  env: Env,
  keyId: string,
  publicKey: string
): Promise<void> {
  await addTrustedBackupSignerKeys(env, [{ keyId, publicKey }]);
}

/**
 * Pin one or both signer legs atomically: every leg is validated
 * and MACed first, then the trust-anchor state rows and pin rows
 * land in ONE D1 batch. The sequential form could commit the
 * ML-DSA leg and fail on the SLH leg, leaving a single-leg pin set
 * that reads as dual coverage while dual archives fail restore.
 * Pin inserts are guarded on their state row (epoch+subject), so a
 * lost state CAS race writes no pin for that leg; the changes
 * check then rolls back any leg this call did write.
 */
export async function addTrustedBackupSignerKeys(
  env: Env,
  legs: Array<{ keyId: string; publicKey: string }>
): Promise<void> {
  if (!legs.length) return;
  const prepared: Array<{
    fingerprint: string; normalizedPublicKey: string;
    createdAt: string; epoch: number; mac: string;
    stateKey: string; stateMac: string;
  }> = [];
  await ensureTrustedSignerKeysTable(env);
  await ensureTrustAnchorStateTable(env);
  for (const leg of legs) {
    const { fingerprint, normalizedPublicKey } =
      await validateTrustedBackupSignerPin(leg.keyId, leg.publicKey);
    const existingPin = await env.DB.prepare(
      `SELECT epoch FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} WHERE key_id = ?`
    ).bind(fingerprint).first<{ epoch: number }>();
    const stateKey = trustAnchorStatePinKey(fingerprint);
    const epoch = await nextTrustAnchorEpoch(
      env, stateKey, Number(existingPin?.epoch) || 0);
    const createdAt = new Date().toISOString();
    const mac = await trustedSignerPinMac(env, fingerprint, normalizedPublicKey, createdAt, epoch);
    if (!mac) {
      throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate signer pins');
    }
    const stateMac = await trustAnchorMac(
      env, 'bitkey.trust-anchor-state.v1', [stateKey, String(epoch), fingerprint]);
    if (!stateMac) {
      throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate backup trust anchors');
    }
    prepared.push({
      fingerprint, normalizedPublicKey, createdAt, epoch, mac, stateKey, stateMac,
    });
  }
  const statements: D1PreparedStatement[] = [];
  for (const leg of prepared) {
    statements.push(env.DB.prepare(
      `INSERT INTO ${BACKUP_TRUST_ANCHOR_STATE_TABLE} (state_key, epoch, subject, mac) VALUES (?, ?, ?, ?)
       ON CONFLICT(state_key) DO UPDATE SET epoch = excluded.epoch,
         subject = excluded.subject, mac = excluded.mac
       WHERE ${BACKUP_TRUST_ANCHOR_STATE_TABLE}.epoch < excluded.epoch
          OR (${BACKUP_TRUST_ANCHOR_STATE_TABLE}.epoch = excluded.epoch
              AND ${BACKUP_TRUST_ANCHOR_STATE_TABLE}.subject = excluded.subject)`
    ).bind(leg.stateKey, leg.epoch, leg.fingerprint, leg.stateMac));
  }
  for (const leg of prepared) {
    // Upsert: re-pinning the same key rewrites a legacy/
    // unauthenticated row with a MAC instead of failing on the
    // primary key. Guarded on the state row this batch wrote.
    statements.push(env.DB.prepare(
      `INSERT INTO ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} (key_id, public_key, created_at, mac, epoch)
       SELECT ?, ?, ?, ?, ?
       WHERE EXISTS (SELECT 1 FROM ${BACKUP_TRUST_ANCHOR_STATE_TABLE}
                     WHERE state_key = ? AND epoch = ? AND subject = ?)
       ON CONFLICT(key_id) DO UPDATE SET public_key = excluded.public_key,
         created_at = excluded.created_at, mac = excluded.mac, epoch = excluded.epoch`
    ).bind(leg.fingerprint, leg.normalizedPublicKey, leg.createdAt, leg.mac, leg.epoch,
      leg.stateKey, leg.epoch, leg.fingerprint));
  }
  const results = await env.DB.batch(statements);
  const pinResults = results.slice(prepared.length);
  if (pinResults.some((result) => Number(result.meta?.changes ?? 0) === 0)) {
    // A leg lost its state CAS race: remove the pin rows this call
    // wrote (matched on epoch+MAC, so a concurrent winner's row is
    // untouched) rather than leaving a partial leg set pinned.
    for (const leg of prepared) {
      await env.DB.prepare(
        `DELETE FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE}
         WHERE key_id = ? AND epoch = ? AND mac = ?`
      ).bind(leg.fingerprint, leg.epoch, leg.mac).run().catch(() => null);
    }
    throw new Error('Backup trust anchor changed concurrently; retry the operation');
  }
}

export async function removeTrustedBackupSignerKey(env: Env, keyId: string): Promise<number> {
  await ensureTrustedSignerKeysTable(env);
  // deep840: pins are stored under the lowercase fingerprint; an
  // uppercase keyId must still unpin (and tombstone) the same pin.
  const normalizedKeyId = String(keyId || '').trim().toLowerCase();
  const existingPin = await env.DB.prepare(
    `SELECT epoch FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} WHERE key_id = ?`
  ).bind(normalizedKeyId).first<{ epoch: number }>();
  // Tombstone first (deep600 #14): replaying the deleted pin row
  // afterwards mismatches epoch+subject and is never trusted again.
  // Written even when no pin row exists, so a replayed legacy pin
  // cannot resurrect trust after an explicit unpin.
  const epoch = await nextTrustAnchorEpoch(
    env, trustAnchorStatePinKey(normalizedKeyId), Number(existingPin?.epoch) || 0);
  await writeTrustAnchorState(env, trustAnchorStatePinKey(normalizedKeyId), epoch, '');
  const result = await env.DB.prepare(
    `DELETE FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} WHERE key_id = ?`
  ).bind(normalizedKeyId).run();
  return Number(result.meta?.changes ?? 0);
}

/**
 * deep2160: tombstone EVERY live trust anchor before a restore
 * deletes the anchor rows. Deleting rows alone left the recorded
 * state (epoch + subject) matching a replayed pre-restore signer /
 * recovery-key / pin row, resurrecting trust the restore meant to
 * clear. Each anchor's state moves to epoch+1 with subject ''
 * (the retire/unpin tombstone shape) BEFORE the caller deletes any
 * row, so an interrupted clear fails closed and a retry bumps
 * again. Legacy epoch-0 rows with no state row yet are tombstoned
 * too — without state they would authenticate on replay.
 */
export async function tombstoneAllBackupTrustAnchors(env: Env): Promise<void> {
  const tombstoned = new Set<string>();
  const tombstone = async (stateKey: string, rowEpoch: number) => {
    if (tombstoned.has(stateKey)) return;
    tombstoned.add(stateKey);
    const epoch = await nextTrustAnchorEpoch(env, stateKey, rowEpoch);
    await writeTrustAnchorState(env, stateKey, epoch, '');
  };
  // Recorded state first: any anchor the state still vouches for
  // (subject non-empty), including pins whose row is already gone.
  await ensureTrustAnchorStateTable(env);
  const states = await env.DB.prepare(
    `SELECT state_key, epoch, subject FROM ${BACKUP_TRUST_ANCHOR_STATE_TABLE} WHERE subject <> ''`
  ).all<{ state_key: string; epoch: number; subject: string }>();
  for (const state of states.results || []) {
    await tombstone(String(state.state_key), Number(state.epoch) || 0);
  }
  // Then live rows (legacy rows may have no state row at all).
  await ensureSignerTableLayout(env);
  const signer = await env.DB.prepare(
    `SELECT key_id, epoch FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<{ key_id: string; epoch: number }>();
  if (signer?.key_id) await tombstone(TRUST_ANCHOR_STATE_SIGNER, Number(signer.epoch) || 0);
  await ensureSlhSignerTable(env);
  const slhSigner = await env.DB.prepare(
    `SELECT key_id, epoch FROM ${BACKUP_SIGNER_SLH_KEY_TABLE} WHERE singleton = 1`
  ).first<{ key_id: string; epoch: number }>();
  if (slhSigner?.key_id) await tombstone(TRUST_ANCHOR_STATE_SIGNER_SLH, Number(slhSigner.epoch) || 0);
  await ensureBackupPublicKeysTable(env);
  const recovery = await env.DB.prepare(
    `SELECT MAX(epoch) AS epoch, COUNT(*) AS count FROM ${BACKUP_PUBLIC_KEY_TABLE}`
  ).first<{ epoch: number | null; count: number }>();
  if (Number(recovery?.count || 0) > 0) {
    await tombstone(TRUST_ANCHOR_STATE_RECOVERY, Number(recovery?.epoch) || 0);
  }
  await ensureTrustedSignerKeysTable(env);
  const pins = await env.DB.prepare(
    `SELECT key_id, epoch FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE}`
  ).all<{ key_id: string; epoch: number }>();
  for (const pin of pins.results || []) {
    if (pin.key_id) await tombstone(trustAnchorStatePinKey(String(pin.key_id)), Number(pin.epoch) || 0);
  }
}

/**
 * Read the existing signer public key without creating a signer. Only
 * a MAC-authenticated row (or a legacy row that proves itself via the
 * sealed private key) is returned; after a deliberate
 * ACCOUNT_ENCRYPTION_KEY change the row no longer authenticates and
 * the admin must pin the signer key out of band or reset it.
 */
export async function readExistingSignerPublicKey(env: Env): Promise<{ keyId: string; publicKey: string } | null> {
  const sql = await readSignerTableSql(env);
  if (!sql) return null;
  // Older layouts (pre-singleton) must be migrated first: this read is also
  // reached on a restore before any export has initialized the signer.
  await ensureSignerTableLayout(env);
  const row = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key, created_at, mac, epoch FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<BackupSignerRow>();
  const keyId = String(row?.key_id || '').trim();
  const publicKey = String(row?.public_key || '').trim();
  if (!row || !keyId || !publicKey) return null;
  // Trust-anchor authentication (deep480 #1): a MAC-authenticated row
  // is trusted as-is. A legacy pre-MAC row must prove itself via the
  // sealed private key (loadAuthenticatedSigner also upgrades it with
  // a MAC). Anything else — invalid MAC, swapped public key, envelope
  // that no longer unseals after secret rotation — is NOT trusted for
  // verification; the admin pins the signer key out of band instead.
  const stateMatches = await trustAnchorStateMatches(
    env, TRUST_ANCHOR_STATE_SIGNER, Number(row.epoch) || 0, keyId);
  // closeout P1-3: an epoch-0 row whose recorded state already
  // vouches for this keyId goes through the proving load below,
  // which backfills the row epoch instead of ignoring it forever.
  const healable = !stateMatches
    && await signerEpochZeroHealEpoch(env, row) !== null;
  if (!stateMatches && !healable) {
    console.warn('Ignoring rolled-back backup signer row (stale epoch); pin the signer key or reset it', { keyId });
    return null;
  }
  if (stateMatches && String(row.mac || '').trim()) {
    if (!await signerRowAuthenticated(env, row)) {
      console.warn('Ignoring unauthenticated backup signer row (invalid MAC); pin the signer key or reset it', { keyId });
      return null;
    }
    return { keyId, publicKey };
  }
  try {
    const signer = await loadAuthenticatedSigner(env, row);
    try {
      return { keyId: signer.keyId, publicKey: bytesToBase64Url(signer.publicKey) };
    } finally {
      // deep55440 D-L1: this read only needs the public key; the
      // unsealed legacy signer private key must not linger.
      signer.privateKey.fill(0);
    }
  } catch {
    console.warn('Ignoring unauthenticated legacy backup signer row (proof failed); pin the signer key or reset it', { keyId });
    return null;
  }
}

/**
 * Verify signature.json for an already decrypted plaintext restore archive.
 *
 * Trust is OR across the two sources, with pins taking precedence when
 * configured: if the admin pinned signer keys offline, verifying against
 * any one pinned key is sufficient — even when this instance has since
 * generated a different signer (the fresh-instance restore trap). If no
 * pins exist, the archive must verify against this instance's Worker-held
 * signer, so a forged archive written directly to remote storage is
 * rejected. A replaced Cloudflare-side signer cannot re-authorize forged
 * archives while pins are configured, because pins are then the only
 * accepted source. Fails closed.
 */

/**
 * Signature scheme dispatch (slh-dual). Returns 'v4' for legacy
 * single ML-DSA archives, 'v5' for dual-signed archives, null for
 * anything malformed/confused. v5 requires the exact suite, both
 * legs present with matching key ids, and strict field shapes (no
 * legacy empty-value tolerance). v4 must NOT carry v5 fields.
 */
function backupSignatureSchemeKind(signature: BackupSignature): 'v4' | 'v5' | null {
  if (!signature || typeof signature !== 'object') return null;
  const fields = signature.signedFields;
  if (!fields || typeof fields !== 'object') return null;
  if (signature.scheme === BACKUP_SIGNATURE_SCHEME) {
    if (signature.secondSignature !== undefined) return null;
    if (fields.signatureSuite !== undefined || fields.slhSignerKeyId !== undefined) return null;
    return 'v4';
  }
  if (signature.scheme !== BACKUP_SIGNATURE_SCHEME_V5) return null;
  if (resolveSignatureDsa(signature.alg) !== 'ML-DSA-87') return null;
  if (fields.signatureSuite !== BACKUP_SIGNATURE_SUITE) return null;
  const second = signature.secondSignature;
  if (!second || typeof second !== 'object') return null;
  if (normalizeBackupSlh(second.alg) !== BACKUP_SLH_ALG) return null;
  const slhKeyId = String(second.signerKeyId || '').trim();
  if (!/^[0-9a-f]{64}$/i.test(slhKeyId)) return null;
  if (String(fields.slhSignerKeyId ?? '') !== slhKeyId) return null;
  if (!String(second.signature || '').trim()) return null;
  if (!/^[0-9a-f]{64}$/i.test(String(fields.keyId ?? ''))) return null;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(String(fields.exportedAt ?? ''))) return null;
  for (const hashField of ['dbJsonHash', 'archiveManifestHash', 'attachmentsHash'] as const) {
    if (!/^[0-9a-f]{64}$/i.test(String(fields[hashField] ?? ''))) return null;
  }
  return 'v5';
}

async function trustedKeyBytes(
  key: { keyId: string; publicKey: string },
  wantedKeyId: string
): Promise<Uint8Array | null> {
  if (key.keyId.toLowerCase() !== wantedKeyId.toLowerCase()) return null;
  let publicKeyBytes: Uint8Array;
  try {
    publicKeyBytes = base64UrlToBytes(String(key.publicKey || ''));
  } catch {
    return null;
  }
  if (await sha256Hex(publicKeyBytes) !== key.keyId.toLowerCase()) return null;
  return publicKeyBytes;
}

export async function assertPlaintextRestoreSignature(
  env: Env,
  files: Record<string, Uint8Array>
): Promise<string | null> {
  const signatureBytes = files['signature.json'];
  if (!signatureBytes) {
    throw new Error('Backup archive is not signed; signed archives are required');
  }
  const manifestBytes = files['manifest.json'];
  // The signed dbJsonHash binds the payload that went into the outer
  // V4 container: the inner-encrypted container (db.inner) when the
  // inner layer is present, plaintext db.json otherwise.
  const dbBytes = files['db.inner'] || files['db.json'];
  if (!manifestBytes || !dbBytes) {
    throw new Error('Plaintext restore archive is missing manifest.json or db.json');
  }
  let signature: BackupSignature;
  try {
    signature = JSON.parse(new TextDecoder().decode(signatureBytes)) as BackupSignature;
  } catch {
    throw new Error('Backup signature is malformed');
  }
  const schemeKind = backupSignatureSchemeKind(signature);
  if (!schemeKind) {
    throw new Error('Unsupported backup signature scheme');
  }
  const sha256Hex = async (bytes: Uint8Array): Promise<string> => {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
  };
  const attachmentEntries: Array<{ name: string; sha256Hex: string }> = [];
  for (const [name, bytes] of Object.entries(files)) {
    if (!name.startsWith('attachments/')) continue;
    attachmentEntries.push({ name, sha256Hex: await sha256Hex(bytes) });
  }
  return verifyPlaintextSignatureFromHashes(env, {
    signature,
    manifestBytes,
    dbJsonHash: await sha256Hex(dbBytes),
    attachmentEntries,
    attachmentSizes: Object.fromEntries(
      attachmentEntries.map((entry) => [entry.name, files[entry.name].byteLength])),
  });
}

/**
 * Hash-level core of assertPlaintextRestoreSignature: manifest
 * external-blob binding, attachmentsHash candidates, and dual-leg
 * trust verification. Split out so ordinary-Worker callers (restore
 * precheck/inspect on the free plan) can delegate JUST this
 * CPU-heavy verification (~10ms of ML-DSA+SLH-DSA verify) to the
 * BackupTransferRunner DO, sending hashes instead of archive bytes.
 */
export async function verifyPlaintextSignatureFromHashes(
  env: Env,
  input: {
    signature: BackupSignature;
    manifestBytes: Uint8Array;
    dbJsonHash: string;
    attachmentEntries: Array<{ name: string; sha256Hex: string }>;
    attachmentSizes: Record<string, number>;
  }
): Promise<string | null> {
  const { signature, manifestBytes, attachmentEntries } = input;
  const schemeKind = backupSignatureSchemeKind(signature);
  if (!schemeKind) {
    throw new Error('Unsupported backup signature scheme');
  }
  // External-attachment archives (deep360 MH2): the signed manifest
  // carries each external blob's SHA-256, and new exports bind
  // attachmentsHash to those manifest entries (not to whatever happens
  // to be inline), so a CLI-merged archive — manifest and signature
  // untouched, blobs added under attachments/ — still verifies, and a
  // remote-fetch restore verifies before any blob is downloaded.
  // Legacy external archives were signed over an empty inline set;
  // that form is accepted only when every inline blob present matches
  // the signed manifest hash/size exactly, so the binding still holds
  // through the manifest. Extra inline files not in the manifest fail.
  let manifestAttachmentStorage: string | null = null;
  const manifestBlobEntries: Array<{ name: string; sha256Hex: string }> = [];
  const manifestBlobByName = new Map<string, { sizeBytes: number; sha256Hex?: string }>();
  try {
    const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as {
      attachmentStorage?: unknown;
      attachmentBlobs?: Array<{ blobName?: unknown; sizeBytes?: unknown; sha256Hex?: unknown }>;
    };
    assertManifestAttachmentBlobsShape(manifest);
    manifestAttachmentStorage = typeof manifest.attachmentStorage === 'string'
      ? manifest.attachmentStorage : null;
    for (const blob of manifest.attachmentBlobs || []) {
      const blobName = String(blob?.blobName || '').trim();
      if (!blobName) continue;
      const entryName = `attachments/${blobName}.bin`;
      const blobSha = typeof blob.sha256Hex === 'string' ? blob.sha256Hex.trim().toLowerCase() : undefined;
      manifestBlobByName.set(entryName, {
        sizeBytes: Number(blob.sizeBytes) || 0,
        ...(blobSha ? { sha256Hex: blobSha } : {}),
      });
      if (blobSha) manifestBlobEntries.push({ name: entryName, sha256Hex: blobSha });
    }
  } catch {
    throw new Error('Backup archive manifest is malformed');
  }
  const isExternal = manifestAttachmentStorage === 'external';
  if (isExternal) {
    for (const entry of attachmentEntries) {
      const declared = manifestBlobByName.get(entry.name);
      if (!declared) {
        throw new Error(`Backup archive contains an attachment not declared in the signed manifest: ${entry.name}`);
      }
      if (input.attachmentSizes[entry.name] !== declared.sizeBytes) {
        throw new Error(`Backup attachment size does not match the signed manifest: ${entry.name}`);
      }
      if (declared.sha256Hex && entry.sha256Hex !== declared.sha256Hex) {
        throw new Error(`Backup attachment content does not match the signed manifest: ${entry.name}`);
      }
    }
  }
  const signatureKeyId = String(signature.signerKeyId || '').trim();
  const signatureBytesValue = String(signature.signature || '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signatureKeyId)) {
    throw new Error('Backup signature has an invalid signer key id');
  }
  if (!signatureBytesValue) {
    throw new Error('Backup signature is missing the signature value');
  }
  if (String(signature.signedFields?.signerKeyId ?? '') !== signatureKeyId) {
    throw new Error('Backup signature signer key id does not match the signed fields');
  }
  // deep3480: signedFields keyId/exportedAt feed a space-joined
  // signing input; pin their shapes so field boundaries cannot blur.
  const signedKeyId = String(signature.signedFields?.keyId ?? '');
  if (signedKeyId && !/^[0-9a-f]{64}$/i.test(signedKeyId)) {
    throw new Error('Backup signature has an invalid signed key id');
  }
  const signedExportedAt = String(signature.signedFields?.exportedAt ?? '');
  if (signedExportedAt && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(signedExportedAt)) {
    throw new Error('Backup signature has an invalid signed exportedAt');
  }
  const attachmentsHashCandidates: string[] = [];
  if (isExternal && manifestBlobEntries.length) {
    attachmentsHashCandidates.push(
      await sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(manifestBlobEntries))));
  }
  attachmentsHashCandidates.push(
    await sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(
      isExternal ? [] : attachmentEntries))));
  const dbJsonHash = input.dbJsonHash;
  const archiveManifestHash = await sha256Hex(manifestBytes);
  const signedFieldsCandidates = attachmentsHashCandidates.map((attachmentsHash) => ({
    keyId: signature.signedFields?.keyId ?? '',
    signerKeyId: signature.signedFields?.signerKeyId ?? '',
    exportedAt: signature.signedFields?.exportedAt ?? '',
    dbJsonHash,
    archiveManifestHash,
    attachmentsHash,
    ...(schemeKind === 'v5' ? {
      signatureSuite: signature.signedFields?.signatureSuite ?? '',
      slhSignerKeyId: signature.signedFields?.slhSignerKeyId ?? '',
    } : {}),
  }));
  // Both legs must verify against the SAME signed-fields candidate
  // (same attachmentsHash); mixing candidates across legs is refused.
  const verifyLegs = async (
    mlKeys: Array<{ keyId: string; publicKey: string }>,
    slhKeys: Array<{ keyId: string; publicKey: string }>
  ): Promise<boolean> => {
    for (const signedFields of signedFieldsCandidates) {
      let mlOk = false;
      for (const key of mlKeys) {
        const publicKeyBytes = await trustedKeyBytes(key, signatureKeyId);
        if (!publicKeyBytes) continue;
        if (schemeKind === 'v5'
          ? verifyBackupDualSignatureMlDsa(publicKeyBytes, signatureBytesValue, signedFields)
          : verifyBackupSignature(publicKeyBytes, signatureBytesValue, signedFields, resolveSignatureDsa(signature.alg))) {
          mlOk = true;
          break;
        }
      }
      if (!mlOk) continue;
      if (schemeKind === 'v4') return true;
      const second = signature.secondSignature!;
      for (const key of slhKeys) {
        const publicKeyBytes = await trustedKeyBytes(key, second.signerKeyId);
        if (!publicKeyBytes) continue;
        if (verifyBackupDualSignatureSlh(publicKeyBytes, second.signature, signedFields)) {
          return true;
        }
      }
    }
    return false;
  };

  const pinnedKeys = (await listTrustedBackupSignerKeys(env)).map((row) => ({
    keyId: row.keyId,
    publicKey: row.publicKey,
  }));
  // Legacy single-signature archive while a dual (SLH) pin exists:
  // it still verifies under the pinned ML leg (old backups must
  // stay restorable), but say so explicitly — the archive carries
  // no second-leg protection the admin pinned for.
  const singleSignatureWarning = async (): Promise<string | null> => {
    if (schemeKind !== 'v4') return null;
    // closeout3: warn when EITHER an SLH leg is pinned OR this
    // instance's own SLH signer exists — the old check only looked
    // at pins, so an unpinned dual instance restored legacy
    // single-signature archives with no warning at all.
    if (await readExistingSlhSignerPublicKey(env).catch(() => null)) {
      return 'This is a legacy single-signature (v4) archive, but this '
        + 'instance has a dual-signature SLH-DSA signer leg: it verifies '
        + 'under the ML-DSA leg only and carries no '
        + 'second-leg signature protection.';
    }
    for (const pin of pinnedKeys) {
      try {
        if (base64UrlToBytes(pin.publicKey).byteLength
            === BACKUP_SLH_PARAMS.publicKeyBytes) {
          return 'This is a legacy single-signature (v4) archive, but a '
            + 'dual-signature SLH-DSA signer leg is pinned: it verifies '
            + 'under the pinned ML-DSA leg only and carries no '
            + 'second-leg signature protection.';
        }
      } catch { /* unparseable pin cannot be an SLH leg */ }
    }
    return null;
  };
  if (pinnedKeys.length) {
    // Pinned keys are the admin-held offline trust anchor. Legacy v4:
    // any one pinned ML-DSA key. Dual v5: BOTH legs must verify
    // against pinned keys (one per leg) — a pinned ML-DSA key alone
    // never authorizes a dual archive, and vice versa.
    if (!await verifyLegs(pinnedKeys, pinnedKeys)) {
      throw new Error('Backup signature does not match any pinned signer key; the archive may be forged or tampered with');
    }
    return singleSignatureWarning();
  }
  const ownSigner = await readExistingSignerPublicKey(env);
  const ownSlhSigner = schemeKind === 'v5' ? await readExistingSlhSignerPublicKey(env) : null;
  if (!ownSigner) {
    throw new Error('No trusted backup signer key is configured; pin the signer public key before restoring');
  }
  if (!await verifyLegs([ownSigner], ownSlhSigner ? [ownSlhSigner] : [])) {
    throw new Error('Backup signature does not match this instance signer key; the archive may be forged or tampered with');
  }
  return singleSignatureWarning();
}

/**
 * Verify an archive's manifest+signature pair without decrypting the
 * payload (deep480 #2 registry rebuild): the signature must verify
 * against a pinned signer (when pins exist) or this instance's
 * authenticated signer, the signed archiveManifestHash must match
 * the presented manifest bytes, and the signed attachmentsHash must
 * match the manifest's external-blob entries (or the empty set for
 * inline/legacy archives). dbJsonHash/keyId/exportedAt are taken from
 * the signed fields themselves — they are inside the signature, so
 * tampering with them breaks verification. Returns the signed
 * exportedAt on success, null on any failure (fail closed: the
 * archive is simply not re-registered).
 */
export async function verifyBackupArchiveManifestSignature(
  env: Env,
  manifestBytes: Uint8Array,
  signatureBytes: Uint8Array,
  options: {
    inlineAttachmentEntries?: Array<{ name: string; sha256Hex: string }>;
  } = {}
): Promise<{ exportedAt: string; signerKeyId: string } | null> {
  const detailed = await verifyBackupArchiveManifestSignatureDetailed(
    env, manifestBytes, signatureBytes, options);
  return detailed.verified;
}

/**
 * Detailed form: `authFailure` distinguishes "well-formed archive
 * whose signature no currently-trusted key verifies" (pin/signer
 * not yet configured or rotated — registering it becomes possible
 * the moment the admin pins the key) from structural forgery/
 * corruption. The registry rebuild negative-caches auth failures
 * only briefly; structural failures keep the long backoff.
 */
export async function verifyBackupArchiveManifestSignatureDetailed(
  env: Env,
  manifestBytes: Uint8Array,
  signatureBytes: Uint8Array,
  options: {
    inlineAttachmentEntries?: Array<{ name: string; sha256Hex: string }>;
  } = {}
): Promise<{
  verified: { exportedAt: string; signerKeyId: string } | null;
  authFailure: boolean;
}> {
  let signature: BackupSignature;
  let manifest: {
    attachmentStorage?: unknown;
    attachmentBlobs?: Array<{ blobName?: unknown; sha256Hex?: unknown }>;
  };
  try {
    signature = JSON.parse(new TextDecoder().decode(signatureBytes)) as BackupSignature;
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as typeof manifest;
  } catch {
    return { verified: null, authFailure: false };
  }
  try {
    assertManifestAttachmentBlobsShape(manifest);
  } catch {
    return { verified: null, authFailure: false };
  }
  const schemeKind = backupSignatureSchemeKind(signature);
  if (!schemeKind) return { verified: null, authFailure: false };
  const signerKeyId = String(signature.signerKeyId || '').trim();
  const signatureValue = String(signature.signature || '').trim();
  const signedFields = signature.signedFields;
  if (!/^[0-9a-f]{64}$/i.test(signerKeyId) || !signatureValue || !signedFields) return { verified: null, authFailure: false };
  if (String(signedFields.signerKeyId ?? '') !== signerKeyId) return { verified: null, authFailure: false };
  // deep11040: mirror the recovery CLI's assertSignedFieldsShape
  // tolerant shape check — a non-empty signed keyId must be hex64
  // and a non-empty signed exportedAt must be ISO-Z; empty values
  // pass (older archives may omit them).
  const signedKeyId = String(signedFields.keyId ?? '');
  if (signedKeyId && !/^[0-9a-f]{64}$/i.test(signedKeyId)) return { verified: null, authFailure: false };
  const signedExportedAt = String(signedFields.exportedAt ?? '');
  if (signedExportedAt && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(signedExportedAt)) return { verified: null, authFailure: false };
  if (String(signedFields.archiveManifestHash ?? '') !== await sha256Hex(manifestBytes)) return { verified: null, authFailure: false };
  const manifestEntries: Array<{ name: string; sha256Hex: string }> = [];
  for (const blob of manifest.attachmentBlobs || []) {
    const blobName = String(blob?.blobName || '').trim();
    const blobSha = typeof blob?.sha256Hex === 'string' ? blob.sha256Hex.trim().toLowerCase() : '';
    if (blobName && /^[0-9a-f]{64}$/.test(blobSha)) {
      manifestEntries.push({ name: `attachments/${blobName}.bin`, sha256Hex: blobSha });
    }
  }
  const attachmentsHashCandidates = [
    await sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(manifestEntries))),
    await sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput([]))),
  ];
  // Legacy inline archives signed attachmentsHash over the inline
  // attachments/* entries themselves (no external manifest list).
  // Without this third candidate they could never re-register and
  // were negative-cached forever; the caller supplies the entries
  // from a capped unzip of the archive it already downloaded.
  if (options.inlineAttachmentEntries?.length) {
    attachmentsHashCandidates.push(await sha256Hex(new TextEncoder().encode(
      buildAttachmentsDigestInput(options.inlineAttachmentEntries))));
  }
  if (!attachmentsHashCandidates.includes(String(signedFields.attachmentsHash ?? ''))) return { verified: null, authFailure: false };
  const exportedAt = String(signedFields.exportedAt ?? '');
  if (!Number.isFinite(Date.parse(exportedAt))) return { verified: null, authFailure: false };

  const pinnedKeys = (await listTrustedBackupSignerKeys(env).catch(() => []))
    .map((row) => ({ keyId: row.keyId, publicKey: row.publicKey }));
  const ownSigner = pinnedKeys.length ? null : await readExistingSignerPublicKey(env).catch(() => null);
  const ownSlhSigner = !pinnedKeys.length && schemeKind === 'v5'
    ? await readExistingSlhSignerPublicKey(env).catch(() => null) : null;
  const mlCandidates = pinnedKeys.length ? pinnedKeys : (ownSigner ? [ownSigner] : []);
  const slhCandidates = pinnedKeys.length ? pinnedKeys : (ownSlhSigner ? [ownSlhSigner] : []);
  let mlOk = false;
  for (const candidate of mlCandidates) {
    const publicKeyBytes = await trustedKeyBytes(candidate, signerKeyId);
    if (!publicKeyBytes) continue;
    if (schemeKind === 'v5'
      ? verifyBackupDualSignatureMlDsa(publicKeyBytes, signatureValue, signedFields)
      : verifyBackupSignature(publicKeyBytes, signatureValue, signedFields, resolveSignatureDsa(signature.alg))) {
      mlOk = true;
      break;
    }
  }
  if (!mlOk) return { verified: null, authFailure: true };
  if (schemeKind === 'v5') {
    const second = signature.secondSignature!;
    let slhOk = false;
    for (const candidate of slhCandidates) {
      const publicKeyBytes = await trustedKeyBytes(candidate, second.signerKeyId);
      if (!publicKeyBytes) continue;
      if (verifyBackupDualSignatureSlh(publicKeyBytes, second.signature, signedFields)) {
        slhOk = true;
        break;
      }
    }
    if (!slhOk) return { verified: null, authFailure: true };
  }
  return { verified: { exportedAt, signerKeyId }, authFailure: false };
}

/**
 * Remote attachment index authentication. The index lives on the backup
 * destination, where a write-only storage attacker could otherwise
 * tamper with it to make attachment sync skip blobs that are not really
 * there, or to drop archive->blob references so retention pruning
 * deletes blobs a retained archive still needs. The index payload is
 * therefore signed with the Worker-held backup signer (domain-separated
 * from archive signatures via the keyId field, which is never a real
 * recovery key id) and verified against this instance's signer or any
 * pinned signer before its contents are trusted for skipping/pruning.
 */
export interface RemoteAttachmentIndexSignature {
  signerKeyId: string;
  signedAt: string;
  signature: string;
  // Dual-signature leg (slh-dual). Absent on indexes written before
  // the upgrade; those verify under the legacy single-signature
  // digest and are rewritten dual-signed on the next save.
  slhSignerKeyId?: string;
  slhSignature?: string;
}

const REMOTE_ATTACHMENT_INDEX_DOMAIN = 'remote-attachment-index-v1';

function remoteAttachmentIndexSignedFields(
  signerKeyId: string,
  signedAt: string,
  payloadSha256Hex: string
): BackupSignature['signedFields'] {
  return {
    keyId: REMOTE_ATTACHMENT_INDEX_DOMAIN,
    signerKeyId,
    exportedAt: signedAt,
    dbJsonHash: payloadSha256Hex,
    archiveManifestHash: '',
    attachmentsHash: '',
  };
}

/**
 * Destination binding for the remote attachment index (deep360 #3):
 * the signed index payload carries this value so an index copied from
 * another destination (or another instance pointing at a different
 * bucket/path/credentials) never authenticates here. Keyed by a Worker
 * secret so the value stored on the destination does not leak a
 * dictionary-attackable hash of the destination credentials. Rotating
 * the secret invalidates the binding and the index is rebuilt
 * (fail-safe: pruning skipped that round).
 */
export async function remoteAttachmentIndexDestinationBinding(
  env: Env,
  destinationIdentity: string
): Promise<string> {
  // deep120240 L1: same gated root secret as the trust-anchor
  // MACs — a weak/reused account key (or a short/low-entropy JWT
  // fallback, or no secret at all, which used to HMAC under the
  // empty string) made the binding forgeable. Fail closed.
  const secret = trustAnchorRootSecret(env);
  if (!secret) {
    throw new Error(
      'A root secret (an independent random 32-byte ACCOUNT_ENCRYPTION_KEY, ' +
      'or a JWT_SECRET of at least 32 characters with sufficient entropy) ' +
      'is required to bind the remote attachment index to its destination');
  }
  // deep1080: HMAC instead of secret-prefix hash (length-extension /
  // concatenation ambiguity); old bindings simply fail and rebuild.
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(
    `bitkey.remote-attachment-index.destination.v2\0${destinationIdentity}`));
  return Array.from(new Uint8Array(mac))
    .map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function signRemoteAttachmentIndex(
  env: Env,
  canonicalPayload: string
): Promise<RemoteAttachmentIndexSignature> {
  const signer = await ensureBackupSignerKey(env);
  try {
    const slhSigner = await ensureBackupSlhSignerKey(env);
    try {
      const signedAt = new Date().toISOString();
      const payloadSha256Hex = await sha256Hex(new TextEncoder().encode(canonicalPayload));
      const signedFields: BackupSignature['signedFields'] = {
        ...remoteAttachmentIndexSignedFields(signer.keyId, signedAt, payloadSha256Hex),
        signatureSuite: BACKUP_SIGNATURE_SUITE,
        slhSignerKeyId: slhSigner.keyId,
      };
      return {
        signerKeyId: signer.keyId,
        signedAt,
        signature: signBackupDualDigestMlDsa(signer.privateKey, signedFields),
        slhSignerKeyId: slhSigner.keyId,
        slhSignature: signBackupDualDigestSlh(slhSigner.privateKey, signedFields),
      };
    } finally {
      slhSigner.privateKey.fill(0);
    }
  } finally {
    // deep43440 D10: per-run unsealed copy, wipe after signing.
    signer.privateKey.fill(0);
  }
}

export async function verifyRemoteAttachmentIndexSignature(
  env: Env,
  canonicalPayload: string,
  signature: RemoteAttachmentIndexSignature | null | undefined
): Promise<boolean> {
  const signerKeyId = String(signature?.signerKeyId || '').trim();
  const signedAt = String(signature?.signedAt || '').trim();
  const signatureValue = String(signature?.signature || '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signerKeyId) || !signedAt || !signatureValue) return false;
  const slhSignerKeyId = String(signature?.slhSignerKeyId || '').trim();
  const slhSignatureValue = String(signature?.slhSignature || '').trim();
  const dual = !!(slhSignerKeyId || slhSignatureValue);
  if (dual && (!/^[0-9a-f]{64}$/i.test(slhSignerKeyId) || !slhSignatureValue)) return false;
  const payloadSha256Hex = await sha256Hex(new TextEncoder().encode(canonicalPayload));
  const signedFields: BackupSignature['signedFields'] = {
    ...remoteAttachmentIndexSignedFields(signerKeyId, signedAt, payloadSha256Hex),
    ...(dual ? { signatureSuite: BACKUP_SIGNATURE_SUITE, slhSignerKeyId } : {}),
  };
  const candidates: Array<{ keyId: string; publicKey: string }> = [];
  const ownSigner = await readExistingSignerPublicKey(env).catch(() => null);
  if (ownSigner) candidates.push(ownSigner);
  const ownSlhSigner = await readExistingSlhSignerPublicKey(env).catch(() => null);
  if (ownSlhSigner) candidates.push(ownSlhSigner);
  const pinnedKeys = await listTrustedBackupSignerKeys(env).catch(() => []);
  for (const pinned of pinnedKeys) {
    candidates.push({ keyId: pinned.keyId, publicKey: pinned.publicKey });
  }
  if (!dual) {
    // closeout P0-2: once this instance has an SLH-DSA signer row
    // (dual era) or a pinned 64-byte SLH leg, a single-signed
    // index is a downgrade — an attacker who can forge/replay the
    // ML-DSA leg alone (or replay a pre-upgrade index) must not
    // get its contents trusted for skip/prune decisions. Refusing
    // here routes the caller into the existing unauthenticated
    // rebuild path, which re-registers from signed archives and
    // skips that round's prune. A genuinely old index on an
    // instance with no SLH signer/pin still verifies below.
    let hasSlhSignerRow = !!ownSlhSigner;
    if (!hasSlhSignerRow) {
      const row = await env.DB.prepare(
        `SELECT key_id FROM ${BACKUP_SIGNER_SLH_KEY_TABLE} WHERE singleton = 1`
      ).first<{ key_id: string }>().catch(() => null);
      hasSlhSignerRow = !!String(row?.key_id || '').trim();
    }
    const hasSlhPin = pinnedKeys.some((pinned) => {
      try {
        return base64UrlToBytes(pinned.publicKey).byteLength
          === BACKUP_SLH_PARAMS.publicKeyBytes;
      } catch {
        return false;
      }
    });
    if (hasSlhSignerRow || hasSlhPin) return false;
  }
  let mlOk = false;
  for (const candidate of candidates) {
    const publicKeyBytes = await trustedKeyBytes(candidate, signerKeyId);
    if (!publicKeyBytes) continue;
    if (dual
      ? verifyBackupDualSignatureMlDsa(publicKeyBytes, signatureValue, signedFields)
      : verifyBackupSignature(publicKeyBytes, signatureValue, signedFields)) {
      mlOk = true;
      break;
    }
  }
  if (!mlOk) return false;
  if (!dual) return true;
  for (const candidate of candidates) {
    const publicKeyBytes = await trustedKeyBytes(candidate, slhSignerKeyId);
    if (!publicKeyBytes) continue;
    if (verifyBackupDualSignatureSlh(publicKeyBytes, slhSignatureValue, signedFields)) return true;
  }
  return false;
}

/**
 * Encrypt a backup database JSON with the active backup public key.
 * The archive-level manifest.json is embedded as the V4 manifest so that the
 * encrypted payload stays bound to the archive it belongs to.
 */
export async function encryptBackupV4Database(
  dbJson: Uint8Array,
  manifestJson: Uint8Array,
  activeKey: BackupPublicKeyRecord
): Promise<Uint8Array> {
  if (!activeKey.ecdhPublicKey) {
    throw new Error(
      'Active backup key is not a hybrid ML-KEM-1024+P-384 key: ' +
      'register a hybrid recovery key first'
    );
  }
  return encryptBackupV4Payload(
    dbJson,
    manifestJson,
    base64UrlToBytes(activeKey.publicKey),
    base64UrlToBytes(activeKey.ecdhPublicKey)
  );
}

/**
 * Low-level variant that takes raw public key bytes (used by tests and by the
 * recovery CLI, which never talks to D1).
 */
export async function encryptBackupV4Payload(
  dbJson: Uint8Array,
  manifestJson: Uint8Array,
  publicKey: Uint8Array,
  ecdhPublicKey: Uint8Array
): Promise<Uint8Array> {
  if (manifestJson.length > MAX_MANIFEST_JSON_BYTES) throw new Error('Backup manifest is too large');
  let archiveManifest: Record<string, unknown>;
  try {
    archiveManifest = JSON.parse(new TextDecoder().decode(manifestJson)) as Record<string, unknown>;
  } catch {
    throw new Error('Backup manifest is not valid JSON');
  }
  const tableCounts = archiveManifest.tableCounts && typeof archiveManifest.tableCounts === 'object'
    ? archiveManifest.tableCounts as Record<string, number>
    : {};
  const includes = archiveManifest.includes && typeof archiveManifest.includes === 'object'
    ? archiveManifest.includes as { attachments?: boolean }
    : {};
  const chunkSize = BACKUP_V4.defaultChunkSize;
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < dbJson.length; offset += chunkSize) {
    chunks.push(dbJson.slice(offset, offset + chunkSize));
  }
  if (chunks.length === 0) chunks.push(new Uint8Array(0));
  const hashes = await Promise.all(chunks.map(async (chunk) => {
    const digest = await crypto.subtle.digest('SHA-256', chunk);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }));
  const manifest: Omit<V4Manifest, 'formatVersion' | 'suiteId' | 'keyId' | 'backupId'> = {
    exportedAt: String(archiveManifest.exportedAt || new Date().toISOString()),
    appVersion: String(archiveManifest.appVersion || 'unknown'),
    tableCounts,
    includes: { attachments: !!includes.attachments },
    blobSummary: archiveManifest.blobSummary as V4Manifest['blobSummary'],
    chunks: { count: chunks.length, size: chunkSize, hashes },
    archiveManifestHash: await sha256Hex(manifestJson),
  };
  return encryptBackup({ publicKey, ecdhPublicKey, manifest, chunks });
}

/**
 * Decrypt a V4 container produced by encryptBackupV4Database.
 * The Worker performs this only during a restore, with the recovery file and
 * passphrase supplied in-process; the key is never persisted or logged.
 */
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export interface BackupRestoreRecovery {
  recoveryFile: string;
  passphrase: string;
}

export async function decryptBackupV4Container(
  container: Uint8Array,
  recovery: BackupRestoreRecovery,
  expectedArchiveManifestHash?: string
): Promise<Uint8Array> {
  if (!isBackupV4Container(container)) {
    throw new Error('Not a Bitkey Backup V4 container');
  }
  const parsed = parseRecoveryFile(recovery.recoveryFile);
  const keys = await decryptRecoveryPrivateKeys(parsed, recovery.passphrase);
  try {
    const decrypted = await decryptBackup({
      privateKey: keys.mlkemPrivateKey,
      ecdhPrivateKey: keys.ecdhPrivateKey,
      container,
    });
    if (expectedArchiveManifestHash !== undefined && decrypted.manifest.archiveManifestHash !== expectedArchiveManifestHash) {
      throw new Error('Backup manifest does not match the archive it is bundled with');
    }
    // Re-verify every chunk against the authenticated manifest hash list.
    const hashes = decrypted.manifest.chunks.hashes;
    if (hashes.length !== decrypted.chunks.length) {
      throw new Error('Backup chunk hash list is inconsistent');
    }
    for (let i = 0; i < decrypted.chunks.length; i += 1) {
      const expected = hashes[i];
      const actual = await sha256Hex(decrypted.chunks[i]);
      if (expected !== actual) throw new Error(`Backup chunk ${i} failed hash verification`);
    }
    const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const dbBytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of decrypted.chunks) {
      dbBytes.set(chunk, offset);
      offset += chunk.length;
    }
    return dbBytes;
  } finally {
    keys.mlkemPrivateKey.fill(0);
    keys.ecdhPrivateKey.fill(0);
  }
}

export interface BackupKeyChallengeResult {
  challenge: string;
  container: Uint8Array;
}

/**
 * Create a proof-of-possession challenge: a random 32-byte value encrypted to
 * the candidate public key with the V4 KEM-DEM pipeline. The client can only
 * return the challenge by decapsulating with the matching recovery private key.
 */
export async function createBackupKeyChallenge(publicKeyJson: string): Promise<BackupKeyChallengeResult> {
  const { publicKey, ecdhPublicKey } = await importPublicKey(publicKeyJson);
  const challengeBytes = crypto.getRandomValues(new Uint8Array(32));
  const challenge = Array.from(challengeBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const manifest = {
    exportedAt: new Date().toISOString(),
    appVersion: 'pop',
    tableCounts: {},
    includes: { attachments: false },
    chunks: { count: 1, size: BACKUP_V4.defaultChunkSize, hashes: [await sha256Hex(challengeBytes)] },
    archiveManifestHash: await sha256Hex(challengeBytes),
  };
  const container = await encryptBackup({ publicKey, ecdhPublicKey, manifest, chunks: [challengeBytes] });
  return { challenge, container };
}

/**
 * Verify a proof-of-possession response: decrypt the challenge container with
 * the recovery file and compare with the expected challenge value.
 */
export async function verifyBackupKeyChallenge(
  container: Uint8Array,
  recoveryFile: string,
  passphrase: string,
  expectedChallenge: string
): Promise<boolean> {
  const dbBytes = await decryptBackupV4Container(container, { recoveryFile, passphrase });
  const actual = Array.from(dbBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return actual === expectedChallenge;
}

/**
 * Registration proof of possession, wired: issuing a challenge encrypts a
 * random 32-byte value to the candidate public key (createBackupKeyChallenge);
 * only the holder of the matching recovery private key can decrypt and
 * return it. The server stores only the SHA-256 of the challenge, bound to
 * the admin user and the candidate keyId, for 10 minutes, single-use.
 * Registration without a consumed challenge is refused by the handler, so
 * a mistyped or attacker-supplied public key can never be silently
 * registered (backups would be encrypted to a key nobody holds).
 */
const BACKUP_KEY_POP_CHALLENGE_TABLE = 'backup_key_pop_challenges';
const BACKUP_KEY_POP_CHALLENGE_TTL_MS = 10 * 60 * 1000;
// deep6240: bound live challenges per user across distinct candidate
// keys (same-key re-issue already supersedes). Registration needs
// one; a handful of headroom covers key rotation retries, and the
// oldest are evicted rather than blocking the newest attempt.
const BACKUP_KEY_POP_CHALLENGE_MAX_PER_USER = 5;

async function ensureBackupKeyPopChallengeTable(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ${BACKUP_KEY_POP_CHALLENGE_TABLE} (
      challenge_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      key_id TEXT NOT NULL,
      challenge_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    )`
  ).run();
}

export interface BackupKeyPopChallenge {
  challengeId: string;
  keyId: string;
  /** base64url V4 container encrypting the challenge to the candidate key. */
  container: string;
  expiresAt: string;
}

export async function issueBackupKeyPopChallenge(
  env: Env,
  publicKeyJson: string,
  userId: string
): Promise<BackupKeyPopChallenge> {
  const { keyId } = await importPublicKey(publicKeyJson);
  const { challenge, container } = await createBackupKeyChallenge(publicKeyJson);
  await ensureBackupKeyPopChallengeTable(env);
  const now = Date.now();
  // Prune expired challenges and supersede any earlier challenge for the
  // same user+key so at most one live challenge exists per registration.
  await env.DB.prepare(
    `DELETE FROM ${BACKUP_KEY_POP_CHALLENGE_TABLE} WHERE expires_at <= ? OR (user_id = ? AND key_id = ?)`
  ).bind(now, userId, keyId).run();
  const challengeId = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (b) => b.toString(16).padStart(2, '0')).join('');
  const challengeBytes = new Uint8Array(challenge.length / 2);
  for (let i = 0; i < challengeBytes.length; i += 1) {
    challengeBytes[i] = Number.parseInt(challenge.slice(i * 2, i * 2 + 2), 16);
  }
  await env.DB.prepare(
    `INSERT INTO ${BACKUP_KEY_POP_CHALLENGE_TABLE} (challenge_id, user_id, key_id, challenge_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(challengeId, userId, keyId, await sha256Hex(challengeBytes),
    now + BACKUP_KEY_POP_CHALLENGE_TTL_MS, new Date(now).toISOString()).run();
  await env.DB.prepare(
    `DELETE FROM ${BACKUP_KEY_POP_CHALLENGE_TABLE}
     WHERE user_id = ? AND challenge_id NOT IN (
       SELECT challenge_id FROM ${BACKUP_KEY_POP_CHALLENGE_TABLE}
       WHERE user_id = ? ORDER BY rowid DESC LIMIT ?
     )`
  ).bind(userId, userId, BACKUP_KEY_POP_CHALLENGE_MAX_PER_USER).run();
  return {
    challengeId,
    keyId,
    container: bytesToBase64Url(container),
    expiresAt: new Date(now + BACKUP_KEY_POP_CHALLENGE_TTL_MS).toISOString(),
  };
}

/**
 * Verify and atomically consume a PoP response. The response is the hex
 * challenge value the client recovered by decrypting the container with
 * the recovery private key. Consumption is a single conditional DELETE,
 * so a response can never be replayed for a second registration.
 */
export async function verifyAndConsumeBackupKeyPopChallenge(
  env: Env,
  input: { challengeId: string; userId: string; publicKeyJson: string; response: string }
): Promise<boolean> {
  const challengeId = String(input.challengeId || '').trim();
  const response = String(input.response || '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(challengeId) || !/^[0-9a-f]{64}$/.test(response)) return false;
  let keyId: string;
  try {
    keyId = (await importPublicKey(input.publicKeyJson)).keyId;
  } catch {
    return false;
  }
  const responseBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    responseBytes[i] = Number.parseInt(response.slice(i * 2, i * 2 + 2), 16);
  }
  await ensureBackupKeyPopChallengeTable(env);
  const result = await env.DB.prepare(
    `DELETE FROM ${BACKUP_KEY_POP_CHALLENGE_TABLE}
     WHERE challenge_id = ? AND user_id = ? AND key_id = ? AND challenge_hash = ? AND expires_at > ?`
  ).bind(challengeId, input.userId, keyId, await sha256Hex(responseBytes), Date.now()).run();
  return Number(result.meta?.changes ?? 0) === 1;
}

/**
 * Changed-format guard used by the restore path: V4 containers only.
 */
export function isBackupV4Container(bytes: Uint8Array): boolean {
  const magic = new TextEncoder().encode('BITKEYBKUP');
  if (bytes.length < magic.length) return false;
  for (let i = 0; i < magic.length; i += 1) {
    if (bytes[i] !== magic[i]) return false;
  }
  return true;
}

export async function fingerprintActiveBackupKey(env: Env): Promise<string | null> {
  const record = await getActiveBackupPublicKey(env);
  if (!record) return null;
  // The stored keyId is the hybrid fingerprint over both legs.
  return record.keyId;
}
