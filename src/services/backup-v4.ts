/*
 * Bitkey Backup V4 service.
 *
 * The Worker only ever holds the ML-KEM-768 public key. Backup payloads are
 * encrypted to that key (KEM-DEM), so a stolen backup object or a read-only
 * copy of D1/KV/R2 cannot be decrypted without the user's recovery file.
 */
import type { Env } from '../types';
import { StorageService } from './storage';
import { generateBackupSignerKey, type BackupSignerKey } from '../crypto/backup-signing.js';
import {
  BACKUP_V4,
  encryptBackup,
  decryptBackup,
  generateRecoveryKey,
  verifyRecoveryFile,
  importPublicKey,
  exportPublicKey,
  computeKeyId,
  decryptPrivateKeyFile,
  parseRecoveryFile,
  type V4Manifest,
  type GenerateRecoveryResult,
  type VerifyRecoveryResult,
  type ImportPublicKeyResult,
  type ExportPublicKeyResult,
} from '../crypto/backup-v4/index.js';
import { base64UrlToBytes, bytesToBase64Url } from '../crypto/backup-v4/base64.js';
import { writeAuditEvent } from './audit-events';

const BACKUP_PUBLIC_KEY_TABLE = 'backup_public_keys';
const MAX_MANIFEST_JSON_BYTES = 16 * 1024 * 1024;

export interface BackupPublicKeyRecord {
  keyId: string;
  kem: string;
  publicKey: string; // base64url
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
      updated_at TEXT NOT NULL
    )
  `).run();
  await env.DB.prepare(
    `CREATE INDEX IF NOT EXISTS idx_backup_public_keys_status ON ${BACKUP_PUBLIC_KEY_TABLE}(status)`
  ).run();
  // Enforce "at most one active key" at the database level. The check-then-insert
  // in registerBackupPublicKey covers the common case; this partial unique index
  // makes a concurrent second insert fail atomically instead of leaving two
  // active keys (which would strand backups the user cannot restore).
  await env.DB.prepare(
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_public_keys_single_active ON ${BACKUP_PUBLIC_KEY_TABLE}(status) WHERE status = 'active'`
  ).run();
}

/**
 * Get the active backup public key, if any.
 */
export async function getActiveBackupPublicKey(env: Env): Promise<BackupPublicKeyRecord | null> {
  await ensureBackupPublicKeysTable(env);
  const row = await env.DB.prepare(
    `SELECT key_id, kem, public_key, format_version, status, created_at, updated_at
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`
  ).first<{
    key_id: string;
    kem: string;
    public_key: string;
    format_version: number;
    status: 'active' | 'retired';
    created_at: string;
    updated_at: string;
  }>();
  if (!row) return null;
  return {
    keyId: row.key_id,
    kem: row.kem,
    publicKey: row.public_key,
    formatVersion: row.format_version,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Register a new backup public key.
 * The caller must have already completed re-authentication and, when a key is
 * already active, a proof of possession against it (see verifyBackupPublicKey).
 */
export async function registerBackupPublicKey(
  env: Env,
  publicKeyJson: string,
  userId: string
): Promise<ImportPublicKeyResult> {
  await ensureBackupPublicKeysTable(env);
  const { publicKey, keyId } = await importPublicKey(publicKeyJson);

  const existing = await env.DB.prepare(
    `SELECT key_id FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id = ?`
  ).bind(keyId).first<{ key_id: string }>();
  if (existing) throw new Error('Backup public key already registered');

  // Only one active key at a time: a new key must follow the explicit
  // rotation/reset flow, never a silent overwrite.
  const active = await getActiveBackupPublicKey(env);
  if (active) {
    throw new Error('An active backup key already exists: retire or reset it first');
  }

  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      `INSERT INTO ${BACKUP_PUBLIC_KEY_TABLE} (key_id, kem, public_key, format_version, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'active', ?, ?)`
    ).bind(keyId, BACKUP_V4.kem, bytesToBase64Url(publicKey), BACKUP_V4.formatVersion, now, now).run();
  } catch (error) {
    // The partial unique index rejects a concurrent second active insert. Surface
    // it with the same clean error the pre-check above produces.
    if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
      throw new Error('An active backup key already exists: retire or reset it first');
    }
    throw error;
  }

  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
    actorUserId: userId,
    action: 'backup_public_key_registered',
    category: 'security',
    level: 'security',
    targetType: 'backup_public_key',
    targetId: keyId,
    metadata: { keyId, kem: BACKUP_V4.kem, publicKeyBytes: publicKey.length },
  });

  return { publicKey, keyId };
}

/**
 * Retire the active backup public key (key rotation / reset).
 */
export async function retireBackupPublicKey(env: Env, keyId: string, userId: string): Promise<void> {
  await ensureBackupPublicKeysTable(env);
  const result = await env.DB.prepare(
    `UPDATE ${BACKUP_PUBLIC_KEY_TABLE} SET status = 'retired', updated_at = ? WHERE key_id = ? AND status = 'active'`
  ).bind(new Date().toISOString(), keyId).run();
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
  return exportPublicKey({ publicKey: base64UrlToBytes(record.publicKey) });
}

/**
 * Worker-held backup source-authentication signer (Option A). Generated on the
 * first backup and stored server-side so unattended automatic backups keep
 * working. Storing the private key here means a full Cloudflare compromise can
 * forge signatures; it does stop an attacker with only remote-storage write
 * access.
 */
const BACKUP_SIGNER_KEY_TABLE = 'backup_signer_key';
const SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX = 'aesgcm:v1:';

async function deriveSignerKeyEncryptionKey(jwtSecret: string): Promise<CryptoKey> {
  if (!jwtSecret) throw new Error('JWT_SECRET is required to protect the backup signer key');
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(jwtSecret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('bitkey.backup-signer.private-key.v1'),
      info: new TextEncoder().encode('aes-256-gcm'),
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function sealSignerPrivateJwk(jwtSecret: string, privateJwk: JsonWebKey): Promise<string> {
  const key = await deriveSignerKeyEncryptionKey(jwtSecret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(JSON.stringify(privateJwk))
  );
  return SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX + bytesToBase64Url(iv) + '.' + bytesToBase64Url(new Uint8Array(ciphertext));
}

async function openSignerPrivateJwk(jwtSecret: string, stored: string): Promise<JsonWebKey> {
  // Legacy rows written before encryption still hold a plaintext JWK; upgrade
  // them lazily on the next read instead of breaking an existing deployment.
  if (!stored.startsWith(SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX)) {
    return JSON.parse(stored) as JsonWebKey;
  }
  const [ivPart, ciphertextPart] = stored.slice(SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX.length).split('.');
  if (!ivPart || !ciphertextPart) throw new Error('Backup signer key envelope is malformed');
  const key = await deriveSignerKeyEncryptionKey(jwtSecret);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64UrlToBytes(ivPart) },
    key,
    base64UrlToBytes(ciphertextPart)
  );
  return JSON.parse(new TextDecoder().decode(plaintext)) as JsonWebKey;
}

function isSignerPrivateJwkSealed(stored: string): boolean {
  return stored.startsWith(SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX);
}

export async function ensureBackupSignerKey(env: Env): Promise<BackupSignerKey> {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS ${BACKUP_SIGNER_KEY_TABLE} (
      key_id TEXT PRIMARY KEY,
      public_jwk TEXT NOT NULL,
      private_jwk TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `).run();
  const existing = await env.DB.prepare(
    `SELECT key_id, public_jwk, private_jwk FROM ${BACKUP_SIGNER_KEY_TABLE} LIMIT 1`
  ).first<{ key_id: string; public_jwk: string; private_jwk: string }>();
  if (existing) {
    let privateJwk = await openSignerPrivateJwk(env.JWT_SECRET, existing.private_jwk);
    if (!isSignerPrivateJwkSealed(existing.private_jwk)) {
      const sealed = await sealSignerPrivateJwk(env.JWT_SECRET, privateJwk);
      await env.DB.prepare(
        `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET private_jwk = ? WHERE key_id = ?`
      ).bind(sealed, existing.key_id).run();
    }
    return {
      keyId: existing.key_id,
      publicJwk: JSON.parse(existing.public_jwk) as JsonWebKey,
      privateJwk,
    };
  }
  const signer = await generateBackupSignerKey();
  await env.DB.prepare(
    `INSERT INTO ${BACKUP_SIGNER_KEY_TABLE} (key_id, public_jwk, private_jwk, created_at) VALUES (?, ?, ?, ?)`
  ).bind(signer.keyId, JSON.stringify(signer.publicJwk), await sealSignerPrivateJwk(env.JWT_SECRET, signer.privateJwk), new Date().toISOString()).run();
  return signer;
}

/** Public export only, for the admin to pin locally before restores. */
export async function getBackupSignerPublicKeyExport(env: Env): Promise<{ keyId: string; publicJwk: JsonWebKey }> {
  const signer = await ensureBackupSignerKey(env);
  return { keyId: signer.keyId, publicJwk: signer.publicJwk };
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
  return encryptBackupV4Payload(dbJson, manifestJson, base64UrlToBytes(activeKey.publicKey));
}

/**
 * Low-level variant that takes raw public key bytes (used by tests and by the
 * recovery CLI, which never talks to D1).
 */
export async function encryptBackupV4Payload(
  dbJson: Uint8Array,
  manifestJson: Uint8Array,
  publicKey: Uint8Array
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
  return encryptBackup({ publicKey, manifest, chunks });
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
  const privateKey = await decryptPrivateKeyFile(parsed, recovery.passphrase);
  try {
    const decrypted = await decryptBackup({ privateKey, container });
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
    privateKey.fill(0);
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
  const { publicKey } = await importPublicKey(publicKeyJson);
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
  const container = await encryptBackup({ publicKey, manifest, chunks: [challengeBytes] });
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
  return computeKeyId(base64UrlToBytes(record.publicKey));
}
