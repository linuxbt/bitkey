import type { Env } from '../types';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { AuthService } from '../services/auth';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { jsonResponse, errorResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import { notifyUserLogout, notifyUserVaultSync } from '../durable/notifications-hub';
import { readAccountSignatures } from '../../shared/account-signatures';
import { clearStaleKeyWrappings } from './accounts';

// POST /api/accounts/key-management/rotate-user-key
//
// True user-key rotation (emergency containment). The Web Vault,
// which holds the old user key, re-encrypts/rewraps every
// user-key-dependent surface client-side and submits the full
// transformed set; the server never sees either user key. This
// endpoint is the atomic commit point:
//  - master password + step-up (same bar as key replacement);
//  - the submitted id sets must exactly equal the stored sets
//    (ciphers, folders, sends, attachments) — a partial transform
//    would leave rows encrypted under the old key forever;
//  - expectedRevision must match, and a config-row guard inside
//    the D1 batch aborts the whole batch if the revision moved
//    between the check and the write (concurrent client write);
//  - one D1 batch updates every row plus the users row (new
//    wrapped key, rewrapped private key/signatures, new security
//    stamp, api key cleared); batch failure rolls back all of it;
//  - afterwards refresh/trusted tokens are deleted and stale
//    device/passkey wrappings of the old key are cleared (residue
//    is audit-flagged, mirroring POST /api/accounts/keys).

interface RotatedCipher { id: string; name: string | null; notes: string | null; data: string; key: string | null }
interface RotatedFolder { id: string; name: string }
interface RotatedSend { id: string; name: string; notes: string | null; data: string; key: string }
interface RotatedAttachment { id: string; fileName: string; key: string | null }

const MAX_ROTATION_ROWS = 20_000;
const MAX_FIELD_BYTES = 4 * 1024 * 1024;

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function boundedString(value: unknown, max = MAX_FIELD_BYTES): string | null {
  return typeof value === 'string' && value.length <= max ? value : null;
}

function parseRows<T>(
  value: unknown,
  parse: (row: Record<string, unknown>) => T | null,
): T[] | null {
  if (!Array.isArray(value) || value.length > MAX_ROTATION_ROWS) return null;
  const rows: T[] = [];
  const seen = new Set<string>();
  for (const entry of value) {
    if (!isRecord(entry)) return null;
    const row = parse(entry);
    if (!row) return null;
    const id = (row as unknown as { id: string }).id;
    if (!id || seen.has(id)) return null;
    seen.add(id);
    rows.push(row);
  }
  return rows;
}

function sameIdSet(rows: Array<{ id: string }>, storedIds: string[]): boolean {
  if (rows.length !== storedIds.length) return false;
  const stored = new Set(storedIds);
  return rows.every((row) => stored.has(row.id));
}

export async function handleRotateUserKey(
  request: Request, env: Env, userId: string,
): Promise<Response> {
  const storage = new StorageService(primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    const parsed = await request.json();
    if (!isRecord(parsed)) return errorResponse('Invalid JSON', 400);
    body = parsed;
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // Shape validation before any proof is consumed.
  const newKey = boundedString(body.newKey, 4096);
  const newPrivateKey = body.newPrivateKey === undefined || body.newPrivateKey === null
    ? null : boundedString(body.newPrivateKey, 16384);
  const expectedRevision = boundedString(body.expectedRevision, 128);
  if (!newKey || !expectedRevision
      || (body.newPrivateKey != null && !newPrivateKey)) {
    return errorResponse('Rotation payload is invalid', 400);
  }
  if (newKey === user.key) {
    return errorResponse('New user key must differ from the current key', 400);
  }
  let nextSignatures = user.accountSignatures;
  if (body.signatures !== undefined) {
    const signatures = readAccountSignatures(body.signatures);
    if (!signatures) return errorResponse('Invalid account signatures', 400);
    nextSignatures = signatures;
  } else if (user.accountSignatures) {
    return errorResponse(
      'Account signatures must be rewrapped under the new user key and resubmitted', 400);
  }
  const ciphers = parseRows<RotatedCipher>(body.ciphers, (row) => {
    const id = boundedString(row.id, 128);
    const data = boundedString(row.data);
    if (!id || data === null) return null;
    const name = row.name == null ? null : boundedString(row.name);
    const notes = row.notes == null ? null : boundedString(row.notes);
    const key = row.key == null ? null : boundedString(row.key, 8192);
    if ((row.name != null && name === null) || (row.notes != null && notes === null)
        || (row.key != null && key === null)) return null;
    try { JSON.parse(data); } catch { return null; }
    return { id, name, notes, data, key };
  });
  const folders = parseRows<RotatedFolder>(body.folders, (row) => {
    const id = boundedString(row.id, 128);
    const name = boundedString(row.name, 8192);
    return id && name !== null ? { id, name } : null;
  });
  const sends = parseRows<RotatedSend>(body.sends, (row) => {
    const id = boundedString(row.id, 128);
    const name = boundedString(row.name, 8192);
    const data = boundedString(row.data);
    const key = boundedString(row.key, 8192);
    const notes = row.notes == null ? null : boundedString(row.notes);
    if (!id || name === null || data === null || !key
        || (row.notes != null && notes === null)) return null;
    try { JSON.parse(data); } catch { return null; }
    return { id, name, notes, data, key };
  });
  const attachments = parseRows<RotatedAttachment>(body.attachments, (row) => {
    const id = boundedString(row.id, 128);
    const fileName = boundedString(row.fileName, 8192);
    const key = row.key == null ? null : boundedString(row.key, 8192);
    if (!id || fileName === null || (row.key != null && key === null)) return null;
    return { id, fileName, key };
  });
  if (!ciphers || !folders || !sends || !attachments) {
    return errorResponse('Rotation payload is invalid', 400);
  }

  const stepUpResult: TwoFactorStepUpResult = {};
  const masterPasswordHash = boundedString(body.masterPasswordHash, 4096);
  const auth = new AuthService(env);
  const passwordValid = !!masterPasswordHash
    && await auth.verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id);
  if (!passwordValid) return errorResponse('Invalid password', 400);
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedRecoveryCode(
      errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }

  const db = primaryConsistentDb(env.DB);
  const idsOf = async (sql: string): Promise<string[]> => {
    const result = await db.prepare(sql).bind(userId).all<{ id: string }>();
    return (result.results || []).map((row) => row.id);
  };
  const [cipherIds, folderIds, sendIds, attachmentIds, revision] = await Promise.all([
    idsOf('SELECT id FROM ciphers WHERE user_id = ?'),
    idsOf('SELECT id FROM folders WHERE user_id = ?'),
    idsOf('SELECT id FROM sends WHERE user_id = ?'),
    idsOf(`SELECT a.id AS id FROM attachments a
           JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = ?`),
    storage.getRevisionDate(userId),
  ]);
  if (!sameIdSet(ciphers, cipherIds) || !sameIdSet(folders, folderIds)
      || !sameIdSet(sends, sendIds) || !sameIdSet(attachments, attachmentIds)) {
    return attachRotatedRecoveryCode(errorResponse(
      'Rotation set does not match the stored vault; sync and retry', 409), stepUpResult);
  }
  if (revision !== expectedRevision) {
    return attachRotatedRecoveryCode(errorResponse(
      'Vault changed since the rotation snapshot; sync and retry', 409), stepUpResult);
  }

  const now = new Date().toISOString();
  const newStamp = generateUUID();
  const guardKey = `user-key-rotation-guard:${userId}`;
  // Guard row: pre-inserted, deleted inside the batch only when the
  // revision still matches; the following re-insert then conflicts
  // (PK) and rolls the whole batch back if it did not.
  await db.prepare('INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)')
    .bind(guardKey, expectedRevision).run();
  const statements: D1PreparedStatement[] = [
    db.prepare(
      `DELETE FROM config WHERE key = ?
       AND EXISTS (SELECT 1 FROM user_revisions
                   WHERE user_id = ? AND revision_date = ?)`,
    ).bind(guardKey, userId, expectedRevision),
    db.prepare('INSERT INTO config (key, value) VALUES (?, ?)')
      .bind(guardKey, 'consumed'),
    db.prepare('DELETE FROM config WHERE key = ?').bind(guardKey),
  ];
  for (const cipher of ciphers) {
    statements.push(db.prepare(
      `UPDATE ciphers SET name = ?, notes = ?, data = ?, key = ?, updated_at = ?
       WHERE id = ? AND user_id = ?`,
    ).bind(cipher.name, cipher.notes, cipher.data, cipher.key, now, cipher.id, userId));
  }
  for (const folder of folders) {
    statements.push(db.prepare(
      'UPDATE folders SET name = ?, updated_at = ? WHERE id = ? AND user_id = ?',
    ).bind(folder.name, now, folder.id, userId));
  }
  for (const send of sends) {
    statements.push(db.prepare(
      `UPDATE sends SET name = ?, notes = ?, data = ?, key = ?, updated_at = ?
       WHERE id = ? AND user_id = ?`,
    ).bind(send.name, send.notes, send.data, send.key, now, send.id, userId));
  }
  for (const attachment of attachments) {
    statements.push(db.prepare(
      'UPDATE attachments SET file_name = ?, key = ? WHERE id = ?',
    ).bind(attachment.fileName, attachment.key, attachment.id));
  }
  statements.push(db.prepare(
    `UPDATE users SET key = ?, private_key = ?, account_signatures = ?,
       security_stamp = ?, api_key = NULL, user_key_id = NULL, updated_at = ?
     WHERE id = ? AND security_stamp = ?`,
  ).bind(
    newKey,
    newPrivateKey ?? user.privateKey,
    nextSignatures ? JSON.stringify(nextSignatures) : null,
    newStamp, now, userId, user.securityStamp,
  ));

  try {
    await db.batch(statements);
  } catch (error) {
    await db.prepare('DELETE FROM config WHERE key = ?').bind(guardKey)
      .run().catch(() => null);
    return attachRotatedRecoveryCode(errorResponse(
      'Rotation aborted without changes; sync and retry', 409), stepUpResult);
  }

  // Post-commit: revoke sessions and clear old-key wrappings.
  let staleWrappingClearFailed = false;
  try {
    await storage.deleteRefreshTokensByUserId(userId);
    await storage.deleteTrustedTwoFactorTokensByUserId(userId);
    const stale = await clearStaleKeyWrappings(storage, userId);
    if (stale.residue > 0) staleWrappingClearFailed = true;
  } catch (error) {
    staleWrappingClearFailed = true;
    console.error('Failed to clear stale key wrappings after user key rotation:', error);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyUserLogout(env, userId);
  notifyUserVaultSync(env, userId, revisionDate, null);
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action: 'account.user_key.rotate',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: userId,
    metadata: {
      rotatedCiphers: ciphers.length,
      rotatedFolders: folders.length,
      rotatedSends: sends.length,
      rotatedAttachments: attachments.length,
      sessionsRevoked: true,
      ...(staleWrappingClearFailed ? { reason: 'stale_wrapping_clear_failed' } : {}),
      ...auditRequestMetadata(request),
    },
  }).catch(() => null);
  return attachRotatedRecoveryCode(jsonResponse({
    object: 'user-key-rotation',
    ciphers: ciphers.length,
    folders: folders.length,
    sends: sends.length,
    attachments: attachments.length,
    revisionDate,
  }), stepUpResult);
}

// GET /api/accounts/key-management/rotation-snapshot
// Raw stored rows (ciphertext only) for the Web Vault transform,
// plus the revision the rotation commit must still match.
export async function handleRotationSnapshot(
  request: Request, env: Env, userId: string,
): Promise<Response> {
  void request;
  const storage = new StorageService(primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  const db = primaryConsistentDb(env.DB);
  const [ciphers, folders, sends, attachments, revision] = await Promise.all([
    db.prepare('SELECT id, name, notes, data, key FROM ciphers WHERE user_id = ?')
      .bind(userId).all(),
    db.prepare('SELECT id, name FROM folders WHERE user_id = ?').bind(userId).all(),
    db.prepare('SELECT id, name, notes, data, key FROM sends WHERE user_id = ?')
      .bind(userId).all(),
    db.prepare(`SELECT a.id AS id, a.cipher_id AS cipherId,
                  a.file_name AS fileName, a.key AS key
                FROM attachments a JOIN ciphers c ON c.id = a.cipher_id
                WHERE c.user_id = ?`).bind(userId).all(),
    storage.getRevisionDate(userId),
  ]);
  return jsonResponse({
    revision,
    ciphers: ciphers.results || [],
    folders: folders.results || [],
    sends: sends.results || [],
    attachments: attachments.results || [],
    encryptedPrivateKey: user.privateKey,
    accountSignatures: user.accountSignatures,
  });
}
