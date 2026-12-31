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
import { looksLikeWrappedUserKey, looksLikeXaesEncString } from './accounts';
import { revisionBumpStatement } from '../services/storage-revision-repo';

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
//  - expectedRevision must match, and a per-request nonce
//    config-row guard inside the D1 batch aborts the whole batch
//    if the revision, security stamp, status or wrapped key moved
//    between the check and the write (concurrent rotation or
//    password change);
//  - the commit runs in the ordinary Worker (not a Durable Object):
//    the transform is client-side, but parsing/validating a very
//    large payload still spends free-plan Worker CPU, so huge
//    vaults may need a paid plan or a smaller vault to rotate;
//  - one D1 batch updates every row plus the users row (new
//    wrapped key, rewrapped private key/signatures, new security
//    stamp, api key cleared), deletes refresh/trusted tokens,
//    clears stale device/passkey wrappings of the old key, and
//    bumps the revision; batch failure rolls back all of it.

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
  // closeout P0-1: a malformed wrapped key would brick the account
  // at next unlock (the old key is gone once the batch commits), so
  // the same shape gate as POST /api/accounts/keys applies here.
  if (!looksLikeWrappedUserKey(newKey)) {
    return errorResponse('New user key is not a valid encrypted string', 400);
  }
  // An existing account private key is wrapped under the old user
  // key; keeping it (or resubmitting it unchanged) leaves key
  // material the new user key cannot unwrap. It must be rewrapped
  // and resubmitted, exactly like account signatures below.
  // closeout3: shape-gate the rewrapped private key like the keys
  // endpoint; a malformed value would brick account-key use after
  // the batch commits and the old wrapping is gone.
  if (newPrivateKey && !looksLikeXaesEncString(newPrivateKey)) {
    return errorResponse('New private key is not a valid encrypted string', 400);
  }
  if (user.privateKey && (!newPrivateKey || newPrivateKey === user.privateKey)) {
    return errorResponse(
      'Account private key must be rewrapped under the new user key and resubmitted', 400);
  }
  let nextSignatures = user.accountSignatures;
  if (body.signatures !== undefined) {
    const signatures = readAccountSignatures(body.signatures);
    if (!signatures) return errorResponse('Invalid account signatures', 400);
    // closeout3: the wrapped signing key must actually be rewrapped
    // under the new user key; resubmitting the old wrapping strands
    // it under the leaked key.
    if (user.accountSignatures
        && signatures.wrappedSigningKey === user.accountSignatures.wrappedSigningKey) {
      return errorResponse(
        'Account signatures must be rewrapped under the new user key and resubmitted', 400);
    }
    nextSignatures = signatures;
  } else if (user.accountSignatures) {
    return errorResponse(
      'Account signatures must be rewrapped under the new user key and resubmitted', 400);
  }
  // Master password FIRST, before the full payload parse and the
  // id-set queries: a wrong-password request must not make the
  // server JSON-parse up to 20k rows (4 MiB fields) or scan four
  // id sets — that CPU is the free-plan budget. The single-use
  // step-up proof still runs only after the id-set/revision
  // precheck below, so a stale snapshot never burns a TOTP code.
  const masterPasswordHash = boundedString(body.masterPasswordHash, 4096);
  const auth = new AuthService(env);
  const passwordValid = !!masterPasswordHash
    && await auth.verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id);
  if (!passwordValid) return errorResponse('Invalid password', 400);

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

  // closeout P0-1: the id-set / revision precheck runs BEFORE the
  // step-up proof is consumed — a stale snapshot is a
  // plain 409 the client retries after sync, and must not burn the
  // single-use TOTP/recovery code. This is the authenticated
  // owner's own vault, so the mismatch reveals nothing they cannot
  // already sync. The in-batch guard below remains the atomic
  // authority; this is only the cheap early refusal.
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
    return errorResponse(
      'Rotation set does not match the stored vault; sync and retry', 409);
  }
  if (revision !== expectedRevision) {
    return errorResponse(
      'Vault changed since the rotation snapshot; sync and retry', 409);
  }

  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedRecoveryCode(
      errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }

  const now = new Date().toISOString();
  const newStamp = generateUUID();
  // closeout P0-1: the guard key is unique per request. The old
  // shared per-user key let a concurrent rotation (or password
  // change) delete/replace this request's guard row, after which
  // the in-batch DELETE matched 0 rows, the re-INSERT succeeded,
  // every cipher row was overwritten with transforms of the OLD
  // key, and the users CAS matched 0 rows — yet the batch
  // committed and reported 200, bricking the vault. With a nonce
  // guard only this request can delete it, and the delete
  // predicate re-checks the full pre-state (revision, security
  // stamp, active status, old wrapped key) inside the batch: any
  // concurrent commit makes the DELETE a no-op, the re-INSERT
  // conflicts on the surviving guard row, and D1 rolls the whole
  // batch back.
  const guardKey = `user-key-rotation-guard:${userId}:${generateUUID()}`;
  try {
    // closeout3: value is "<createdAt>:<expectedRevision>" so the
    // orphan sweep ages the guard by its creation time, not by the
    // (possibly days-old) revision it guards — the old bare-revision
    // value let the sweep delete a live guard mid-rotation.
    await db.prepare('INSERT INTO config (key, value) VALUES (?, ?)')
      .bind(guardKey, `${now}:${expectedRevision}`).run();
  } catch {
    return attachRotatedRecoveryCode(errorResponse(
      'Rotation aborted without changes; sync and retry', 409), stepUpResult);
  }
  const statements: D1PreparedStatement[] = [
    db.prepare(
      `DELETE FROM config WHERE key = ?
       AND EXISTS (SELECT 1 FROM user_revisions
                   WHERE user_id = ? AND revision_date = ?)
       AND EXISTS (SELECT 1 FROM users
                   WHERE id = ? AND security_stamp = ?
                     AND status = 'active' AND key = ?)`,
    ).bind(guardKey, userId, expectedRevision,
      userId, user.securityStamp, user.key),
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
      `UPDATE attachments SET file_name = ?, key = ?
       WHERE id = ? AND cipher_id IN
         (SELECT id FROM ciphers WHERE user_id = ?)`,
    ).bind(attachment.fileName, attachment.key, attachment.id, userId));
  }
  statements.push(db.prepare(
    `UPDATE users SET key = ?, private_key = ?, account_signatures = ?,
       security_stamp = ?, api_key = NULL, user_key_id = NULL, updated_at = ?
     WHERE id = ? AND security_stamp = ? AND status = 'active' AND key = ?`,
  ).bind(
    newKey,
    newPrivateKey ?? user.privateKey,
    nextSignatures ? JSON.stringify(nextSignatures) : null,
    newStamp, now, userId, user.securityStamp, user.key,
  ));
  // Session revocation, old-key wrapping clearance and the
  // revision bump ride the SAME batch (closeout P0-1): a crash
  // between commit and the old post-commit cleanup left refresh/
  // trusted tokens and device/passkey wrappings of the leaked key
  // alive, and the paged device clear (500+1) left residue past
  // the page. One SQL statement per surface clears all rows.
  statements.push(db.prepare(
    'DELETE FROM refresh_tokens WHERE user_id = ?').bind(userId));
  statements.push(db.prepare(
    'DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ?').bind(userId));
  statements.push(db.prepare(
    `UPDATE devices SET encrypted_user_key = NULL,
       encrypted_public_key = NULL, encrypted_private_key = NULL,
       updated_at = ?
     WHERE user_id = ? AND (encrypted_user_key IS NOT NULL
       OR encrypted_public_key IS NOT NULL
       OR encrypted_private_key IS NOT NULL)`,
  ).bind(now, userId));
  statements.push(db.prepare(
    `UPDATE webauthn_credentials SET encrypted_user_key = NULL,
       encrypted_public_key = NULL, encrypted_private_key = NULL,
       encrypted_direct_user_key = NULL, mlkem_public_key = NULL,
       mlkem_encrypted_private_key = NULL,
       mlkem_encrypted_user_key = NULL, supports_prf = 0,
       updated_at = ?
     WHERE user_id = ? AND purpose = 'login'`,
  ).bind(now, userId));
  const revisionStatementIndex = statements.length;
  statements.push(revisionBumpStatement(db, userId, now));

  let batchResults: Array<{ results?: Array<{ revision_date?: string }> }>;
  try {
    batchResults = await db.batch(statements) as typeof batchResults;
  } catch (error) {
    // Failure cleanup deletes only this request's nonce guard.
    await db.prepare('DELETE FROM config WHERE key = ?').bind(guardKey)
      .run().catch(() => null);
    return attachRotatedRecoveryCode(errorResponse(
      'Rotation aborted without changes; sync and retry', 409), stepUpResult);
  }

  const revisionDate = batchResults[revisionStatementIndex]?.results?.[0]?.revision_date
    || await storage.updateRevisionDate(userId);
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
  const db = primaryConsistentDb(env.DB);
  // ONE D1 batch for the whole snapshot (rows + revision + the
  // user row's private key/signatures): five parallel queries
  // could tear across a concurrent edit, handing the client a
  // revision that matches the commit guard while a row body came
  // from the other side of the edit — the transform would then
  // overwrite the newer edit with a rewrap of the stale body.
  // The revision-row ensure insert rides first, as in sync, so a
  // missing row cannot pair an invented stamp with the body.
  const results = await db.batch([
    db.prepare(
      'INSERT INTO user_revisions(user_id, revision_date) ' +
      'SELECT ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id = ?) ' +
      'ON CONFLICT(user_id) DO NOTHING'
    ).bind(userId, new Date().toISOString(), userId),
    db.prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?').bind(userId),
    db.prepare('SELECT private_key, account_signatures FROM users WHERE id = ?').bind(userId),
    db.prepare('SELECT id, name, notes, data, key FROM ciphers WHERE user_id = ?').bind(userId),
    db.prepare('SELECT id, name FROM folders WHERE user_id = ?').bind(userId),
    db.prepare('SELECT id, name, notes, data, key FROM sends WHERE user_id = ?').bind(userId),
    db.prepare(`SELECT a.id AS id, a.cipher_id AS cipherId,
                  a.file_name AS fileName, a.key AS key
                FROM attachments a JOIN ciphers c ON c.id = a.cipher_id
                WHERE c.user_id = ?`).bind(userId),
  ]);
  const userRow = results[2]?.results?.[0] as
    { private_key?: string | null; account_signatures?: string | null } | undefined;
  if (!userRow) return errorResponse('User not found', 404);
  const storedRevision = (results[1]?.results?.[0] as
    { revision_date?: string } | undefined)?.revision_date;
  let accountSignatures: unknown = null;
  if (typeof userRow.account_signatures === 'string' && userRow.account_signatures) {
    try {
      accountSignatures = readAccountSignatures(JSON.parse(userRow.account_signatures));
    } catch { accountSignatures = null; }
  }
  return jsonResponse({
    revision: typeof storedRevision === 'string' && storedRevision
      ? storedRevision : '1970-01-01T00:00:00.000Z',
    ciphers: results[3]?.results || [],
    folders: results[4]?.results || [],
    sends: results[5]?.results || [],
    attachments: results[6]?.results || [],
    encryptedPrivateKey: userRow.private_key ?? null,
    accountSignatures,
  });
}
