import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateAttachmentMetadata } from '../src/handlers/attachments';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// Loop-7 regression (1 Medium): rewriting an existing attachment's
// encrypted fileName/key is a destructive-class change and requires
// master-password + step-up proof on BOTH write paths — the dedicated
// metadata endpoint and embedded attachments/attachments2 metadata in
// a cipher update — otherwise a stolen session could point the
// recorded key at garbage and make the stored blob undecryptable.
// Echoing the stored values unchanged, naming an unknown attachment,
// and ordinary cipher edits stay session-only. Invalid or missing
// targets never burn a one-time code, and proof fields never ride the
// cipher passthrough into storage or the response. The Web Vault
// download repair collects proof or defers with a notice.

const OWNER = 'owner';
const CIPHER_ID = '11111111-1111-4111-8111-111111111111';
const ATTACHMENT_ID = '22222222-2222-4222-8222-222222222222';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const proofWith = (recoveryCode: string) => ({ masterPasswordHash: 'proof-hash', recoveryCode });

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  // D1-faithful statement mock: batch()/run() surface RETURNING and
  // SELECT rows in `results`, and meta.changes counts trigger writes
  // too (total_changes delta), matching production D1.
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      const info = sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return {
        success: true,
        meta: { changes: after - before, last_row_id: Number(info.lastInsertRowid) },
        results: [],
      };
    },
    first: async (column?: string) => {
      const row = sqlite.prepare(sql).get(...values) as any;
      if (!row) return null;
      return column ? row[column] ?? null : row;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        if (!nested) sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const accountKey = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
    "VALUES(?,?,1,NULL,?,NULL,0,'{}',0,NULL,'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z',NULL,NULL)"
  ).run(CIPHER_ID, OWNER, enc(1));
  sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?, ?,0,NULL)'
  ).run(ATTACHMENT_ID, CIPHER_ID, enc(2), 3, '3 Bytes', enc(3));
  const env = {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'PUT') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const attachment = () =>
    sqlite.prepare('SELECT file_name, key FROM attachments WHERE id = ?').get(ATTACHMENT_ID) as any;
  const cipherRow = () =>
    sqlite.prepare('SELECT name, data FROM ciphers WHERE id = ?').get(CIPHER_ID) as any;
  const metadata = (body: unknown, attachmentId = ATTACHMENT_ID) =>
    handleUpdateAttachmentMetadata(req(body), env, OWNER, CIPHER_ID, attachmentId);
  const updateCipher = (body: unknown) => handleUpdateCipher(req(body), env, OWNER, CIPHER_ID);
  return { sqlite, env, req, attachment, cipherRow, metadata, updateCipher };
}

test('M: metadata endpoint fileName/key change requires master password + step-up', async (ctx) => {
  const f = await fixture(ctx);

  // Session alone (official-client shape) is refused with Web Vault
  // guidance for a fileName change, a key change, and clearing the key.
  let res = await f.metadata({ fileName: enc(9) });
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /attachment file name or key/);
  assert.match((await f.metadata({ key: enc(9) }).then((r) => r.json()) as any).message, /Web Vault/);
  assert.equal((await f.metadata({ key: null })).status, 400);
  assert.deepEqual({ ...f.attachment() }, { file_name: enc(2), key: enc(3) });
  // Master password without step-up (2FA enrolled) is not enough.
  res = await f.metadata({ fileName: enc(9), masterPasswordHash: 'proof-hash' });
  assert.equal(res.status, 400);
  assert.equal(f.attachment().file_name, enc(2));
  // Full proof applies the change and rotates the recovery code.
  res = await f.metadata({ fileName: enc(9), key: enc(10), ...proofWith(RECOVERY) });
  assert.equal(res.status, 200);
  assert.deepEqual({ ...f.attachment() }, { file_name: enc(9), key: enc(10) });
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  // The old code is dead; the rotated one works for the next change.
  assert.equal((await f.metadata({ key: null, ...proofWith(RECOVERY) })).status, 400);
  assert.equal(f.attachment().key, enc(10));
  res = await f.metadata({ key: null, ...proofWith(rotated!) });
  assert.equal(res.status, 200);
  assert.equal(f.attachment().key, null);
});

test('M: metadata endpoint identical echo stays session-only; invalid/missing never burn the code', async (ctx) => {
  const f = await fixture(ctx);

  // Echoing the stored values (either field, or both) needs no proof.
  assert.equal((await f.metadata({ fileName: enc(2), key: enc(3) })).status, 200);
  assert.equal((await f.metadata({ fileName: enc(2) })).status, 200);
  assert.equal((await f.metadata({ key: enc(3) })).status, 200);
  // Plaintext metadata and a missing attachment are refused before
  // the proof check, so the one-time code survives both.
  assert.equal((await f.metadata({ fileName: 'renamed.pdf', ...proofWith(RECOVERY) })).status, 400);
  assert.equal((await f.metadata(
    { fileName: enc(9), ...proofWith(RECOVERY) },
    '33333333-3333-4333-8333-333333333333'
  )).status, 404);
  assert.deepEqual({ ...f.attachment() }, { file_name: enc(2), key: enc(3) });
  const res = await f.metadata({ fileName: enc(9), ...proofWith(RECOVERY) });
  assert.equal(res.status, 200);
  assert.equal(f.attachment().file_name, enc(9));
});

test('M: cipher update embedded attachment change requires proof and refuses the whole update', async (ctx) => {
  const f = await fixture(ctx);
  const edit = (attachments2: unknown, extra: Record<string, unknown> = {}) => ({
    type: 1, name: enc(5), login: {}, attachments2, ...extra,
  });

  // Embedded key rewrite without proof: the cipher edit is refused
  // too, not partially applied.
  let res = await f.updateCipher(edit({ [ATTACHMENT_ID]: { fileName: enc(2), key: enc(9) } }));
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /attachment file name or key/);
  assert.equal(f.cipherRow().name, enc(1));
  assert.deepEqual({ ...f.attachment() }, { file_name: enc(2), key: enc(3) });
  // Clearing the key and the legacy attachments map are gated alike.
  assert.equal((await f.updateCipher(edit({ [ATTACHMENT_ID]: { key: null } }))).status, 400);
  assert.equal((await f.updateCipher({
    type: 1, name: enc(5), login: {}, attachments: { [ATTACHMENT_ID]: enc(9) },
  })).status, 400);
  assert.equal(f.cipherRow().name, enc(1));
  // Full proof (flat body) applies cipher + metadata together, and
  // the proof fields are neither stored nor echoed.
  res = await f.updateCipher(edit(
    { [ATTACHMENT_ID]: { fileName: enc(9), key: enc(10) } },
    proofWith(RECOVERY)
  ));
  assert.equal(res.status, 200);
  assert.equal(f.cipherRow().name, enc(5));
  assert.deepEqual({ ...f.attachment() }, { file_name: enc(9), key: enc(10) });
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  const responseBody = await res.json() as any;
  assert.equal(responseBody.masterPasswordHash, undefined);
  assert.equal(responseBody.recoveryCode, undefined);
  assert.ok(!String(f.cipherRow().data).includes('proof-hash'));
  // Nested Cipher object with proof beside it works the same way.
  res = await f.updateCipher({
    Cipher: { type: 1, name: enc(6), login: {}, attachments2: { [ATTACHMENT_ID]: { key: enc(11) } } },
    ...proofWith(rotated!),
  });
  assert.equal(res.status, 200);
  assert.equal(f.attachment().key, enc(11));
});

test('M: cipher update identical echo, unknown attachment and ordinary edits stay session-only', async (ctx) => {
  const f = await fixture(ctx);

  // Official clients round-trip the stored metadata on every edit.
  let res = await f.updateCipher({
    type: 1, name: enc(5), login: {},
    attachments2: { [ATTACHMENT_ID]: { fileName: enc(2), key: enc(3) } },
  });
  assert.equal(res.status, 200);
  assert.equal(f.cipherRow().name, enc(5));
  // Legacy map echo and metadata for an attachment this cipher does
  // not have (sync skips it) also need no proof.
  res = await f.updateCipher({
    type: 1, name: enc(6), login: {}, attachments: { [ATTACHMENT_ID]: enc(2) },
  });
  assert.equal(res.status, 200);
  res = await f.updateCipher({
    type: 1, name: enc(7), login: {},
    attachments2: { '33333333-3333-4333-8333-333333333333': { fileName: enc(9), key: enc(9) } },
  });
  assert.equal(res.status, 200);
  assert.deepEqual({ ...f.attachment() }, { file_name: enc(2), key: enc(3) });
  // An invalid update carrying an embedded change fails validation
  // before the proof check, so the one-time code is not burned.
  res = await f.updateCipher({
    type: 1, name: enc(8), login: {}, folderId: 'missing-folder',
    attachments2: { [ATTACHMENT_ID]: { key: enc(9) } },
    ...proofWith(RECOVERY),
  });
  assert.equal(res.status, 404);
  assert.equal(f.attachment().key, enc(3));
  res = await f.updateCipher({
    type: 1, name: enc(8), login: {},
    attachments2: { [ATTACHMENT_ID]: { key: enc(9) } },
    ...proofWith(RECOVERY),
  });
  assert.equal(res.status, 200);
  assert.equal(f.attachment().key, enc(9));
});

test('Web Vault download repair collects proof or defers with a notice', () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const vaultApi = read('../webapp/src/lib/api/vault.ts');
  assert.ok(vaultApi.includes('collectRepairProof?: () => Promise<SensitiveOperationProof | null>'),
    'download repair takes a proof collector');
  assert.ok(vaultApi.includes('repairDeferred = true'),
    'declined/failed repair is reported as deferred, not silent');
  assert.ok(vaultApi.includes('await repairCipherAttachmentMetadata(authedFetch, cid, aid, metadata, proof)'),
    'proof rides the metadata repair request');
  const hook = read('../webapp/src/hooks/useVaultSendActions.ts');
  assert.ok(hook.includes("onNotify('warning', t('txt_attachment_repair_deferred'))"),
    'deferred repair notifies the user after the download');
  const page = read('../webapp/src/components/VaultPage.tsx');
  assert.ok(page.includes('collectAttachmentRepairProof'),
    'page collects the repair proof through a dialog');
  const dialogs = read('../webapp/src/components/vault/VaultDialogs.tsx');
  assert.ok(dialogs.includes("t('txt_attachment_repair_proof_title')"),
    'repair proof dialog is rendered');
});
