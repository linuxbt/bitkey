import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleBulkDeleteAttachments, handleCreateAttachment, handleDeleteAttachment } from '../src/handlers/attachments';
import { handleBulkPermanentDeleteCiphers, handlePermanentDeleteCipher } from '../src/handlers/ciphers';
import { handleCreateFolder } from '../src/handlers/folders';
import { handleCiphersImport } from '../src/handlers/import';
import {
  handleCreateSend,
  handleRemoveSendAuth,
  handleRemoveSendPassword,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { getAttachmentObjectKey, putBlobObject } from '../src/services/blob-store';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// Loop-4 regressions:
// M: permanent delete (single + bulk), attachment delete, and Send
//    password/auth removal or change require master-password + step-up
//    proof; official-client-shaped requests (no proof) are refused with
//    Web Vault guidance and nothing changes. Attachment delete removes
//    the row before the blob; a still-pending upload rollback needs no
//    proof. Web Vault collects and sends the proof.
// ML: large-field length caps (folder/send/attachment/cipher key) and
//    imported attachment metadata whitelist + validation.

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:loop4-sensitive-delete-send:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:loop4-sensitive-delete-send:jwt`).digest('hex');
const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const PROOF = { masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY };

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  const accountKey = fixtureKey('account');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const blobs = new Map<string, { value: ArrayBuffer; metadata: any }>();
  const kv = {
    async put(key: string, value: any, options: any) {
      const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : new Uint8Array(value);
      blobs.set(key, { value: bytes.slice().buffer as ArrayBuffer, metadata: options?.metadata });
    },
    async getWithMetadata(key: string) {
      const hit = blobs.get(key);
      return hit ? { value: hit.value, metadata: hit.metadata } : { value: null, metadata: null };
    },
    async delete(key: string) { blobs.delete(key); },
  };
  const env = {
    DB: db,
    JWT_SECRET: fixtureJwt(),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS_KV: kv,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const seedCipher = (id: string, deletedAt: string | null) => {
    const data = JSON.stringify({
      id, userId: OWNER, type: 1, name: enc(1), notes: null, favorite: false,
      reprompt: 0, key: null, login: { username: enc(2) },
      createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
      deletedAt, deletedDate: deletedAt, archivedAt: null, archivedDate: null,
    });
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at,deleted_at) VALUES(?,?,1,?,NULL,0,?,0,NULL,?,?,?)'
    ).run(id, OWNER, enc(1), data, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', deletedAt);
  };
  const seedAttachment = async (cipherId: string, id: string, uploadPending = 0) => {
    sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,?,?)'
    ).run(id, cipherId, enc(3), 3, '3 Bytes', enc(4), uploadPending, uploadPending ? Date.now() : null);
    await putBlobObject(env, getAttachmentObjectKey(cipherId, id), 'abc', { size: 3 });
  };
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    const row = {
      password_hash: '$seeded-verifier', auth_type: 1, emails: null, ...over,
    } as any;
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
      'VALUES(?,?,0,?,NULL,?,?,?,NULL,NULL,?,?,NULL,0,0,NULL,?,?,NULL,?)'
    ).run(
      id, OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
      row.password_hash, row.auth_type, row.emails,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      new Date(Date.now() + 86400000).toISOString()
    );
  };
  const count = (sql: string, ...args: any[]) =>
    Number((sqlite.prepare(sql).get(...args) as any).n);
  const sendRow = (id: string) => sqlite.prepare('SELECT * FROM sends WHERE id = ?').get(id) as any;
  return { sqlite, db, env, blobs, req, seedCipher, seedAttachment, seedSend, count, sendRow };
}

test('M: permanent delete single+bulk require proof, guidance on refusal, recovery rotates', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', '2026-01-02T00:00:00.000Z');
  f.seedCipher('c2', '2026-01-02T00:00:00.000Z');
  // Official-client shape: DELETE with no body.
  let res = await handlePermanentDeleteCipher(f.req(undefined, 'DELETE'), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Web Vault/);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 2);
  // Master password without step-up (2FA enrolled) is not enough.
  res = await handlePermanentDeleteCipher(f.req({ masterPasswordHash: 'proof-hash' }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 2);
  // Bulk without proof refused whole.
  res = await handleBulkPermanentDeleteCiphers(f.req({ ids: ['c1', 'c2'] }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 2);
  // Full proof: single delete works, recovery code rotates via header.
  res = await handlePermanentDeleteCipher(f.req(PROOF), f.env, OWNER, 'c1');
  assert.equal(res.status, 204);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 1);
  // Old recovery code is dead; rotated code covers the bulk batch.
  res = await handleBulkPermanentDeleteCiphers(f.req({ ids: ['c2'], ...PROOF }), f.env, OWNER);
  assert.equal(res.status, 400);
  res = await handleBulkPermanentDeleteCiphers(
    f.req({ ids: ['c2'], masterPasswordHash: 'proof-hash', recoveryCode: rotated }), f.env, OWNER);
  assert.equal(res.status, 204);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 0);
  // No-op bulk (nothing trashed) needs no proof.
  res = await handleBulkPermanentDeleteCiphers(f.req({ ids: ['missing'] }), f.env, OWNER);
  assert.equal(res.status, 204);
});

test('M: attachment delete requires proof, row before blob, pending rollback exempt, bulk one proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', null);
  await f.seedAttachment('c1', 'a1');
  await f.seedAttachment('c1', 'a2');
  await f.seedAttachment('c1', 'a3', 1);
  let res = await handleDeleteAttachment(f.req(undefined, 'DELETE'), f.env, OWNER, 'c1', 'a1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Web Vault/);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM attachments'), 3);
  assert.ok(f.blobs.has(getAttachmentObjectKey('c1', 'a1')));
  // Pending upload rollback: no proof, row and stray blob cleared.
  res = await handleDeleteAttachment(f.req(undefined, 'DELETE'), f.env, OWNER, 'c1', 'a3');
  assert.equal(res.status, 200);
  assert.equal(f.count("SELECT COUNT(*) AS n FROM attachments WHERE id = 'a3'"), 0);
  assert.equal(f.blobs.has(getAttachmentObjectKey('c1', 'a3')), false);
  // Bulk with an unknown id refuses before burning the proof.
  res = await handleBulkDeleteAttachments(f.req({ ids: ['a1', 'nope'], ...PROOF }), f.env, OWNER, 'c1');
  assert.equal(res.status, 404);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM attachments'), 2);
  // One proof deletes both rows and blobs.
  res = await handleBulkDeleteAttachments(f.req({ ids: ['a1', 'a2'], ...PROOF }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal(f.count('SELECT COUNT(*) AS n FROM attachments'), 0);
  assert.equal(f.blobs.has(getAttachmentObjectKey('c1', 'a1')), false);
  assert.equal(f.blobs.has(getAttachmentObjectKey('c1', 'a2')), false);
});

test('M: attachment row-delete failure leaves blob intact (retryable)', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', null);
  await f.seedAttachment('c1', 'a1');
  const { StorageService } = await import('../src/services/storage');
  ctx.mock.method(StorageService.prototype, 'bulkDeleteAttachmentsByIds', async () => {
    throw new Error('simulated row-delete failure');
  });
  await assert.rejects(handleDeleteAttachment(f.req(PROOF), f.env, OWNER, 'c1', 'a1'));
  assert.ok(f.blobs.has(getAttachmentObjectKey('c1', 'a1')), 'blob intact after failed row delete');
  assert.equal(f.count('SELECT COUNT(*) AS n FROM attachments'), 1);
});

test('M: Send remove-password/remove-auth/change-password require proof; ordinary edit does not', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1');
  // No proof: refused, protection intact.
  let res = await handleRemoveSendPassword(f.req({}), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Web Vault/);
  assert.equal(f.sendRow('s1').password_hash, '$seeded-verifier');
  res = await handleRemoveSendAuth(f.req(undefined, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.equal(Number(f.sendRow('s1').auth_type), 1);
  // Update-path bypasses: authType downgrade and a fresh password
  // demand proof. (An empty-string password means "unchanged", like
  // null — asserted with the session-only edits below.)
  const newHash = Buffer.alloc(32, 9).toString('base64');
  for (const body of [{ authType: 2 }, { password: newHash }]) {
    res = await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(f.sendRow('s1').password_hash, '$seeded-verifier');
    assert.equal(Number(f.sendRow('s1').auth_type), 1);
  }
  // Ordinary edit + round-tripped verifier + password:null: session-only.
  res = await handleUpdateSend(
    f.req({ name: enc(5), password: '$seeded-verifier' }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  res = await handleUpdateSend(f.req({ password: null, disabled: true }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.sendRow('s1').password_hash, '$seeded-verifier');
  // Empty-string password is "unchanged" too: it must not strip the
  // password/authType on an ordinary session-only edit.
  res = await handleUpdateSend(f.req({ password: '' }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.sendRow('s1').password_hash, '$seeded-verifier');
  assert.equal(Number(f.sendRow('s1').auth_type), 1);
  // Change with proof works and rotates the recovery code.
  res = await handleUpdateSend(f.req({ password: newHash, ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated);
  assert.notEqual(f.sendRow('s1').password_hash, '$seeded-verifier');
  // Remove-auth with the rotated code; then remove-password is a no-op
  // only once the hash is gone — here hash remains, so proof still gates.
  res = await handleRemoveSendAuth(
    f.req({ masterPasswordHash: 'proof-hash', recoveryCode: rotated }), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  const rotated2 = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated2);
  assert.equal(Number(f.sendRow('s1').auth_type), 2);
  res = await handleRemoveSendPassword(
    f.req({ masterPasswordHash: 'proof-hash', recoveryCode: rotated2 }), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.sendRow('s1').password_hash, null);
  // Now a true no-op: no proof demanded.
  res = await handleRemoveSendPassword(f.req({}), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  res = await handleRemoveSendAuth(f.req({}), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
});

test('ML: large-field caps on folder, send, attachment metadata', async (ctx) => {
  const f = await fixture(ctx);
  let res = await handleCreateFolder(f.req({ name: 'x'.repeat(1001) }), f.env, OWNER);
  assert.equal(res.status, 400);
  res = await handleCreateFolder(f.req({ name: enc(1) }), f.env, OWNER);
  assert.equal(res.status, 200);
  const deletionDate = new Date(Date.now() + 86400000).toISOString();
  for (const over of [
    { name: 'x'.repeat(1001) },
    { notes: 'x'.repeat(10001) },
    { key: 'x'.repeat(10001) },
    { password: 'x'.repeat(10001) },
    { text: { text: 'x'.repeat(600 * 1024) } },
  ]) {
    res = await handleCreateSend(f.req({
      type: 0, name: enc(1), key: enc(3), text: { text: enc(2) }, deletionDate, ...over,
    }), f.env, OWNER);
    assert.equal(res.status, 400, JSON.stringify(Object.keys(over)));
  }
  f.seedCipher('c1', null);
  const longEnc = `2.${'A'.repeat(10050)}|BBBB|CCCC`;
  res = await handleCreateAttachment(f.req({ fileName: longEnc, key: enc(3), fileSize: 3 }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  res = await handleCreateAttachment(f.req({ fileName: enc(2), key: longEnc, fileSize: 3 }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
});

test('ML: imported attachment metadata is stripped and counted, never stored', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleCiphersImport(f.req({
    folders: [{ name: enc(9) }],
    folderRelationships: [],
    ciphers: [{
      type: 1, name: enc(1), login: { username: enc(2) },
      attachments: [
        { id: 'keep-1', fileName: enc(3), key: enc(4), size: '123', junk: 'x'.repeat(5000), nested: { a: 1 } },
        { id: 'plain-name', fileName: 'secret.txt', key: enc(4), size: '1' },
        { id: 'x'.repeat(200), fileName: enc(3), key: enc(4) },
        { id: 'keep-1', fileName: enc(5), key: enc(6) },
        { id: 'bad-size', fileName: enc(3), key: enc(4), size: '999999999999' },
      ],
      attachments2: { 'from-2': { fileName: enc(7), key: enc(8), evil: true } },
    }],
  }), f.env, OWNER);
  assert.equal(res.status, 200);
  // Attachment blobs are not part of this import, so metadata is
  // stripped entirely (no phantom attachments) and the drop is
  // reported in the nested-skip count instead of silent success.
  assert.equal(res.headers.get('X-Import-Skipped-Nested-Entries'), '1');
  const row = f.sqlite.prepare('SELECT data FROM ciphers').get() as any;
  const data = JSON.parse(row.data);
  assert.equal(data.attachments, undefined);
  assert.equal(data.attachments2, undefined);
  const folder = f.sqlite.prepare('SELECT name FROM folders').get() as any;
  assert.equal(folder.name, enc(9));
  // Oversized folder name skips only that folder (deep600 #7): the
  // cipher imports unfiled and the skip is reported.
  const skipped = await handleCiphersImport(f.req({
    folders: [{ name: 'x'.repeat(2000) }],
    folderRelationships: [],
    ciphers: [{ type: 1, name: enc(1), login: { username: enc(2) } }],
  }), f.env, OWNER);
  assert.equal(skipped.status, 200);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 2);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM folders'), 1);
});

test('M: Web Vault collects proof for all four flows', () => {
  const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
  const dialogs = read('webapp/src/components/vault/VaultDialogs.tsx');
  assert.match(dialogs, /pendingDeleteTrashed[\s\S]*SensitiveProofFields/);
  assert.match(dialogs, /sidebarTrashMode[\s\S]*SensitiveProofFields/);
  const editor = read('webapp/src/components/vault/VaultEditor.tsx');
  assert.match(editor, /removedAttachmentCount[\s\S]*SensitiveProofFields/);
  const sends = read('webapp/src/components/SendsPage.tsx');
  assert.match(sends, /SensitiveProofFields/);
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  assert.match(hook, /bulkDeleteCipherAttachments\([\s\S]*sensitiveProof/);
  assert.match(hook, /permanentDeleteCipher\(authedFetch, cipher\.id, await sensitiveProof/);
  assert.match(hook, /bulkPermanentDeleteCiphers\(authedFetch, ids, await sensitiveProof/);
  assert.match(hook, /removeSendPassword\(authedFetch, send\.id, proof\)/);
  const vaultApi = read('webapp/src/lib/api/vault.ts');
  assert.match(vaultApi, /\/attachments\/delete/);
});
