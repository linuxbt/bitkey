import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleAdminCreateInvite } from '../src/handlers/admin';
import { handleListAdminRemoteBackups } from '../src/handlers/backup';
import {
  handleBulkDeleteSends,
  handleCreateFileSendV2,
  handleCreateSend,
  handleDeleteSend,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import { handleAdminBackupRoute } from '../src/router-admin-backup';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { saveBackupSettings } from '../src/services/backup-config';
import { setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { getSendFileObjectKey, putBlobObject } from '../src/services/blob-store';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';
import { createBackupDestinationRecord } from '../shared/backup-schema';

// Loop-5 regressions:
// M: Send deletion (single + bulk) requires master-password + step-up
//    proof (one proof per batch, empty batch is a no-op, rotated
//    recovery code rides the response header); deletionDate must be in
//    the future on create (text + file) and update alike. Web Vault
//    collects the proof in delete dialogs.
// ML: remote backup listing requires master-password proof over POST
//    (never the URL); invite audit metadata carries only the SHA-256
//    invite id, never the code.

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:loop5-send-delete-remote-list:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:loop5-send-delete-remote-list:jwt`).digest('hex');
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
    BACKUP_SETTINGS_ENCRYPTION_KEY: fixtureKey('backup-settings'),
    BACKUP_ALLOWED_HOSTS: 'backup.example.test',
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
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    const row = { type: 0, data: JSON.stringify({ text: enc(2), hidden: false }), ...over } as any;
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
      'VALUES(?,?,?,?,NULL,?,?,NULL,NULL,NULL,0,NULL,NULL,0,0,NULL,?,?,NULL,?)'
    ).run(
      id, OWNER, row.type, enc(1), row.data, enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      new Date(Date.now() + 86400000).toISOString()
    );
  };
  const sendCount = () => Number((sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get() as any).n);
  const actor = {
    id: OWNER, email: 'owner@example.test', role: 'admin', status: 'active',
    masterPasswordHash: 'hash', securityStamp: 'stamp-1',
  } as unknown as User;
  return { sqlite, db, env, blobs, req, seedSend, sendCount, actor };
}

test('M: Send single delete requires proof, guidance on refusal, recovery rotates via header', async (ctx) => {
  const f = await fixture(ctx);
  const fileId = 'file-1';
  f.seedSend('s1', { type: 1, data: JSON.stringify({ id: fileId, fileName: enc(4), size: 3 }) });
  await putBlobObject(f.env, getSendFileObjectKey('s1', fileId), 'abc', { size: 3 });
  f.seedSend('s2');

  // Official-client shape: DELETE with no body.
  let res = await handleDeleteSend(f.req(undefined, 'DELETE'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Web Vault/);
  assert.equal(f.sendCount(), 2);
  assert.ok(f.blobs.has(getSendFileObjectKey('s1', fileId)));
  // Master password without step-up (2FA enrolled) is not enough, and a
  // missing Send 404s before any proof is burned.
  res = await handleDeleteSend(f.req({ masterPasswordHash: 'proof-hash' }, 'DELETE'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  res = await handleDeleteSend(f.req(PROOF, 'DELETE'), f.env, OWNER, 'missing');
  assert.equal(res.status, 404);
  assert.equal(f.sendCount(), 2);
  // Full proof deletes row + blob; the recovery code rotates via header
  // (the 404 above did not burn it).
  res = await handleDeleteSend(f.req(PROOF, 'DELETE'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  assert.equal(f.sendCount(), 1);
  assert.equal(f.blobs.has(getSendFileObjectKey('s1', fileId)), false);
  // Old code is dead; rotated code deletes the next Send.
  res = await handleDeleteSend(f.req(PROOF, 'DELETE'), f.env, OWNER, 's2');
  assert.equal(res.status, 400);
  assert.equal(f.sendCount(), 1);
  res = await handleDeleteSend(
    f.req({ masterPasswordHash: 'proof-hash', recoveryCode: rotated }, 'DELETE'), f.env, OWNER, 's2');
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal(f.sendCount(), 0);
});

test('M: Send bulk delete takes one proof for the batch; empty batch is a no-op', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1');
  f.seedSend('s2');
  // Empty / nothing-owned batches need (and burn) no proof.
  let res = await handleBulkDeleteSends(f.req({ ids: [] }), f.env, OWNER);
  assert.equal(res.status, 200);
  res = await handleBulkDeleteSends(f.req({ ids: ['missing', 'also-missing'] }), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.equal(f.sendCount(), 2);
  // Owned batch without proof is refused whole.
  res = await handleBulkDeleteSends(f.req({ ids: ['s1', 's2'] }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Web Vault/);
  res = await handleBulkDeleteSends(
    f.req({ ids: ['s1', 's2'], masterPasswordHash: 'proof-hash' }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.equal(f.sendCount(), 2);
  // One proof covers the whole batch and rotates via the header.
  res = await handleBulkDeleteSends(f.req({ ids: ['s1', 's2', 'missing'], ...PROOF }), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal(f.sendCount(), 0);
});

test('M: deletionDate must be in the future on create (text + file) and update', async (ctx) => {
  const f = await fixture(ctx);
  const past = new Date(Date.now() - 60000).toISOString();
  const future = new Date(Date.now() + 86400000).toISOString();
  const textBody = (deletionDate: string) => ({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) }, deletionDate,
  });
  let res = await handleCreateSend(f.req(textBody(past)), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /future/);
  assert.equal(f.sendCount(), 0);
  res = await handleCreateFileSendV2(f.req({
    type: 1, name: enc(1), key: enc(3), file: { fileName: enc(4) }, fileLength: 3,
    deletionDate: past,
  }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.equal(f.sendCount(), 0);
  // Future dates still create on both paths.
  res = await handleCreateSend(f.req(textBody(future)), f.env, OWNER);
  assert.equal(res.status, 200);
  const created = await res.json() as any;
  res = await handleCreateFileSendV2(f.req({
    type: 1, name: enc(1), key: enc(3), file: { fileName: enc(4) }, fileLength: 3,
    deletionDate: future,
  }), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.equal(f.sendCount(), 2);
  // Update to a past date is refused with the same wording and the
  // stored date is untouched (no silent kill bypassing delete proof).
  res = await handleUpdateSend(f.req({ deletionDate: past }, 'PUT'), f.env, OWNER, created.id);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /future/);
  const stored = f.sqlite.prepare('SELECT deletion_date FROM sends WHERE id = ?').get(created.id) as any;
  assert.equal(stored.deletion_date, future);
  // Update to another future date still works session-only.
  const later = new Date(Date.now() + 2 * 86400000).toISOString();
  res = await handleUpdateSend(f.req({ deletionDate: later }, 'PUT'), f.env, OWNER, created.id);
  assert.equal(res.status, 200);
});

test('ML: remote backup listing requires master-password proof over POST', async (ctx) => {
  const f = await fixture(ctx);
  const record = createBackupDestinationRecord('webdav', 1);
  record.destination = {
    baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '',
  } as any;
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  await saveBackupSettings(storage, f.env, { destinations: [record] } as any);

  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  let propfinds = 0;
  ctx.mock.method(globalThis, 'fetch', async (_input: unknown, init: RequestInit) => {
    if (init.method === 'PROPFIND') {
      propfinds += 1;
      const entry = '<response><href>/bitkey_backup_20261221_030000_abc12.zip</href><propstat><prop>'
        + '<resourcetype/><getcontentlength>10</getcontentlength>'
        + '<getlastmodified>Mon, 21 Dec 2026 03:00:00 GMT</getlastmodified>'
        + '</prop></propstat></response>';
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${entry}</multistatus>`, { status: 207 });
    }
    return new Response(null, { status: 405 });
  });

  const list = (body: Record<string, unknown>) => handleListAdminRemoteBackups(
    new Request('https://vault.test/api/admin/backup/remote', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }), f.env, f.actor);
  // Session alone (and a wrong password) never reaches the destination.
  let res = await list({ destinationId: record.id, path: '' });
  assert.equal(res.status, 400);
  res = await list({ destinationId: record.id, path: '', masterPasswordHash: 'wrong' });
  assert.equal(res.status, 400);
  assert.equal(propfinds, 0);
  // Master password alone suffices (no step-up consumed, like integrity
  // inspection) even though 2FA is enrolled.
  res = await list({ destinationId: record.id, path: '', masterPasswordHash: 'proof-hash' });
  assert.equal(res.status, 200);
  const body = await res.json() as any;
  assert.equal(body.items.length, 1);
  assert.equal(propfinds, 1);
  // GET is refused outright: the credential must not ride in the URL.
  const getRes = await handleAdminBackupRoute(
    new Request(`https://vault.test/api/admin/backup/remote?destinationId=${record.id}`),
    f.env, f.actor, '/api/admin/backup/remote', 'GET');
  assert.equal(getRes?.status, 405);
});

test('ML: invite audit metadata carries only the SHA-256 invite id, never the code', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleAdminCreateInvite(f.req(PROOF), f.env, f.actor);
  assert.equal(res.status, 201);
  const created = await res.json() as any;
  const code = String(created.code);
  assert.ok(code.length >= 32);
  const expectedId = created.id;
  assert.match(expectedId, /^[0-9a-f]{64}$/);
  assert.notEqual(expectedId, code);

  const rows = f.sqlite.prepare(
    "SELECT action, metadata FROM audit_logs WHERE action LIKE 'admin.invite.%'"
  ).all() as any[];
  assert.equal(rows.length, 1);
  assert.ok(!String(rows[0].metadata).includes(code), 'audit metadata must not contain the invite code');
  assert.equal(JSON.parse(rows[0].metadata).inviteId, expectedId);

  // Registration audit + log line use the same hash-only shape (the
  // invite-registration path itself is build-flag gated off in tests).
  const accounts = readFileSync(new URL('../src/handlers/accounts.ts', import.meta.url), 'utf8');
  assert.ok(!accounts.includes('metadata: { email: user.email, inviteCode'));
  assert.ok(accounts.includes('inviteId: await inviteId(inviteCode)'));
  assert.ok(!accounts.includes('{ inviteCode, userId: user.id }'));
});

test('Web Vault collects Send-delete proof and lists remote backups with proof', () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const sendsPage = read('../webapp/src/components/SendsPage.tsx');
  assert.ok(sendsPage.includes('pendingDelete') && sendsPage.includes('bulkDeleteOpen'));
  assert.ok(sendsPage.includes('<SensitiveProofFields value={deleteProof}'));
  assert.ok(sendsPage.includes('props.onDelete(send, deleteProof)'));
  assert.ok(sendsPage.includes('props.onBulkDelete(selectedIds, deleteProof)'));
  const sendApi = read('../webapp/src/lib/api/send.ts');
  assert.ok(sendApi.includes('body: JSON.stringify({ ids: uniqueIds, ...proof })'),
    'bulk delete is a single request so one proof covers the batch');
  assert.ok(!sendApi.includes('chunkArray'));
  const backupApi = read('../webapp/src/lib/api/backup.ts');
  assert.ok(backupApi.includes("body: JSON.stringify({ destinationId, path, masterPasswordHash })"));
  const backupPage = read('../webapp/src/components/BackupCenterPage.tsx');
  assert.ok(backupPage.includes("action: 'listRemote'"));
  assert.ok(backupPage.includes('requestRemoteBrowserLoad'));
});
