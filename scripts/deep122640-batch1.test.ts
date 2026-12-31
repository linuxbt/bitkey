import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import {
  handleAdminDeleteUser,
  handleAdminUpdateAuditLogSettings,
} from '../src/handlers/admin';
import { handleBulkDeleteAttachments } from '../src/handlers/attachments';
import {
  backupDestinationBindingIdentity,
  handleDeleteAdminRemoteBackup,
  loadRemoteAttachmentIndex,
  saveRemoteAttachmentIndex,
} from '../src/handlers/backup';
import {
  handleBulkArchiveCiphers,
  handlePartialUpdateCipher,
} from '../src/handlers/ciphers';
import { handleBulkDeleteFolders } from '../src/handlers/folders';
import {
  handleBulkDeleteSends,
  handleCreateFileSendV2,
  handleCreateSend,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import {
  applyAuditLogRetention,
  buildAuditLog,
} from '../src/services/audit-events';
import { AuthService } from '../src/services/auth';
import { saveBackupSettings } from '../src/services/backup-config';
import {
  createRemoteBackupTransferSession,
  setBackupDnsResolverForTests,
} from '../src/services/backup-uploader';
import { ensureBackupSignerKey } from '../src/services/backup-v4';
import {
  liveDomainSettingsError,
  normalizeCustomEquivalentDomains,
  normalizeExcludedGlobalTypes,
} from '../src/services/domain-rules';
import { StorageService } from '../src/services/storage';
import {
  pruneAuditLogsToMaxWithStatus,
  pruneAuditLogsWithStatus,
} from '../src/services/storage-admin-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

// deep122640 batch1 (server B+C+H):
// B1 Send separator variants of every known top-level field and
//    of nested text.hidden / file.fileName|id|size|sizeName are
//    400 instead of silently ignored.
// B2 Cipher partial rejects folderId/favorite separator
//    variants; bulk ids separator variants must name the same
//    set as ids (ciphers/folders/sends/attachments), before
//    budget/proof.
// B3 File Send update file.id/size/sizeName differing from the
//    stored values is 400 (numeric-string size and recomputed
//    sizeName echoes stay accepted).
// B4 Domain live write: duplicate non-empty custom id and
//    same-global-type excluded conflict are 400; the lenient
//    normalizers are unchanged.
// C1 Manual remote-backup delete unregisters a registered
//    top-level canonical archive from the authenticated index;
//    unauthenticated/corrupt indexes are left untouched with an
//    indexWarning in the response and audit metadata.
// H1 Audit retention save surfaces {pruned, truncated} through
//    repo/audit-events/admin response + audit metadata.
// H2 Admin delete-user target reads anchor to the primary and
//    deleteUserById carries an in-batch admin-role guard.

const OWNER = 'owner';
const UUID1 = '11111111-2222-4333-8444-555555555555';
const UUID2 = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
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
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_insert');
  sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_update');
  const addUser = (id: string, role = 'user') => {
    sqlite.prepare(
      "INSERT INTO users(id,email,name,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,?,'User','hash','key',1,6,256,4,'stamp',?,'active','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
    ).run(id, `${id}@example.test`, role);
  };
  addUser(OWNER, 'admin');
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-test-jwt-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_ALLOWED_HOSTS: 'dav.example.test',
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    BACKUP_TRANSFER_RUNNER: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (url: string, init?: RequestInit) => {
          if (url.endsWith('acquire-maintenance-lease')) {
            return Response.json({ token: 'lease-token' });
          }
          // slh-dual: index sign/verify delegate to the DO; run the
          // real implementations against this fixture env.
          const body = JSON.parse(String(init?.body || '{}'));
          const { signRemoteAttachmentIndex, verifyRemoteAttachmentIndexSignature } =
            await import('../src/services/backup-v4');
          if (url.endsWith('sign-remote-attachment-index')) {
            return Response.json(await signRemoteAttachmentIndex(env, body.canonicalPayload));
          }
          if (url.endsWith('verify-remote-attachment-index')) {
            return Response.json({
              verified: await verifyRemoteAttachmentIndexSignature(
                env, body.canonicalPayload, body.signature),
            });
          }
          return Response.json({ ok: true });
        },
      }),
    },
  } as unknown as Env;
  let verifyHook: (() => void) | null = null;
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (hash: string) => { verifyHook?.(); return hash === 'proof-hash'; });
  const req = (body: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const actor = (await storage.getUserById(OWNER)) as User;
  const seedCipher = (id: string, userId = OWNER) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, userId, 1, null, enc(1), null, 0,
      JSON.stringify({ login: { username: enc(2), password: enc(3), uris: null } }),
      0, null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', null, null,
    );
  };
  const seedSend = (id: string, type: number, data: Record<string, unknown>) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES(?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, type, enc(1), JSON.stringify(data), enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', inDays(30),
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return {
    sqlite, db, env, req, storage, actor, seedCipher, seedSend, addUser, one,
    setVerifyHook: (hook: (() => void) | null) => { verifyHook = hook; },
  };
}

test('B1: Send separator variants of known fields are 400, canonical passes', async (ctx) => {
  const f = await fixture(ctx);
  for (const field of [
    'dis-abled', 'e_mails', 'no-tes', 'na-me', 'k-ey', 'ty-pe',
    'te-xt', 'fi-le', 'file_length', 'file-name', 'FILE_LENGTH',
  ]) {
    const body = { [field]: 'x' };
    assert.equal((await handleCreateSend(f.req(body), f.env, OWNER)).status, 400, field);
    assert.equal(
      (await handleCreateFileSendV2(f.req(body), f.env, OWNER)).status, 400, field);
  }
  // Nested variants.
  for (const body of [
    { text: { text: enc(2), 'hid-den': true } },
    { Text: { text: enc(2), hid_den: true } },
    { file: { file_name: enc(4) } },
    { File: { 'i_d': 'file-1' } },
    { file: { fileName: enc(4), 'si-ze': 10 } },
    { file: { fileName: enc(4), size_name: '10 Bytes' } },
  ]) {
    assert.equal(
      (await handleCreateSend(f.req(body), f.env, OWNER)).status, 400,
      JSON.stringify(body));
    assert.equal(
      (await handleCreateFileSendV2(f.req(body), f.env, OWNER)).status, 400,
      JSON.stringify(body));
  }
  // Update path, top-level and nested.
  f.seedSend('s1', 0, { text: enc(2), hidden: false });
  for (const body of [
    { 'dis-abled': true },
    { file_length: 10 },
    { text: { text: enc(2), 'hid-den': true } },
  ]) {
    assert.equal(
      (await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1')).status,
      400, JSON.stringify(body));
  }
  // Canonical spellings still work.
  const created = await handleCreateSend(f.req({
    type: 0, name: enc(1), key: enc(3), notes: enc(4),
    deletionDate: inDays(7), disabled: false,
    text: { text: enc(2), hidden: false },
  }), f.env, OWNER);
  assert.equal(created.status, 200, await created.clone().text());
});

test('B2: partial variants 400; bulk ids variants must match the ids set', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher(UUID1);
  for (const field of ['folder_id', 'folder-id', 'FOLDER_ID', 'fav_orite', 'fav-orite']) {
    assert.equal(
      (await handlePartialUpdateCipher(
        f.req({ [field]: null }, 'PUT'), f.env, OWNER, UUID1)).status,
      400, field);
  }
  assert.equal(
    (await handlePartialUpdateCipher(
      f.req({ favorite: true }, 'PUT'), f.env, OWNER, UUID1)).status, 200);
  assert.equal(
    (await handlePartialUpdateCipher(
      f.req({ folderId: null }, 'PUT'), f.env, OWNER, UUID1)).status, 200);

  // Ciphers bulk archive.
  assert.equal((await handleBulkArchiveCiphers(
    f.req({ ids: [UUID1], i_ds: [UUID2] }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkArchiveCiphers(
    f.req({ ids: [UUID1], 'i-ds': 'nope' }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkArchiveCiphers(
    f.req({ ids: [UUID1], I_DS: [UUID1, UUID1] }), f.env, OWNER)).status, 200);
  // Folders bulk delete.
  assert.equal((await handleBulkDeleteFolders(
    f.req({ ids: [], i_ds: [UUID1] }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkDeleteFolders(
    f.req({ ids: [], 'i-ds': [] }), f.env, OWNER)).status, 204);
  // Sends bulk delete.
  assert.equal((await handleBulkDeleteSends(
    f.req({ ids: [], i_ds: ['s1'] }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkDeleteSends(
    f.req({ ids: [], i_ds: [] }), f.env, OWNER)).status, 200);
  // Attachments bulk delete: differing variant 400 before lookup;
  // same set reaches the lookup (404 for the unknown id).
  assert.equal((await handleBulkDeleteAttachments(
    f.req({ ids: ['a1'], i_ds: ['a2'] }), f.env, OWNER, UUID1)).status, 400);
  assert.equal((await handleBulkDeleteAttachments(
    f.req({ ids: ['a1'], 'i-ds': ['a1'] }), f.env, OWNER, UUID1)).status, 404);
});

test('B3: file Send update id/size/sizeName mismatch 400, echoes pass', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('sf', 1, {
    fileName: enc(4), id: 'file-1', size: 2048, sizeName: '2.00 KB',
  });
  const update = (file: Record<string, unknown>) =>
    handleUpdateSend(f.req({ file }, 'PUT'), f.env, OWNER, 'sf');
  const echo = { fileName: enc(4), id: 'file-1', size: 2048, sizeName: '2.00 KB' };
  assert.equal((await update(echo)).status, 200);
  assert.equal((await update({ ...echo, size: '2048' })).status, 200);
  for (const file of [
    { ...echo, id: 'file-2' },
    { ...echo, id: null },
    { ...echo, size: 1024 },
    { ...echo, size: '1024' },
    { ...echo, sizeName: '1.00 KB' },
  ]) {
    assert.equal((await update(file)).status, 400, JSON.stringify(file));
  }
  // PascalCase spelling is checked too.
  assert.equal((await handleUpdateSend(f.req({
    File: { FileName: enc(4), Id: 'file-2', Size: 2048, SizeName: '2.00 KB' },
  }, 'PUT'), f.env, OWNER, 'sf')).status, 400);
  // Rename with matching stored fields applies; stored id/size kept.
  assert.equal((await update({ ...echo, fileName: enc(5) })).status, 200);
  const stored = JSON.parse(f.one('SELECT data FROM sends WHERE id = ?', 'sf').data);
  assert.deepEqual(stored, {
    fileName: enc(5), id: 'file-1', size: 2048, sizeName: '2.00 KB',
  });
  // Legacy stored sizeName: verbatim and recomputed echoes pass.
  f.sqlite.prepare('UPDATE sends SET data = ? WHERE id = ?').run(JSON.stringify({
    fileName: enc(5), id: 'file-1', size: 2048, sizeName: 'legacy label',
  }), 'sf');
  assert.equal((await update({
    fileName: enc(5), id: 'file-1', size: '2048', sizeName: 'legacy label',
  })).status, 200);
  assert.equal((await update({
    fileName: enc(5), id: 'file-1', size: 2048, sizeName: '2.00 KB',
  })).status, 200);
  assert.equal((await update({
    fileName: enc(5), id: 'file-1', size: 2048, sizeName: '9.99 KB',
  })).status, 400);
});

test('B4: domain live duplicate id / global excluded conflict 400, normalizers lenient', async (ctx) => {
  const bad = (payload: any) => liveDomainSettingsError(payload);
  const rule = (id: unknown, domains = ['a.com', 'b.com']) => ({ id, domains, excluded: false });
  assert.ok(bad({ customEquivalentDomains: [rule('c1'), rule('c1', ['c.com', 'd.com'])] }));
  assert.ok(bad({ customEquivalentDomains: [rule('c1'), rule('c1')] }));
  assert.ok(bad({ customEquivalentDomains: [rule(' c1 '), rule('c1', ['c.com', 'd.com'])] }));
  assert.ok(bad({
    CustomEquivalentDomains: [
      { Id: 'c1', Domains: ['a.com', 'b.com'] },
      { Id: 'c1', Domains: ['c.com', 'd.com'] },
    ],
  }));
  assert.equal(bad({ customEquivalentDomains: [rule(''), rule('', ['c.com', 'd.com'])] }), null);
  assert.equal(bad({
    customEquivalentDomains: [
      { domains: ['a.com', 'b.com'] }, { domains: ['c.com', 'd.com'] },
    ],
  }), null);
  assert.equal(bad({ customEquivalentDomains: [rule('c1'), rule('c2', ['c.com', 'd.com'])] }), null);

  assert.ok(bad({
    globalEquivalentDomains: [
      { type: 1, excluded: true }, { type: 1, excluded: false },
    ],
  }));
  assert.ok(bad({ excludedGlobalEquivalentDomains: [1, { type: 1, excluded: false }] }));
  assert.ok(bad({
    globalEquivalentDomains: [{ type: 1 }, { type: 1, excluded: true }],
  }));
  assert.ok(bad({
    globalEquivalentDomains: [
      { Type: 1, Excluded: false }, { Type: 1, Excluded: true },
    ],
  }));
  assert.equal(bad({ excludedGlobalEquivalentDomains: [1, 1] }), null);
  assert.equal(bad({
    globalEquivalentDomains: [
      { type: 1, excluded: false }, { type: 1, excluded: false },
    ],
  }), null);
  assert.equal(bad({
    globalEquivalentDomains: [
      { type: 1, excluded: true }, { type: 2, excluded: false },
    ],
  }), null);

  // Lenient normalizers unchanged for stored/imported data.
  const normalized = normalizeCustomEquivalentDomains(
    [rule('c1'), rule('c1', ['c.com', 'd.com'])]);
  assert.equal(normalized.length, 2);
  assert.notEqual(normalized[0].id, normalized[1].id);
  assert.deepEqual(normalizeExcludedGlobalTypes(
    [{ type: 1, excluded: false }, { type: 1, excluded: true }]), [1]);

  // Handler: refusal lands before password/step-up.
  const f = await fixture(ctx);
  const { handleUpdateDomains } = await import('../src/handlers/domains');
  const rejected = await handleUpdateDomains(f.req({
    customEquivalentDomains: [rule('c1'), rule('c1', ['c.com', 'd.com'])],
  }), f.env, OWNER);
  assert.equal(rejected.status, 400);
  assert.match(await rejected.text(), /ids must be unique/);
});

test('C1: manual remote delete unregisters index; unauthenticated/corrupt left with warning', async (ctx) => {
  const f = await fixture(ctx);
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  await ensureBackupSignerKey(f.env);
  const record = createBackupDestinationRecord('webdav', 0, { id: 'dest-1' });
  record.destination = {
    baseUrl: 'https://dav.example.test', username: 'user',
    password: 'pass', remotePath: '',
  };
  record.schedule.enabled = false;
  await saveBackupSettings(f.storage, f.env, { destinations: [record] } as any);

  const remote = new Map<string, Uint8Array>();
  const indexPath = 'attachments/.nodewarden-attachment-index.v1.json';
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit = {}) => {
    const key = decodeURIComponent(new URL(String(input)).pathname).slice(1);
    const method = init.method || 'GET';
    if (method === 'DELETE') { remote.delete(key); return new Response(null, { status: 204 }); }
    if (method === 'HEAD') {
      return remote.has(key)
        ? new Response(null, {
          status: 200,
          headers: { 'Content-Length': String(remote.get(key)!.byteLength) },
        })
        : new Response(null, { status: 404 });
    }
    if (method === 'GET') {
      return remote.has(key)
        ? new Response(remote.get(key) as BodyInit, { status: 200 })
        : new Response(null, { status: 404 });
    }
    if (method === 'PUT') {
      remote.set(key, new Uint8Array(init.body as Uint8Array));
      return new Response(null, { status: 201 });
    }
    if (method === 'MKCOL') return new Response(null, { status: 405 });
    return new Response(null, { status: 405 });
  });

  const nameA = 'bitkey_backup_20261201_030000_aaa11.zip';
  const nameB = 'bitkey_backup_20261202_030000_bbb22.zip';
  const nameC = 'bitkey_backup_20261203_030000_ccc33.zip';
  for (const name of [nameA, nameB, nameC, 'renamed.zip']) {
    remote.set(name, new Uint8Array([1, 2, 3]));
  }
  const session = createRemoteBackupTransferSession(record, 'dav.example.test');
  const identity = backupDestinationBindingIdentity(record);
  await saveRemoteAttachmentIndex(session, {
    blobs: new Map([['c1/a1', { sizeBytes: 10, sha256Hex: 'a'.repeat(64) }]]),
    archives: new Map([[nameA, ['c1/a1']], [nameB, []], [nameC, []]]),
    archiveRegisteredAt: new Map([
      [nameA, '2026-12-01T03:00:00.000Z'],
      [nameB, '2026-12-02T03:00:00.000Z'],
      [nameC, '2026-12-03T03:00:00.000Z'],
    ]),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  } as any, f.env, identity);

  const del = (path: string) => handleDeleteAdminRemoteBackup(
    f.req({ destinationId: 'dest-1', path, masterPasswordHash: 'proof-hash' }),
    f.env, f.actor);

  // Authenticated: registration removed, other archives kept.
  const resA = await del(nameA);
  assert.equal(resA.status, 200, await resA.clone().text());
  const bodyA = await resA.json() as any;
  assert.equal(bodyA.deleted, true);
  assert.equal(bodyA.indexUnregistered, true);
  assert.equal(bodyA.indexWarning, undefined);
  assert.equal(remote.has(nameA), false);
  const afterA = await loadRemoteAttachmentIndex(session, f.env, identity);
  assert.equal(afterA.authenticated, true);
  assert.equal(afterA.archives.has(nameA), false);
  assert.equal(afterA.archiveRegisteredAt.has(nameA), false);
  assert.equal(afterA.archives.has(nameB), true);
  const auditA = JSON.parse(f.one(
    "SELECT metadata FROM audit_logs WHERE action = 'admin.backup.remote.delete' ORDER BY created_at DESC, id DESC LIMIT 1"
  ).metadata);
  assert.equal(auditA.indexUnregistered, true);
  assert.equal(auditA.indexWarning, undefined);

  // Unauthenticated (recorded state lost): index untouched + warning.
  f.sqlite.exec("DELETE FROM config WHERE key LIKE 'backup.remote-attachment-index-state.v1.%'");
  const indexBeforeB = remote.get(indexPath);
  const resB = await del(nameB);
  assert.equal(resB.status, 200, await resB.clone().text());
  const bodyB = await resB.json() as any;
  assert.equal(bodyB.deleted, true);
  assert.equal(bodyB.indexUnregistered, false);
  assert.match(bodyB.indexWarning, /not authenticated/);
  assert.equal(remote.has(nameB), false);
  assert.equal(remote.get(indexPath), indexBeforeB, 'index bytes untouched');
  const auditB = JSON.parse(f.one(
    "SELECT metadata FROM audit_logs WHERE action = 'admin.backup.remote.delete' ORDER BY created_at DESC, id DESC LIMIT 1"
  ).metadata);
  assert.equal(auditB.indexUnregistered, false);
  assert.match(auditB.indexWarning, /not authenticated/);

  // Corrupt index: untouched + warning, delete still succeeds.
  remote.set(indexPath, new TextEncoder().encode('not json'));
  const resC = await del(nameC);
  assert.equal(resC.status, 200, await resC.clone().text());
  const bodyC = await resC.json() as any;
  assert.equal(bodyC.indexUnregistered, false);
  assert.match(bodyC.indexWarning, /could not be removed/);
  assert.equal(remote.has(nameC), false);
  assert.equal(new TextDecoder().decode(remote.get(indexPath)), 'not json');

  // Non-canonical name: no index attempt, no warning.
  const resR = await del('renamed.zip');
  assert.equal(resR.status, 200, await resR.clone().text());
  const bodyR = await resR.json() as any;
  assert.equal(bodyR.indexUnregistered, false);
  assert.equal(bodyR.indexWarning, undefined);
});

test('H1: retention prune truncated surfaces through repo, settings save and audit', async (ctx) => {
  // Repo status forms: batch cap with a full last batch truncates.
  const cappedDb: any = {
    prepare: () => ({
      bind: () => ({ run: async () => ({ meta: { changes: 5000 } }) }),
    }),
  };
  assert.deepEqual(
    await pruneAuditLogsWithStatus(cappedDb, '2026-01-01T00:00:00.000Z'),
    { pruned: 100000, truncated: true });
  assert.deepEqual(
    await pruneAuditLogsToMaxWithStatus(cappedDb, 1000),
    { pruned: 100000, truncated: true });
  const batches = [5000, 3];
  const drainingDb: any = {
    prepare: () => ({
      bind: () => ({ run: async () => ({ meta: { changes: batches.shift() ?? 0 } }) }),
    }),
  };
  assert.deepEqual(
    await pruneAuditLogsWithStatus(drainingDb, '2026-01-01T00:00:00.000Z'),
    { pruned: 5003, truncated: false });

  // Aggregation across both retention prunes.
  const aggregated = await applyAuditLogRetention({
    getConfigValue: async () => null,
    pruneAuditLogsWithStatus: async () => ({ pruned: 5, truncated: false }),
    pruneAuditLogsToMaxWithStatus: async () => ({ pruned: 7, truncated: true }),
  } as any, { retentionDays: 7, maxEntries: 1000 }, null);
  assert.deepEqual(aggregated, { pruned: 12, truncated: true });

  // Metadata whitelist: pruned count + boolean-enforced flags.
  const metadata = JSON.parse(buildAuditLog({
    action: 'admin.audit.settings.update', category: 'security',
    metadata: {
      pruned: 12, truncated: true,
      indexUnregistered: true, indexWarning: 'left in place',
    },
  }).metadata);
  assert.equal(metadata.pruned, 12);
  assert.equal(metadata.truncated, true);
  assert.equal(metadata.indexUnregistered, true);
  assert.equal(metadata.indexWarning, 'left in place');
  const dropped = JSON.parse(buildAuditLog({
    action: 'admin.audit.clear', category: 'security',
    metadata: { deleted: 3, truncated: 'false' },
  }).metadata);
  assert.equal(dropped.deleted, 3);
  assert.equal(dropped.truncated, undefined, 'non-boolean truncated dropped');

  // Admin settings save: response + audit carry the outcome.
  const f = await fixture(ctx);
  for (let i = 0; i < 3; i += 1) {
    f.sqlite.prepare(
      "INSERT INTO audit_logs(id,actor_user_id,action,category,level,metadata,created_at) VALUES(?,?,'x','system','info','{}','2020-01-01T00:00:00.000Z')"
    ).run(`old-${i}`, OWNER);
  }
  f.sqlite.prepare(
    "INSERT INTO audit_logs(id,actor_user_id,action,category,level,metadata,created_at) VALUES('new',?,'x','system','info','{}',?)"
  ).run(OWNER, new Date().toISOString());
  const res = await handleAdminUpdateAuditLogSettings(f.req({
    retentionDays: 7, masterPasswordHash: 'proof-hash',
  }, 'PUT'), f.env, f.actor);
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(body.retentionDays, 7);
  assert.equal(body.pruned, 3);
  assert.equal(body.truncated, false);
  const audit = JSON.parse(f.one(
    "SELECT metadata FROM audit_logs WHERE action = 'admin.audit.settings.update'"
  ).metadata);
  assert.equal(audit.pruned, 3);
  assert.equal(audit.truncated, false);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM audit_logs WHERE id LIKE 'old-%'").n, 0);
});

test('H2: deleteUserById role guard and admin delete-user primary target read', async (ctx) => {
  const f = await fixture(ctx);
  // In-batch guard: an admin target keeps account + child rows.
  f.addUser('target-admin', 'admin');
  f.seedCipher(UUID1, 'target-admin');
  assert.equal(
    await f.storage.deleteUserById('target-admin', { forbidAdminTarget: true }),
    false);
  assert.ok(f.one('SELECT id FROM users WHERE id = ?', 'target-admin'));
  assert.ok(f.one('SELECT id FROM ciphers WHERE id = ?', UUID1));
  // Demoted: the same guarded delete goes through, children too.
  f.sqlite.prepare("UPDATE users SET role = 'user' WHERE id = 'target-admin'").run();
  assert.equal(
    await f.storage.deleteUserById('target-admin', { forbidAdminTarget: true }),
    true);
  assert.equal(f.one('SELECT id FROM users WHERE id = ?', 'target-admin'), undefined);
  assert.equal(f.one('SELECT id FROM ciphers WHERE id = ?', UUID1), undefined);

  // Handler: ordinary user deletes; another admin is refused.
  f.addUser('plain');
  assert.equal((await handleAdminDeleteUser(
    f.req({ masterPasswordHash: 'proof-hash' }, 'DELETE'),
    f.env, f.actor, 'plain')).status, 204);
  f.addUser('other-admin', 'admin');
  assert.equal((await handleAdminDeleteUser(
    f.req({ masterPasswordHash: 'proof-hash' }, 'DELETE'),
    f.env, f.actor, 'other-admin')).status, 409);
  assert.ok(f.one('SELECT id FROM users WHERE id = ?', 'other-admin'));

  // Promotion landing during proof is seen by the fresh
  // primary-anchored target re-read.
  f.addUser('promoted');
  f.setVerifyHook(() => {
    f.sqlite.prepare("UPDATE users SET role = 'admin' WHERE id = 'promoted'").run();
  });
  const promoted = await handleAdminDeleteUser(
    f.req({ masterPasswordHash: 'proof-hash' }, 'DELETE'),
    f.env, f.actor, 'promoted');
  f.setVerifyHook(null);
  assert.equal(promoted.status, 409);
  assert.match(await promoted.text(), /cannot delete another administrator/);
  assert.ok(f.one('SELECT id FROM users WHERE id = ?', 'promoted'));
});
