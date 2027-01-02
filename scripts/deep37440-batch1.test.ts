import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { handleDeleteTwoFactorWebAuthn } from '../src/handlers/account-passkeys';
import { isBasicEmailAddress } from '../src/handlers/accounts';
import { sweepOrphanedAttachmentBlobs } from '../src/handlers/attachments';
import { rebuildRemoteArchiveRegistry } from '../src/handlers/backup';
import { handleUpdateDomains } from '../src/handlers/domains';
import { AuthService } from '../src/services/auth';
import {
  buildAuditLog,
  resetAuditSamplingForTests,
  safeWriteAuditEventSampled,
} from '../src/services/audit-events';
import { buildBackupArchive } from '../src/services/backup-archive';
import { buildResetImportTargetStatements } from '../src/services/backup-import';
import { deleteBlobObject, putBlobObject } from '../src/services/blob-store';
import { auditCapBatchesForExcess } from '../src/services/maintenance-sweep';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { StorageService } from '../src/services/storage';
import {
  AUDIT_DELETE_MAX_BATCHES_PER_CALL,
  clearAuditLogs,
  listAuditLogs,
  pruneAuditLogs,
  pruneAuditLogsToMax,
} from '../src/services/storage-admin-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env, User } from '../src/types';

// deep37440 batch 1 (server auth / backup / storage):
// A1 index-delete recheck, A2 PRF key-set gate, A3 email Cc/Cf,
// C-M1 rebuild size-limit negative cache + byte cap, C-L1 inspect
// legacy count scope, C-L2 signer-reset audit best-effort, C-L3
// rebuild refs dedupe/cap, G-M1 domains no-op + audit-cap drain,
// G-ML2 restore-swap usage residue, G-ML3 sampled-audit rollback
// + actor null, G-L3 orphan ledger/cursor unchanged skip, G-L4
// deleteBlobObject no-backend error, G-L5 audit prune/clear batch
// cap, G-L9 audit list offset clamp.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const enc = new TextEncoder();

function sqliteDb(sqlite: DatabaseSync): any {
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/^\s*SELECT\b/i.test(sql) || /RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: results.length } };
      }
      return {
        success: true,
        meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
      };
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
  return db;
}

test('A1: 2FA passkey index delete rechecks the list after step-up', async (ctx) => {
  const user = {
    id: 'owner', email: 'owner@example.test', status: 'active',
    masterPasswordHash: 'stored', securityStamp: 'old-stamp',
    apiKey: 'sha256:old-key',
    totpRecoveryCode: 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567',
  } as unknown as User;
  let listCalls = 0;
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => {
    listCalls += 1;
    // First read names key-one at index 1; by the post-step-up
    // re-read a concurrent delete shifted key-two into that slot.
    return listCalls === 1
      ? [{ id: 'key-one' }, { id: 'key-two' }]
      : [{ id: 'key-two' }, { id: 'key-three' }];
  });
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 2);
  const save = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  const remove = ctx.mock.method(
    StorageService.prototype, 'deleteAccountPasskeyCredential', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const response = await handleDeleteTwoFactorWebAuthn(
    new Request('https://vault.test/api/two-factor/webauthn', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        masterPasswordHash: 'correct', id: 1,
        recoveryCode: 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567',
      }),
    }),
    { DB: {} } as Env, user.id, user);
  assert.equal(response.status, 409);
  assert.equal(remove.mock.callCount(), 0, 'the shifted credential is not deleted');
  assert.equal(user.securityStamp, 'old-stamp', 'stamp not rotated on the conflict');
  void save;
});

test('A2: PRF key-set update requires supportsPrf (official alignment)', () => {
  const src = read('src/handlers/account-passkeys.ts');
  const handler = src.slice(src.indexOf('export async function handleUpdateAccountPasskeyEncryption'));
  const gate = handler.indexOf('if (!currentCredential.supportsPrf)');
  const update = handler.indexOf('storage.updateAccountPasskeyEncryption(');
  assert.ok(gate >= 0, 'supportsPrf gate present');
  assert.ok(update > gate, 'gate runs before the key-set write');
});

test('A3: email validation rejects Cc/Cf characters', () => {
  assert.equal(isBasicEmailAddress('owner@example.test'), true);
  for (const bad of [
    'own\u200ber@example.test', // zero-width space (Cf)
    'owner\u202e@example.test', // bidi override (Cf)
    '\ufeffowner@example.test', // BOM (Cf)
    'own\u00ader@example.test', // soft hyphen (Cf)
    'owner\u007f@example.test', // DEL (Cc)
    'owner\u0001@example.test', // SOH (Cc)
    'owner@example\u200d.test', // ZWJ in domain (Cf)
  ]) {
    assert.equal(isBasicEmailAddress(bad), false, JSON.stringify(bad));
  }
});

test('C-M1: rebuild size-limit failures negative-cache and charge the byte cap', async () => {
  const names = Array.from({ length: 10 },
    (_, i) => `bitkey_backup_20260101_00000${i}.zip`);
  const downloads = new Map<string, number>();
  const session: any = {
    list: async () => ({
      items: names.map((name) => ({
        name, path: name, isDirectory: false, size: 10, modifiedAt: null,
      })),
    }),
    download: async (path: string) => {
      downloads.set(path, (downloads.get(path) || 0) + 1);
      throw new Error('Remote backup response exceeds size limit');
    },
  };
  const index: any = {
    blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };
  const first = await rebuildRemoteArchiveRegistry(
    session, {} as Env, index, { maxPerRun: 10 });
  // 4 x 64 MiB archive cap = the 256 MiB per-run byte budget.
  assert.equal(first.skipped.length, 4, 'cap bytes counted against the run budget');
  assert.equal(index.rebuildFailures.size, 4, 'size-limit archives negative-cached');
  const second = await rebuildRemoteArchiveRegistry(
    session, {} as Env, index, { maxPerRun: 10 });
  assert.equal(second.negativeCached.length, 4, 'cached archives not re-downloaded');
  for (const name of names.slice(0, 4)) {
    assert.equal(downloads.get(name), 1, name);
  }
});

test('C-M1: rebuild transport failures are not negative-cached', async () => {
  const session: any = {
    list: async () => ({
      items: [{
        name: 'bitkey_backup_20260101_000000.zip', path: 'x',
        isDirectory: false, size: 10, modifiedAt: null,
      }],
    }),
    download: async () => { throw new Error('WebDAV download failed: 503'); },
  };
  const index: any = {
    blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };
  const result = await rebuildRemoteArchiveRegistry(session, {} as Env, index);
  assert.equal(result.skipped.length, 1);
  assert.equal(index.rebuildFailures.size, 0, 'transport failure stays uncached');
});

test('C-L1: inspect legacy-hash count only applies to external attachments', () => {
  const src = read('src/handlers/backup.ts');
  const gate = src.indexOf('externalAttachments\n        ? (archiveManifest.attachmentBlobs || []).filter((blob) => !blob.sha256Hex).length');
  assert.ok(gate >= 0, 'count gated on attachmentStorage external');
  // The count also survives audit sanitization (not boolean-typed).
  const log = buildAuditLog({
    actorUserId: 'owner', action: 'admin.backup.remote.inspect',
    category: 'data', metadata: { legacyExternalAttachmentsWithoutHash: 3 },
  });
  assert.equal(JSON.parse(log.metadata).legacyExternalAttachmentsWithoutHash, 3);
});

test('C-L2: signer reset audit is best-effort after commit', () => {
  const src = read('src/services/backup-v4.ts');
  const reset = src.slice(src.indexOf('export async function resetBackupSignerKey'));
  assert.equal(reset.split('writeSignerResetAuditBestEffort(env, {').length - 1, 2,
    'both reset audit sites use the best-effort helper');
  assert.equal(reset.indexOf('await writeAuditEvent('), -1,
    'no direct audit write can mask the committed reset');
});

test('C-L3: rebuild refs dedupe and over-cap archives skip + negative-cache', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64url'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as unknown as Env;
  const blobs = new Map<string, Uint8Array>();
  (env as any).ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: any) => {
      blobs.set(key, value instanceof ReadableStream
        ? new Uint8Array(await new Response(value).arrayBuffer())
        : new Uint8Array(value));
    },
    delete: async (key: string) => { blobs.delete(key); },
  };
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const pair = await generateHybridKeyPair();
  const publicKeyJson = (await exportPublicKey({
    publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
  })).json;
  await registerBackupPublicKey(env, publicKeyJson, 'u1');
  const attachmentBytes = enc.encode('hello-attachment');
  sqlite.exec(
    `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
       VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');
     INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
       VALUES ('a1','c1','a.bin',${attachmentBytes.byteLength},'${attachmentBytes.byteLength}','7.AA==',0);`
  );
  await putBlobObject(env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const archive = await buildBackupArchive(
    env, new Date('2026-12-20T03:00:00.000Z'), { includeAttachments: true });
  const session: any = {
    list: async () => ({
      items: [{
        name: archive.fileName, path: archive.fileName, isDirectory: false,
        size: archive.bytes.byteLength, modifiedAt: null,
      }],
    }),
    download: async () => ({
      provider: 'webdav', remotePath: archive.fileName,
      fileName: archive.fileName, contentType: 'application/zip',
      bytes: archive.bytes,
    }),
  };
  const baseIndex = (): any => ({
    blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  });

  // Registry already at the 100k ref cap: the genuine archive is
  // skipped + negative-cached instead of poisoning index saves.
  const full = baseIndex();
  full.archives.set('bitkey_backup_old.zip', Array(100_000).fill('c0/a0'));
  const skippedRun = await rebuildRemoteArchiveRegistry(session, env, full);
  assert.deepEqual(skippedRun.skipped, [archive.fileName]);
  assert.equal(full.archives.has(archive.fileName), false);
  assert.equal(full.rebuildFailures.has(archive.fileName), true);
  assert.equal(full.blobs.size, 0, 'blob entries not committed for a skipped archive');

  // Under the cap it registers with deduped refs.
  const roomy = baseIndex();
  const okRun = await rebuildRemoteArchiveRegistry(session, env, roomy);
  assert.deepEqual(okRun.registered, [archive.fileName]);
  assert.equal(roomy.archives.get(archive.fileName).length, 1);
  const src = read('src/handlers/backup.ts');
  assert.ok(src.indexOf('const seen = seenBlobs.get(blobName);') >= 0,
    'duplicate manifest refs are deduped (deep49440 C2 seenBlobs)');
});

test('G-M1: domains reorder-only update is a no-op; audit-cap drain scales', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,32,4,'stamp','admin','active',?,?)`
  ).run(now, now);
  const rules = [
    { id: 'r1', domains: ['alpha-one.com', 'beta-two.com'], excluded: false },
    { id: 'r2', domains: ['gamma-three.org', 'delta-four.org'], excluded: true },
  ];
  sqlite.prepare(
    'INSERT INTO domain_settings(user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at) VALUES(?,?,?,?,?)'
  ).run('u1', JSON.stringify([['alpha-one.com', 'beta-two.com']]),
    JSON.stringify(rules), JSON.stringify([1, 0]), now);
  const seededRevision = new Date(Date.now() - 60_000).toISOString();
  sqlite.prepare('INSERT INTO user_revisions(user_id, revision_date) VALUES(?,?)')
    .run('u1', seededRevision);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64url'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const put = (body: unknown) => handleUpdateDomains(new Request(
    'https://vault.test/api/settings/domains', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }), env, 'u1');

  const reordered = await put({
    masterPasswordHash: 'proof',
    customEquivalentDomains: [
      { id: 'r2', domains: ['delta-four.org', 'gamma-three.org'], excluded: true },
      { id: 'r1', domains: ['beta-two.com', 'alpha-one.com'], excluded: false },
    ],
    excludedGlobalEquivalentDomains: [0, 1],
  });
  assert.equal(reordered.status, 200, await reordered.clone().text());
  const revision = sqlite.prepare(
    'SELECT revision_date FROM user_revisions WHERE user_id=?').get('u1') as any;
  assert.equal(revision.revision_date, seededRevision, 'no revision bump on a reorder-only update');
  const audits = sqlite.prepare('SELECT COUNT(*) AS n FROM audit_logs').get() as any;
  assert.equal(audits.n, 0, 'no audit row on a reorder-only update');

  // A real change still bumps exactly once and audits.
  const changed = await put({
    masterPasswordHash: 'proof',
    customEquivalentDomains: [
      { id: 'r1', domains: ['alpha-one.com', 'beta-two.com'], excluded: false },
    ],
    excludedGlobalEquivalentDomains: [0, 1],
  });
  assert.equal(changed.status, 200, await changed.clone().text());
  const revision2 = sqlite.prepare(
    'SELECT revision_date FROM user_revisions WHERE user_id=?').get('u1') as any;
  assert.notEqual(revision2.revision_date, seededRevision);
  const audits2 = sqlite.prepare('SELECT COUNT(*) AS n FROM audit_logs').get() as any;
  assert.equal(audits2.n, 1);

  assert.equal(auditCapBatchesForExcess(0), 4);
  assert.equal(auditCapBatchesForExcess(20_000), 4);
  assert.equal(auditCapBatchesForExcess(25_000), 5);
  assert.equal(auditCapBatchesForExcess(1_000_000_000), 20);
});

test('G-ML2: restore swap clears user_vault_usage residue without double-counting', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  const seedUserCipher = () => {
    sqlite.prepare(
      `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
       VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,32,4,'stamp','admin','active',?,?)`
    ).run(now, now);
    sqlite.prepare(
      `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
       VALUES ('c1','u1',1,'login','note',0,'{}',0,'7.AA==',?,?)`
    ).run(now, now);
  };
  seedUserCipher();
  // Drifted counter + residue for a user absent from the backup.
  sqlite.exec(
    "UPDATE user_vault_usage SET bytes = bytes + 100000 WHERE user_id = 'u1';" +
    "INSERT INTO user_vault_usage(user_id, bytes, cipher_rows) VALUES('ghost', 50000, 7);"
  );
  await db.batch(buildResetImportTargetStatements(db));
  const afterReset = sqlite.prepare(
    'SELECT COUNT(*) AS n FROM user_vault_usage').get() as any;
  assert.equal(afterReset.n, 0, 'no usage residue survives the swap');
  // Restored rows credit the counter exactly once via triggers.
  seedUserCipher();
  const usage = sqlite.prepare(
    'SELECT bytes, cipher_rows FROM user_vault_usage WHERE user_id=?').get('u1') as any;
  const expected = enc.encode('{}').byteLength + enc.encode('login').byteLength
    + enc.encode('note').byteLength + enc.encode('7.AA==').byteLength;
  assert.equal(usage.bytes, expected);
  assert.equal(usage.cipher_rows, 1);
});

test('G-ML3: sampled audit write failure rolls back window and count', async (ctx) => {
  resetAuditSamplingForTests();
  ctx.after(() => resetAuditSamplingForTests());
  const landed: any[] = [];
  let failNext = true;
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async (log: any) => {
    if (failNext) { failNext = false; throw new Error('D1 unavailable'); }
    landed.push(log);
  });
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMax', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  const env = { DB: {} } as Env;
  const event = {
    actorUserId: 'owner', action: 'auth.login.failed',
    category: 'auth' as const, level: 'warn' as const,
  };
  const t0 = 1_700_000_000_000;
  assert.equal(await safeWriteAuditEventSampled(env, event, 'k', { nowMs: t0 }), false,
    'failed write reports false');
  assert.equal(landed.length, 0);
  // Inside the original window, but the rollback lets it write now
  // and carry the failed event in the count.
  assert.equal(await safeWriteAuditEventSampled(env, event, 'k', { nowMs: t0 + 1000 }), true);
  assert.equal(landed.length, 1);
  assert.equal(JSON.parse(landed[0].metadata).count, 2);
  assert.equal(await safeWriteAuditEventSampled(env, event, 'k', { nowMs: t0 + 2000 }), false,
    'window suppresses again after a landed write');
});

test('G-ML3: overlong audit actor becomes null, never a truncated prefix', () => {
  const overlong = buildAuditLog({
    actorUserId: 'x'.repeat(129), action: 'auth.login', category: 'auth',
  });
  assert.equal(overlong.actorUserId, null);
  const normal = buildAuditLog({
    actorUserId: 'owner-id', action: 'auth.login', category: 'auth',
  });
  assert.equal(normal.actorUserId, 'owner-id');
});

test('G-L3: orphan sweep skips persisting unchanged ledger and cursor', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,32,4,'stamp','admin','active',?,?)`
  ).run(now, now);
  sqlite.exec(
    "INSERT INTO config(key,value) VALUES('registered','true');" +
    "INSERT INTO config(key,value) VALUES('maintenance.attachment-orphan-sweep.v1'," +
    `'${JSON.stringify({ backend: 'r2', cursor: 'cur1' })}');` +
    "INSERT INTO config(key,value) VALUES('maintenance.attachment-orphan-first-seen.v1'," +
    `'${JSON.stringify({ backend: 'r2', seen: {} })}');` +
    'CREATE TABLE config_writes(n INTEGER); INSERT INTO config_writes VALUES(0);' +
    'CREATE TRIGGER cw_ins AFTER INSERT ON config BEGIN UPDATE config_writes SET n=n+1; END;' +
    'CREATE TRIGGER cw_upd AFTER UPDATE ON config BEGIN UPDATE config_writes SET n=n+1; END;' +
    'CREATE TRIGGER cw_del AFTER DELETE ON config BEGIN UPDATE config_writes SET n=n+1; END;'
  );
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64url'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    ATTACHMENTS: {
      get: async () => null,
      put: async () => {},
      delete: async () => {},
      list: async () => ({ objects: [], truncated: true, cursor: 'cur1' }),
    },
  } as unknown as Env;
  const result = await sweepOrphanedAttachmentBlobs(env);
  assert.equal(result.skipped, false);
  const writes = sqlite.prepare('SELECT n FROM config_writes').get() as any;
  assert.equal(writes.n, 0, 'unchanged ledger/cursor are not rewritten');
});

test('G-L4: deleteBlobObject with no backend throws instead of fake success', async () => {
  await assert.rejects(
    deleteBlobObject({} as Env, 'c1/a1'),
    (error: Error) => error.message === 'Attachment storage is not configured');
});

test('G-L5: audit prune/clear stop at the per-call batch cap', async () => {
  let calls = 0;
  const db: any = {
    prepare: () => ({
      bind: () => ({
        run: async () => { calls += 1; return { meta: { changes: 5000 } }; },
      }),
    }),
  };
  assert.equal(await pruneAuditLogs(db, '2026-01-01T00:00:00.000Z'),
    AUDIT_DELETE_MAX_BATCHES_PER_CALL * 5000);
  assert.equal(calls, AUDIT_DELETE_MAX_BATCHES_PER_CALL);
  calls = 0;
  assert.equal(await pruneAuditLogsToMax(db, 1000),
    AUDIT_DELETE_MAX_BATCHES_PER_CALL * 5000);
  assert.equal(calls, AUDIT_DELETE_MAX_BATCHES_PER_CALL);
  calls = 0;
  assert.equal(await clearAuditLogs(db), AUDIT_DELETE_MAX_BATCHES_PER_CALL * 5000);
  assert.equal(calls, AUDIT_DELETE_MAX_BATCHES_PER_CALL);
});

test('G-L9: audit list offset is clamped at the repo', async () => {
  const offsets: unknown[] = [];
  const db: any = {
    prepare: () => ({
      bind: (...args: unknown[]) => {
        offsets.push(args[args.length - 1]);
        return {
          all: async () => ({ results: [] }),
          first: async () => ({ total: 0 }),
        };
      },
    }),
  };
  await listAuditLogs(db, { limit: 50, offset: 5_000_000 });
  assert.equal(offsets[0], 1_000_000);
  offsets.length = 0;
  await listAuditLogs(db, { limit: 50, offset: Number.POSITIVE_INFINITY });
  assert.equal(offsets[0], 1_000_000);
  offsets.length = 0;
  await listAuditLogs(db, { limit: 50, offset: -5 });
  assert.equal(offsets[0], 0);
});
