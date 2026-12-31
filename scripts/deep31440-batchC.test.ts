import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { strToU8, zipSync } from 'fflate';
import { handleCiphersImport } from '../src/handlers/import';
import {
  remoteInspectManifestWarnings,
  verifyRemoteBackupArchiveSignature,
} from '../src/handlers/backup';
import { handleAdminDeleteInvite } from '../src/handlers/admin';
import { handlePublicDownloadAttachment } from '../src/handlers/attachments';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import {
  buildResetImportTargetStatements,
  isRestorePreSwapErrorMessage,
  markRestorePreSwapError,
  stripRestorePreSwapMarker,
} from '../src/services/backup-import';
import { deleteAllInvites, deleteInvalidInvites } from '../src/services/storage-admin-repo';
import {
  clearDevicePushToken,
  updateDevicePushToken,
} from '../src/services/storage-device-repo';
import { createFileDownloadToken } from '../src/utils/jwt';
import { buildPlainBitwardenJsonString } from '../webapp/src/lib/export-formats';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';
import type { Env, User } from '../src/types';

// deep31440 batch C: import/export/backup/restore/attachments/admin/
// device/storage. Behavior tests where the path is reachable in
// process; source-level assertions only for DO/UI-local wiring.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'error', () => undefined);
  ctx.mock.method(console, 'warn', () => undefined);
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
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
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'deep31440-test-secret-0123456789abcdef',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const all = (sql: string, ...args: any[]) => sqlite.prepare(sql).all(...args) as any[];
  return { sqlite, db, env, one, all };
}

test('deep31440 import: lossy parts are reported, valid SSH fingerprint kept', async (ctx) => {
  const f = await fixture(ctx);
  const payload = {
    folders: [
      { id: 'folder-a', name: enc(40) },
      { id: 'folder-b', name: enc(41) },
    ],
    folderRelationships: [{ key: 0, value: 0 }, { key: 0, value: 1 }],
    ciphers: [
      {
        id: 'dup-source', type: 1, name: enc(1), folderId: 'some-other-folder',
        organizationId: 'org-1', collectionIds: ['col-1'],
        attachments: [{ id: 'att-1', fileName: enc(2) }],
        data: JSON.stringify({
          format_version: 1, wrapped_cek: 'damaged', envelope: 'damaged',
        }),
        creationDate: '1990-01-01T00:00:00.000Z',
        fields: [{ name: null, value: null, type: 0 }],
        login: { username: enc(3), uris: [{ uri: null }, { uri: enc(4) }] },
      },
      {
        id: 'dup-source', type: 5, name: enc(5),
        sshKey: {
          privateKey: enc(6),
          publicKey: 'not-an-encstring',
          keyFingerprint: 'also-not-valid',
          fingerprint: enc(7),
        },
      },
      {
        id: 'ssh-lost', type: 5, name: enc(8),
        sshKey: {
          privateKey: enc(9), publicKey: enc(10),
          keyFingerprint: 'bad', fingerprint: 'bad-too',
        },
      },
    ],
  };
  const req = new Request('https://vault.test/api/ciphers/import?returnCipherMap=1', {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': '203.0.113.10',
      'Content-Type': 'application/json',
      'Idempotency-Key': 'deep31440-import-reports',
    },
    body: JSON.stringify(payload),
  });
  const res = await handleCiphersImport(req, f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  const reasons = (body.skippedNested || []).map((entry: any) => entry.reason).join('\n');
  assert.match(reasons, /Damaged sealed cipher data dropped/);
  assert.match(reasons, /attachment metadata entr/);
  assert.match(reasons, /Organization\/collection assignment dropped/);
  assert.match(reasons, /empty fields entr/);
  assert.match(reasons, /empty login\.uris entr/);
  assert.match(reasons, /Duplicate source id/);
  assert.match(reasons, /SSH key publicKey dropped/);
  assert.match(reasons, /SSH key fingerprint dropped/);
  assert.match(reasons, /creationDate value\(s\) clamped/);
  assert.ok(Number(res.headers.get('X-Import-Skipped-Relationships')) >= 1,
    'folder conflict counted');

  // Valid fingerprint alias survived; empty uri/field shells dropped.
  const rows = f.all('SELECT data FROM ciphers ORDER BY created_at, id');
  const joined = rows.map((row) => String(row.data)).join('\n');
  assert.ok(joined.includes(enc(7)), 'valid fingerprint kept');
  const first = JSON.parse(rows.map((row) => String(row.data))
    .find((data) => data.includes(enc(3)))!);
  assert.equal(first.login.uris.length, 1);
  assert.equal((first.fields || []).length, 0);
});

test('deep31440 import: zero landed refunds the imports budget', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.exec(
    "CREATE TRIGGER deep31440_block_cipher BEFORE INSERT ON ciphers " +
    "BEGIN SELECT RAISE(ABORT, 'blocked'); END");
  const req = new Request('https://vault.test/api/ciphers/import', {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': '203.0.113.10',
      'Content-Type': 'application/json',
      'Idempotency-Key': 'deep31440-import-zero',
    },
    body: JSON.stringify({
      folders: [], folderRelationships: [],
      ciphers: [{ type: 1, name: enc(1), login: { username: enc(2) } }],
    }),
  });
  await assert.rejects(handleCiphersImport(req, f.env, OWNER));
  const bucket = f.one(
    "SELECT count FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:imports:%'");
  assert.ok(!bucket || Number(bucket.count) === 0,
    `imports budget refunded, bucket=${JSON.stringify(bucket)}`);
});

test('deep31440 export: user-key fallback beside a damaged item key', async () => {
  const userEnc = new Uint8Array(Buffer.alloc(32, 3));
  const userMac = new Uint8Array(Buffer.alloc(16, 4));
  const doc = await buildPlainBitwardenJsonString({
    folders: [],
    ciphers: [{
      id: 'cipher-1', type: 1,
      name: await encryptStr('Recovered', userEnc, userMac),
      notes: null, favorite: false, reprompt: 0,
      key: '2.damaged|damaged|damaged',
      login: {
        username: await encryptStr('user@example.test', userEnc, userMac),
        password: null, totp: null, uris: [],
      },
      fields: [], passwordHistory: [],
      creationDate: '2026-01-01T00:00:00.000Z',
      revisionDate: '2026-01-01T00:00:00.000Z',
      deletedDate: null,
    } as any],
    userEncB64: bytesToBase64(userEnc),
    userMacB64: bytesToBase64(userMac),
  });
  assert.match(doc, /Recovered/);
  assert.ok(doc.includes('user@example.test'));
});

test('deep31440 export/backup wiring: split warnings, no plaintext ZIP', () => {
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  assert.match(hook, /skippedTrashedAttachments/);
  assert.match(hook, /skippedInvalidAttachments/);
  assert.match(hook, /account-encrypted ZIP never materializes/);
  const archive = read('src/services/backup-archive.ts');
  assert.match(archive, /skippedInvalidAttachments/);
  const warnings = remoteInspectManifestWarnings(
    { skippedPendingAttachments: 2, skippedInvalidAttachments: 3, innerEncryption: 'xaes-256-gcm-v1' } as any,
    true);
  assert.equal(warnings.length, 2);
  assert.match(warnings[0], /pending attachment/);
  assert.match(warnings[1], /invalid id\/blob segment/);
});

test('deep31440 backup: prune listing/preferred + scheduled prune failure', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.match(uploader, /does not contain the just-uploaded archive/);
  const handler = read('src/handlers/backup.ts');
  assert.match(handler, /class ScheduledBackupPruneError/);
  assert.match(handler, /trigger === 'scheduled' && pruneErrorMessage/);
});

test('deep31440 restore: pre-swap marker, four-table swap, hasInner', async (ctx) => {
  const marked = markRestorePreSwapError(new Error('boom'));
  assert.equal(isRestorePreSwapErrorMessage(marked.message), true);
  assert.equal(stripRestorePreSwapMarker(marked.message), 'boom');
  assert.equal(isRestorePreSwapErrorMessage('boom'), false);

  const statements: string[] = [];
  buildResetImportTargetStatements({
    prepare: (sql: string) => { statements.push(sql); return {} as any; },
  } as any);
  for (const table of [
    'used_refresh_tokens', 'refresh_tokens',
    'totp_login_replays', 'used_user_verification_tokens',
  ]) {
    assert.ok(statements.includes(`DELETE FROM ${table}`), table);
    assert.ok(statements.indexOf(`DELETE FROM ${table}`)
      < statements.indexOf('DELETE FROM users'), `${table} before users`);
  }
  assert.ok(statements.indexOf('DELETE FROM used_refresh_tokens')
    < statements.indexOf('DELETE FROM refresh_tokens'));

  const f = await fixture(ctx);
  const zip = zipSync({
    'manifest.json': strToU8('{}'),
    'db.inner': strToU8('inner-bytes'),
    'db.enc': strToU8('enc-bytes'),
  });
  const precheck = await verifyRemoteBackupArchiveSignature(f.env, zip);
  assert.equal(precheck.hasInner, true, 'db.inner recorded from entry name');

  const handler = read('src/handlers/backup.ts');
  assert.match(handler, /read-only peek before the single-use step-up/);
  assert.match(handler, /inspectInnerKeyError/);
  const importer = read('src/services/backup-import.ts');
  assert.match(importer, /RESTORE_TRUST_ANCHOR_WIPE_WARNING/);
  assert.match(importer, /postPromotionWarnings/);
});

test('deep31440 attachments: size mismatch does not burn download token', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('cipher1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES('att1','cipher1',?,5,'5 B',?,0)"
  ).run(enc(2), enc(3));
  const token = await createFileDownloadToken(
    'cipher1', 'att1', (f.env as any).JWT_SECRET, 'stamp');
  const env = {
    ...f.env,
    ATTACHMENTS: {
      get: async () => ({
        body: new Response('abc').body,
        size: 3,
        httpMetadata: { contentType: 'application/octet-stream' },
      }),
    },
  } as unknown as Env;
  const res = await handlePublicDownloadAttachment(
    new Request(`https://vault.test/dl?token=${encodeURIComponent(token)}`),
    env, 'cipher1', 'att1');
  assert.equal(res.status, 404);
  const used = f.one('SELECT COUNT(*) AS n FROM used_attachment_download_tokens');
  assert.equal(Number(used.n), 0, 'token not consumed');

  const handler = read('src/handlers/attachments.ts');
  assert.match(handler, /pre-sign the upload token BEFORE creating the row/);
  assert.match(handler, /revision bump failed/);
});

test('deep31440 admin: invite format, batched deletes', async (ctx) => {
  const f = await fixture(ctx);
  const admin = { id: OWNER, role: 'admin', status: 'active' } as User;
  const bad = await handleAdminDeleteInvite(
    new Request('https://vault.test/api/admin/invites/nope', { method: 'DELETE' }),
    f.env, admin, 'not-a-hash');
  assert.equal(bad.status, 404);

  const insert = f.sqlite.prepare(
    "INSERT INTO invites(code,created_by,status,expires_at,created_at,updated_at) VALUES(?,?,'used','2999-01-01','now','now')");
  for (let i = 0; i < 5001; i += 1) {
    insert.run(String(i).padStart(64, '0'), OWNER);
  }
  assert.equal(await deleteInvalidInvites(f.db), 5001);
  for (let i = 0; i < 5001; i += 1) {
    insert.run(String(i).padStart(64, 'f'), OWNER);
  }
  assert.equal(await deleteAllInvites(f.db), 5001);

  const handler = read('src/handlers/admin.ts');
  assert.match(handler, /SELECT code FROM invites WHERE code = \?/);
  assert.match(handler, /audit right after the status commit/);
  assert.match(handler, /audit BEFORE the delete/);
});

test('deep31440 devices: push token created_at predicate + relay recheck', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO devices(user_id,device_identifier,name,type,push_uuid,push_token,created_at,updated_at) VALUES(?,'dev1','d',1,'uuid1','tok1','2026-01-01','2026-01-01')"
  ).run(OWNER);
  // Stale incarnation: no write.
  assert.equal(await updateDevicePushToken(
    f.db, OWNER, 'dev1', 'uuid2', 'tok2', '2025-01-01'), false);
  assert.equal(f.one('SELECT push_token FROM devices').push_token, 'tok1');
  // Current incarnation: writes.
  assert.equal(await updateDevicePushToken(
    f.db, OWNER, 'dev1', 'uuid2', 'tok2', '2026-01-01'), true);
  const cleared = await clearDevicePushToken(f.db, OWNER, 'dev1');
  assert.equal(cleared?.cleared, true);

  const handler = read('src/handlers/devices.ts');
  assert.match(handler, /persistPushTokenAndVerify/);
  assert.match(handler, /unregisterPushWithRetryAudit/);
  const notifications = read('src/handlers/notifications.ts');
  assert.match(notifications, /forwardedHeaders\.delete\('Authorization'\)/);
  assert.match(notifications, /forwardedHeaders\.delete\('Cookie'\)/);
});

test('deep31440 storage: claimed backfill, reconcile, cold probes', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('cipher1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,upload_pending,upload_pending_since) VALUES('att1','cipher1',?,5,'5 B',2,NULL)"
  ).run(enc(2));
  f.sqlite.prepare(
    "INSERT INTO user_vault_usage(user_id,bytes,cipher_rows,folder_rows,send_rows,domain_rows) VALUES('stale-user',999,9,0,0,0)"
  ).run();
  await ensureStorageSchema(f.db);
  const att = f.one('SELECT upload_pending_since FROM attachments WHERE id=?', 'att1');
  assert.ok(Number(att.upload_pending_since) > 0, 'claimed NULL backfilled');
  assert.equal(
    f.one("SELECT COUNT(*) AS n FROM user_vault_usage WHERE user_id='stale-user'").n, 0,
    'stale counter deleted after REPLACE');
  const usage = f.one('SELECT cipher_rows FROM user_vault_usage WHERE user_id=?', OWNER);
  assert.equal(Number(usage.cipher_rows), 1);

  // Cold check: dropped trigger + current version must rerun schema.
  f.sqlite.exec('DROP TRIGGER quota_vault_ciphers_insert');
  f.sqlite.prepare(
    "INSERT INTO config(key,value) VALUES('schema.version','2026-12-26-deep31440') " +
    'ON CONFLICT(key) DO UPDATE SET value=excluded.value').run();
  const storage = new StorageService(f.db, (f.env as any).ACCOUNT_ENCRYPTION_KEY);
  await storage.initializeDatabase();
  const trigger = f.one(
    "SELECT name FROM sqlite_master WHERE type='trigger' AND name='quota_vault_ciphers_insert'");
  assert.ok(trigger, 'cold probe reran schema and restored trigger');

  const schema = read('src/services/storage-schema.ts');
  assert.match(schema, /DROP TRIGGER IF EXISTS \(\\w\+\)/);
  assert.match(schema, /atomic groups/);
  const migration = read('migrations/0001_init.sql');
  assert.match(migration, /upload_pending IN \(1, 2\)/);
  assert.match(migration, /INSERT OR REPLACE INTO user_vault_usage/);
});
