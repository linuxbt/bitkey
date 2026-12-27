import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { findSendAliasConflict } from '../src/handlers/sends-shared';
import { handleGetSends } from '../src/handlers/sends-private';
import { persistPushTokenWithRelayRegistration } from '../src/services/push-relay';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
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
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const env = {
    DB: db,
    ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join(''),
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
  } as unknown as Env;
  return { sqlite, db, env, storage: new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY) };
}

test('deep5280: Send alias conflicts are detected, identical duplicates pass', () => {
  assert.equal(findSendAliasConflict({ deletionDate: 'a', DeletionDate: 'b' }), 'deletionDate');
  assert.equal(findSendAliasConflict({ deletionDate: 'a', DeletionDate: 'a' }), null);
  assert.equal(findSendAliasConflict({ name: 'x' }), null);
  assert.equal(findSendAliasConflict({ emails: ['a'], Emails: ['a'] }), null);
  assert.equal(findSendAliasConflict({ emails: ['a'], Emails: ['b'] }), 'emails');
  assert.equal(findSendAliasConflict(null), null);
  assert.equal(findSendAliasConflict(['name']), null);
  // Public credential forms: same-form spellings conflict, cross-form does not.
  const pairs = [['password', 'Password'], ['password_hash_b64', 'passwordHashB64', 'passwordHash', 'password_hash']];
  assert.equal(findSendAliasConflict({ password: 'a', password_hash_b64: 'b' }, pairs), null);
  assert.equal(findSendAliasConflict({ password_hash_b64: 'a', passwordHash: 'b' }, pairs), 'password_hash_b64');
});

test('deep5280: cron invite cleanup keeps used history, explicit invalid delete still clears it', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  const past = new Date(Date.now() - 1000).toISOString();
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const now = new Date().toISOString();
  const insert = sqlite.prepare(
    'INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)');
  insert.run('expired-active', 'admin', null, past, 'active', now, now);
  insert.run('used-history', 'admin', 'u1', past, 'used', now, now);
  insert.run('live-active', 'admin', null, future, 'active', now, now);

  assert.equal(await storage.deleteExpiredActiveInvites(), 1);
  const left = (sqlite.prepare('SELECT code FROM invites ORDER BY code').all() as any[])
    .map((row) => row.code);
  assert.deepEqual(left, ['live-active', 'used-history']);

  // The explicit admin scope=invalid path keeps its broader meaning.
  assert.equal(await storage.deleteInvalidInvites(), 1);
  assert.deepEqual(
    (sqlite.prepare('SELECT code FROM invites').all() as any[]).map((row) => row.code),
    ['live-active']);
});

test('deep5280: push token rollback is CAS-bound to the failed token', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO devices(user_id, device_identifier, name, type, push_uuid, push_token, created_at, updated_at)
     VALUES ('u1', 'dev-a', 'phone', 1, 'uuid-a', 'tok-new', ?, ?)`).run(now, now);

  // A concurrently re-pointed token must not be rolled back.
  assert.equal(await storage.restoreDevicePushTokenIfCurrent(
    'u1', 'dev-a', 'uuid-a', 'tok-other', 'tok-old'), false);
  assert.equal((sqlite.prepare('SELECT push_token FROM devices').get() as any).push_token, 'tok-new');

  assert.equal(await storage.restoreDevicePushTokenIfCurrent(
    'u1', 'dev-a', 'uuid-a', 'tok-new', 'tok-old'), true);
  assert.equal((sqlite.prepare('SELECT push_token FROM devices').get() as any).push_token, 'tok-old');
});

test('deep5280: failed relay registration rolls back, disabled relay persists, success keeps', async (ctx) => {
  const { env } = await fixture(ctx);
  const input = {
    userId: 'u1', deviceIdentifier: 'dev-a', type: 1,
    pushUuid: 'uuid-a', pushToken: 'tok-new',
  };
  let persisted = 0;
  let rolledBack = 0;
  const persist = async () => { persisted += 1; return true; };
  const rollback = async () => { rolledBack += 1; };

  // Relay disabled: persist-only, no rollback, no network.
  assert.equal(await persistPushTokenWithRelayRegistration(env, input, persist, rollback), true);
  assert.equal(rolledBack, 0);

  // Relay enabled but unreachable: token rolled back for next retry.
  ctx.mock.method(globalThis, 'fetch', async () => { throw new Error('offline'); });
  ctx.mock.method(console, 'error', () => {});
  const enabled = { ...env, ENABLE_PUSH_RELAY: '1' } as Env;
  assert.equal(await persistPushTokenWithRelayRegistration(enabled, input, persist, rollback), false);
  assert.equal(rolledBack, 1);

  // Relay enabled and accepting: no rollback.
  ctx.mock.method(globalThis, 'fetch', async (url: string) => {
    if (String(url).includes('/installations')) {
      return Response.json({ id: 'inst-5280', key: 'key-5280' });
    }
    if (String(url).includes('/connect/token')) {
      return Response.json({ access_token: 'access-5280', expires_in: 3600 });
    }
    return Response.json({});
  });
  assert.equal(await persistPushTokenWithRelayRegistration(enabled, input, persist, rollback), true);
  assert.equal(rolledBack, 1);
  assert.equal(persisted, 3);
});

test('deep5280: Send pagination walks past deletion-due rows to fill the page', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const now = Date.now();
  const insert = sqlite.prepare(
    `INSERT INTO sends(id, user_id, type, name, notes, data, key, password_hash, password_salt,
       password_iterations, auth_type, emails, max_access_count, access_count, disabled,
       hide_email, created_at, updated_at, expiration_date, deletion_date)
     VALUES (?, 'u1', 0, 'n', NULL, '{"text":"x"}', 'k', NULL, NULL, NULL, 0, NULL, NULL, 0, 0,
       NULL, ?, ?, NULL, ?)`);
  // More due rows than the bounded purge batch (100), newest first,
  // so a raw first page is entirely deletion-due leftovers.
  for (let i = 0; i < 105; i += 1) {
    const stamp = new Date(now - i * 1000).toISOString();
    insert.run(`due-${i}`, stamp, stamp, new Date(now - 1000).toISOString());
  }
  for (let i = 0; i < 3; i += 1) {
    const stamp = new Date(now - (200 + i) * 1000).toISOString();
    insert.run(`live-${i}`, stamp, stamp, new Date(now + 86_400_000).toISOString());
  }

  const page1 = await handleGetSends(
    new Request('https://vault.test/api/sends?pageSize=2'), env, 'u1');
  assert.equal(page1.status, 200);
  const body1: any = await page1.json();
  assert.deepEqual(body1.data.map((row: any) => row.id), ['live-0', 'live-1']);
  assert.ok(body1.continuationToken, 'more live Sends remain');

  const page2 = await handleGetSends(
    new Request(`https://vault.test/api/sends?pageSize=2&continuationToken=${body1.continuationToken}`),
    env, 'u1');
  const body2: any = await page2.json();
  assert.deepEqual(body2.data.map((row: any) => row.id), ['live-2']);
  assert.equal(body2.continuationToken, null);
});

test('deep5280: static wiring for the remaining fixes', () => {
  // A1: other-purpose credential id is 404, absent stays idempotent.
  const passkeys = read('src/handlers/account-passkeys.ts');
  assert.match(passkeys, /existing\.purpose !== 'login'\) \{\s*\n\s*return errorResponse\('Passkey not found', 404\);/);

  // A2: residue check gates untrust + lost-trust success.
  const devices = read('src/handlers/devices.ts');
  assert.equal((devices.match(/hasRemainingTrustMaterial\(env, userId/g) || []).length, 2);
  assert.match(devices, /Device trust changed concurrently; retry', 409/);

  // B4: all-restored bulk permanent delete is 409, partial stays 204.
  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /if \(!deletedIds\.length\) \{\s*\n\s*return attachRotatedRecoveryCode\(\s*\n\s*errorResponse\('Items changed concurrently; retry', 409\)/);

  // B1: web import parses skipped folder/relationship reporting.
  const vault = read('webapp/src/lib/api/vault.ts');
  assert.match(vault, /X-Import-Skipped-Folders/);
  assert.match(vault, /X-Import-Skipped-Relationships/);
  assert.match(vault, /skippedFolders/);

  // B3 + C3: export bumps/notifies cleanup owners; local export
  // header and CLI warning pass the pending-skip through.
  const archive = read('src/services/backup-archive.ts');
  assert.match(archive, /pendingCleanupOwners/);
  assert.match(archive, /updateRevisionDate\(env\.DB, ownerId\)/);
  assert.match(archive, /notifyUserVaultSync\(env, ownerId, revisionDate, null\)/);
  assert.match(read('src/handlers/backup.ts'), /X-Backup-Skipped-Pending-Attachments/);
  const cli = read('scripts/bitkey-recovery.ts');
  assert.match(cli, /skippedPendingAttachments/);
  // C2: importableAlone mirrors ZIP-size and entry-count caps too.
  assert.match(cli, /restoreArchive\.byteLength <= CLI_MAX_BACKUP_EXTRACTED_BYTES/);
  assert.match(cli, /entryCount <= CLI_MAX_BACKUP_ENTRY_COUNT/);

  // C1: anti-rollback state read fails closed; restore carry only
  // swallows a missing config table.
  const backup = read('src/handlers/backup.ts');
  assert.match(backup, /anti-rollback state is corrupt/);
  assert.doesNotMatch(backup, /readRemoteAttachmentIndexState[\s\S]{0,600}catch \{\s*\n\s*return null;/);
  assert.match(read('src/services/backup-import.ts'), /no such table: config/);

  // D2: Send upload token precheck runs before the public bucket.
  const router = read('src/router-public.ts');
  const sendUpload = router.slice(router.indexOf('publicSendUploadMatch'));
  assert.ok(sendUpload.indexOf('verifySendFileUploadToken')
    < sendUpload.indexOf("gatePublicBody('public-upload')"));

  // D3: cron uses the active-only cleanup.
  assert.match(read('src/index.ts'), /deleteExpiredActiveInvites\(\)/);
});
