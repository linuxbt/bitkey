import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { buildBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes, isRestoreQuiesceActive, RESTORE_QUIESCE_CONFIG_KEY } from '../src/services/backup-import';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { putBlobObject } from '../src/services/blob-store';
import { handleAccessSend } from '../src/handlers/sends-public';
import { sendPasswordGlobalLimitKey } from '../src/handlers/sends-shared';
import { protectSendPasswordHash } from '../src/services/send-password';
import { RateLimitService } from '../src/services/ratelimit';
import { twoFactorStateFingerprint, verifyPasskeyRegistrationStepUpRecheck } from '../src/services/two-factor-step-up';
import { handleRequest } from '../src/router';
import type { Env, User } from '../src/types';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() { if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } }; return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
        async first(column?: string) {
          const row = sqlite.prepare(sql).get(...values) as any;
          if (!row) return null;
          return column ? row[column] ?? null : row;
        },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return db; },
  };
  await ensureStorageSchema(db);
  // Each fixture gets a fresh in-memory DB; clear static table-ready flags.
  (RateLimitService as any).strictBudgetTableReady = false;
  (RateLimitService as any).loginIpTableReady = false;
  const env = {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'),
  } as Env;
  env.BACKUP_SETTINGS_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const blobs = new Map<string, Uint8Array>();
  env.ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: any) => {
      const bytes = value instanceof ReadableStream
        ? new Uint8Array(await new Response(value).arrayBuffer())
        : new Uint8Array(value);
      blobs.set(key, bytes);
    },
    delete: async (key: string) => { blobs.delete(key); },
  } as unknown as KVNamespace;
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  return { sqlite, env, storage: new StorageService(db), blobs, pair };
}

function insertUser(sqlite: DatabaseSync, id = 'u1') {
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES (?,?,'test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(id, `${id}@example.test`, now, now);
}

test('restore stages attachment blobs, quiesces writes, and a pre-swap failure leaves live data untouched', async (ctx) => {
  const { env, sqlite, blobs, pair } = await fixture(ctx);
  const now = new Date().toISOString();
  insertUser(sqlite);
  sqlite.exec(
    `INSERT INTO folders (id,user_id,name,created_at,updated_at) VALUES ('f1','u1','f','${now}','${now}');
     INSERT INTO ciphers (id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at)
     VALUES ('c1','u1',1,'f1','login','',0,'{}',0,'7.AA==','${now}','${now}');
     INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key) VALUES ('a1','c1','file.bin',12,12,'7.AA==');`
  );
  const backupBytes = new TextEncoder().encode('backup-bytes');
  await putBlobObject(env, 'c1/a1', backupBytes, { size: backupBytes.byteLength });
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: true });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({ privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];
  const archiveBytes = zipSync(plainFiles);

  // Live instance has since diverged from the backup.
  const liveBytes = new TextEncoder().encode('live-bytes!!');
  await putBlobObject(env, 'c1/a1', liveBytes, { size: liveBytes.byteLength });
  sqlite.prepare("UPDATE ciphers SET name = 'live' WHERE id = 'c1'").run();

  // Failure after staging, before the swap: live DB and live blob stay
  // mutually consistent, staging copies and the quiesce lease are gone.
  await assert.rejects(
    importBackupArchiveBytes(archiveBytes, env, 'u1', true, (event) => {
      if (event.step === 'local_finalize') throw new Error('forced failure before swap');
    }),
    /forced failure before swap/
  );
  assert.deepEqual(blobs.get('c1/a1'), liveBytes);
  assert.equal((sqlite.prepare("SELECT name FROM ciphers WHERE id = 'c1'").get() as any).name, 'live');
  assert.deepEqual([...blobs.keys()].filter((key) => key.startsWith('restore-staging/')), []);
  assert.equal(await isRestoreQuiesceActive(env.DB), false);

  // A second restore cannot start while a quiesce lease is active.
  sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?)').run(
    RESTORE_QUIESCE_CONFIG_KEY, `other-token:${Date.now() + 60_000}`
  );
  await assert.rejects(importBackupArchiveBytes(archiveBytes, env, 'u1', true), /already in progress/);

  // Router write gate: mutating API requests get 503, reads and the
  // restore endpoints themselves are exempt. The quiesce answer is
  // cached per database for 1s, so let that cache expire first.
  await new Promise((resolve) => setTimeout(resolve, 1150));
  const blocked = await handleRequest(
    new Request('https://vault.example.test/api/ciphers', { method: 'POST', body: '{}' }), env
  );
  assert.equal(blocked.status, 503);
  const blockedLogin = await handleRequest(
    new Request('https://vault.example.test/identity/connect/token', { method: 'POST', body: '{}' }), env
  );
  assert.equal(blockedLogin.status, 503);
  const exemptRestore = await handleRequest(
    new Request('https://vault.example.test/api/admin/backup/import', { method: 'POST', body: '{}' }), env
  );
  assert.notEqual(exemptRestore.status, 503);
  const read = await handleRequest(new Request('https://vault.example.test/api/config'), env);
  assert.notEqual(read.status, 503);
  sqlite.prepare('DELETE FROM config WHERE key = ?').run(RESTORE_QUIESCE_CONFIG_KEY);

  // Successful restore promotes the staged blob over the live key and
  // leaves neither staging copies nor the quiesce lease behind.
  const result = await importBackupArchiveBytes(archiveBytes, env, 'u1', true);
  assert.equal(result.result.imported.attachments, 1);
  assert.deepEqual(blobs.get('c1/a1'), backupBytes);
  assert.equal((sqlite.prepare("SELECT name FROM ciphers WHERE id = 'c1'").get() as any).name, 'login');
  assert.deepEqual([...blobs.keys()].filter((key) => key.startsWith('restore-staging/')), []);
  assert.equal(await isRestoreQuiesceActive(env.DB), false);
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM config WHERE key = ?').get(RESTORE_QUIESCE_CONFIG_KEY) as any).n,
    0
  );
});

test('send password guesses share a cross-IP per-send hourly budget', async (ctx) => {
  const { env, sqlite } = await fixture(ctx);
  insertUser(sqlite);
  const now = new Date().toISOString();
  const deletion = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
  const enc = `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(32, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`;
  const correctHash = Buffer.alloc(32, 7).toString('base64');
  const wrongHash = Buffer.alloc(32, 9).toString('base64');
  const sendId = '123e4567-e89b-42d3-a456-426614174000';
  sqlite.prepare(
    `INSERT INTO sends (id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date)
     VALUES (?, 'u1', 0, ?, NULL, ?, ?, ?, NULL, NULL, 2, NULL, NULL, 0, 0, 1, ?, ?, NULL, ?)`
  ).run(sendId, enc, JSON.stringify({ text: enc }), enc, await protectSendPasswordHash(correctHash), now, now, deletion);
  const accessId = Buffer.from(sendId.replace(/-/g, ''), 'hex').toString('base64url');
  const attempt = (ip: string, passwordHash: string) => handleAccessSend(
    new Request('https://vault.example.test/api/sends/access', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': ip, 'Content-Type': 'application/json' },
      body: JSON.stringify({ passwordHash }),
    }),
    env,
    accessId
  );

  // Pre-seed 4 retained failures; the next wrong guess (fresh IP) is the
  // 5th and still verified, the one after (another fresh IP) hits the
  // cross-IP cap (5/hour) even though neither IP is anywhere near its
  // own lockout.
  const rateLimit = new RateLimitService(env.DB);
  for (let i = 0; i < 4; i += 1) {
    assert.equal((await rateLimit.reserveAccountLoginAttempt(sendPasswordGlobalLimitKey(sendId))).allowed, true);
  }
  assert.equal((await attempt('203.0.113.1', wrongHash)).status, 400);
  assert.equal((await attempt('203.0.113.2', wrongHash)).status, 429);
  // Even the correct password waits out the cap.
  assert.equal((await attempt('203.0.113.3', correctHash)).status, 429);

  // Success refunds the reservation: a fresh send returns to zero.
  const send2Id = '123e4567-e89b-42d3-a456-426614174001';
  sqlite.prepare(
    `INSERT INTO sends (id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date)
     VALUES (?, 'u1', 0, ?, NULL, ?, ?, ?, NULL, NULL, 2, NULL, NULL, 0, 0, 1, ?, ?, NULL, ?)`
  ).run(send2Id, enc, JSON.stringify({ text: enc }), enc, await protectSendPasswordHash(correctHash), now, now, deletion);
  const access2Id = Buffer.from(send2Id.replace(/-/g, ''), 'hex').toString('base64url');
  const attempt2 = (passwordHash: string) => handleAccessSend(
    new Request('https://vault.example.test/api/sends/access', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '203.0.113.9', 'Content-Type': 'application/json' },
      body: JSON.stringify({ passwordHash }),
    }),
    env,
    access2Id
  );
  assert.equal((await attempt2(wrongHash)).status, 400);
  assert.equal((await attempt2(correctHash)).status, 200);
  const row = sqlite.prepare('SELECT attempts FROM login_attempts_ip WHERE ip = ?')
    .get(sendPasswordGlobalLimitKey(send2Id)) as any;
  assert.equal(row.attempts, 1); // the retained failure; the success refunded its own slot
});

test('passkey registration completion re-checks factor state bound at issuance', async (ctx) => {
  const { env, sqlite, storage } = await fixture(ctx);
  insertUser(sqlite);
  const baseUser = await storage.getUserById('u1');
  assert.ok(baseUser);
  const noFactorState = await twoFactorStateFingerprint(storage, baseUser, env.JWT_SECRET);

  // Unchanged state: issuance proof stands, no body proof needed.
  assert.equal(
    await verifyPasskeyRegistrationStepUpRecheck(env, storage, baseUser, {}, noFactorState),
    true
  );

  // TOTP enrolled during the challenge window: completion without fresh
  // proof is refused, with the recovery code it passes.
  const enrolled: User = {
    ...baseUser,
    totpSecret: 'JBSWY3DPEHPK3PXP',
    totpRecoveryCode: 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567',
  };
  assert.notEqual(await twoFactorStateFingerprint(storage, enrolled, env.JWT_SECRET), noFactorState);
  assert.equal(
    await verifyPasskeyRegistrationStepUpRecheck(env, storage, enrolled, {}, noFactorState),
    false
  );
  assert.equal(
    await verifyPasskeyRegistrationStepUpRecheck(
      env, storage, enrolled, { recoveryCode: enrolled.totpRecoveryCode }, noFactorState
    ),
    true
  );
  // Unknown issuance state (pre-upgrade challenge) also requires proof
  // when a factor exists, but never blocks first-factor registration.
  assert.equal(
    await verifyPasskeyRegistrationStepUpRecheck(env, storage, enrolled, {}, null),
    false
  );
  assert.equal(
    await verifyPasskeyRegistrationStepUpRecheck(env, storage, baseUser, {}, null),
    true
  );

  // The factor state round-trips through challenge storage.
  await storage.saveAccountPasskeyChallenge({
    challengeHash: 'hash-1',
    scope: 'CreateCredential',
    userId: 'u1',
    expiresAt: Date.now() + 60_000,
    usedAt: null,
    createdAt: Date.now(),
    factorState: noFactorState,
  });
  const consumed = await storage.consumeAccountPasskeyChallenge('hash-1', 'CreateCredential', 'u1', Date.now());
  assert.equal(consumed?.factorState, noFactorState);
});
