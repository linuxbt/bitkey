import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { isBackupInnerContainer } from '../src/services/backup-inner-crypto';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env } from '../src/types';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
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
  const env = {
    DB: db,
    JWT_SECRET: 'inner-layer-test-jwt-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join(''),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  const now = new Date().toISOString();
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','${now}','${now}');`);
  for (let i = 0; i < 5; i += 1) {
    sqlite.prepare(`INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
      VALUES (?, 'u1', 1, ?, '', 0, '{}', 0, '7.AA==', ?, ?)`).run(`c${i}`, `login-${i}`, now, now);
  }
  return { sqlite, env, privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey };
}

/** Simulate the recovery CLI: decrypt only the outer V4 layer locally. */
async function cliDecryptOuter(
  archiveBytes: Uint8Array,
  privateKey: Uint8Array,
  ecdhPrivateKey: Uint8Array
): Promise<Record<string, Uint8Array>> {
  const files = unzipSync(archiveBytes);
  const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const payload = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { payload.set(chunk, offset); offset += chunk.length; }
  const restored: Record<string, Uint8Array> = {
    'manifest.json': files['manifest.json'],
    'signature.json': files['signature.json'],
    [isBackupInnerContainer(payload) ? 'db.inner' : 'db.json']: payload,
  };
  return restored;
}

test('inner layer: create -> CLI decrypts outer only -> upload db.inner -> restore counts match', async (ctx) => {
  const { sqlite, env, privateKey, ecdhPrivateKey } = await fixture(ctx);
  env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');

  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(archive.manifest.innerEncryption, 'xaes-256-gcm-v1');

  const restored = await cliDecryptOuter(archive.bytes, privateKey, ecdhPrivateKey);
  assert.ok(restored['db.inner'], 'CLI output must carry inner ciphertext');
  assert.equal(restored['db.json'], undefined, 'no plaintext db.json may be uploaded');
  assert.equal(new TextDecoder().decode(restored['db.inner']).includes('owner@example.test'), false);

  // Unset or wrong inner key fails closed, never a plaintext fallback.
  const upload = zipSync(restored);
  await assert.rejects(
    parseBackupArchive(upload, { ...env, BACKUP_ENCRYPTION_KEY: undefined }),
    /BACKUP_ENCRYPTION_KEY/
  );
  await assert.rejects(
    parseBackupArchive(upload, { ...env, BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64') }),
    /inner layer could not be decrypted/
  );

  sqlite.exec('DELETE FROM ciphers');
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 0);
  await importBackupArchiveBytes(upload, env, 'u1', true);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 5);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM users').get() as any).n, 1);
});

test('without BACKUP_ENCRYPTION_KEY backups stay single-layer and old archives still restore', async (ctx) => {
  const { sqlite, env, privateKey, ecdhPrivateKey } = await fixture(ctx);
  assert.equal(env.BACKUP_ENCRYPTION_KEY, undefined);

  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(archive.manifest.innerEncryption, undefined);
  assert.ok(archive.manifest.sizeWarnings?.some((warning) => warning.includes('BACKUP_ENCRYPTION_KEY is not set')));

  const restored = await cliDecryptOuter(archive.bytes, privateKey, ecdhPrivateKey);
  assert.ok(restored['db.json'], 'single-layer CLI output is the plaintext archive as before');
  sqlite.exec('DELETE FROM ciphers');
  await importBackupArchiveBytes(zipSync(restored), env, 'u1', true);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 5);
});

test('malformed or reused BACKUP_ENCRYPTION_KEY fails backup creation clearly', async (ctx) => {
  const { env } = await fixture(ctx);
  await assert.rejects(
    buildBackupArchive({ ...env, BACKUP_ENCRYPTION_KEY: 'not-a-key' }, new Date(), { includeAttachments: false }),
    /BACKUP_ENCRYPTION_KEY must be an independent/
  );
  await assert.rejects(
    buildBackupArchive({ ...env, BACKUP_ENCRYPTION_KEY: env.BACKUP_SETTINGS_ENCRYPTION_KEY }, new Date(), { includeAttachments: false }),
    /BACKUP_ENCRYPTION_KEY must be an independent/
  );
});
