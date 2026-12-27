import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive } from '../src/services/backup-archive';
import { verifyRemoteBackupArchiveSignature } from '../src/handlers/backup';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { isBackupInnerContainer } from '../src/services/backup-inner-crypto';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { validateRecoveryPassphrase } from '../webapp/src/lib/backup-recovery';
import type { Env } from '../src/types';

// Remote-restore signature precheck + recovery-key panel gating:
// 1. a genuine CLI-decrypted archive (db.json and db.inner forms)
//    verifies, with db.inner hashed as ciphertext, never decrypted;
// 2. tampered db bytes / manifest / missing signature / both payload
//    forms fail with an explicit warning, and the encrypted V4 form
//    reports unverified instead of a false pass;
// 3. restore runs the precheck after the filename checksum and
//    before step-up + daily quota, inspect returns
//    signatureVerified/warnings, and the DO/import final signature
//    verification stays in place;
// 4. the panel disables generation and import-registration while a
//    key is active (retire first) and validates the passphrase with
//    the shared policy, showing the missing requirement.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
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
  const env = {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'),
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
  return {
    'manifest.json': files['manifest.json'],
    'signature.json': files['signature.json'],
    [isBackupInnerContainer(payload) ? 'db.inner' : 'db.json']: payload,
  };
}

test('genuine db.json and db.inner archives verify; tampering fails explicitly', async (ctx) => {
  const { env, privateKey, ecdhPrivateKey } = await fixture(ctx);

  // Single-layer: CLI output carries plaintext db.json.
  const plainArchive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const plainFiles = await cliDecryptOuter(plainArchive.bytes, privateKey, ecdhPrivateKey);
  assert.ok(plainFiles['db.json']);
  assert.deepEqual(
    await verifyRemoteBackupArchiveSignature(env, zipSync(plainFiles)),
    { signatureVerified: true, warning: null, hasInner: false }
  );

  // The encrypted V4 form itself cannot be bound server-side.
  const v4 = await verifyRemoteBackupArchiveSignature(env, plainArchive.bytes);
  assert.equal(v4.signatureVerified, false);
  assert.match(v4.warning || '', /Encrypted Backup V4 archive signature cannot be verified/);

  // Tampered db.json bytes no longer match the signed dbJsonHash.
  const tamperedDb = { ...plainFiles, 'db.json': Uint8Array.from(plainFiles['db.json']) };
  tamperedDb['db.json'][tamperedDb['db.json'].length - 2] ^= 1;
  const dbResult = await verifyRemoteBackupArchiveSignature(env, zipSync(tamperedDb));
  assert.equal(dbResult.signatureVerified, false);
  assert.match(dbResult.warning || '', /dbJsonHash does not match/);

  // Tampered manifest breaks the manifest signature.
  const manifest = JSON.parse(new TextDecoder().decode(plainFiles['manifest.json']));
  manifest.exportedAt = '2020-01-01T00:00:00.000Z';
  const tamperedManifest = {
    ...plainFiles,
    'manifest.json': new TextEncoder().encode(JSON.stringify(manifest)),
  };
  const manifestResult = await verifyRemoteBackupArchiveSignature(env, zipSync(tamperedManifest));
  assert.equal(manifestResult.signatureVerified, false);
  assert.match(manifestResult.warning || '', /signature verification failed/);
  // deep12240: precheck wording is source-neutral (local import
  // reuses it), never "Remote ...".
  assert.doesNotMatch(manifestResult.warning || '', /Remote/);

  // Unsigned and both-payload archives fail closed with a reason.
  const unsigned = { ...plainFiles };
  delete unsigned['signature.json'];
  const unsignedResult = await verifyRemoteBackupArchiveSignature(env, zipSync(unsigned));
  assert.equal(unsignedResult.signatureVerified, false);
  assert.match(unsignedResult.warning || '', /not signed/);
  const bothResult = await verifyRemoteBackupArchiveSignature(
    env, zipSync({ ...plainFiles, 'db.inner': plainFiles['db.json'] }));
  assert.equal(bothResult.signatureVerified, false);
  assert.match(bothResult.warning || '', /both db\.json and db\.inner/);

  // Inner layer: db.inner ciphertext verifies as-is (no decryption
  // in the precheck: it passes even with the inner key removed).
  env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const innerArchive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const innerFiles = await cliDecryptOuter(innerArchive.bytes, privateKey, ecdhPrivateKey);
  assert.ok(innerFiles['db.inner']);
  const { BACKUP_ENCRYPTION_KEY: _dropped, ...envWithoutInnerKey } = env as any;
  assert.deepEqual(
    await verifyRemoteBackupArchiveSignature(envWithoutInnerKey as Env, zipSync(innerFiles)),
    { signatureVerified: true, warning: null, hasInner: true }
  );
  const tamperedInner = { ...innerFiles, 'db.inner': Uint8Array.from(innerFiles['db.inner']) };
  tamperedInner['db.inner'][tamperedInner['db.inner'].length - 1] ^= 1;
  const innerResult = await verifyRemoteBackupArchiveSignature(env, zipSync(tamperedInner));
  assert.equal(innerResult.signatureVerified, false);
  assert.match(innerResult.warning || '', /dbJsonHash does not match/);
});

test('restore precheck ordering, inspect fields, DO final verification retained', () => {
  const handler = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  const restore = handler.slice(handler.indexOf('export async function handleRestoreAdminRemoteBackup'));
  const checksum = restore.indexOf('verifyBackupArchiveFileNameChecksum(');
  const precheck = restore.indexOf('verifyRemoteBackupArchiveSignature(env, remoteFile.bytes)');
  const stepUp = restore.indexOf('requireStepUpProof(');
  const quota = restore.indexOf("enforceInstanceDailyLimit(env.DB, 'restores'");
  assert.ok(checksum >= 0 && precheck > checksum && stepUp > precheck && quota > stepUp,
    'signature precheck must run after checksum, before step-up and quota');
  assert.match(restore, /if \(!signaturePrecheck\.signatureVerified\) \{\s*return errorResponse\(/);

  const inspect = handler.slice(
    handler.indexOf('export async function handleInspectAdminRemoteBackup'),
    handler.indexOf('export async function handleDeleteAdminRemoteBackup'));
  assert.match(inspect, /signatureVerified: signaturePrecheck\.signatureVerified/);
  assert.match(inspect, /warnings\.push\(signaturePrecheck\.warning\)/);

  // deep12240: local import runs the same precheck after the
  // filename checksum / exportedAt confirmation and BEFORE the
  // daily restore quota, refusing 400 without deducting it.
  const localImport = handler.slice(
    handler.indexOf('export async function handleAdminImportBackup'),
    handler.indexOf('export async function seedDefaultBackupSettings'));
  const localChecksum = localImport.indexOf('verifyBackupArchiveFileNameChecksum(');
  const localExportedAt = localImport.indexOf('assertBackupArchiveExportedAtConfirmed(');
  const localPrecheck = localImport.indexOf(
    'verifyRemoteBackupArchiveSignature(env, archiveBytes)');
  const localQuota = localImport.indexOf("enforceInstanceDailyLimit(env.DB, 'restores'");
  assert.ok(localChecksum >= 0 && localExportedAt > localChecksum
    && localPrecheck > localExportedAt && localQuota > localPrecheck,
    'local import signature precheck must run after checksum/exportedAt, before quota');
  assert.match(localImport,
    /if \(!signaturePrecheck\.signatureVerified\) \{[\s\S]*?errorResponse\([\s\S]*?400\)/);
  assert.doesNotMatch(handler, /Remote backup (archive is too large|signature verification failed)/);

  // Final verification in the import path (run by the durable
  // runner on its re-downloaded bytes) is untouched.
  const backupImport = readFileSync(new URL('../src/services/backup-import.ts', import.meta.url), 'utf8');
  assert.match(backupImport, /await assertPlaintextRestoreSignature\(env, parsed\.files\)/);
});

test('panel: active key disables generate/import-register, shared passphrase policy', () => {
  const panel = readFileSync(
    new URL('../webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx', import.meta.url),
    'utf8'
  );
  assert.match(panel, /const hasActiveKey = !!activeKey\?\.keyId/);
  assert.match(panel, /retire it first, below/);
  assert.match(panel, /txt_backup_recovery_key_active_blocked/);
  // Generation: inputs disabled and canGenerate gated.
  assert.match(panel, /!hasActiveKey &&\s*!generating/);
  assert.match(panel, /value=\{passphrase\}\s*disabled=\{generating \|\| hasActiveKey\}/);
  // Import: file, passphrase, verify and register all disabled.
  assert.match(panel, /disabled=\{hasActiveKey \|\| verifyingImport \|\| registering\}/);
  assert.match(panel, /disabled=\{hasActiveKey \|\| verifyingImport \|\| registering \|\| props\.disableWhileBusy/);
  assert.match(panel, /disabled=\{hasActiveKey \|\| registering \|\| props\.disableWhileBusy \|\| !masterPassword\.trim\(\) \|\| !readBackVerified \|\| !registerPassphrase\}/);
  assert.match(panel, /if \(hasActiveKey \|\| !importFile/);
  // Shared policy drives the inline error (the missing requirement).
  assert.match(panel, /validateRecoveryPassphrase\(passphrase\)/);
  assert.match(panel, /\{passphraseError \? <p className="field-error">\{passphraseError\}<\/p> : null\}/);
  assert.doesNotMatch(panel, /passphraseTooShort/);

  // The re-exported validator is the shared policy itself.
  assert.match(validateRecoveryPassphrase('alllowercaseletters!') || '', /uppercase/);
  assert.match(validateRecoveryPassphrase('NoDigitsHereAtAll!') || '', /digit/);
  assert.match(validateRecoveryPassphrase('NoSpecialChar12345') || '', /special/);
  assert.equal(validateRecoveryPassphrase('Correct-Horse-Battery-42'), null);

  // Help copy states the full complexity, not just the length.
  const en = readFileSync(new URL('../webapp/src/lib/i18n/locales/en.ts', import.meta.url), 'utf8');
  assert.match(en, /txt_backup_recovery_key_passphrase_help": "At least \{min\} characters with an uppercase letter, a lowercase letter, a digit and a special character/);
  const zh = readFileSync(new URL('../webapp/src/lib/i18n/locales/zh-CN.ts', import.meta.url), 'utf8');
  assert.match(zh, /txt_backup_recovery_key_passphrase_help": "至少 \{min\} 个字符，须包含大写字母、小写字母、数字和特殊字符/);
});
