import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync, zipSync } from 'fflate';
import { sealAccountSecret, openAccountSecret, migrateAccountCredentials } from '../src/services/account-secret-crypto';
import { verifyApiKey } from '../src/utils/api-key';
import { buildBackupArchive } from '../src/services/backup-archive';
import { encryptBackupV4Payload, registerBackupPublicKey, decryptBackupV4Container, ensureBackupSignerKey, getBackupSignerPublicKeyExport } from '../src/services/backup-v4';
import { decryptBackupArchive } from './bitkey-recovery.js';
import { bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import {
  exportPublicKey,
  decryptBackup,
  encryptHybridPrivateKeyFile,
  serializeRecoveryFile,
} from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { createHash } from 'node:crypto';
import {
  BACKUP_SIGNATURE_SCHEME_V5,
  BACKUP_SIGNATURE_SUITE,
  BACKUP_SIGNATURE_ALG,
  buildAttachmentsDigestInput,
  generateBackupSignerKey,
  generateBackupSlhSignerKey,
  signBackupDualDigestMlDsa,
  signBackupDualDigestSlh,
  type BackupSignature,
} from '../src/crypto/backup-signing';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { UserWriteConflictError } from '../src/services/storage-user-repo';
import worker from '../src/index';
import type { Env, User } from '../src/types';

const key = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');

test('account secrets require a key and cannot move between fields or users', async () => {
  const sealed = await sealAccountSecret('TOTP-secret', key, 'user', 'totp_secret');
  assert.ok(sealed && !sealed.includes('TOTP-secret'));
  assert.equal(await openAccountSecret(sealed, key, 'user', 'totp_secret'), 'TOTP-secret');
  await assert.rejects(openAccountSecret(sealed, undefined, 'user', 'totp_secret'));
  await assert.rejects(openAccountSecret(sealed, Buffer.alloc(32, 42).toString('base64'), 'user', 'totp_secret'));
  await assert.rejects(openAccountSecret(sealed, key, 'other', 'totp_secret'));
  await assert.rejects(openAccountSecret(sealed, key, 'user', 'totp_recovery_code'));
  await assert.rejects(openAccountSecret('plaintext', key, 'user', 'totp_secret'));
  await assert.rejects(sealAccountSecret('secret', undefined, 'user', 'totp_secret'));
});

test('storage encrypts TOTP and recovery fields, retaining stale-write protection and encrypted backups', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  const db: any = { prepare(sql: string) {
    let values: any[] = []; const stmt = { bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() { if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } }; const info = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) }, results: [] }; } }; return stmt;
  }, async batch(statements: any[]) {
    const nested = Boolean((sqlite as any).isTransaction);
    if (!nested) sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      if (!nested) sqlite.exec('COMMIT'); return results;
    } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
  }, withSession() { return db; } };
  await ensureStorageSchema(db);
  const env = { DB: db, ACCOUNT_ENCRYPTION_KEY: key, JWT_SECRET: '[REDACTED:secret]' } as Env;
  const signerKey = await ensureBackupSignerKey(env);
  const signerRow = sqlite.prepare('SELECT private_key FROM backup_signer_key').get() as { private_key: string };
  assert.match(signerRow.private_key, /^aesgcm:v3:/);
  assert.ok(!signerRow.private_key.includes(signerKey.privateKey.toString()));
  assert.deepEqual((await ensureBackupSignerKey(env)).privateKey, signerKey.privateKey);
  // Rotating JWT_SECRET must not break the signer key: the v2 seal derives
  // from the stable account encryption key instead.
  assert.deepEqual(
    (await ensureBackupSignerKey({ ...env, JWT_SECRET: '[REDACTED:secret]' + 'x' })).privateKey,
    signerKey.privateKey,
  );
  // Losing the account encryption key fails closed.
  await assert.rejects(ensureBackupSignerKey({ ...env, ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') }), /./);
  // A legacy plaintext private key must be rejected after the algorithm
  // switch: only sealed envelopes are accepted now.
  const sealedValue = signerRow.private_key;
  sqlite.prepare('UPDATE backup_signer_key SET private_key = ?').run(Buffer.from(signerKey.privateKey).toString('base64'));
  await assert.rejects(ensureBackupSignerKey(env), /./);
  sqlite.prepare('UPDATE backup_signer_key SET private_key = ?').run(sealedValue);
  // A v1 seal (JWT_SECRET-derived) is opened once and rewrapped to v2.
  const v1Material = await crypto.subtle.importKey('raw', new TextEncoder().encode('[REDACTED:secret]'), 'HKDF', false, ['deriveKey']);
  const v1Key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode('bitkey.backup-signer.private-key.v1'), info: new TextEncoder().encode('aes-256-gcm') },
    v1Material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const v1Iv = crypto.getRandomValues(new Uint8Array(12));
  const v1Ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: v1Iv }, v1Key, signerKey.privateKey);
  // Legacy pre-MAC row (deep480 #1): mac='' so the sealed-private-key
  // proof upgrades it instead of the MAC check rejecting the rewrite.
  sqlite.prepare("UPDATE backup_signer_key SET private_key = ?, mac = ''").run(
    'aesgcm:v1:' + bytesToBase64Url(v1Iv) + '.' + bytesToBase64Url(new Uint8Array(v1Ciphertext)),
  );
  assert.deepEqual((await ensureBackupSignerKey(env)).privateKey, signerKey.privateKey);
  assert.match((sqlite.prepare('SELECT private_key FROM backup_signer_key').get() as { private_key: string }).private_key, /^aesgcm:v3:/);
  // Concurrent first initialization converges on exactly one key and one row.
  sqlite.prepare("UPDATE backup_signer_key SET key_id = '', public_key = '', private_key = ''").run();
  const concurrent = await Promise.all([ensureBackupSignerKey(env), ensureBackupSignerKey(env), ensureBackupSignerKey(env)]);
  assert.equal(new Set(concurrent.map((entry) => bytesToBase64Url(entry.publicKey))).size, 1);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM backup_signer_key').get() as { n: number }).n, 1);
  const pair = await generateHybridKeyPair();
  const publicKey = pair.mlkemPublicKey;
  const privateKey = pair.mlkemSecretKey;
  const ecdhPrivateKey = pair.ecdhPrivateKey;
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'owner'
  );
  const storage = new StorageService(db, key);
  const user = { id: 'owner', email: 'owner@example.test', masterPasswordHash: 'verifier', key: '2.a|b|c', privateKey: '7.ZA==',
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4, securityStamp: 'stamp', role: 'admin', status: 'active', totpSecret: 'TOTP-secret', totpRecoveryCode: 'recovery-code', createdAt: '2026-12-13', updatedAt: '2026-12-13' } as User;
  const encoded = Buffer.alloc(1350, 1).toString('base64');
  user.accountSignatures = { wrappedSigningKey: '7.' + encoded, verifyingKey: encoded, signedPublicKey: encoded, securityState: encoded };
  await storage.createUser(user);
  const raw = sqlite.prepare('SELECT totp_secret,totp_recovery_code FROM users').get()!;
  assert.match(String(raw.totp_secret), /^aesgcm:v1:/); assert.match(String(raw.totp_recovery_code), /^aesgcm:v1:/);
  const first = (await storage.getUserById(user.id))!; const stale = (await storage.getUserById(user.id))!;
  first.name = 'changed'; await storage.saveUser(first);
  assert.deepEqual(sqlite.prepare('SELECT totp_secret,totp_recovery_code FROM users').get(), raw);
  first.totpSecret = 'new-TOTP'; await storage.saveUser(first);
  assert.equal((await storage.getUserById(user.id))!.totpSecret, 'new-TOTP');
  stale.name = 'stale'; await assert.rejects(storage.saveUser(stale), UserWriteConflictError);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes); assert.equal(files['db.json'], undefined); assert.ok(files['db.enc']);
  const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const merged = decrypted.chunks.reduce((all, chunk) => all + chunk.length, 0);
  const dbPlain = new Uint8Array(merged);
  let dbOffset = 0;
  for (const chunk of decrypted.chunks) { dbPlain.set(chunk, dbOffset); dbOffset += chunk.length; }
  const payload = JSON.parse(new TextDecoder().decode(dbPlain));
  assert.equal(payload.users.length, 1);
  // The server cannot decrypt V4 archives: restore is a local decrypt followed
  // by a plaintext import. Rebuild the plaintext archive for the KDF checks.
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': dbPlain };
  delete plainFiles['db.enc'];
  // signature.json stays in the archive: the server verifies it against the
  // instance signer before importing plaintext rows.
  for (const legacy of [{ kdf_type: 0, kdf_iterations: 600000 }, { private_key: '2.a|b|c' },
    { kdf_iterations: 2 }, { kdf_memory: 31 }, { kdf_parallelism: 2 }, { kdf_memory: 64 }]) {
    const data = { ...payload, users: [{ ...payload.users[0], ...legacy }] };
    plainFiles['db.json'] = new TextEncoder().encode(JSON.stringify(data));
    await assert.rejects(importBackupArchiveBytes(zipSync(plainFiles), env, user.id, true), /Argon2id/);
    assert.equal((await storage.getUserById(user.id))!.securityStamp, user.securityStamp);
  }
  plainFiles['db.json'] = dbPlain;
  const replacementKey = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
  // Trust-anchor MACs are keyed by ACCOUNT_ENCRYPTION_KEY (deep480
  // #1): after rotating it, the stored signer row no longer
  // authenticates, so the admin pins the signer public key out of
  // band before restoring (same flow as a fresh instance).
  const replacementEnv = { ...env, ACCOUNT_ENCRYPTION_KEY: replacementKey };
  const { addTrustedBackupSignerKey } = await import('../src/services/backup-v4');
  const signerRowForPin = sqlite.prepare('SELECT key_id, public_key FROM backup_signer_key').get() as { key_id: string; public_key: string };
  await addTrustedBackupSignerKey(replacementEnv, signerRowForPin.key_id, signerRowForPin.public_key);
  const slhRowForPin = sqlite.prepare('SELECT key_id, public_key FROM backup_signer_slh_key').get() as { key_id: string; public_key: string };
  await addTrustedBackupSignerKey(replacementEnv, slhRowForPin.key_id, slhRowForPin.public_key);
  await importBackupArchiveBytes(zipSync(plainFiles), replacementEnv, user.id, true);
  const restored = (await new StorageService(db, replacementKey).getUserById(user.id))!;
  assert.equal(restored.totpSecret, 'new-TOTP');
  assert.equal(restored.totpRecoveryCode, 'recovery-code');
  assert.deepEqual(restored.accountSignatures, user.accountSignatures);
  assert.notEqual(restored.securityStamp, user.securityStamp, 'restore cannot revive access tokens from the archived stamp');
  await assert.rejects(new StorageService(db, key).getUserById(user.id));
  const tampered = files['db.enc'].slice(); tampered[tampered.length - 1] ^= 1;
  await assert.rejects(decryptBackup({ privateKey, ecdhPrivateKey, container: tampered }));
  const manifest = files['manifest.json'].slice(); manifest[1] ^= 1;
  const decryptedOther = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  assert.notEqual(decryptedOther.manifest.archiveManifestHash, createHash('sha256').update(manifest).digest('hex'));
  await assert.rejects(decryptBackupV4Container(files['db.enc'], { recoveryFile: serializeRecoveryFile(await encryptHybridPrivateKeyFile(
    { mlkemPrivateKey: privateKey, ecdhPrivateKey, ecdhPublicKey: pair.ecdhPublicKey },
    'Test-passphrase-123'
  )), passphrase: 'Test-passphrase-123' }, createHash('sha256').update(manifest).digest('hex')), /does not match the archive/);
});

test('upgrading plaintext 2FA and API credentials preserves them and migration is idempotent', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE users(id TEXT PRIMARY KEY, totp_secret TEXT, totp_recovery_code TEXT, api_key TEXT)');
  sqlite.prepare('INSERT INTO users VALUES(?, ?, ?, ?)').run('old-user', 'old-TOTP', 'old-recovery', 'old-api-key');
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    first: async (column?: string) => {
      const row = sqlite.prepare(sql).get(...values) as any;
      if (!row) return null;
      return column ? row[column] ?? null : row;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
    run: async () => /RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)
      ? { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } }
      : { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) }, results: [] },
  });
  const db: any = {
    prepare,
    batch: async (statements: any[]) => {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    withSession() { return db; },
  };
  await assert.rejects(migrateAccountCredentials(db), /ACCOUNT_ENCRYPTION_KEY/);
  assert.equal(sqlite.prepare('SELECT totp_secret FROM users').get()!.totp_secret, 'old-TOTP');
  await migrateAccountCredentials(db, key);
  const encrypted = sqlite.prepare('SELECT * FROM users').get()!;
  assert.equal(await openAccountSecret(String(encrypted.totp_secret), key, 'old-user', 'totp_secret'), 'old-TOTP');
  assert.equal(await openAccountSecret(String(encrypted.totp_recovery_code), key, 'old-user', 'totp_recovery_code'), 'old-recovery');
  assert.equal(await verifyApiKey('old-api-key', String(encrypted.api_key)), true);
  await migrateAccountCredentials(db, key);
  assert.deepEqual(sqlite.prepare('SELECT * FROM users').get(), encrypted);
});

test('HTTP is rejected before asset serving or database access', async () => {
  for (const path of ['/', '/api/sync', '/identity/connect/token', '/api/admin/backup/export']) {
    const response = await worker.fetch(new Request('http://vault.example.test' + path), {} as Env, {} as ExecutionContext);
    assert.equal(response.status, 403);
    assert.equal(await response.text(), 'HTTPS is required');
  }
});

test('V4 restore rejects a tampered outer manifest.json while db.enc is unchanged', async () => {
  const pair = await generateHybridKeyPair();
  const publicKey = pair.mlkemPublicKey;
  const privateKey = pair.mlkemSecretKey;
  const passphrase = 'Manifest-binding-passphrase-1';
  const recoveryFileJson = serializeRecoveryFile(await encryptHybridPrivateKeyFile(
    { mlkemPrivateKey: privateKey, ecdhPrivateKey: pair.ecdhPrivateKey, ecdhPublicKey: pair.ecdhPublicKey },
    passphrase
  ));
  const signer = await generateBackupSignerKey();
  const slhSigner = await generateBackupSlhSignerKey();

  const dbJson = new TextEncoder().encode(JSON.stringify({ users: [{ id: 'u1', role: 'admin', status: 'active' }], config: [] }));
  const outerManifest = new TextEncoder().encode(JSON.stringify({
    exportedAt: '2026-12-18T00:00:00.000Z',
    appVersion: '2.1.0',
    tableCounts: { users: 1 },
    includes: { attachments: false },
    blobSummary: { attachmentFiles: 0, totalBytes: 0, largestObjectBytes: 0 },
  }));

  const container = await encryptBackupV4Payload(dbJson, outerManifest, publicKey, pair.ecdhPublicKey);
  const manifest = await decryptBackup({ privateKey, ecdhPrivateKey: pair.ecdhPrivateKey, container });
  const sha256Hex = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
  const signedFields = {
    keyId: manifest.manifest.keyId,
    signerKeyId: signer.keyId,
    exportedAt: manifest.manifest.exportedAt,
    dbJsonHash: sha256Hex(dbJson),
    archiveManifestHash: sha256Hex(outerManifest),
    attachmentsHash: sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput([]))),
    signatureSuite: BACKUP_SIGNATURE_SUITE,
    slhSignerKeyId: slhSigner.keyId,
  };
  const signatureJson = new TextEncoder().encode(JSON.stringify({
    scheme: BACKUP_SIGNATURE_SCHEME_V5,
    alg: BACKUP_SIGNATURE_ALG,
    signerKeyId: signer.keyId,
    signature: signBackupDualDigestMlDsa(signer.privateKey, signedFields),
    secondSignature: {
      alg: slhSigner.alg,
      signerKeyId: slhSigner.keyId,
      signature: signBackupDualDigestSlh(slhSigner.privateKey, signedFields),
    },
    signedFields,
  } satisfies BackupSignature));
  const signerKeyJson = JSON.stringify({
    keyId: signer.keyId, publicKey: bytesToBase64Url(signer.publicKey),
    slhKeyId: slhSigner.keyId, slhPublicKey: bytesToBase64Url(slhSigner.publicKey),
  });
  const goodZip = zipSync({ 'manifest.json': outerManifest, 'db.enc': container, 'signature.json': signatureJson });

  // Untampered restore succeeds.
  const ok = await decryptBackupArchive({ backupFile: goodZip, recoveryFile: recoveryFileJson, passphrase, signerKeyJson });
  assert.ok(ok.restoreArchive.byteLength > 0);

  // Swap ONLY the outer manifest.json and keep db.enc byte-identical. The
  // archiveManifestHash binding must reject the tampered archive.
  const tamperedManifest = new TextEncoder().encode(JSON.stringify({
    ...JSON.parse(new TextDecoder().decode(outerManifest)),
    appVersion: 'attacker',
  }));
  const tamperedZip = zipSync({ 'manifest.json': tamperedManifest, 'db.enc': container, 'signature.json': signatureJson });
  await assert.rejects(
    decryptBackupArchive({ backupFile: tamperedZip, recoveryFile: recoveryFileJson, passphrase, signerKeyJson }),
    /manifest/i,
  );

  // A signed archive without the pinned signer key must be rejected, and an
  // unsigned archive must never decrypt now that signatures are mandatory.
  await assert.rejects(
    decryptBackupArchive({ backupFile: goodZip, recoveryFile: recoveryFileJson, passphrase }),
    /signer key/i,
  );
  await assert.rejects(
    decryptBackupArchive({ backupFile: zipSync({ 'manifest.json': outerManifest, 'db.enc': container }), recoveryFile: recoveryFileJson, passphrase }),
    /not signed/i,
  );
});

test('signer public key export is read-only and never creates a signer', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  const db: any = { prepare(sql: string) {
    let values: any[] = []; const stmt = { bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() { if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } }; const info = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) }, results: [] }; } }; return stmt;
  }, async batch(statements: any[]) {
    const results = [];
    for (const statement of statements) results.push(await statement.run());
    return results;
  }, withSession() { return db; } };
  const env = { DB: db, ACCOUNT_ENCRYPTION_KEY: key, JWT_SECRET: 'test-jwt-secret-for-audit-only-0123456789' } as Env;
  // No signer yet: export returns null and must not create the table or a key.
  assert.equal(await getBackupSignerPublicKeyExport(env), null);
  assert.equal(
    sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'backup_signer_key'").get(),
    undefined,
  );
  // After the explicit creation path runs, export returns the existing key.
  const signerKey = await ensureBackupSignerKey(env);
  const exported = await getBackupSignerPublicKeyExport(env);
  assert.equal(exported?.keyId, signerKey.keyId);
  assert.equal(exported?.publicKey, bytesToBase64Url(signerKey.publicKey));
  assert.equal(exported?.alg, 'ML-DSA-87');
});
