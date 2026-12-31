import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync } from 'fflate';
import { buildBackupArchive } from '../src/services/backup-archive';
import {
  addTrustedBackupSignerKey,
  assertPlaintextRestoreSignature,
  ensureBackupSignerKey,
  getBackupSignerPublicKeyExport,
  registerBackupPublicKey,
  resetBackupSignerKey,
  signRemoteAttachmentIndex,
  verifyBackupArchiveManifestSignature,
  verifyRemoteAttachmentIndexSignature,
} from '../src/services/backup-v4';
import {
  BACKUP_SIGNATURE_SCHEME,
  signBackupDigest,
  type BackupSignature,
} from '../src/crypto/backup-signing';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { assertPlaintextRestoreSignature as cliAssertPlaintext } from './bitkey-recovery';
import type { Env } from '../src/types';

// slh-dual: backup archives are dual-signed ML-DSA-87 +
// SLH-DSA-SHA2-256f (scheme bitkey-v4-sig-v5). Both legs must
// verify (AND); stripping the SLH leg and relabelling as legacy v4
// fails; BK-01 (strict): a genuine legacy v4 archive is refused
// outright on every restore path, dual configured or not.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() {
          return { success: true, results: sqlite.prepare(sql).all(...values) };
        },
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
    JWT_SECRET: randomBytes(48).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'u1'
  );
  return { sqlite, env, pair };
}

function signatureOf(archiveBytes: Uint8Array): BackupSignature {
  const files = unzipSync(archiveBytes);
  return JSON.parse(new TextDecoder().decode(files['signature.json'])) as BackupSignature;
}

async function plaintextFiles(env: Env, pair: any) {
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const zipped = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({
    privateKey: pair.mlkemSecretKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container: zipped['db.enc'],
  });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const payload = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { payload.set(chunk, offset); offset += chunk.length; }
  return {
    archive,
    files: {
      'manifest.json': zipped['manifest.json'],
      'signature.json': zipped['signature.json'],
      'db.json': payload,
    } as Record<string, Uint8Array>,
  };
}

test('new archive is dual-signed v5 and verifies end to end', async (ctx) => {
  const { env, pair } = await fixture(ctx);
  const { archive, files } = await plaintextFiles(env, pair);
  const signature = signatureOf(archive.bytes);
  assert.equal(signature.scheme, 'bitkey-v4-sig-v5');
  assert.equal(signature.alg, 'ML-DSA-87');
  assert.equal(signature.secondSignature?.alg, 'SLH-DSA-SHA2-256f');
  assert.equal(signature.signerKeyId, archive.signerKeyId);
  assert.equal(signature.secondSignature?.signerKeyId, archive.slhSignerKeyId);
  assert.equal(signature.signedFields.signatureSuite, 'ML-DSA-87+SLH-DSA-SHA2-256f');
  assert.equal(signature.signedFields.slhSignerKeyId, archive.slhSignerKeyId);
  assert.notEqual(archive.signerKeyId, archive.slhSignerKeyId);
  // SLH signature is 49,856 bytes -> ~66k base64url chars.
  assert.ok((signature.secondSignature?.signature.length || 0) > 60_000);
  await assertPlaintextRestoreSignature(env, files);
  const manifestVerified = await verifyBackupArchiveManifestSignature(
    env, files['manifest.json'], files['signature.json']);
  assert.equal(manifestVerified?.signerKeyId, archive.signerKeyId);
});

test('stripping the SLH leg and relabelling as legacy v4 fails', async (ctx) => {
  const { env, pair } = await fixture(ctx);
  const { files } = await plaintextFiles(env, pair);
  const signature = JSON.parse(new TextDecoder().decode(files['signature.json']));
  delete signature.secondSignature;
  delete signature.signedFields.signatureSuite;
  delete signature.signedFields.slhSignerKeyId;
  signature.scheme = BACKUP_SIGNATURE_SCHEME;
  const tampered = {
    ...files,
    'signature.json': new TextEncoder().encode(JSON.stringify(signature)),
  };
  await assert.rejects(assertPlaintextRestoreSignature(env, tampered));
  assert.equal(await verifyBackupArchiveManifestSignature(
    env, tampered['manifest.json'], tampered['signature.json']), null);
});

test('tampering either leg fails; missing second leg fails', async (ctx) => {
  const { env, pair } = await fixture(ctx);
  const { files } = await plaintextFiles(env, pair);
  const original = JSON.parse(new TextDecoder().decode(files['signature.json']));

  const flip = (value: string) => (value[0] === 'A' ? 'B' : 'A') + value.slice(1);
  for (const mutate of [
    (sig: any) => { sig.signature = flip(sig.signature); },
    (sig: any) => { sig.secondSignature.signature = flip(sig.secondSignature.signature); },
    (sig: any) => { delete sig.secondSignature; },
    (sig: any) => { delete sig.signature; },
    (sig: any) => { sig.secondSignature.signerKeyId = '0'.repeat(64); },
    (sig: any) => { sig.signedFields.slhSignerKeyId = '0'.repeat(64); },
    (sig: any) => { sig.signedFields.signatureSuite = 'ML-DSA-87'; },
  ]) {
    const sig = JSON.parse(JSON.stringify(original));
    mutate(sig);
    const tampered = {
      ...files,
      'signature.json': new TextEncoder().encode(JSON.stringify(sig)),
    };
    await assert.rejects(assertPlaintextRestoreSignature(env, tampered));
  }
});

test('BK-01: legacy v4 refused outright, dual configured or not', async (ctx) => {
  const { sqlite, env, pair } = await fixture(ctx);
  const { files } = await plaintextFiles(env, pair);
  // Re-sign the same payload the legacy way with the instance signer.
  const signer = await ensureBackupSignerKey(env);
  try {
    const current = JSON.parse(new TextDecoder().decode(files['signature.json']));
    const signedFields = {
      keyId: current.signedFields.keyId,
      signerKeyId: signer.keyId,
      exportedAt: current.signedFields.exportedAt,
      dbJsonHash: current.signedFields.dbJsonHash,
      archiveManifestHash: current.signedFields.archiveManifestHash,
      attachmentsHash: current.signedFields.attachmentsHash,
    };
    const legacy = {
      scheme: BACKUP_SIGNATURE_SCHEME,
      alg: signer.alg,
      signerKeyId: signer.keyId,
      signature: signBackupDigest(signer.privateKey, signedFields, signer.alg),
      signedFields,
    };
    const legacyFiles = {
      ...files,
      'signature.json': new TextEncoder().encode(JSON.stringify(legacy)),
    };
    // Building the archive created this instance's SLH signer, so
    // dual signature is configured: the genuine legacy v4 archive
    // is a downgrade and must be refused (BK-01), on the restore
    // path and on the registry-rebuild manifest check alike.
    await assert.rejects(
      assertPlaintextRestoreSignature(env, legacyFiles),
      /Legacy single-signature \(v4\) backup archive refused/);
    assert.equal(await verifyBackupArchiveManifestSignature(
      env, legacyFiles['manifest.json'], legacyFiles['signature.json']), null);
    // Legacy scheme carrying v5 fields is confusion and must fail.
    const confused = {
      ...legacyFiles,
      'signature.json': new TextEncoder().encode(JSON.stringify({
        ...legacy,
        secondSignature: current.secondSignature,
      })),
    };
    await assert.rejects(assertPlaintextRestoreSignature(env, confused));
    // Strict policy: even with no SLH signer row and no SLH pin
    // (pre-dual instance), and even with only an SLH pin, the v4
    // archive is refused — no migration exception.
    const exported = await getBackupSignerPublicKeyExport(env);
    assert.ok(exported?.slhKeyId && exported.slhPublicKey);
    sqlite.prepare('DELETE FROM backup_signer_slh_key WHERE singleton = 1').run();
    await assert.rejects(
      assertPlaintextRestoreSignature(env, legacyFiles),
      /Legacy single-signature \(v4\) backup archive refused/);
    assert.equal(await verifyBackupArchiveManifestSignature(
      env, legacyFiles['manifest.json'], legacyFiles['signature.json']), null);
    await addTrustedBackupSignerKey(env, exported.slhKeyId, exported.slhPublicKey);
    await assert.rejects(
      assertPlaintextRestoreSignature(env, legacyFiles),
      /Legacy single-signature \(v4\) backup archive refused/);
  } finally {
    signer.privateKey.fill(0);
  }
});

test('pins: both legs must be pinned; ML-only pin rejects dual archive and blocks backup', async (ctx) => {
  const { env, pair } = await fixture(ctx);
  const { archive, files } = await plaintextFiles(env, pair);
  const exported = await getBackupSignerPublicKeyExport(env);
  assert.ok(exported?.slhKeyId && exported.slhPublicKey);
  assert.equal(exported.slhKeyId, archive.slhSignerKeyId);

  // Pin only the ML-DSA leg: dual restore must fail (AND semantics),
  // and the next backup must refuse to produce an unrestorable archive.
  await addTrustedBackupSignerKey(env, exported.keyId, exported.publicKey);
  await assert.rejects(assertPlaintextRestoreSignature(env, files));
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }), /not pinned/);

  // Pin the SLH leg too: restore and backup work again.
  await addTrustedBackupSignerKey(env, exported.slhKeyId, exported.slhPublicKey);
  await assertPlaintextRestoreSignature(env, files);
  const second = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(second.slhSignerKeyId, archive.slhSignerKeyId);
});

test('signer reset rotates both legs and pins both previous legs', async (ctx) => {
  const { env, pair } = await fixture(ctx);
  const { archive, files } = await plaintextFiles(env, pair);
  const reset = await resetBackupSignerKey(env, 'u1', { pinPreviousSigner: true });
  assert.notEqual(reset.keyId, archive.signerKeyId);
  assert.notEqual(reset.slhKeyId, archive.slhSignerKeyId);
  assert.equal(reset.previousKeyId, archive.signerKeyId);
  assert.equal(reset.previousSlhKeyId, archive.slhSignerKeyId);
  assert.equal(reset.pinnedPreviousSigner, true);
  assert.equal(reset.pinnedPreviousSlhSigner, true);
  // Old dual archive still restores via the pinned previous legs.
  await assertPlaintextRestoreSignature(env, files);
  // New backups are blocked until the new legs are pinned too.
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }), /not pinned/);
  const exported = await getBackupSignerPublicKeyExport(env);
  assert.ok(exported?.slhKeyId && exported.slhPublicKey);
  await addTrustedBackupSignerKey(env, exported.keyId, exported.publicKey);
  await addTrustedBackupSignerKey(env, exported.slhKeyId, exported.slhPublicKey);
  const next = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(next.signerKeyId, reset.keyId);
  assert.equal(next.slhSignerKeyId, reset.slhKeyId);
});

test('SLH signer row tamper and replay fail closed', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const row = sqlite.prepare('SELECT * FROM backup_signer_slh_key WHERE singleton = 1').get() as any;
  assert.ok(row.key_id);
  // Tamper with the stored public key: MAC mismatch on next backup.
  sqlite.prepare('UPDATE backup_signer_slh_key SET public_key = ? WHERE singleton = 1')
    .run(Buffer.from(randomBytes(64)).toString('base64url'));
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }),
    /not authenticated/);
  // Restore the row, reset (rotates), then replay the pre-reset row.
  sqlite.prepare(
    'UPDATE backup_signer_slh_key SET key_id=?, alg=?, public_key=?, private_key=?, created_at=?, mac=?, epoch=? WHERE singleton=1'
  ).run(row.key_id, row.alg, row.public_key, row.private_key, row.created_at, row.mac, row.epoch);
  await resetBackupSignerKey(env, 'u1', {});
  sqlite.prepare(
    'UPDATE backup_signer_slh_key SET key_id=?, alg=?, public_key=?, private_key=?, created_at=?, mac=?, epoch=? WHERE singleton=1'
  ).run(row.key_id, row.alg, row.public_key, row.private_key, row.created_at, row.mac, row.epoch);
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }),
    /not authenticated/);
});

test('remote attachment index is dual-signed; legacy single index refused once SLH exists', async (ctx) => {
  const { env } = await fixture(ctx);
  const payload = JSON.stringify({ blobs: {}, archives: {} });
  const signature = await signRemoteAttachmentIndex(env, payload);
  assert.ok(signature.slhSignerKeyId && signature.slhSignature);
  assert.equal(await verifyRemoteAttachmentIndexSignature(env, payload, signature), true);
  assert.equal(await verifyRemoteAttachmentIndexSignature(env, payload + ' ', signature), false);
  const stripped = { ...signature };
  delete stripped.slhSignature;
  assert.equal(await verifyRemoteAttachmentIndexSignature(env, payload, stripped), false);
  // Legacy single-signed index (pre-upgrade shape): refused now
  // that this instance has an SLH signer row (closeout P0-2) —
  // the caller rebuilds unauthenticated and skips prune.
  const signer = await ensureBackupSignerKey(env);
  try {
    const signedAt = new Date().toISOString();
    const { createHash } = await import('node:crypto');
    const payloadHash = createHash('sha256').update(payload).digest('hex');
    const legacy = {
      signerKeyId: signer.keyId,
      signedAt,
      signature: signBackupDigest(signer.privateKey, {
        keyId: 'remote-attachment-index-v1',
        signerKeyId: signer.keyId,
        exportedAt: signedAt,
        dbJsonHash: payloadHash,
        archiveManifestHash: '',
        attachmentsHash: '',
      }, signer.alg),
    };
    assert.equal(await verifyRemoteAttachmentIndexSignature(env, payload, legacy), false);
  } finally {
    signer.privateKey.fill(0);
  }
});

test('recovery CLI verifies dual archive with dual pin file, rejects ML-only pin file', async (ctx) => {
  const { env, pair } = await fixture(ctx);
  const { files } = await plaintextFiles(env, pair);
  const exported = await getBackupSignerPublicKeyExport(env);
  assert.ok(exported);
  const dualPin = JSON.stringify(exported);
  const result = await cliAssertPlaintext(files, dualPin);
  assert.ok(result.signerKeyId);
  const mlOnlyPin = JSON.stringify({
    keyId: exported.keyId, publicKey: exported.publicKey, alg: exported.alg,
  });
  await assert.rejects(cliAssertPlaintext(files, mlOnlyPin), /SLH-DSA/);
  // BK-01 CLI side (strict): a genuine legacy v4 archive is
  // refused with a dual signer file and with a pre-dual
  // (ML-only) signer file alike.
  const signer = await ensureBackupSignerKey(env);
  try {
    const current = JSON.parse(new TextDecoder().decode(files['signature.json']));
    const signedFields = {
      keyId: current.signedFields.keyId,
      signerKeyId: signer.keyId,
      exportedAt: current.signedFields.exportedAt,
      dbJsonHash: current.signedFields.dbJsonHash,
      archiveManifestHash: current.signedFields.archiveManifestHash,
      attachmentsHash: current.signedFields.attachmentsHash,
    };
    const legacyFiles = {
      ...files,
      'signature.json': new TextEncoder().encode(JSON.stringify({
        scheme: BACKUP_SIGNATURE_SCHEME,
        alg: signer.alg,
        signerKeyId: signer.keyId,
        signature: signBackupDigest(signer.privateKey, signedFields, signer.alg),
        signedFields,
      })),
    };
    await assert.rejects(
      cliAssertPlaintext(legacyFiles, dualPin),
      /Legacy single-signature \(v4\) backup archive refused/);
    await assert.rejects(
      cliAssertPlaintext(legacyFiles, mlOnlyPin),
      /Legacy single-signature \(v4\) backup archive refused/);
  } finally {
    signer.privateKey.fill(0);
  }
});
