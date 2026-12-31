/*
 * Backup V4 crypto tests: ML-KEM-1024 encapsulation, HKDF derivation,
 * XAES-256-GCM round-trips, recovery files and full container round-trips.
 */
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import {
  BACKUP_V4,
  BACKUP_KEM_PARAMS,
  generateKeyPair,
  computeHybridKeyId,
  encryptBackup,
  decryptBackup,
  encryptHybridPrivateKeyFile,
  generateRecoveryKey,
  verifyRecoveryFile,
  decryptRecoveryPrivateKeys,
  exportPublicKey,
  importPublicKey,
  encrypt,
  decrypt,
  encodeContainer,
  decodeContainer,
  V4_SUITE_ID,
  type V4Manifest,
} from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import {
  BACKUP_SIGNATURE_SCHEME,
  buildAttachmentsDigestInput,
  generateBackupSignerKey,
  signBackupDigest,
  verifyBackupSignature,
  resolveSignatureDsa,
} from '../src/crypto/backup-signing.js';

// deep1200: decryptBackup verifies chunk hashes, so fixtures carry
// the real SHA-256 of their chunk plaintext.
const chunkHash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

function makeManifest(overrides: Partial<V4Manifest> = {}): V4Manifest {
  return {
    formatVersion: BACKUP_V4.formatVersion,
    suiteId: V4_SUITE_ID,
    keyId: '0'.repeat(64),
    backupId: new Uint8Array(BACKUP_V4.backupIdBytes).fill(7),
    exportedAt: '2026-12-18T00:00:00.000Z',
    appVersion: '2.1.0',
    tableCounts: { users: 1, ciphers: 2 },
    includes: { attachments: false },
    chunks: { count: 1, size: BACKUP_V4.defaultChunkSize, hashes: ['a'.repeat(64)] },
    archiveManifestHash: 'e'.repeat(64),
    ...overrides,
  };
}

for (const kem of ['ML-KEM-1024'] as const) {
  test(`${kem} keygen produces keys with FIPS 203 lengths`, async () => {
    const { publicKey, privateKey } = await generateKeyPair(kem);
    assert.equal(publicKey.length, BACKUP_KEM_PARAMS[kem].publicKeyBytes);
    assert.equal(privateKey.length, BACKUP_KEM_PARAMS[kem].privateKeyBytes);
  });
}

test('XAES-256-GCM round-trips and rejects tampered ciphertext or AAD', async () => {
  const key = crypto.getRandomValues(new Uint8Array(BACKUP_V4.xaesKeyBytes));
  const plaintext = new TextEncoder().encode('bitkey backup payload');
  const aad = new TextEncoder().encode('aad-context');
  const encrypted = await encrypt(key, plaintext, aad);
  assert.equal(encrypted.nonce.length, BACKUP_V4.xaesNonceBytes);
  const decrypted = await decrypt(key, encrypted, aad);
  assert.deepEqual(decrypted, plaintext);

  const tampered = encrypted.ciphertext.slice();
  tampered[0] ^= 0x01;
  await assert.rejects(decrypt(key, { ...encrypted, ciphertext: tampered }, aad));
  await assert.rejects(decrypt(key, encrypted, new TextEncoder().encode('other-aad')));
});

test('V4 backup container round-trips through hybrid ML-KEM-1024+P-384 encapsulation', async () => {
  const pair = await generateHybridKeyPair();
  const publicKey = pair.mlkemPublicKey;
  const keyId = await computeHybridKeyId(publicKey, pair.ecdhPublicKey);
  const chunks = [
    new TextEncoder().encode('first chunk of the backup'),
    new TextEncoder().encode('second chunk'),
  ];
  const manifest = makeManifest({
    keyId,
    chunks: { count: chunks.length, size: BACKUP_V4.defaultChunkSize, hashes: chunks.map(chunkHash) },
  });
  const container = await encryptBackup({ publicKey, ecdhPublicKey: pair.ecdhPublicKey, manifest, chunks });
  const decoded = decodeContainer(container);
  assert.equal(decoded.header.formatVersion, 3);
  assert.equal(decoded.header.suiteId, 'ML-KEM-1024+P-384+XAES-256-GCM+HKDF-SHA512');
  assert.equal(decoded.header.ecdhCiphertext.length, 120);
  assert.equal(decoded.header.chunkCount, 2);
  assert.equal(decoded.header.keyId, keyId);
  const decrypted = await decryptBackup({
    privateKey: pair.mlkemSecretKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container,
  });
  assert.equal(decrypted.chunks.length, 2);
  assert.deepEqual(decrypted.chunks[0], chunks[0]);
  assert.deepEqual(decrypted.chunks[1], chunks[1]);
  assert.equal(decrypted.manifest.keyId, keyId);
});

test('V4 container rejects tampering, wrong keys and truncated input', async () => {
  const pair = await generateHybridKeyPair();
  const other = await generateHybridKeyPair();
  const publicKey = pair.mlkemPublicKey;
  const privateKey = pair.mlkemSecretKey;
  const keyId = await computeHybridKeyId(publicKey, pair.ecdhPublicKey);
  const chunks = [new TextEncoder().encode('payload')];
  const manifest = makeManifest({
    keyId,
    chunks: { count: 1, size: BACKUP_V4.defaultChunkSize, hashes: chunks.map(chunkHash) },
  });
  const container = await encryptBackup({ publicKey, ecdhPublicKey: pair.ecdhPublicKey, manifest, chunks });
  const decrypt = (overrides: object = {}) => decryptBackup({
    privateKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container,
    ...overrides,
  });

  const tampered = container.slice();
  tampered[tampered.length - 30] ^= 0xff;
  await assert.rejects(decrypt({ container: tampered }));
  // Tampering with the ephemeral P-384 ciphertext breaks the combiner binding.
  const decoded = decodeContainer(container);
  const headerLength = container.length - decoded.manifest.ciphertext.length -
    decoded.chunks.reduce((sum, chunk) => sum + chunk.ciphertext.length + chunk.nonce.length + 8, 0) - 8;
  const ecdhTampered = container.slice();
  ecdhTampered[headerLength - 130] ^= 0xff;
  await assert.rejects(decrypt({ container: ecdhTampered }));
  await assert.rejects(decrypt({ privateKey: other.mlkemSecretKey, ecdhPrivateKey: other.ecdhPrivateKey }));
  // Right ML-KEM leg, wrong classical leg: fingerprint check fails closed.
  await assert.rejects(decrypt({ ecdhPrivateKey: other.ecdhPrivateKey }), /fingerprint/);
  // Missing classical leg cannot open a hybrid container.
  await assert.rejects(
    // @ts-expect-error ecdhPrivateKey is required for hybrid containers
    decryptBackup({ privateKey, container }),
    /P-384 private key/
  );
  await assert.rejects(decrypt({ container: container.slice(0, 100) }));
});

test('new backups refuse a pure ML-KEM recipient (no classical leg)', async () => {
  const { publicKey } = await generateKeyPair('ML-KEM-1024');
  const manifest = makeManifest();
  await assert.rejects(
    // @ts-expect-error ecdhPublicKey is required for new hybrid backups
    encryptBackup({ publicKey, manifest, chunks: [new Uint8Array([1])] }),
    /Hybrid backup recipient required/
  );
});

test('pure ML-KEM recovery file format is rejected', async () => {
  const pair = await generateHybridKeyPair();
  const passphrase = 'Correct horse battery staple 1!';
  const file = await encryptHybridPrivateKeyFile(
    {
      mlkemPrivateKey: pair.mlkemSecretKey,
      ecdhPrivateKey: pair.ecdhPrivateKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    },
    passphrase
  );
  const downgraded = { ...file, header: { ...file.header, formatVersion: 1 } };
  await assert.rejects(decryptRecoveryPrivateKeys(downgraded, passphrase), /Unsupported recovery file version/);
});

test('hybrid recovery file bundles both private legs and binds both public keys', async () => {
  const pair = await generateHybridKeyPair();
  const passphrase = 'Correct horse battery staple 1!';
  const file = await encryptHybridPrivateKeyFile(
    {
      mlkemPrivateKey: pair.mlkemSecretKey,
      ecdhPrivateKey: pair.ecdhPrivateKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    },
    passphrase
  );
  assert.equal(file.header.formatVersion, 2);
  assert.equal(file.header.classical, 'P-384');
  assert.equal(file.header.keyId, await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey));
  const keys = await decryptRecoveryPrivateKeys(file, passphrase);
  assert.deepEqual(keys.mlkemPrivateKey, pair.mlkemSecretKey);
  assert.deepEqual(keys.ecdhPrivateKey, pair.ecdhPrivateKey);
  assert.deepEqual(keys.ecdhPublicKey, pair.ecdhPublicKey);
  await assert.rejects(decryptRecoveryPrivateKeys(file, 'Wrong passphrase 123!'), /authentication failed/);
  // Swapping the header classical public key breaks AAD/fingerprint checks.
  const other = await generateHybridKeyPair();
  const { bytesToBase64Url } = await import('../src/crypto/backup-v4/base64.js');
  const swapped = {
    ...file,
    header: { ...file.header, ecdhPublicKey: bytesToBase64Url(other.ecdhPublicKey) },
  };
  await assert.rejects(decryptRecoveryPrivateKeys(swapped, passphrase));
});

test('hybrid public key export/import round-trips and rejects a mismatched fingerprint', async () => {
  const pair = await generateHybridKeyPair();
  const exported = await exportPublicKey({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
  });
  const imported = await importPublicKey(exported.json);
  assert.equal(imported.formatVersion, 2);
  assert.deepEqual(imported.publicKey, pair.mlkemPublicKey);
  assert.deepEqual(imported.ecdhPublicKey, pair.ecdhPublicKey);
  assert.equal(imported.keyId, exported.keyId);

  const parsed = JSON.parse(exported.json) as Record<string, unknown>;
  parsed.keyId = 'f'.repeat(64);
  await assert.rejects(importPublicKey(JSON.stringify(parsed)), /fingerprint mismatch/);
  // Swapping in another classical public key breaks the hybrid fingerprint.
  const other = await generateHybridKeyPair();
  const { bytesToBase64Url } = await import('../src/crypto/backup-v4/base64.js');
  const swapped = { ...JSON.parse(exported.json), ecdhPublicKey: bytesToBase64Url(other.ecdhPublicKey) };
  await assert.rejects(importPublicKey(JSON.stringify(swapped)), /fingerprint mismatch/);
});

test('pure ML-KEM public key export is rejected on import', async () => {
  const { publicKey } = await generateKeyPair('ML-KEM-1024');
  const { bytesToBase64Url } = await import('../src/crypto/backup-v4/base64.js');
  const legacyJson = JSON.stringify({
    format: 'bitkey-backup-public',
    formatVersion: 1,
    kem: 'ML-KEM-1024',
    publicKeyEncoding: 'FIPS203-ML-KEM-1024-ek',
    publicKey: bytesToBase64Url(publicKey),
    keyId: '0'.repeat(64),
  });
  await assert.rejects(importPublicKey(legacyJson), /Invalid public key format: unexpected fields/);
});

test('container encoding rejects inconsistent block counts', async () => {
  const pair = await generateHybridKeyPair();
  const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
  const manifest = makeManifest({ keyId });
  const container = await encryptBackup({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
    manifest,
    chunks: [new TextEncoder().encode('one')],
  });
  const decoded = decodeContainer(container);
  assert.throws(() => encodeContainer({ ...decoded, chunks: [] }), /Chunk count does not match/);
});

test('backup source-authentication signature verifies only the exact signed fields', async () => {
  const signer = await generateBackupSignerKey();
  assert.equal(signer.alg, 'ML-DSA-87');
  assert.equal(signer.publicKey.byteLength, 2592);
  assert.equal(signer.privateKey.byteLength, 4896);
  const signedFields = {
    keyId: 'a'.repeat(64),
    signerKeyId: signer.keyId,
    exportedAt: '2026-12-19T00:00:00.000Z',
    dbJsonHash: 'b'.repeat(64),
    archiveManifestHash: 'c'.repeat(64),
    attachmentsHash: 'e'.repeat(64),
  };
  const signature = signBackupDigest(signer.privateKey, signedFields, signer.alg);
  assert.equal(verifyBackupSignature(signer.publicKey, signature, signedFields, signer.alg), true);
  assert.equal(verifyBackupSignature(signer.publicKey, signature, { ...signedFields, dbJsonHash: 'd'.repeat(64) }, signer.alg), false);
  assert.equal(verifyBackupSignature(signer.publicKey, signature, { ...signedFields, attachmentsHash: 'f'.repeat(64) }, signer.alg), false);
  const other = await generateBackupSignerKey();
  assert.equal(verifyBackupSignature(other.publicKey, signature, signedFields, signer.alg), false);
  assert.equal(verifyBackupSignature(signer.publicKey, 'not-base64url!', signedFields, signer.alg), false);
  // Downgraded/unknown declared algorithms are rejected, never defaulted.
  assert.equal(resolveSignatureDsa('ML-DSA-44'), null);
  assert.equal(resolveSignatureDsa('ML-DSA-65'), null);
  assert.equal(resolveSignatureDsa(undefined), null);
  assert.equal(resolveSignatureDsa('ML-DSA-87'), 'ML-DSA-87');
  assert.equal(verifyBackupSignature(signer.publicKey, signature, signedFields, resolveSignatureDsa('ML-DSA-44')), false);
  assert.equal(BACKUP_SIGNATURE_SCHEME, 'bitkey-v4-sig-v4');
  // Attachment digest input is order-independent: a swapped attachment blob
  // changes its hash and therefore the signed attachmentsHash.
  const attachments = [
    { name: 'attachments/b/2.bin', sha256Hex: '11'.repeat(32) },
    { name: 'attachments/a/1.bin', sha256Hex: '22'.repeat(32) },
  ];
  assert.equal(buildAttachmentsDigestInput(attachments), buildAttachmentsDigestInput([...attachments].reverse()));
  assert.notEqual(
    buildAttachmentsDigestInput(attachments),
    buildAttachmentsDigestInput([attachments[0], { ...attachments[1], sha256Hex: '33'.repeat(32) }]),
  );
});


test('recovery drill: hybrid keygen -> backup -> recovery-file restore', async () => {
  const passphrase = 'Drill passphrase 12345!';
  const generated = await generateRecoveryKey({ passphrase });
  assert.equal(generated.recoveryFile.header.formatVersion, 2);
  const chunks = [new TextEncoder().encode('drill payload')];
  const manifest = makeManifest({
    keyId: generated.keyId,
    chunks: { count: 1, size: BACKUP_V4.defaultChunkSize, hashes: chunks.map(chunkHash) },
  });
  const container = await encryptBackup({
    publicKey: generated.publicKey,
    ecdhPublicKey: generated.ecdhPublicKey,
    manifest,
    chunks,
  });
  // Restore path: only the recovery file + passphrase, no in-memory keys.
  const verified = await verifyRecoveryFile({ recoveryFile: generated.recoveryFile, passphrase });
  assert.equal(verified.keyId, generated.keyId);
  const decrypted = await decryptBackup({
    privateKey: verified.privateKey,
    ecdhPrivateKey: verified.ecdhPrivateKey,
    container,
  });
  assert.deepEqual(decrypted.chunks[0], chunks[0]);
});
