/*
 * Backup V4 crypto tests: ML-KEM-768 encapsulation, HKDF derivation,
 * XAES-256-GCM round-trips, recovery files and full container round-trips.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BACKUP_V4,
  BACKUP_KEM_PARAMS,
  generateKeyPair,
  encapsulate,
  decapsulate,
  computeKeyId,
  encryptBackup,
  decryptBackup,
  encryptPrivateKeyFile,
  decryptPrivateKeyFile,
  exportPublicKey,
  importPublicKey,
  encrypt,
  decrypt,
  encodeContainer,
  decodeContainer,
  V4_SUITE_ID,
  type V4Manifest,
} from '../src/crypto/backup-v4/index.js';
import {
  BACKUP_SIGNATURE_SCHEME,
  buildAttachmentsDigestInput,
  generateBackupSignerKey,
  signBackupDigest,
  verifyBackupSignature,
} from '../src/crypto/backup-signing.js';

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

for (const kem of ['ML-KEM-1024', 'ML-KEM-768'] as const) {
  test(`${kem} keygen/encaps/decaps round-trips and keys have FIPS 203 lengths`, async () => {
    const { publicKey, privateKey } = await generateKeyPair(kem);
    assert.equal(publicKey.length, BACKUP_KEM_PARAMS[kem].publicKeyBytes);
    assert.equal(privateKey.length, BACKUP_KEM_PARAMS[kem].privateKeyBytes);
    const { ciphertext, sharedSecret } = await encapsulate(kem, publicKey);
    assert.equal(ciphertext.length, BACKUP_KEM_PARAMS[kem].ciphertextBytes);
    assert.equal(sharedSecret.length, BACKUP_V4.kemSharedSecretBytes);
    const recovered = await decapsulate(kem, ciphertext, privateKey);
    assert.deepEqual(recovered, sharedSecret);

  const keyId = await computeKeyId(publicKey);
  assert.match(keyId, /^[0-9a-f]{64}$/);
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

test('V4 backup container round-trips through ML-KEM encapsulation', async () => {
  const { publicKey, privateKey } = await generateKeyPair('ML-KEM-1024');
  const keyId = await computeKeyId(publicKey);
  const chunks = [
    new TextEncoder().encode('first chunk of the backup'),
    new TextEncoder().encode('second chunk'),
  ];
  const manifest = makeManifest({
    keyId,
    chunks: { count: chunks.length, size: BACKUP_V4.defaultChunkSize, hashes: ['b'.repeat(64), 'c'.repeat(64)] },
  });
  const container = await encryptBackup({ publicKey, manifest, chunks });
  const decoded = decodeContainer(container);
  assert.equal(decoded.header.chunkCount, 2);
  assert.equal(decoded.header.keyId, keyId);
  const decrypted = await decryptBackup({ privateKey, container });
  assert.equal(decrypted.chunks.length, 2);
  assert.deepEqual(decrypted.chunks[0], chunks[0]);
  assert.deepEqual(decrypted.chunks[1], chunks[1]);
  assert.equal(decrypted.manifest.keyId, keyId);
});

test('V4 container rejects tampering, wrong keys and truncated input', async () => {
  const { publicKey, privateKey } = await generateKeyPair('ML-KEM-1024');
  const other = await generateKeyPair('ML-KEM-1024');
  const keyId = await computeKeyId(publicKey);
  const chunks = [new TextEncoder().encode('payload')];
  const manifest = makeManifest({
    keyId,
    chunks: { count: 1, size: BACKUP_V4.defaultChunkSize, hashes: ['d'.repeat(64)] },
  });
  const container = await encryptBackup({ publicKey, manifest, chunks });

  const tampered = container.slice();
  tampered[tampered.length - 30] ^= 0xff;
  await assert.rejects(decryptBackup({ privateKey, container: tampered }));
  await assert.rejects(decryptBackup({ privateKey: other.privateKey, container }));
  await assert.rejects(decryptBackup({ privateKey, container: container.slice(0, 100) }));
});

test('recovery file is encrypted with the passphrase and rejects the wrong one', async () => {
  const { privateKey } = await generateKeyPair('ML-KEM-1024');
  const passphrase = 'Correct horse battery staple 1';
  const file = await encryptPrivateKeyFile(privateKey, passphrase);
  assert.equal(file.header.format, 'bitkey-recovery-private');
  assert.equal(file.header.kdf.profile, BACKUP_V4.localKdfProfile);
  const recovered = await decryptPrivateKeyFile(file, passphrase);
  assert.deepEqual(recovered, privateKey);
  await assert.rejects(decryptPrivateKeyFile(file, 'Wrong passphrase 123'), /authentication failed/);
});

test('public key export/import round-trips and rejects a mismatched fingerprint', async () => {
  const { publicKey } = await generateKeyPair('ML-KEM-1024');
  const exported = await exportPublicKey({ publicKey });
  const imported = await importPublicKey(exported.json);
  assert.deepEqual(imported.publicKey, publicKey);
  assert.equal(imported.keyId, exported.keyId);

  const parsed = JSON.parse(exported.json) as Record<string, unknown>;
  parsed.keyId = 'f'.repeat(64);
  await assert.rejects(importPublicKey(JSON.stringify(parsed)), /fingerprint mismatch/);
});

test('container encoding rejects inconsistent block counts', async () => {
  const { publicKey } = await generateKeyPair('ML-KEM-1024');
  const keyId = await computeKeyId(publicKey);
  const manifest = makeManifest({ keyId });
  const container = await encryptBackup({
    publicKey,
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
  // An ML-DSA-44 verifier must not accept an ML-DSA-87 signature/key pair.
  assert.equal(verifyBackupSignature(signer.publicKey, signature, signedFields, 'ML-DSA-44'), false);
  const balanced = await generateBackupSignerKey('ML-DSA-44');
  const balancedFields = { ...signedFields, signerKeyId: balanced.keyId };
  const balancedSignature = signBackupDigest(balanced.privateKey, balancedFields, 'ML-DSA-44');
  assert.equal(verifyBackupSignature(balanced.publicKey, balancedSignature, balancedFields, 'ML-DSA-44'), true);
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
