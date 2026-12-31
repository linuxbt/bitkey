import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  BACKUP_V4,
  V4_SUITE_ID,
  V4_SUITE_ID_LEGACY,
  computeHeaderBinding,
  computeHybridKeyId,
  decodeContainer,
  decryptBackup,
  deriveChunkKey,
  deriveManifestKey,
  encodeContainer,
  encryptBackup,
  encryptChunk,
  encryptManifest,
  extractPrk,
  type V4Header,
  type V4Manifest,
} from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair, hybridEncapsulate } from '../src/utils/hybrid-kem.js';

// hkdf512: new backup containers are formatVersion 3 with the
// HKDF-SHA512 suite (combiner, extract, expand, header binding all
// SHA-512). Legacy v2 HKDF-SHA256 containers still decrypt.
// Relabelling either direction is rejected before key derivation.

const chunkHash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

function manifestFor(keyId: string, chunks: Uint8Array[]): V4Manifest {
  return {
    formatVersion: 3,
    suiteId: V4_SUITE_ID,
    keyId,
    backupId: new Uint8Array(BACKUP_V4.backupIdBytes).fill(7),
    exportedAt: '2026-12-31T00:00:00.000Z',
    appVersion: '2.1.0',
    tableCounts: { users: 1 },
    includes: { attachments: false },
    chunks: { count: chunks.length, size: BACKUP_V4.defaultChunkSize, hashes: chunks.map(chunkHash) },
    archiveManifestHash: 'e'.repeat(64),
  };
}

test('new container is v3 HKDF-SHA512 and round-trips', async () => {
  const pair = await generateHybridKeyPair();
  const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
  const chunks = [new TextEncoder().encode('payload')];
  const container = await encryptBackup({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
    manifest: manifestFor(keyId, chunks),
    chunks,
  });
  const decoded = decodeContainer(container);
  assert.equal(decoded.header.formatVersion, 3);
  assert.equal(decoded.header.suiteId, 'ML-KEM-1024+P-384+XAES-256-GCM+HKDF-SHA512');
  const decrypted = await decryptBackup({
    privateKey: pair.mlkemSecretKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container,
  });
  assert.deepEqual(decrypted.chunks[0], chunks[0]);
});

test('legacy v2 HKDF-SHA256 container still decrypts', async () => {
  const pair = await generateHybridKeyPair();
  const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
  const chunks = [new TextEncoder().encode('legacy payload')];
  // Build a container exactly as pre-upgrade code did.
  const { mlkemCiphertext, ecdhCiphertext, sharedSecret } = await hybridEncapsulate(
    pair.mlkemPublicKey, pair.ecdhPublicKey, 'backup', 'sha256');
  const header: V4Header = {
    magic: new TextEncoder().encode('BITKEYBKUP'),
    formatVersion: 2,
    suiteId: V4_SUITE_ID_LEGACY,
    keyId,
    backupId: crypto.getRandomValues(new Uint8Array(16)),
    kdfSalt: crypto.getRandomValues(new Uint8Array(32)),
    kemCiphertext: mlkemCiphertext,
    ecdhCiphertext,
    chunkSize: BACKUP_V4.defaultChunkSize,
    chunkCount: 1,
    manifestLength: 0,
  };
  const headerBinding = await computeHeaderBinding(header);
  assert.equal(headerBinding.length, 32);
  const prk = await extractPrk(sharedSecret, header.kdfSalt, 2);
  assert.equal(prk.length, 32);
  const manifestKey = await deriveManifestKey(prk, headerBinding, 2);
  const manifest: V4Manifest = {
    ...manifestFor(keyId, chunks),
    formatVersion: 2,
    suiteId: V4_SUITE_ID_LEGACY,
    backupId: header.backupId,
  };
  const encryptedManifest = await encryptManifest(manifest, manifestKey, headerBinding);
  const chunkKey = await deriveChunkKey(prk, headerBinding, 0, 2);
  const encryptedChunk = await encryptChunk(0, chunks[0], chunkKey, headerBinding);
  const container = encodeContainer({
    header, manifest: encryptedManifest, chunks: [encryptedChunk],
  });
  const decrypted = await decryptBackup({
    privateKey: pair.mlkemSecretKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container,
  });
  assert.deepEqual(decrypted.chunks[0], chunks[0]);
});

test('relabelled containers are rejected both directions', async () => {
  const pair = await generateHybridKeyPair();
  const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
  const chunks = [new TextEncoder().encode('payload')];
  const container = await encryptBackup({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
    manifest: manifestFor(keyId, chunks),
    chunks,
  });
  const decrypt = (bytes: Uint8Array) => decryptBackup({
    privateKey: pair.mlkemSecretKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container: bytes,
  });
  // v3 bytes claiming formatVersion 2.
  const downgradedVersion = container.slice();
  downgradedVersion[10] = 2;
  await assert.rejects(decrypt(downgradedVersion));
  // v3 bytes claiming the legacy suite id (same slot, shorter id).
  const downgradedSuite = container.slice();
  const legacyBytes = new TextEncoder().encode(V4_SUITE_ID_LEGACY);
  downgradedSuite[11] = legacyBytes.length;
  downgradedSuite.fill(0, 12, 12 + 64);
  downgradedSuite.set(legacyBytes, 12);
  await assert.rejects(decrypt(downgradedSuite));
  // Unknown version.
  const unknown = container.slice();
  unknown[10] = 4;
  await assert.rejects(decrypt(unknown));
});
