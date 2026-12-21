/*
 * Bitkey recovery CLI (PowerShell-friendly).
 *
 * The Worker only holds the backup public key. Restoring a Backup V4 archive
 * requires this CLI (or the Web Vault recovery page), because the recovery
 * private key never leaves the user's device.
 *
 * Usage (run in the repository, or from a packaged release):
 *   npx tsx scripts/bitkey-recovery.ts keygen --out-dir $HOME\BitkeyRecovery
 *   npx tsx scripts/bitkey-recovery.ts verify --recovery-file .\backup-private.bitkey
 *   npx tsx scripts/bitkey-recovery.ts decrypt --backup-file .\backup.zip --recovery-file .\backup-private.bitkey --out-dir .\restored
 */
import { createHash } from 'node:crypto';
import { closeSync, fstatSync, mkdirSync, openSync, readSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { unzipSync, zipSync } from 'fflate';
import {
  decryptBackup,
  decryptRecoveryPrivateKeys,
  encryptHybridPrivateKeyFile,
  exportPublicKey,
  parseRecoveryFile,
  serializeRecoveryFile,
} from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { computeHybridKeyId } from '../src/crypto/backup-v4/mlkem.js';
import { validateRecoveryPassphrase } from '../src/crypto/backup-v4/passphrase-policy.js';
import { verifyBackupSignature, buildAttachmentsDigestInput, resolveSignatureDsa, BACKUP_SIGNATURE_SCHEME, type BackupSignature } from '../src/crypto/backup-signing.js';
import { base64UrlToBytes } from '../src/crypto/backup-v4/base64.js';

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function parseArgs(argv: string[]): { command: string; options: Map<string, string> } {
  const [command = '', ...rest] = argv;
  const options = new Map<string, string>();
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (!arg.startsWith('--')) throw new Error(`Unexpected argument: ${arg}`);
    const name = arg.slice(2);
    const value = rest[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(`Missing value for --${name}`);
    options.set(name, value);
    i += 1;
  }
  return { command, options };
}

export interface KeygenOptions {
  outDir: string;
  passphrase: string;
}

export interface KeygenOutput {
  publicKeyJson: string;
  fingerprint: string;
  recoveryFile: string;
}

/**
 * Generate a recovery key pair, the passphrase-protected private recovery
 * file and the public JSON that gets imported into Bitkey.
 */
export async function keygen(options: KeygenOptions): Promise<KeygenOutput> {
  const passphraseError = validateRecoveryPassphrase(options.passphrase);
  if (passphraseError) throw new Error(passphraseError);
  const pair = await generateHybridKeyPair();
  try {
    const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
    const recoveryFile = await encryptHybridPrivateKeyFile(
      {
        mlkemPrivateKey: pair.mlkemSecretKey,
        ecdhPrivateKey: pair.ecdhPrivateKey,
        ecdhPublicKey: pair.ecdhPublicKey,
      },
      options.passphrase
    );
    const exported = await exportPublicKey({
      publicKey: pair.mlkemPublicKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    });
    mkdirSync(options.outDir, { recursive: true });
    writeFileSync(join(options.outDir, 'backup-private.bitkey'), serializeRecoveryFile(recoveryFile), { mode: 0o600 });
    writeFileSync(join(options.outDir, 'backup-public.json'), exported.json);
    writeFileSync(join(options.outDir, 'fingerprint.txt'), keyId + '\n');
    return { publicKeyJson: exported.json, fingerprint: keyId, recoveryFile: serializeRecoveryFile(recoveryFile) };
  } finally {
    pair.mlkemSecretKey.fill(0);
    pair.ecdhPrivateKey.fill(0);
  }
}

/**
 * Verify a recovery file with its passphrase and return the public key JSON.
 */
export async function verifyRecovery(recoveryFileSource: string, passphrase: string): Promise<{ keyId: string; publicKeyJson: string }> {
  const parsed = parseRecoveryFile(recoveryFileSource);
  const keys = await decryptRecoveryPrivateKeys(parsed, passphrase);
  try {
    const exported = await exportPublicKey({
      publicKey: keys.publicKey,
      ecdhPublicKey: keys.ecdhPublicKey,
    });
    return { keyId: keys.keyId, publicKeyJson: exported.json };
  } finally {
    keys.mlkemPrivateKey.fill(0);
    keys.ecdhPrivateKey.fill(0);
  }
}

export interface DecryptBackupOptions {
  backupFile: Uint8Array;
  recoveryFile: string;
  passphrase: string;
  /** Pinned signer public key (JSON) used to verify a signed archive. */
  signerKeyJson?: string;
}

/** Refuse files that are obviously not ZIP archives before any parsing. */
function assertZipMagic(zip: Uint8Array): void {
  if (zip.byteLength < 22 || zip[0] !== 0x50 || zip[1] !== 0x4b || zip[2] !== 0x03 || zip[3] !== 0x04) {
    throw new Error('Invalid backup archive: not a ZIP file');
  }
}

export interface DecryptBackupOutput {
  /** Plaintext restore archive (manifest.json + db.json + attachment entries). */
  restoreArchive: Uint8Array;
  manifest: unknown;
}

/**
 * Decrypt a Backup V4 archive and produce a plaintext restore archive that the
 * Bitkey import endpoint accepts.
 */
// Resource bounds that mirror the server-side import limits, so a malicious or
// corrupt archive cannot exhaust the local process's memory during restore.
const CLI_MAX_BACKUP_ENTRY_COUNT = 10_000;
const CLI_MAX_BACKUP_EXTRACTED_BYTES = 64 * 1024 * 1024;
const CLI_MAX_BACKUP_DB_ENC_BYTES = 32 * 1024 * 1024 + 28;
/** Local read limit for a compressed backup archive (server export limit is 64 MiB). */
const MAX_LOCAL_BACKUP_BYTES = 256 * 1024 * 1024;
/** A pinned signer key is a small JSON document. */
const MAX_LOCAL_SIGNER_KEY_BYTES = 16 * 1024;
/** The recovery file is a small JSON envelope. */
const MAX_LOCAL_RECOVERY_FILE_BYTES = 64 * 1024;

// Open once, then check size and read through the same file descriptor: a
// path-based stat followed by a path-based read is a TOCTOU race where the
// file can be swapped in between.
function readBoundedFile(filePath: string, maxBytes: number): Buffer {
  const fd = openSync(filePath, 'r');
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error(`Not a regular file: ${filePath}`);
    if (stat.size > maxBytes) {
      throw new Error(`File is too large (${stat.size} bytes); the limit is ${maxBytes} bytes`);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    while (true) {
      const chunk = Buffer.alloc(Math.min(1024 * 1024, maxBytes + 1 - total));
      const read = readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      total += read;
      if (total > maxBytes) {
        throw new Error(`File grew beyond the limit while reading (${maxBytes} bytes): ${filePath}`);
      }
      chunks.push(chunk.subarray(0, read));
    }
    return Buffer.concat(chunks);
  } finally {
    closeSync(fd);
  }
}

function assertBackupArchiveBounds(files: Record<string, Uint8Array>): void {
  const names = Object.keys(files);
  if (names.length > CLI_MAX_BACKUP_ENTRY_COUNT) {
    throw new Error('Backup archive contains too many files');
  }
  let total = 0;
  for (const name of names) {
    const bytes = files[name];
    total += bytes.byteLength;
    if (name === 'db.enc' && bytes.byteLength > CLI_MAX_BACKUP_DB_ENC_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (total > CLI_MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive expands beyond the current restore limit');
    }
    if (name.includes('\\') || name.includes('\0') || name.startsWith('/') || name.split('/').includes('..')) {
      throw new Error(`Backup archive contains an unsafe file name: ${name}`);
    }
  }
}

interface PinnedSignerKey {
  keyId?: string;
  /** base64url ML-DSA public key (44/65/87), exported from the admin backup settings. */
  publicKey?: string;
}

async function assertBackupArchiveSignature(
  files: Record<string, Uint8Array>,
  dbBytes: Uint8Array,
  manifestBytes: Uint8Array,
  options: DecryptBackupOptions,
): Promise<void> {
  const signatureBytes = files['signature.json'];
  if (!signatureBytes) {
    throw new Error('Backup archive is not signed; signed archives are required');
  }
  if (!options.signerKeyJson) {
    throw new Error('Backup archive is signed but no signer key was provided; pass --signer-key <file>');
  }
  const signature = JSON.parse(new TextDecoder().decode(signatureBytes)) as BackupSignature;
  if (signature.scheme !== BACKUP_SIGNATURE_SCHEME) {
    throw new Error('Unsupported backup signature scheme');
  }
  const pinned = JSON.parse(options.signerKeyJson) as PinnedSignerKey;
  if (!pinned.publicKey) {
    throw new Error('Signer key file is missing its public key');
  }
  const signatureKeyId = String(signature.signerKeyId ?? '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signatureKeyId)) {
    throw new Error('Backup signature has an invalid signer key id');
  }
  if (String(signature.signedFields?.signerKeyId ?? '') !== signatureKeyId) {
    throw new Error('Backup signature signer key id does not match the signed fields');
  }
  if (pinned.keyId && pinned.keyId !== signatureKeyId) {
    throw new Error('Backup signature does not match the pinned signer key');
  }
  const verified = verifyBackupSignature(base64UrlToBytes(pinned.publicKey), signature.signature, {
    keyId: signature.signedFields.keyId,
    signerKeyId: signature.signedFields.signerKeyId,
    exportedAt: signature.signedFields.exportedAt,
    dbJsonHash: sha256Hex(dbBytes),
    archiveManifestHash: sha256Hex(manifestBytes),
    attachmentsHash: sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(
      Object.entries(files)
        .filter(([name]) => name.startsWith('attachments/'))
        .map(([name, bytes]) => ({ name, sha256Hex: sha256Hex(bytes) })),
    ))),
  }, resolveSignatureDsa(signature.alg));
  if (!verified) {
    throw new Error('Backup signature verification failed; the archive may be forged or tampered with');
  }
}

// Verifies signature.json against a signer public key for an already
// decrypted plaintext restore archive (db.json form).
export async function assertPlaintextRestoreSignature(
  files: Record<string, Uint8Array>,
  signerKeyJson: string,
): Promise<{ signerKeyId: string }> {
  const signatureBytes = files['signature.json'];
  if (!signatureBytes) {
    throw new Error('Backup archive is not signed; signed archives are required');
  }
  const manifestBytes = files['manifest.json'];
  const dbBytes = files['db.json'];
  if (!manifestBytes || !dbBytes) {
    throw new Error('Plaintext restore archive is missing manifest.json or db.json');
  }
  const signature = JSON.parse(new TextDecoder().decode(signatureBytes)) as BackupSignature;
  if (signature.scheme !== BACKUP_SIGNATURE_SCHEME) {
    throw new Error('Unsupported backup signature scheme');
  }
  const pinned = JSON.parse(signerKeyJson) as PinnedSignerKey;
  if (!pinned.publicKey) {
    throw new Error('Signer key file is missing its public key');
  }
  const signatureKeyId = String(signature.signerKeyId ?? '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signatureKeyId)) {
    throw new Error('Backup signature has an invalid signer key id');
  }
  if (String(signature.signedFields?.signerKeyId ?? '') !== signatureKeyId) {
    throw new Error('Backup signature signer key id does not match the signed fields');
  }
  if (pinned.keyId && pinned.keyId !== signatureKeyId) {
    throw new Error('Backup signature does not match the pinned signer key');
  }
  const verified = verifyBackupSignature(base64UrlToBytes(pinned.publicKey), signature.signature, {
    keyId: signature.signedFields.keyId,
    signerKeyId: signature.signedFields.signerKeyId,
    exportedAt: signature.signedFields.exportedAt,
    dbJsonHash: sha256Hex(dbBytes),
    archiveManifestHash: sha256Hex(manifestBytes),
    attachmentsHash: sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(
      Object.entries(files)
        .filter(([name]) => name.startsWith('attachments/'))
        .map(([name, bytes]) => ({ name, sha256Hex: sha256Hex(bytes) })),
    ))),
  }, resolveSignatureDsa(signature.alg));
  if (!verified) {
    throw new Error('Backup signature verification failed; the archive may be forged or tampered with');
  }
  return { signerKeyId: signature.signerKeyId };
}

export async function decryptBackupArchive(options: DecryptBackupOptions): Promise<DecryptBackupOutput> {
  assertZipMagic(options.backupFile);
  assertZipCentralDirectoryBounds(options.backupFile);
  const files = unzipSync(options.backupFile);
  assertBackupArchiveBounds(files);
  const encryptedDb = files['db.enc'];
  const manifestBytes = files['manifest.json'];
  if (!manifestBytes) throw new Error('Backup archive is missing manifest.json');
  if (!encryptedDb) throw new Error('Backup archive is missing db.enc (already restored?)');

  const parsedRecovery = parseRecoveryFile(options.recoveryFile);
  const recoveryKeys = await decryptRecoveryPrivateKeys(parsedRecovery, options.passphrase);
  let dbBytes: Uint8Array;
  let manifest: unknown;
  try {
    const decrypted = await decryptBackup({
      privateKey: recoveryKeys.mlkemPrivateKey,
      ecdhPrivateKey: recoveryKeys.ecdhPrivateKey,
      container: encryptedDb,
    });
    manifest = decrypted.manifest;
    if (decrypted.manifest.chunks.count !== decrypted.chunks.length) {
      throw new Error('Backup manifest chunk count mismatch');
    }
    for (let i = 0; i < decrypted.chunks.length; i += 1) {
      if (sha256Hex(decrypted.chunks[i]) !== decrypted.manifest.chunks.hashes[i]) {
        throw new Error(`Backup chunk ${i} failed hash verification`);
      }
    }
    // Bind the outer manifest.json to the encrypted container: an attacker who
    // swaps only the plaintext manifest.json (leaving db.enc intact) must fail.
    if (sha256Hex(manifestBytes) !== decrypted.manifest.archiveManifestHash) {
      throw new Error('Backup manifest does not match the encrypted database; archive was tampered with');
    }
    // Verify the source-authentication signature (Worker-held signer, Option A).
    const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    dbBytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of decrypted.chunks) {
      dbBytes.set(chunk, offset);
      offset += chunk.length;
    }
    await assertBackupArchiveSignature(files, dbBytes, manifestBytes, options);
  } finally {
    recoveryKeys.mlkemPrivateKey.fill(0);
    recoveryKeys.ecdhPrivateKey.fill(0);
  }

  const restoredFiles: Record<string, Uint8Array> = {
    'manifest.json': manifestBytes,
    'db.json': dbBytes,
    'signature.json': files['signature.json'],
  };
  for (const [name, bytes] of Object.entries(files)) {
    if (name === 'db.enc' || name === 'manifest.json' || name === 'signature.json') continue;
    restoredFiles[name] = bytes;
  }
  return { restoreArchive: zipSync(restoredFiles), manifest };
}

/**
 * fflate's unzipSync decompresses everything into memory, so the post-inflate
 * bounds check is too late for a malicious archive. Read the ZIP central
 * directory first (stored uncompressed at the end of the file) and reject
 * archives whose declared uncompressed total or entry count exceed the limits.
 */
function assertZipCentralDirectoryBounds(zip: Uint8Array): void {
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  // End of central directory record: 22 bytes + up to 64 KiB comment.
  const minEocdOffset = Math.max(0, zip.byteLength - 22 - 0xffff);
  let eocd = -1;
  for (let offset = zip.byteLength - 22; offset >= minEocdOffset; offset -= 1) {
    if (view.getUint32(offset, true) === 0x06054b50) { eocd = offset; break; }
  }
  if (eocd < 0) throw new Error('Invalid backup archive: ZIP end record not found');
  const entryCount = view.getUint16(eocd + 10, true);
  const centralDirectorySize = view.getUint32(eocd + 12, true);
  const centralDirectoryOffset = view.getUint32(eocd + 16, true);
  if (entryCount === 0xffff || centralDirectorySize === 0xffffffff || centralDirectoryOffset === 0xffffffff) {
    throw new Error('Backup archive uses ZIP64 metadata and exceeds the current restore limit');
  }
  if (entryCount > CLI_MAX_BACKUP_ENTRY_COUNT) {
    throw new Error('Backup archive contains too many files');
  }
  if (centralDirectoryOffset + centralDirectorySize > zip.byteLength) {
    throw new Error('Invalid backup archive: central directory is out of bounds');
  }
  let totalUncompressed = 0;
  let offset = centralDirectoryOffset;
  for (let index = 0; index < entryCount; index += 1) {
    if (offset + 46 > zip.byteLength || view.getUint32(offset, true) !== 0x02014b50) {
      throw new Error('Invalid backup archive: malformed central directory');
    }
    const uncompressedSize = view.getUint32(offset + 24, true);
    if (uncompressedSize === 0xffffffff) {
      throw new Error('Backup archive uses ZIP64 metadata and exceeds the current restore limit');
    }
    totalUncompressed += uncompressedSize;
    if (totalUncompressed > CLI_MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive expands beyond the current restore limit');
    }
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    offset += 46 + nameLength + extraLength + commentLength;
  }
}

async function readHidden(prompt: string): Promise<string> {
  const { stdin, stdout } = process;
  if (!stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const chunk of stdin) chunks.push(chunk as Buffer);
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  }
  stdout.write(prompt);
  return new Promise<string>((resolve, reject) => {
    const chars: string[] = [];
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const onData = (data: string) => {
      for (const char of data) {
        if (char === '\r' || char === '\n') {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.off('data', onData);
          stdout.write('\n');
          resolve(chars.join(''));
          return;
        }
        if (char === '\u0003') {
          stdin.setRawMode(false);
          stdin.pause();
          stdout.write('\n');
          reject(new Error('Cancelled'));
          return;
        }
        if (char === '\u007f' || char === '\b') {
          chars.pop();
          continue;
        }
        chars.push(char);
      }
    };
    stdin.on('data', onData);
  });
}

async function main(): Promise<void> {
  const { command, options } = parseArgs(process.argv.slice(2));
  if (command === 'keygen') {
    const outDir = options.get('out-dir');
    if (!outDir) throw new Error('--out-dir is required');
    const passphrase = await readHidden('Recovery passphrase (hidden): ');
    const confirm = await readHidden('Confirm passphrase: ');
    if (passphrase !== confirm) throw new Error('Passphrases do not match');
    const result = await keygen({ outDir, passphrase });
    console.log(`Recovery key written to ${outDir}`);
    console.log(`Fingerprint: ${result.fingerprint}`);
    console.log('Import backup-public.json in Bitkey and store backup-private.bitkey offline.');
    return;
  }
  if (command === 'verify' || command === 'export-public') {
    const recoveryPath = options.get('recovery-file');
    if (!recoveryPath) throw new Error('--recovery-file is required');
    const passphrase = await readHidden('Recovery passphrase (hidden): ');
    const result = await verifyRecovery(new TextDecoder().decode(readBoundedFile(recoveryPath, MAX_LOCAL_RECOVERY_FILE_BYTES)), passphrase);
    const outFile = options.get('out-file');
    if (outFile) writeFileSync(outFile, result.publicKeyJson);
    console.log(`Key fingerprint: ${result.keyId}`);
    if (!outFile) console.log(result.publicKeyJson);
    return;
  }
  if (command === 'decrypt') {
    const backupPath = options.get('backup-file');
    const recoveryPath = options.get('recovery-file');
    const outDir = options.get('out-dir');
    if (!backupPath || !recoveryPath || !outDir) throw new Error('--backup-file, --recovery-file and --out-dir are required');
    const signerKeyPath = options.get('signer-key');
    const passphrase = await readHidden('Recovery passphrase (hidden): ');
    // Bounded reads: a huge file must not be buffered in memory, and the size
    // check must apply to the same opened file that is read.
    const backupBytes = readBoundedFile(backupPath, MAX_LOCAL_BACKUP_BYTES);
    const recoveryFile = new TextDecoder().decode(readBoundedFile(recoveryPath, MAX_LOCAL_RECOVERY_FILE_BYTES));
    const signerKeyJson = signerKeyPath
      ? new TextDecoder().decode(readBoundedFile(signerKeyPath, MAX_LOCAL_SIGNER_KEY_BYTES))
      : undefined;
    const result = await decryptBackupArchive({
      backupFile: backupBytes,
      recoveryFile,
      passphrase,
      signerKeyJson,
    });
    mkdirSync(outDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const outFile = join(outDir, `bitkey-restore-${stamp}.zip`);
    writeFileSync(outFile, result.restoreArchive);
    console.log(`Decrypted restore archive written to ${outFile}`);
    console.log('Import it in Bitkey: Administration settings, Backup, Restore backup.');
    return;
  }
  console.log('Commands: keygen | verify | export-public | decrypt');
  console.log('Run with --help-style options: keygen --out-dir DIR, verify --recovery-file FILE,');
  console.log('export-public --recovery-file FILE --out-file FILE,');
  console.log('decrypt --backup-file FILE --recovery-file FILE --out-dir DIR --signer-key FILE');
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('bitkey-recovery.ts')) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
