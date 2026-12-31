/*
 * Bitkey recovery CLI (PowerShell-friendly).
 *
 * The Worker only holds the backup public key. Restoring a Backup V4 archive
 * requires this CLI (or the Web Vault recovery page), because the recovery
 * private key never leaves the user's device.
 *
 * Usage (run in a repository checkout after `npm ci`; --no-install keeps
 * npx on the pinned local tsx instead of fetching an unpinned copy):
 *   npm ci
 *   npx --no-install tsx scripts/bitkey-recovery.ts keygen --out-dir $HOME\BitkeyRecovery
 *     (refuses to overwrite an existing recovery file; pass --force-overwrite
 *      only when you deliberately retire the old key)
 *   npx --no-install tsx scripts/bitkey-recovery.ts verify --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey
 *   npx --no-install tsx scripts/bitkey-recovery.ts decrypt --backup-file .\bitkey_backup_xxx.zip --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey --signer-key $HOME\BitkeyRecovery\backup-signer-public.json --out-dir .\restored
 *   External-attachment archives (attachmentStorage: external, blobs on
 *   the backup destination): add --external-blobs-dir DIR where DIR is
 *   the downloaded destination folder containing attachments/<cipher>/<id>
 *   blobs; each blob is size/SHA-256 verified against the signed
 *   manifest and merged into the restore archive. Without it the
 *   decrypted archive alone does NOT contain the attachments: import
 *   it with that destination selected so the server fetches the blobs,
 *   which is also the only path when the merged archive would exceed
 *   the 64 MiB local import limit.
 *
 * Registration imports the recovery file itself (Backup center ->
 * Backup Recovery Key -> Register an existing recovery key, select
 * backup-private.bitkey and enter its passphrase); a bare public key
 * (backup-public.json) cannot register and must not be pasted anywhere.
 */
import { createHash } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, constants as fsConstants, existsSync, fstatSync, ftruncateSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, realpathSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { zipSync } from 'fflate';
import { unzipSyncCapped } from '../shared/zip-capped.js';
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
import { validateRecoveryPassphrase, RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH } from '../src/crypto/backup-v4/passphrase-policy.js';
import {
  verifyBackupSignature, verifyBackupDualSignatureMlDsa, verifyBackupDualSignatureSlh,
  buildAttachmentsDigestInput, resolveSignatureDsa, normalizeBackupSlh,
  BACKUP_SIGNATURE_SCHEME, BACKUP_SIGNATURE_SCHEME_V5, BACKUP_SIGNATURE_SUITE, BACKUP_SLH_ALG,
  type BackupSignature,
} from '../src/crypto/backup-signing.js';
import { base64UrlToBytes } from '../src/crypto/backup-v4/base64.js';
// Shared with the server export/restore path: the db.enc cap is the
// db.json limit plus the V4 container overhead formula, defined once in
// backup-v4.ts. A private CLI copy (formerly db.json limit + 28 B)
// rejected near-limit backups the server itself had exported.
import { MAX_BACKUP_DB_ENC_BYTES } from '../src/services/backup-v4.js';
import { assertManifestAttachmentBlobsShape } from '../shared/backup-schema.js';
import { isBackupInnerContainer } from '../src/services/backup-inner-crypto.js';

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

const BOOLEAN_FLAGS = new Set(['force-overwrite']);

// deep1320: per-command option whitelist; unknown commands/options
// fail nonzero instead of being silently ignored.
const COMMAND_OPTIONS: Record<string, ReadonlySet<string>> = {
  keygen: new Set(['out-dir', 'force-overwrite']),
  verify: new Set(['recovery-file', 'out-file']),
  'export-public': new Set(['recovery-file', 'out-file']),
  decrypt: new Set(['backup-file', 'recovery-file', 'out-dir', 'signer-key', 'external-blobs-dir']),
};

function parseArgs(argv: string[]): { command: string; options: Map<string, string> } {
  const [command = '', ...rest] = argv;
  const options = new Map<string, string>();
  const allowed = COMMAND_OPTIONS[command];
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (!arg.startsWith('--')) throw new Error(`Unexpected argument: ${arg}`);
    const name = arg.slice(2);
    if (allowed && !allowed.has(name)) {
      throw new Error(`Unknown option --${name} for command ${command}`);
    }
    // deep1560: a repeated option is an error, never last-wins — a
    // duplicated --out-dir/--recovery-file must not silently redirect
    // a key or a restore.
    if (options.has(name)) {
      throw new Error(`Duplicate option --${name} for command ${command}`);
    }
    if (BOOLEAN_FLAGS.has(name)) {
      options.set(name, 'true');
      continue;
    }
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
  /**
   * Deliberately replace an existing recovery file in outDir. Without this,
   * keygen refuses to touch a directory that already holds one: overwriting
   * backup-private.bitkey destroys the only key that can decrypt backups
   * made to the previously registered public key.
   */
  forceOverwrite?: boolean;
}

const KEYGEN_FILES = ['backup-private.bitkey', 'backup-public.json', 'fingerprint.txt'] as const;

function assertKeygenTargetsAbsent(outDir: string, forceOverwrite: boolean): void {
  if (forceOverwrite) return;
  const existing = KEYGEN_FILES.filter((name) => existsSync(join(outDir, name)));
  if (existing.length > 0) {
    throw new Error(
      `Refusing to overwrite existing recovery file(s) in ${outDir}: ${existing.join(', ')}. ` +
        'Overwriting backup-private.bitkey would destroy the only key that can decrypt backups ' +
        'made to the previously registered public key. Use a new --out-dir, or pass ' +
        '--force-overwrite only if you deliberately retire the old key.'
    );
  }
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
  assertKeygenTargetsAbsent(options.outDir, options.forceOverwrite === true);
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
    mkdirSync(options.outDir, { recursive: true, mode: 0o700 });
    // deep1440: write each file to a temp name in the same directory
    // and rename over the target, so a crash mid-write never leaves a
    // truncated recovery file. Under --force-overwrite a symlinked
    // target is refused outright: following it would write the new
    // private key wherever the link points. (POSIX modes are largely
    // ignored on Windows; keep the directory itself private there.)
    const writeAtomic = (name: string, contents: string | Buffer, mode?: number): void => {
      const target = join(options.outDir, name);
      if (options.forceOverwrite) {
        try {
          if (lstatSync(target).isSymbolicLink()) {
            throw new Error(`Refusing to overwrite symlinked file: ${target}`);
          }
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        }
      } else if (existsSync(target)) {
        throw new Error(`Refusing to overwrite existing file: ${target}`);
      }
      const temp = join(options.outDir, `.${name}.tmp-${process.pid}-${Math.random().toString(36).slice(2)}`);
      try {
        writeFileSync(temp, contents, { mode: mode ?? 0o644, flag: 'wx' });
        if (mode) chmodSync(temp, mode);
        // deep3240: fsync before rename (best effort — some
        // filesystems/platforms refuse), so a crash cannot leave a
        // renamed-but-empty recovery file.
        try {
          const fd = openSync(temp, 'r');
          try { fsyncSync(fd); } finally { closeSync(fd); }
        } catch { /* best effort */ }
        renameSync(temp, target);
      } catch (error) {
        try { unlinkSync(temp); } catch { /* already gone */ }
        throw error;
      }
    };
    // deep23040: snapshot the old contents (force-overwrite) BEFORE
    // writing anything, and roll back already-written files on any
    // write failure — a half-replaced set (new public/fingerprint,
    // old private, or vice versa) must never be left behind.
    // Symlinked targets are not read (writeAtomic refuses them);
    // a non-regular target fails here, before any write.
    const previous = new Map<string, { contents: Buffer; mode: number } | null>();
    for (const name of KEYGEN_FILES) {
      const target = join(options.outDir, name);
      // CodeQL js/file-system-race (#163): no path-based check before
      // the open — an lstat gate followed by openSync(target) is the
      // check/use shape itself. Open directly with O_NOFOLLOW (a
      // symlinked target fails ELOOP, snapshot stays null and
      // writeAtomic refuses it later) and take type/mode/contents
      // from fstat/read on that same descriptor.
      let fd: number;
      try {
        fd = openSync(
          target,
          fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (fsConstants.O_NOFOLLOW ?? 0)
        );
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'ENOENT' || code === 'ELOOP' || code === 'ENXIO') {
          previous.set(name, null);
          continue;
        }
        throw error;
      }
      try {
        const fdStat = fstatSync(fd);
        if (!fdStat.isFile()) {
          previous.set(name, null);
          continue;
        }
        previous.set(name, { contents: readFileSync(fd), mode: fdStat.mode & 0o777 });
      } finally {
        closeSync(fd);
      }
    }
    const written: string[] = [];
    const writeTracked = (name: string, contents: string, mode?: number): void => {
      writeAtomic(name, contents, mode);
      written.push(name);
    };
    try {
      // deep3240: private recovery file LAST — a crash mid-keygen
      // leaves only public artifacts, never a private key whose
      // public half/fingerprint were never written (or vice versa a
      // registered public key with no recovery file is impossible to
      // mistake for complete).
      writeTracked('backup-public.json', exported.json);
      writeTracked('fingerprint.txt', keyId + '\n');
      writeTracked('backup-private.bitkey', serializeRecoveryFile(recoveryFile), 0o600);
    } catch (error) {
      const rollbackErrors: string[] = [];
      for (const name of written.reverse()) {
        const old = previous.get(name);
        try {
          if (old) {
            // Restore through the same atomic rename; the target is
            // the file just written (never a symlink).
            const temp = join(options.outDir, `.${name}.tmp-${process.pid}-${Math.random().toString(36).slice(2)}`);
            try {
              writeFileSync(temp, old.contents, { mode: old.mode, flag: 'wx' });
              chmodSync(temp, old.mode);
              renameSync(temp, join(options.outDir, name));
            } catch (rollbackError) {
              try { unlinkSync(temp); } catch { /* already gone */ }
              throw rollbackError;
            }
          } else {
            unlinkSync(join(options.outDir, name));
          }
        } catch (rollbackError) {
          rollbackErrors.push(
            `${name}: ${rollbackError instanceof Error ? rollbackError.message : String(rollbackError)}`);
        }
      }
      if (rollbackErrors.length) {
        throw new Error(
          `${error instanceof Error ? error.message : String(error)} ` +
          `(rollback incomplete: ${rollbackErrors.join('; ')})`);
      }
      throw error;
    }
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
  /**
   * External attachment blobs downloaded from the backup destination,
   * keyed by blobName (<cipherId>/<attachmentId>). Required to merge
   * an external-attachment archive into a self-contained restore
   * archive; verified against the signed manifest before merging.
   */
  externalBlobs?: Map<string, Uint8Array>;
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
  /** True when attachments live as external blobs on the destination. */
  externalAttachments: boolean;
  /** External blobs declared by the signed manifest. */
  externalBlobCount: number;
  /** True when external blobs were verified and merged inline. */
  mergedExternalBlobs: boolean;
  /**
   * True when restoreArchive can be imported by itself: inline
   * archive, or external archive with every blob merged and the
   * merged size within the 64 MiB local import limit. False means
   * import with the destination selected (server fetches blobs).
   */
  importableAlone: boolean;
  warnings: string[];
}

/**
 * Decrypt a Backup V4 archive and produce a plaintext restore archive that the
 * Bitkey import endpoint accepts.
 */
// Resource bounds that mirror the server-side import limits, so a malicious or
// corrupt archive cannot exhaust the local process's memory during restore.
const CLI_MAX_BACKUP_ENTRY_COUNT = 10_000;
const CLI_MAX_BACKUP_EXTRACTED_BYTES = 64 * 1024 * 1024;
// A manifest listing 10k attachment blobs is ~2 MiB; 16 MiB is ample.
const CLI_MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
// deep3240: signature.json is a small envelope (server caps it at 1 MiB too).
const CLI_MAX_SIGNATURE_BYTES = 1024 * 1024;
// db.enc cap: MAX_BACKUP_DB_ENC_BYTES imported from backup-v4.ts (shared
// formula with the server), not a CLI-private number.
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
  // deep4560 (CodeQL #143): open first, then fstat the descriptor.
  // O_NONBLOCK where available (absent on Windows) keeps opening a
  // FIFO from blocking until a writer appears; the fstat below then
  // rejects non-regular files. No path-based check precedes the open,
  // so there is no check/use race on the pathname.
  const fd = openSync(filePath, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0));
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

// deep25440: external blobs are read from a downloaded destination
// folder BEFORE the archive signature is verified. A symlinked blob
// (or symlinked intermediate directory) would make the CLI read an
// arbitrary local file into the merge; the manifest hash check would
// reject it later, but the read itself must not follow links out of
// the folder the user pointed at. The --external-blobs-dir itself may
// be a symlink (the user's own choice); nothing below it may be.
// O_NOFOLLOW closes the final-component race where available.
export function readExternalBlobFile(
  externalBlobsDir: string,
  blobName: string,
  maxBytes: number
): Buffer | null {
  const layouts = [['attachments', ...blobName.split('/')], blobName.split('/')];
  for (const segments of layouts) {
    let current = externalBlobsDir;
    let usable = true;
    // Intermediate segments only: lstat gates each directory level
    // against symlink traversal. The final segment is opened
    // directly below (O_NOFOLLOW) with no preceding path check —
    // lstat-then-open on the same pathname is the
    // js/file-system-race check/use shape (alert #163 class).
    for (let i = 0; i < segments.length - 1; i += 1) {
      current = join(current, segments[i]);
      let stat;
      try {
        stat = lstatSync(current);
      } catch {
        usable = false;
        break;
      }
      if (stat.isSymbolicLink()) {
        throw new Error(`External attachment blob path is a symbolic link, refusing to follow it: ${current}`);
      }
      if (!stat.isDirectory()) {
        usable = false;
        break;
      }
    }
    if (!usable) continue;
    current = join(current, segments[segments.length - 1]);
    let fd: number;
    try {
      fd = openSync(
        current,
        fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (fsConstants.O_NOFOLLOW ?? 0)
      );
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ELOOP') {
        throw new Error(`External attachment blob path is a symbolic link, refusing to follow it: ${current}`);
      }
      if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'ENXIO') continue;
      throw error;
    }
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile()) continue;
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
          throw new Error(`File grew beyond the limit while reading (${maxBytes} bytes): ${current}`);
        }
        chunks.push(chunk.subarray(0, read));
      }
      return Buffer.concat(chunks);
    } finally {
      closeSync(fd);
    }
  }
  return null;
}

/**
 * Inflate-time filter caps for both CLI unzip call sites. The
 * central-directory precheck bounds declared sizes, but the filter
 * is the last gate before bytes actually inflate: duplicate names
 * (second manifest/db.enc smuggling), entry count, total and
 * per-entry declared sizes are all refused here too, so neither
 * call site can inflate past the caps even if a precheck is
 * skipped or the directory disagrees with the local headers.
 * `only` restricts inflation to one entry name (manifest pre-read);
 * non-matching entries still count toward duplicate/count checks.
 */
export function cliBackupUnzipFilter(
  only?: string,
): (file: { name: string; originalSize: number }) => boolean {
  const seen = new Set<string>();
  let count = 0;
  let total = 0;
  return (file) => {
    if (seen.has(file.name)) {
      throw new Error(`Backup archive contains a duplicate file name: ${file.name}`);
    }
    seen.add(file.name);
    count += 1;
    if (count > CLI_MAX_BACKUP_ENTRY_COUNT) {
      throw new Error('Backup archive contains too many files');
    }
    if (file.name === 'db.enc' && file.originalSize > MAX_BACKUP_DB_ENC_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (file.name === 'manifest.json' && file.originalSize > CLI_MAX_MANIFEST_BYTES) {
      throw new Error('Backup archive manifest is too large');
    }
    if (file.name === 'signature.json' && file.originalSize > CLI_MAX_SIGNATURE_BYTES) {
      throw new Error('Backup archive signature is too large');
    }
    if (only !== undefined && file.name !== only) return false;
    total += file.originalSize;
    if (total > CLI_MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive expands beyond the current restore limit');
    }
    return true;
  };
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
    if (name === 'db.enc' && bytes.byteLength > MAX_BACKUP_DB_ENC_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (name === 'signature.json' && bytes.byteLength > CLI_MAX_SIGNATURE_BYTES) {
      throw new Error('Backup archive signature is too large');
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
  /** base64url ML-DSA-87 public key, exported from the admin backup settings. */
  publicKey?: string;
  /** SLH-DSA leg (dual signature), exported alongside the ML-DSA leg. */
  slhKeyId?: string;
  slhPublicKey?: string;
  slhAlg?: string;
}


interface ArchiveManifestShape {
  attachmentStorage?: unknown;
  attachmentBlobs?: Array<{ blobName?: unknown; sizeBytes?: unknown; sha256Hex?: unknown }>;
  skippedPendingAttachments?: unknown;
  skippedInvalidAttachments?: unknown;
  includes?: { attachments?: unknown } | null;
  innerEncryption?: unknown;
  sizeWarnings?: unknown;
}

function parseArchiveManifest(manifestBytes: Uint8Array): ArchiveManifestShape {
  let manifest: ArchiveManifestShape;
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as ArchiveManifestShape;
  } catch {
    throw new Error('Backup archive manifest is malformed');
  }
  // deep1440: duplicate top-level keys refused; exportedAt capped.
  const text = new TextDecoder().decode(manifestBytes);
  const seen = new Set<string>();
  let depth = 0; let inString = false; let escaped = false; let stringStart = -1;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') {
        inString = false;
        if (depth === 1 && stringStart >= 0) {
          let j = i + 1;
          while (j < text.length && /\s/.test(text[j])) j += 1;
          if (text[j] === ':') {
            // deep1800: compare the JSON-decoded key, so an escaped
            // spelling ("\u0065xportedAt") cannot duplicate a plain one.
            let key = text.slice(stringStart + 1, i);
            try { key = JSON.parse(text.slice(stringStart, i + 1)) as string; } catch { /* raw */ }
            if (seen.has(key)) throw new Error('Backup archive manifest has duplicate keys');
            seen.add(key);
          }
        }
        stringStart = -1;
      }
      continue;
    }
    if (char === '"') { inString = true; stringStart = i; }
    else if (char === '{' || char === '[') depth += 1;
    else if (char === '}' || char === ']') depth -= 1;
  }
  const exportedAt = (manifest as { exportedAt?: unknown }).exportedAt;
  if (exportedAt !== undefined && (typeof exportedAt !== 'string' || exportedAt.length > 64)) {
    throw new Error('Backup archive manifest exportedAt is invalid');
  }
  assertManifestAttachmentBlobsShape(manifest);
  return manifest;
}

/**
 * attachmentsHash candidates mirroring the server (deep360 MH2):
 * external archives bind the hash to the signed manifest's blob
 * entries (new exports) or to the empty inline set (legacy exports,
 * safe only because inline blobs are checked against the manifest
 * hashes); inline archives bind the inline files themselves.
 */
function attachmentsHashCandidates(
  files: Record<string, Uint8Array>,
  manifest: ArchiveManifestShape
): string[] {
  const inlineEntries = Object.entries(files)
    .filter(([name]) => name.startsWith('attachments/'))
    .map(([name, bytes]) => ({ name, sha256Hex: sha256Hex(bytes) }));
  if (manifest.attachmentStorage !== 'external') {
    return [sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(inlineEntries)))];
  }
  const manifestByName = new Map<string, { sizeBytes: number; sha256Hex?: string }>();
  const manifestEntries: Array<{ name: string; sha256Hex: string }> = [];
  for (const blob of manifest.attachmentBlobs || []) {
    const blobName = String(blob?.blobName || '').trim();
    if (!blobName) continue;
    const entryName = `attachments/${blobName}.bin`;
    const blobSha = typeof blob.sha256Hex === 'string' ? blob.sha256Hex.trim().toLowerCase() : undefined;
    manifestByName.set(entryName, { sizeBytes: Number(blob.sizeBytes) || 0, ...(blobSha ? { sha256Hex: blobSha } : {}) });
    if (blobSha) manifestEntries.push({ name: entryName, sha256Hex: blobSha });
  }
  for (const entry of inlineEntries) {
    const declared = manifestByName.get(entry.name);
    if (!declared) {
      throw new Error(`Backup archive contains an attachment not declared in the signed manifest: ${entry.name}`);
    }
    if (files[entry.name].byteLength !== declared.sizeBytes) {
      throw new Error(`Backup attachment size does not match the signed manifest: ${entry.name}`);
    }
    if (declared.sha256Hex && entry.sha256Hex !== declared.sha256Hex) {
      throw new Error(`Backup attachment content does not match the signed manifest: ${entry.name}`);
    }
  }
  const candidates: string[] = [];
  if (manifestEntries.length) {
    candidates.push(sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(manifestEntries))));
  }
  candidates.push(sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput([]))));
  return candidates;
}

function verifyArchiveSignatureWithCandidates(
  pinnedPublicKey: string,
  pinnedSlhPublicKey: string | null,
  signature: BackupSignature,
  baseFields: { keyId: string; signerKeyId: string; exportedAt: string; dbJsonHash: string; archiveManifestHash: string },
  candidates: string[]
): boolean {
  // Both legs verify against the SAME candidate (same
  // attachmentsHash); dual archives require both legs (AND).
  return candidates.some((attachmentsHash) => {
    if (signature.scheme === BACKUP_SIGNATURE_SCHEME_V5) {
      const signedFields = {
        ...baseFields,
        attachmentsHash,
        signatureSuite: signature.signedFields.signatureSuite,
        slhSignerKeyId: signature.signedFields.slhSignerKeyId,
      };
      return !!pinnedSlhPublicKey
        && !!signature.secondSignature
        && verifyBackupDualSignatureMlDsa(
          base64UrlToBytes(pinnedPublicKey), signature.signature, signedFields)
        && verifyBackupDualSignatureSlh(
          base64UrlToBytes(pinnedSlhPublicKey), signature.secondSignature.signature, signedFields);
    }
    return verifyBackupSignature(
      base64UrlToBytes(pinnedPublicKey), signature.signature,
      { ...baseFields, attachmentsHash }, resolveSignatureDsa(signature.alg));
  });
}

/**
 * Scheme dispatch mirror of the server check: legacy v4 single
 * ML-DSA, or v5 dual (exact suite, both legs, strict shapes).
 * Returns the SLH signer key id for v5, null for v4.
 */
function assertSignatureScheme(signature: BackupSignature): string | null {
  const fields = signature?.signedFields;
  if (!fields || typeof fields !== 'object') {
    throw new Error('Unsupported backup signature scheme');
  }
  if (signature.scheme === BACKUP_SIGNATURE_SCHEME) {
    if (signature.secondSignature !== undefined
        || fields.signatureSuite !== undefined
        || fields.slhSignerKeyId !== undefined) {
      throw new Error('Unsupported backup signature scheme');
    }
    return null;
  }
  if (signature.scheme !== BACKUP_SIGNATURE_SCHEME_V5
      || resolveSignatureDsa(signature.alg) !== 'ML-DSA-87'
      || fields.signatureSuite !== BACKUP_SIGNATURE_SUITE
      || !signature.secondSignature
      || normalizeBackupSlh(signature.secondSignature.alg) !== BACKUP_SLH_ALG
      || !/^[0-9a-f]{64}$/i.test(String(signature.secondSignature.signerKeyId || ''))
      || String(fields.slhSignerKeyId ?? '') !== String(signature.secondSignature.signerKeyId)
      || !String(signature.secondSignature.signature || '').trim()
      || !/^[0-9a-f]{64}$/i.test(String(fields.keyId ?? ''))
      || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(String(fields.exportedAt ?? ''))) {
    throw new Error('Unsupported backup signature scheme');
  }
  return String(signature.secondSignature.signerKeyId);
}

function assertPinnedSlhSigner(pinned: PinnedSignerKey, slhSignatureKeyId: string): string {
  if (!pinned.slhPublicKey || !pinned.slhKeyId) {
    throw new Error(
      'This archive is dual-signed (ML-DSA-87 + SLH-DSA-SHA2-256f) but the signer key file '
      + 'has no SLH-DSA leg; re-export the signer public keys from the backup center '
      + 'and pass the new file via --signer-key');
  }
  if (pinned.slhAlg !== undefined && normalizeBackupSlh(pinned.slhAlg) !== BACKUP_SLH_ALG) {
    throw new Error('Signer key file SLH-DSA algorithm is not SLH-DSA-SHA2-256f');
  }
  const pinnedKeyId = String(pinned.slhKeyId).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pinnedKeyId)) {
    throw new Error('Signer key file is missing its SLH-DSA keyId; re-export the signer public keys');
  }
  let fingerprint: string;
  try {
    fingerprint = sha256Hex(base64UrlToBytes(pinned.slhPublicKey));
  } catch {
    throw new Error('Signer key file SLH-DSA public key is not valid base64url');
  }
  if (fingerprint !== pinnedKeyId) {
    throw new Error('Signer key file SLH-DSA keyId does not match its public key fingerprint');
  }
  if (pinnedKeyId !== slhSignatureKeyId.toLowerCase()) {
    throw new Error('Backup SLH-DSA signature does not match the pinned signer key');
  }
  return pinned.slhPublicKey;
}

// deep1680: the pinned signer file must carry its keyId, and that
// keyId must recompute from the pinned public key itself
// (sha256 of the raw ML-DSA public key, same derivation the server
// uses). Previously keyId was optional and never bound to the key,
// so a swapped publicKey with a stale/absent keyId verified against
// whatever key was in the file.
function assertPinnedSigner(pinned: PinnedSignerKey, signatureKeyId: string): string {
  if (!pinned.publicKey) {
    throw new Error('Signer key file is missing its public key');
  }
  const pinnedKeyId = String(pinned.keyId ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pinnedKeyId)) {
    throw new Error('Signer key file is missing its keyId; re-export the signer public key');
  }
  let fingerprint: string;
  try {
    fingerprint = sha256Hex(base64UrlToBytes(pinned.publicKey));
  } catch {
    throw new Error('Signer key file public key is not valid base64url');
  }
  if (fingerprint !== pinnedKeyId) {
    throw new Error('Signer key file keyId does not match its public key fingerprint');
  }
  if (pinnedKeyId !== signatureKeyId.toLowerCase()) {
    throw new Error('Backup signature does not match the pinned signer key');
  }
  return pinned.publicKey;
}

// deep3600: mirror the server's deep3480 signedFields shape check.
// keyId/exportedAt feed the space-joined signing input, so pin their
// shapes (hex64 / ISO-Z) before verification; empty values keep the
// server's leniency so archives the server accepts are not refused
// here, and signature verification still decides their validity.
function assertSignedFieldsShape(signature: BackupSignature): void {
  const signedKeyId = String(signature.signedFields?.keyId ?? '');
  if (signedKeyId && !/^[0-9a-f]{64}$/i.test(signedKeyId)) {
    throw new Error('Backup signature has an invalid signed key id');
  }
  const signedExportedAt = String(signature.signedFields?.exportedAt ?? '');
  if (signedExportedAt && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(signedExportedAt)) {
    throw new Error('Backup signature has an invalid signed exportedAt');
  }
}

async function assertBackupArchiveSignature(
  files: Record<string, Uint8Array>,
  dbBytes: Uint8Array,
  manifestBytes: Uint8Array,
  options: DecryptBackupOptions,
): Promise<string | null> {
  const signatureBytes = files['signature.json'];
  if (!signatureBytes) {
    throw new Error('Backup archive is not signed; signed archives are required');
  }
  if (signatureBytes.byteLength > CLI_MAX_SIGNATURE_BYTES) {
    throw new Error('Backup archive signature is too large');
  }
  if (!options.signerKeyJson) {
    throw new Error('Backup archive is signed but no signer key was provided; pass --signer-key <file>');
  }
  const signature = JSON.parse(new TextDecoder().decode(signatureBytes)) as BackupSignature;
  const slhSignatureKeyId = assertSignatureScheme(signature);
  const pinned = JSON.parse(options.signerKeyJson) as PinnedSignerKey;
  const signatureKeyId = String(signature.signerKeyId ?? '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signatureKeyId)) {
    throw new Error('Backup signature has an invalid signer key id');
  }
  if (String(signature.signedFields?.signerKeyId ?? '') !== signatureKeyId) {
    throw new Error('Backup signature signer key id does not match the signed fields');
  }
  assertSignedFieldsShape(signature);
  const pinnedPublicKey = assertPinnedSigner(pinned, signatureKeyId);
  const pinnedSlhPublicKey = slhSignatureKeyId
    ? assertPinnedSlhSigner(pinned, slhSignatureKeyId) : null;
  const verified = verifyArchiveSignatureWithCandidates(
    pinnedPublicKey, pinnedSlhPublicKey, signature,
    {
      keyId: signature.signedFields.keyId,
      signerKeyId: signature.signedFields.signerKeyId,
      exportedAt: signature.signedFields.exportedAt,
      dbJsonHash: sha256Hex(dbBytes),
      archiveManifestHash: sha256Hex(manifestBytes),
    },
    attachmentsHashCandidates(files, parseArchiveManifest(manifestBytes)));
  if (!verified) {
    throw new Error('Backup signature verification failed; the archive may be forged or tampered with');
  }
  // BK-01 (strict): legacy single-signature archives are refused
  // outright, whatever legs the signer key file carries — same
  // policy as the server. Old single-signed backups must be
  // replaced with fresh dual-signed ones.
  if (!slhSignatureKeyId) {
    throw new Error(
      'Legacy single-signature (v4) backup archive refused: only '
      + 'dual-signed (ML-DSA-87 + SLH-DSA, v5) archives are '
      + 'accepted. Take a fresh dual-signed backup and decrypt '
      + 'that instead.');
  }
  return null;
}

// Verifies signature.json against a signer public key for an already
// decrypted plaintext restore archive (db.json form).
export async function assertPlaintextRestoreSignature(
  files: Record<string, Uint8Array>,
  signerKeyJson: string,
): Promise<{ signerKeyId: string; warning: string | null }> {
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
  const slhSignatureKeyId = assertSignatureScheme(signature);
  const pinned = JSON.parse(signerKeyJson) as PinnedSignerKey;
  const signatureKeyId = String(signature.signerKeyId ?? '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signatureKeyId)) {
    throw new Error('Backup signature has an invalid signer key id');
  }
  if (String(signature.signedFields?.signerKeyId ?? '') !== signatureKeyId) {
    throw new Error('Backup signature signer key id does not match the signed fields');
  }
  assertSignedFieldsShape(signature);
  const pinnedPublicKey = assertPinnedSigner(pinned, signatureKeyId);
  const pinnedSlhPublicKey = slhSignatureKeyId
    ? assertPinnedSlhSigner(pinned, slhSignatureKeyId) : null;
  const verified = verifyArchiveSignatureWithCandidates(
    pinnedPublicKey, pinnedSlhPublicKey, signature,
    {
      keyId: signature.signedFields.keyId,
      signerKeyId: signature.signedFields.signerKeyId,
      exportedAt: signature.signedFields.exportedAt,
      dbJsonHash: sha256Hex(dbBytes),
      archiveManifestHash: sha256Hex(manifestBytes),
    },
    attachmentsHashCandidates(files, parseArchiveManifest(manifestBytes)));
  if (!verified) {
    throw new Error('Backup signature verification failed; the archive may be forged or tampered with');
  }
  // BK-01 (strict): same policy as the server and the decrypt
  // path above.
  if (!slhSignatureKeyId) {
    throw new Error(
      'Legacy single-signature (v4) backup archive refused: only '
      + 'dual-signed (ML-DSA-87 + SLH-DSA, v5) archives are '
      + 'accepted. Take a fresh dual-signed backup and restore '
      + 'that instead.');
  }
  return { signerKeyId: signature.signerKeyId, warning: null };
}


/**
 * Export-time completeness warnings recorded in the signed manifest.
 * deep5280: surface the pending-attachment skip — decrypting such
 * an archive silently presented an incomplete backup as whole.
 * deep18240: likewise surface a missing inner encryption layer;
 * the filter used to drop that warning, so a single-layer archive
 * decrypted with no hint that restoring it uploads plaintext.
 * `innerLayer` is the ground truth from the decrypted payload (not
 * the manifest claim): warn exactly when no inner container was
 * present, preferring the manifest's own warning text and falling
 * back to a synthesized one for archives exported before the
 * warning existed. Bounded: at most 4 pending + 4 invalid texts,
 * 1 attachment-less text and 1 inner text, each truncated to
 * 512 chars.
 */
export function manifestIntegrityWarnings(
  archiveManifest: ArchiveManifestShape,
  innerLayer: boolean
): string[] {
  const warnings: string[] = [];
  const sizeWarnings = Array.isArray(archiveManifest.sizeWarnings)
    ? archiveManifest.sizeWarnings.filter(
      (warning): warning is string => typeof warning === 'string')
    : [];
  const pendingWarnings = sizeWarnings
    .filter((warning) => warning.includes('pending attachment'))
    .slice(0, 4);
  if (pendingWarnings.length) {
    for (const warning of pendingWarnings) warnings.push(warning.slice(0, 512));
  } else if (Number.isSafeInteger(archiveManifest.skippedPendingAttachments)
    && Number(archiveManifest.skippedPendingAttachments) > 0) {
    warnings.push(
      `${Number(archiveManifest.skippedPendingAttachments)} pending attachment(s) had no ` +
      'uploaded blob and were skipped at export; this backup does not contain them');
  }
  // deep49440 C1: invalid-id/segment skips and an attachment-less
  // export are likewise completeness facts the decrypt output must
  // name; the filter used to drop both, presenting an incomplete
  // backup as whole. Prefer the manifest's own invalid-skip text,
  // fall back to the structured count; only an explicit
  // includes.attachments === false warns.
  const invalidWarnings = sizeWarnings
    .filter((warning) => warning.includes('invalid id/blob segment'))
    .slice(0, 4);
  if (invalidWarnings.length) {
    for (const warning of invalidWarnings) warnings.push(warning.slice(0, 512));
  } else if (Number.isSafeInteger(archiveManifest.skippedInvalidAttachments)
    && Number(archiveManifest.skippedInvalidAttachments) > 0) {
    warnings.push(
      `${Number(archiveManifest.skippedInvalidAttachments)} attachment(s) with an invalid ` +
      'id/blob segment were skipped at export; this backup does not contain them');
  }
  if (archiveManifest.includes?.attachments === false) {
    warnings.push(
      'This backup was exported without attachments; ' +
      'restoring it does not restore any attachment files');
  }
  if (!innerLayer) {
    const innerWarning = sizeWarnings
      .find((warning) => warning.includes('no inner encryption layer'));
    warnings.push(innerWarning ? innerWarning.slice(0, 512)
      : 'BACKUP_ENCRYPTION_KEY is not set: this backup has no inner encryption layer, ' +
        'so restoring it uploads the plaintext restore archive. Set the Secret to keep ' +
        'plaintext off the network on restore');
  }
  return warnings;
}

export async function decryptBackupArchive(options: DecryptBackupOptions): Promise<DecryptBackupOutput> {
  assertZipMagic(options.backupFile);
  assertZipCentralDirectoryBounds(options.backupFile);
  // Capped inflate (same helper as the server restore path): an
  // entry whose actual expansion exceeds its declared size aborts
  // instead of running the full inflate on a forged declaration.
  const files = unzipSyncCapped(options.backupFile, { filter: cliBackupUnzipFilter() });
  assertBackupArchiveBounds(files);
  const encryptedDb = files['db.enc'];
  const manifestBytes = files['manifest.json'];
  if (!manifestBytes) throw new Error('Backup archive is missing manifest.json');
  if (!encryptedDb) throw new Error('Backup archive is missing db.enc (already restored?)');

  const parsedRecovery = parseRecoveryFile(options.recoveryFile);
  const recoveryKeys = await decryptRecoveryPrivateKeys(parsedRecovery, options.passphrase);
  let dbBytes: Uint8Array;
  let manifest: unknown;
  let signatureWarning: string | null = null;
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
    signatureWarning = await assertBackupArchiveSignature(files, dbBytes, manifestBytes, options);
  } finally {
    recoveryKeys.mlkemPrivateKey.fill(0);
    recoveryKeys.ecdhPrivateKey.fill(0);
  }

  // Inner layer: when BACKUP_ENCRYPTION_KEY was set at export, the
  // outer decryption yields the inner XAES container, not plaintext.
  // Emit it as db.inner untouched — the server decrypts that layer in
  // memory on import, so plaintext never crosses the network.
  const innerLayer = isBackupInnerContainer(dbBytes);
  const restoredFiles: Record<string, Uint8Array> = {
    'manifest.json': manifestBytes,
    [innerLayer ? 'db.inner' : 'db.json']: dbBytes,
    'signature.json': files['signature.json'],
  };
  // deep1440: a plaintext db.json in the source archive must never
  // overwrite the decrypted database in the restore archive.
  if (files['db.json'] || files['db.inner']) {
    throw new Error('Backup archive contains an unexpected plaintext db.json; refusing to restore');
  }
  for (const [name, bytes] of Object.entries(files)) {
    if (name === 'db.enc' || name === 'db.json' || name === 'db.inner' || name === 'manifest.json' || name === 'signature.json') continue;
    // deep2520: entry allowlist — only inline attachment blobs ride
    // into the restore archive. Anything else (extra top-level
    // files, nested paths, renamed payloads) is refused instead of
    // being copied verbatim into an archive the server then trusts.
    if (!/^attachments\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\.bin$/.test(name)
      || name.split('/').some((segment) => segment === '.' || segment === '..')) {
      throw new Error(`Backup archive contains an unexpected file: ${name}`);
    }
    restoredFiles[name] = bytes;
  }

  // External attachments (deep360 MH2): never silently emit an
  // archive that looks importable but lacks the attachment bytes.
  const archiveManifest = parseArchiveManifest(manifestBytes);
  const externalAttachments = archiveManifest.attachmentStorage === 'external';
  const declaredBlobs = (archiveManifest.attachmentBlobs || [])
    .map((blob) => ({
      blobName: String(blob?.blobName || '').trim(),
      sizeBytes: Number(blob?.sizeBytes) || 0,
      sha256Hex: typeof blob?.sha256Hex === 'string' ? blob.sha256Hex.trim().toLowerCase() : undefined,
    }))
    .filter((blob) => blob.blobName);
  const warnings = manifestIntegrityWarnings(archiveManifest, innerLayer);
  if (signatureWarning) warnings.push(signatureWarning);
  let mergedExternalBlobs = false;
  if (externalAttachments && options.externalBlobs) {
    let legacySizeOnly = 0;
    for (const blob of declaredBlobs) {
      const entryName = `attachments/${blob.blobName}.bin`;
      if (restoredFiles[entryName]) continue;
      const bytes = options.externalBlobs.get(blob.blobName);
      if (!bytes) {
        throw new Error(
          `External attachment blob is missing from --external-blobs-dir: attachments/${blob.blobName} ` +
          '(download the whole attachments/ folder from the backup destination)');
      }
      if (bytes.byteLength !== blob.sizeBytes) {
        throw new Error(`External attachment blob size does not match the signed manifest: attachments/${blob.blobName}`);
      }
      if (blob.sha256Hex) {
        if (sha256Hex(bytes) !== blob.sha256Hex) {
          throw new Error(`External attachment blob content does not match the signed manifest: attachments/${blob.blobName}`);
        }
      } else {
        legacySizeOnly += 1;
      }
      restoredFiles[entryName] = bytes;
    }
    mergedExternalBlobs = true;
    if (legacySizeOnly) {
      warnings.push(
        `${legacySizeOnly} external blob(s) had no SHA-256 in the signed manifest (legacy archive) ` +
        'and were merged with size-only verification');
    }
  } else if (externalAttachments) {
    warnings.push(
      `This archive stores ${declaredBlobs.length} attachment(s) as external blobs on the backup ` +
      'destination; the decrypted archive alone does NOT contain them and importing it by itself ' +
      'will be rejected. Either re-run with --external-blobs-dir pointing at the downloaded ' +
      'attachments/ folder to merge them, or import this archive with that destination selected ' +
      'so the server fetches and hash-verifies the blobs.');
  }
  const extractedBytes = Object.values(restoredFiles)
    .reduce((sum, bytes) => sum + bytes.byteLength, 0);
  // deep5280: importableAlone must mirror every server import cap,
  // not only the extracted total — the produced ZIP itself is
  // capped at 64 MiB and 10000 entries on import, so an archive
  // under the extracted cap but over either of those (many small
  // attachments: ZIP headers alone push it over) was reported
  // importable and then rejected by the server.
  const restoreArchive = zipSync(restoredFiles);
  const entryCount = Object.keys(restoredFiles).length;
  const withinImportLimit = extractedBytes <= CLI_MAX_BACKUP_EXTRACTED_BYTES
    && restoreArchive.byteLength <= CLI_MAX_BACKUP_EXTRACTED_BYTES
    && entryCount <= CLI_MAX_BACKUP_ENTRY_COUNT;
  if (mergedExternalBlobs && !withinImportLimit) {
    warnings.push(
      `The merged archive expands to ${Math.ceil(extractedBytes / (1024 * 1024))} MiB, beyond the ` +
      '64 MiB local import limit, so it cannot be imported by itself. Import the unmerged ' +
      'decrypted archive (re-run without --external-blobs-dir) with the backup destination ' +
      'selected so the server fetches the external blobs instead.');
  } else if (!externalAttachments && !withinImportLimit) {
    warnings.push(
      'This archive exceeds the 64 MiB / 10000-entry local import limit ' +
      `(${Math.ceil(restoreArchive.byteLength / (1024 * 1024))} MiB ZIP, ${entryCount} entries), ` +
      'so it cannot be imported by itself; the server will reject it.');
  }
  return {
    restoreArchive,
    manifest,
    externalAttachments,
    externalBlobCount: declaredBlobs.length,
    mergedExternalBlobs,
    importableAlone: (!externalAttachments || mergedExternalBlobs) && withinImportLimit,
    warnings,
  };
}

/**
 * Extraction decompresses everything into memory, so the post-inflate
 * bounds check is too late for a malicious archive. Read the ZIP central
 * directory first (stored uncompressed at the end of the file) and reject
 * archives whose declared uncompressed total or entry count exceed the limits.
 */
export function assertZipCentralDirectoryBounds(zip: Uint8Array): void {
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  // End of central directory record: 22 bytes + up to 64 KiB comment.
  const minEocdOffset = Math.max(0, zip.byteLength - 22 - 0xffff);
  let eocd = -1;
  for (let offset = zip.byteLength - 22; offset >= minEocdOffset; offset -= 1) {
    if (view.getUint32(offset, true) !== 0x06054b50) continue;
    // Exact-EOF rule, same as shared/zip-capped.ts: the declared
    // comment length must land exactly on EOF. Without it a forged
    // EOCD signature inside the real comment (declaring small
    // bounds) shadows the real central directory in this precheck
    // while the capped parser reads the real one.
    if (offset + 22 + view.getUint16(offset + 20, true) !== zip.byteLength) continue;
    eocd = offset;
    break;
  }
  if (eocd < 0) throw new Error('Invalid backup archive: ZIP end record not found');
  // deep2400: fflate prefers a ZIP64 end record over the plain one
  // this check reads; a dual-directory archive could declare small
  // bounds here and inflate far past them. Bitkey never writes
  // ZIP64, so reject its locator outright.
  if (eocd >= 20 && view.getUint32(eocd - 20, true) === 0x07064b50) {
    throw new Error('Invalid backup archive: ZIP64 archives are not supported');
  }
  // Multi-disk archives are never produced by Bitkey export; the disk
  // fields must be zero (a nonzero value also means the EOCD signature
  // found above was inside a comment, not a real end record).
  if (view.getUint16(eocd + 4, true) !== 0 || view.getUint16(eocd + 6, true) !== 0
    || view.getUint16(eocd + 8, true) !== view.getUint16(eocd + 10, true)) {
    throw new Error('Invalid backup archive: malformed ZIP end record');
  }
  const entryCount = view.getUint16(eocd + 10, true);
  const centralDirectorySize = view.getUint32(eocd + 12, true);
  const centralDirectoryOffset = view.getUint32(eocd + 16, true);
  if (entryCount === 0xffff || centralDirectorySize === 0xffffffff || centralDirectoryOffset === 0xffffffff) {
    throw new Error('Backup archive uses ZIP64 metadata and exceeds the current restore limit');
  }
  if (entryCount > CLI_MAX_BACKUP_ENTRY_COUNT) {
    throw new Error('Backup archive contains too many files');
  }
  if (centralDirectoryOffset + centralDirectorySize > eocd) {
    throw new Error('Invalid backup archive: central directory is out of bounds');
  }
  const centralDirectoryEnd = centralDirectoryOffset + centralDirectorySize;
  const seenNames = new Set<string>();
  let totalUncompressed = 0;
  let totalCompressed = 0;
  let offset = centralDirectoryOffset;
  for (let index = 0; index < entryCount; index += 1) {
    if (offset + 46 > centralDirectoryEnd || view.getUint32(offset, true) !== 0x02014b50) {
      throw new Error('Invalid backup archive: malformed central directory');
    }
    const compressedSize = view.getUint32(offset + 20, true);
    const uncompressedSize = view.getUint32(offset + 24, true);
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff) {
      throw new Error('Backup archive uses ZIP64 metadata and exceeds the current restore limit');
    }
    totalUncompressed += uncompressedSize;
    if (totalUncompressed > CLI_MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive expands beyond the current restore limit');
    }
    // deep2040: cumulative compressed size is capped too, and a
    // stored (method 0) entry must declare compressed ==
    // uncompressed — a forged header otherwise makes the inflater
    // read past the entry into neighbouring data.
    totalCompressed += compressedSize;
    if (totalCompressed > CLI_MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive compressed size exceeds the current restore limit');
    }
    const method = view.getUint16(offset + 10, true);
    if (method === 0 && compressedSize !== uncompressedSize) {
      throw new Error('Invalid backup archive: stored entry size mismatch');
    }
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    if (offset + 46 + nameLength + extraLength + commentLength > centralDirectoryEnd) {
      throw new Error('Invalid backup archive: malformed central directory');
    }
    // deep1200: name safety, duplicates and per-entry caps are also
    // decided from the central directory, before anything inflates.
    // Duplicate names would silently overwrite each other in the
    // unzip result (a second manifest.json/db.enc smuggling), and a
    // traversal name must never reach the restore archive.
    const name = new TextDecoder().decode(
      zip.subarray(offset + 46, offset + 46 + nameLength));
    if (!name || name.includes('\\') || name.includes('\0')
      || name.startsWith('/') || name.split('/').includes('..')) {
      throw new Error(`Backup archive contains an unsafe file name: ${name}`);
    }
    if (seenNames.has(name)) {
      throw new Error(`Backup archive contains a duplicate file name: ${name}`);
    }
    seenNames.add(name);
    if (name === 'db.enc' && uncompressedSize > MAX_BACKUP_DB_ENC_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (name === 'manifest.json' && uncompressedSize > CLI_MAX_MANIFEST_BYTES) {
      throw new Error('Backup archive manifest is too large');
    }
    if (name === 'signature.json' && uncompressedSize > CLI_MAX_SIGNATURE_BYTES) {
      throw new Error('Backup archive signature is too large');
    }
    offset += 46 + nameLength + extraLength + commentLength;
  }
  if (offset !== centralDirectoryEnd) {
    throw new Error('Invalid backup archive: malformed central directory');
  }
}

// Non-TTY stdin (piped passphrase) is read line by line with a shared
// buffer: keygen asks twice (passphrase + confirm), and consuming all of
// stdin on the first prompt made the confirm always mismatch.
let stdinLineBuffer: string | null = null;
async function readStdinLine(): Promise<string> {
  const { stdin } = process;
  stdin.setEncoding('utf8');
  for (;;) {
    if (stdinLineBuffer !== null) {
      const newline = stdinLineBuffer.indexOf('\n');
      if (newline >= 0) {
        const line = stdinLineBuffer.slice(0, newline).replace(/\r$/, '');
        stdinLineBuffer = stdinLineBuffer.slice(newline + 1);
        // deep6240: cap during the read, not after — an unbounded
        // piped line must not be buffered whole before validation.
        if (line.length > RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH) {
          throw new Error(`Recovery passphrase must be at most ${RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH} characters`);
        }
        return line;
      }
      if (stdinLineBuffer.length > RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH + 1) {
        throw new Error(`Recovery passphrase must be at most ${RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH} characters`);
      }
    }
    const chunk = await new Promise<string | null>((resolve) => {
      const onData = (data: string) => { cleanup(); resolve(data); };
      const onEnd = () => { cleanup(); resolve(null); };
      const cleanup = () => { stdin.off('data', onData); stdin.off('end', onEnd); };
      stdin.once('data', onData);
      stdin.once('end', onEnd);
    });
    if (chunk === null) {
      const rest = (stdinLineBuffer ?? '').replace(/\r$/, '');
      stdinLineBuffer = '';
      if (rest.length > RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH) {
        throw new Error(`Recovery passphrase must be at most ${RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH} characters`);
      }
      return rest;
    }
    stdinLineBuffer = (stdinLineBuffer ?? '') + chunk;
  }
}

/**
 * deep43440 D11: strip terminal escape sequences from one stdin
 * chunk, carrying an incomplete trailing sequence (ESC alone,
 * ESC [ params with no final byte, ESC O with no final) into the
 * next chunk. Without the carry, a sequence split across chunks
 * left its tail (e.g. "[A") to be folded into the passphrase.
 */
export function stripHiddenInputEscapes(
  data: string,
  pending: string
): { cleaned: string; pending: string } {
  const combined = pending + data;
  const match = combined.match(/\u001b(?:\[[0-9;]*|O)?$/);
  // A real sequence is a few bytes; an endless parameter run is
  // dropped, not buffered.
  const incomplete = match && match[0].length <= 32 ? match : null;
  const complete = incomplete ? combined.slice(0, incomplete.index) : combined;
  return {
    cleaned: complete.replace(/\u001b(\[[0-9;]*[A-Za-z~]|O[A-Za-z]|.)/g, ''),
    pending: incomplete ? incomplete[0] : '',
  };
}

async function readHidden(prompt: string): Promise<string> {
  const { stdin, stdout } = process;
  if (!stdin.isTTY) {
    return readStdinLine();
  }
  stdout.write(prompt);
  return new Promise<string>((resolve, reject) => {
    const chars: string[] = [];
    let pendingEscape = '';
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const onData = (data: string) => {
      // deep1440: swallow escape sequences (arrow/function keys) and
      // other control characters instead of folding them into the
      // passphrase.
      const stripped = stripHiddenInputEscapes(data, pendingEscape);
      pendingEscape = stripped.pending;
      const cleaned = stripped.cleaned;
      for (const char of cleaned) {
        if (char < ' ' && char !== '\r' && char !== '\n' && char !== '\u0003' && char !== '\b') continue;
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
        // deep6240: same read-time cap as the piped path.
        if (chars.length >= RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH) {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.off('data', onData);
          stdout.write('\n');
          reject(new Error(`Recovery passphrase must be at most ${RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH} characters`));
          return;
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
    const forceOverwrite = options.get('force-overwrite') === 'true';
    // Fail before prompting: never ask for a passphrase for a keygen that
    // would refuse to write (or, worse, silently clobber the old key).
    assertKeygenTargetsAbsent(outDir, forceOverwrite);
    const passphrase = await readHidden('Recovery passphrase (hidden): ');
    const confirm = await readHidden('Confirm passphrase: ');
    if (passphrase !== confirm) throw new Error('Passphrases do not match');
    const result = await keygen({ outDir, passphrase, forceOverwrite });
    console.log(`Recovery key written to ${outDir}`);
    console.log(`Fingerprint: ${result.fingerprint}`);
    console.log('Register backup-private.bitkey in Bitkey (Backup center -> Backup Recovery Key -> Register an existing recovery key; select the file and enter its passphrase) and store it offline. backup-public.json is for fingerprint reference only.');
    return;
  }
  if (command === 'verify' || command === 'export-public') {
    const recoveryPath = options.get('recovery-file');
    if (!recoveryPath) throw new Error('--recovery-file is required');
    const passphrase = await readHidden('Recovery passphrase (hidden): ');
    const result = await verifyRecovery(new TextDecoder().decode(readBoundedFile(recoveryPath, MAX_LOCAL_RECOVERY_FILE_BYTES)), passphrase);
    const outFile = options.get('out-file');
    if (outFile) {
      // deep1320: never overwrite the recovery private file (or any
      // file that parses as one) with the public key JSON.
      if (resolve(outFile) === resolve(recoveryPath)) {
        throw new Error('--out-file must not be the recovery file itself');
      }
      // alerts7 (#136): one open for check and write so the file
      // cannot be swapped between the recovery-file check and the
      // overwrite (js/file-system-race). O_NOFOLLOW (where the
      // platform has it) refuses a symlink target outright; a new
      // file is created owner-only, an existing file is read,
      // checked, truncated and written via the same fd.
      const outFd = openSync(
        outFile,
        fsConstants.O_CREAT | fsConstants.O_RDWR | (fsConstants.O_NOFOLLOW ?? 0),
        0o600
      );
      try {
        const stat = fstatSync(outFd);
        if (!stat.isFile()) throw new Error(`Not a regular file: ${outFile}`);
        // deep6240: a file larger than any recovery file cannot be
        // checked for the private-file shape above the cap, and
        // truncating it would silently destroy unrelated data.
        if (stat.size > MAX_LOCAL_RECOVERY_FILE_BYTES) {
          throw new Error('--out-file already exists and is too large to overwrite safely; refusing to truncate it');
        }
        if (stat.size > 0) {
          const existing = Buffer.alloc(stat.size);
          readSync(outFd, existing, 0, existing.length, 0);
          try {
            parseRecoveryFile(new TextDecoder().decode(existing));
            throw new Error('--out-file already contains a recovery private file; refusing to overwrite it');
          } catch (error) {
            if (error instanceof Error && error.message.includes('refusing to overwrite')) throw error;
            // Not a recovery file: ordinary overwrite stays allowed.
          }
        }
        ftruncateSync(outFd, 0);
        writeFileSync(outFd, result.publicKeyJson);
      } finally {
        closeSync(outFd);
      }
    }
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
    const externalBlobsDir = options.get('external-blobs-dir');
    const passphrase = await readHidden('Recovery passphrase (hidden): ');
    // Bounded reads: a huge file must not be buffered in memory, and the size
    // check must apply to the same opened file that is read.
    const backupBytes = readBoundedFile(backupPath, MAX_LOCAL_BACKUP_BYTES);
    const recoveryFile = new TextDecoder().decode(readBoundedFile(recoveryPath, MAX_LOCAL_RECOVERY_FILE_BYTES));
    const signerKeyJson = signerKeyPath
      ? new TextDecoder().decode(readBoundedFile(signerKeyPath, MAX_LOCAL_SIGNER_KEY_BYTES))
      : undefined;
    // External blobs are loaded lazily by manifest declaration inside
    // decryptBackupArchive via this map; read the manifest first to
    // know which files to load (bounded per declared size).
    let externalBlobs: Map<string, Uint8Array> | undefined;
    if (externalBlobsDir) {
      externalBlobs = new Map();
      // deep1200: bounds from the central directory BEFORE inflating
      // even the manifest — a zip-bomb manifest must not decompress
      // unbounded just to learn which external blobs to load.
      assertZipMagic(backupBytes);
      assertZipCentralDirectoryBounds(backupBytes);
      const sourceFiles = unzipSyncCapped(backupBytes, {
        filter: cliBackupUnzipFilter('manifest.json'),
      });
      const declared = sourceFiles['manifest.json']
        ? parseArchiveManifest(sourceFiles['manifest.json']).attachmentBlobs || []
        : [];
      // deep1320: validate declarations before reading anything:
      // count, duplicate names, path shape and non-negative safe
      // integer sizes (a negative/NaN size must not bypass the
      // cumulative cap).
      if (declared.length > 100000) {
        throw new Error('External attachment blob count exceeds the local merge limit');
      }
      const seenBlobNames = new Set<string>();
      let totalExternalBytes = 0;
      for (const blob of declared) {
        const blobName = String(blob?.blobName || '').trim();
        // deep2640: server shape is exactly <cipherId>/<attachmentId>
        // with safe segments. Anything deeper/other is refused
        // before any file read (symlink/FIFO pre-signature reads).
        const blobSegs = blobName.split('/');
        if (blobSegs.length !== 2
          || blobSegs.some((seg) => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(seg) || seg === '.' || seg === '..')) {
          throw new Error(`Invalid external attachment blob name: ${blobName || '(empty)'}`);
        }
        if (seenBlobNames.has(blobName)) {
          throw new Error(`Duplicate external attachment blob name: ${blobName}`);
        }
        seenBlobNames.add(blobName);
        const sizeBytes = Number(blob?.sizeBytes);
        if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
          throw new Error(`Invalid external attachment blob size for ${blobName}`);
        }
        totalExternalBytes += sizeBytes;
        // deep3480: merged output over the 64 MiB local import cap
        // is unusable anyway; do not read hundreds of MiB into RAM
        // before signature verification.
        if (totalExternalBytes > 64 * 1024 * 1024) {
          throw new Error('External attachment blobs exceed the 64 MiB local merge limit; import with the destination selected instead');
        }
        // Accept both the destination layout (DIR/attachments/<blob>)
        // and a bare attachments folder (DIR/<blob>). deep25440:
        // symlinked components are refused, never followed.
        const blobBytes = readExternalBlobFile(
          externalBlobsDir, blobName, Math.max(sizeBytes, 1));
        if (blobBytes) {
          externalBlobs.set(blobName, blobBytes);
        }
      }
    }
    const result = await decryptBackupArchive({
      backupFile: backupBytes,
      recoveryFile,
      passphrase,
      signerKeyJson,
      externalBlobs,
    });
    mkdirSync(outDir, { recursive: true, mode: 0o700 });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const outFile = join(outDir, `bitkey-restore-${stamp}.zip`);
    // The restore archive is plaintext vault data: owner-only from creation
    // ('wx' also refuses to clobber an earlier restore), chmod as a belt
    // over the creation mode. Delete it after the restore completes.
    writeFileSync(outFile, result.restoreArchive, { mode: 0o600, flag: 'wx' });
    chmodSync(outFile, 0o600);
    console.log(`Decrypted restore archive written to ${outFile} (mode 0600; plaintext vault data)`);
    for (const warning of result.warnings) console.log(`WARNING: ${warning}`);
    if (result.importableAlone) {
      console.log('Import it in Bitkey: Administration settings, Backup, Restore backup, then delete the archive.');
    } else {
      console.log('Do NOT import this archive by itself: follow the warning above (destination-selected import or CLI merge), then delete the archive.');
    }
    console.log('Note: restoring preserves the existing account encryption (user) key; it is not a key rotation.');
    return;
  }
  console.log('Commands: keygen | verify | export-public | decrypt');
  console.log('Run with --help-style options: keygen --out-dir DIR [--force-overwrite], verify --recovery-file FILE,');
  console.log('export-public --recovery-file FILE --out-file FILE,');
  console.log('decrypt --backup-file FILE --recovery-file FILE --out-dir DIR --signer-key FILE [--external-blobs-dir DIR]');
  if (command && command !== 'help' && command !== '--help' && command !== '-h') {
    throw new Error(`Unknown command: ${command}`);
  }
}

// deep43440 G10: entry detection compares realpaths, not a filename
// suffix — importing this module from another script whose path
// merely ends with the same name must not run the CLI, and invoking
// through a symlink must still run it.
const isRecoveryEntry = (() => {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isRecoveryEntry) {
  main().catch((error) => {
    // deep2880: error text can embed attacker-controlled names from a
    // crafted archive; strip C0/C1/ESC (and DEL) controls so they
    // cannot drive the terminal. Newline and tab stay readable.
    const message = (error instanceof Error ? error.message : String(error))
      .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '?');
    console.error(message);
    process.exitCode = 1;
  });
}
