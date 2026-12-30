import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { deflateSync, strToU8, unzipSync, zipSync, type UnzipFileInfo } from 'fflate';
import { unzipSyncCapped } from '../shared/zip-capped';
import { decryptBackupArchive } from './bitkey-recovery';
import { parseBackupArchive, unzipBackupArchiveEntries } from '../src/services/backup-archive';
import type { Env } from '../src/types';

// The backup filters bound extraction by the central directory's
// declared sizes, but fflate's unzipSync still ran the full inflate
// for an entry whose actual expansion dwarfed its declaration
// (truncating the result silently). unzipSyncCapped must abort such
// an entry as soon as output passes the declared size, while staying
// byte-identical to unzipSync for well-formed archives.

function readU16(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readU32(bytes: Uint8Array, offset: number): number {
  return (bytes[offset]
    | (bytes[offset + 1] << 8)
    | (bytes[offset + 2] << 16)
    | (bytes[offset + 3] << 24)) >>> 0;
}

function writeU16(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
}

function writeU32(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
  bytes[offset + 2] = (value >> 16) & 0xff;
  bytes[offset + 3] = (value >> 24) & 0xff;
}

interface CentralEntryRef {
  name: string;
  centralOffset: number;
  localOffset: number;
}

function centralEntries(bytes: Uint8Array): CentralEntryRef[] {
  const refs: CentralEntryRef[] = [];
  for (let i = 0; i + 46 <= bytes.length; i += 1) {
    if (readU32(bytes, i) !== 0x02014b50) continue;
    const nameLength = readU16(bytes, i + 28);
    const name = new TextDecoder().decode(bytes.subarray(i + 46, i + 46 + nameLength));
    refs.push({ name, centralOffset: i, localOffset: readU32(bytes, i + 42) });
    i += 45 + nameLength + readU16(bytes, i + 30) + readU16(bytes, i + 32);
  }
  return refs;
}

function entryRef(bytes: Uint8Array, name: string): CentralEntryRef {
  const ref = centralEntries(bytes).find((candidate) => candidate.name === name);
  assert.ok(ref, `central entry ${name} exists`);
  return ref;
}

// Forge the declared original size in both headers, the way a planted
// archive would: the deflate stream itself is untouched.
function forgeOriginalSize(bytes: Uint8Array, name: string, declared: number): Uint8Array {
  const forged = bytes.slice();
  const ref = entryRef(forged, name);
  writeU32(forged, ref.centralOffset + 24, declared);
  writeU32(forged, ref.localOffset + 22, declared);
  return forged;
}

function repetitive(size: number, byte: number): Uint8Array {
  return new Uint8Array(size).fill(byte);
}

function patterned(size: number): Uint8Array {
  const out = new Uint8Array(size);
  let state = 0x12345678;
  for (let i = 0; i < size; i += 1) {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    out[i] = (state >> 16) & 0xff;
  }
  return out;
}

test('zip-capped: well-formed archives extract byte-identically to unzipSync', () => {
  const entries: Record<string, Uint8Array | [Uint8Array, { level: 0 | 6 }]> = Object.create(null);
  entries['manifest.json'] = [strToU8('{"exportedAt":"2026-12-27T00:00:00.000Z"}'), { level: 6 }];
  entries['stored.bin'] = [patterned(70_000), { level: 0 }];
  entries['deflated.bin'] = [patterned(300_000), { level: 6 }];
  entries['repetitive.txt'] = [repetitive(1_000_000, 0x61), { level: 6 }];
  entries['empty.txt'] = [new Uint8Array(0), { level: 6 }];
  entries['dir/'] = new Uint8Array(0);
  entries['dir/nested.txt'] = strToU8('nested');
  entries['__proto__'] = strToU8('not pollution');
  entries['caf\u00e9-\u4e2d\u6587.txt'] = strToU8('unicode name');
  const archive = zipSync(entries);

  const expected = unzipSync(archive);
  const seen: UnzipFileInfo[] = [];
  const actual = unzipSyncCapped(archive, {
    filter: (file) => {
      seen.push(file);
      return true;
    },
  });
  assert.deepEqual(Object.keys(actual).sort(), Object.keys(expected).sort());
  for (const name of Object.keys(expected)) {
    assert.deepEqual(actual[name], expected[name], `bytes for ${name}`);
  }
  assert.equal(Object.getPrototypeOf(actual), null);
  assert.equal(new TextDecoder().decode(actual['__proto__']), 'not pollution');

  // Filter-visible metadata matches fflate's UnzipFileInfo.
  const expectedInfos: UnzipFileInfo[] = [];
  unzipSync(archive, {
    filter: (file) => {
      expectedInfos.push(file);
      return false;
    },
  });
  assert.deepEqual(
    seen.map((file) => [file.name, file.compression, file.size, file.originalSize, file.attrs, file.mtime.getTime()]),
    expectedInfos.map((file) => [file.name, file.compression, file.size, file.originalSize, file.attrs, file.mtime.getTime()])
  );

  // An archive comment after the central directory still parses.
  const comment = strToU8('planted comment');
  const commented = new Uint8Array(archive.length + comment.length);
  commented.set(archive);
  commented.set(comment, archive.length);
  writeU16(commented, archive.length - 22 + 20, comment.length);
  assert.deepEqual(unzipSyncCapped(commented)['manifest.json'], expected['manifest.json']);
});

test('zip-capped: data-descriptor entries and local extra fields extract', () => {
  // Hand-built streaming-writer shape: local header carries zero
  // sizes, flag bit 3 set, a data descriptor follows the deflate
  // stream, and the local extra field differs from the central one.
  const payload = repetitive(50_000, 0x62);
  const compressed = deflateSync(payload, { level: 6 });
  const name = strToU8('streamed.txt');
  const localExtra = new Uint8Array([0x55, 0x54, 0x05, 0x00, 0x01, 0, 0, 0, 0]);
  const local = new Uint8Array(30 + name.length + localExtra.length);
  writeU32(local, 0, 0x04034b50);
  writeU16(local, 4, 20);
  writeU16(local, 6, 0x0808); // UTF-8 names + data descriptor
  writeU16(local, 8, 8);
  writeU16(local, 26, name.length);
  writeU16(local, 28, localExtra.length);
  local.set(name, 30);
  local.set(localExtra, 30 + name.length);
  const descriptor = new Uint8Array(16);
  writeU32(descriptor, 0, 0x08074b50);
  writeU32(descriptor, 8, compressed.length);
  writeU32(descriptor, 12, payload.length);
  const centralOffset = local.length + compressed.length + descriptor.length;
  const central = new Uint8Array(46 + name.length);
  writeU32(central, 0, 0x02014b50);
  writeU16(central, 4, 20);
  writeU16(central, 6, 20);
  writeU16(central, 8, 0x0808);
  writeU16(central, 10, 8);
  writeU32(central, 20, compressed.length);
  writeU32(central, 24, payload.length);
  writeU16(central, 28, name.length);
  central.set(name, 46);
  const eocd = new Uint8Array(22);
  writeU32(eocd, 0, 0x06054b50);
  writeU16(eocd, 8, 1);
  writeU16(eocd, 10, 1);
  writeU32(eocd, 12, central.length);
  writeU32(eocd, 16, centralOffset);
  const archive = new Uint8Array(centralOffset + central.length + eocd.length);
  archive.set(local, 0);
  archive.set(compressed, local.length);
  archive.set(descriptor, local.length + compressed.length);
  archive.set(central, centralOffset);
  archive.set(eocd, centralOffset + central.length);

  const files = unzipSyncCapped(archive);
  assert.deepEqual(files['streamed.txt'], payload);
});

test('zip-capped: forged small declaration aborts instead of expanding', () => {
  const archive = zipSync({
    'bomb.bin': [repetitive(8 * 1024 * 1024, 0x63), { level: 6 }],
  });
  assert.ok(archive.length < 32 * 1024, 'compressed bomb stays tiny');
  const forged = forgeOriginalSize(archive, 'bomb.bin', 1024);
  assert.throws(
    () => unzipSyncCapped(forged),
    /expands beyond its declared size/
  );
  // Declaring zero is caught the same way.
  assert.throws(
    () => unzipSyncCapped(forgeOriginalSize(archive, 'bomb.bin', 0)),
    /expands beyond its declared size/
  );
});

test('zip-capped: declared size larger than actual expansion is rejected', () => {
  const archive = zipSync({
    'small.txt': [repetitive(10_000, 0x64), { level: 6 }],
  });
  assert.throws(
    () => unzipSyncCapped(forgeOriginalSize(archive, 'small.txt', 10_100)),
    /different size than declared/
  );
  // An impossible declared ratio is refused before inflating.
  assert.throws(
    () => unzipSyncCapped(forgeOriginalSize(archive, 'small.txt', 100 * 1024 * 1024)),
    /impossible expansion ratio/
  );
  // Stored entries must declare compressed == original.
  const stored = zipSync({ 'raw.bin': [patterned(4096), { level: 0 }] });
  assert.throws(
    () => unzipSyncCapped(forgeOriginalSize(stored, 'raw.bin', 128)),
    /stored entry has mismatched sizes/
  );
});

test('zip-capped: filter-rejected entries are never inflated', () => {
  const archive = zipSync({
    'bomb.bin': [repetitive(8 * 1024 * 1024, 0x65), { level: 6 }],
    'manifest.json': strToU8('{"ok":true}'),
  });
  const forged = forgeOriginalSize(archive, 'bomb.bin', 64);
  const files = unzipSyncCapped(forged, {
    filter: (file) => file.name === 'manifest.json',
  });
  assert.deepEqual(Object.keys(files), ['manifest.json']);
  assert.equal(new TextDecoder().decode(files['manifest.json']), '{"ok":true}');

  // A filter throw aborts extraction with that exact error.
  const sentinel = new Error('filter says no');
  assert.throws(
    () => unzipSyncCapped(archive, {
      filter: () => {
        throw sentinel;
      },
    }),
    (error: unknown) => error === sentinel
  );
});

test('zip-capped: malformed archives are rejected', () => {
  const archive = zipSync({ 'a.txt': strToU8('hello') });
  const ref = entryRef(archive, 'a.txt');
  const eocdOffset = archive.length - 22;

  assert.throws(() => unzipSyncCapped(archive.subarray(0, archive.length - 30)), /Invalid ZIP archive/);
  assert.throws(() => unzipSyncCapped(new Uint8Array(128)), /missing end of central directory/);
  assert.throws(() => unzipSyncCapped(new Uint8Array(0)), /too small/);

  const zip64Size = forgeOriginalSize(archive, 'a.txt', 0xffffffff);
  assert.throws(() => unzipSyncCapped(zip64Size), /ZIP64 archives are not supported/);

  const zip64Count = archive.slice();
  writeU16(zip64Count, eocdOffset + 8, 0xffff);
  writeU16(zip64Count, eocdOffset + 10, 0xffff);
  assert.throws(() => unzipSyncCapped(zip64Count), /ZIP64 archives are not supported/);

  const unknownMethod = archive.slice();
  writeU16(unknownMethod, ref.centralOffset + 10, 9);
  writeU16(unknownMethod, ref.localOffset + 8, 9);
  assert.throws(() => unzipSyncCapped(unknownMethod), /unknown compression type 9/);

  const encrypted = archive.slice();
  writeU16(encrypted, ref.centralOffset + 8, readU16(encrypted, ref.centralOffset + 8) | 0x0001);
  assert.throws(() => unzipSyncCapped(encrypted), /entry is encrypted/);

  const multiDisk = archive.slice();
  writeU16(multiDisk, eocdOffset + 4, 1);
  assert.throws(() => unzipSyncCapped(multiDisk), /multi-disk archives are not supported/);

  const badLocal = archive.slice();
  writeU32(badLocal, ref.localOffset, 0x04034b51);
  assert.throws(() => unzipSyncCapped(badLocal), /bad local header/);

  const badCentralOffset = archive.slice();
  writeU32(badCentralOffset, eocdOffset + 16, archive.length);
  assert.throws(() => unzipSyncCapped(badCentralOffset), /central directory is out of bounds/);
});

test('zip-capped: forged manifest is refused by the backup paths', async () => {
  const manifest = repetitive(2 * 1024 * 1024, 0x20);
  const archive = zipSync({
    'manifest.json': [manifest, { level: 6 }],
    'db.json': [strToU8('{}'), { level: 6 }],
  });
  const forged = forgeOriginalSize(archive, 'manifest.json', 64);

  // Selective read (registry rebuild/prune manifest probe): the
  // declared 64 bytes pass every filter cap, so only the capped
  // inflate stands between the planted archive and a full expansion.
  assert.throws(
    () => unzipBackupArchiveEntries(forged, { 'manifest.json': 16 * 1024 * 1024 }),
    /expands beyond its declared size/
  );
  // Full restore parse maps it to the generic invalid-archive error.
  await assert.rejects(
    parseBackupArchive(forged, {} as Env),
    /Invalid backup archive/
  );

  // Positive control: the honest archive reads back through the
  // selective path.
  const honest = unzipBackupArchiveEntries(archive, { 'manifest.json': 16 * 1024 * 1024 });
  assert.deepEqual(honest['manifest.json'], manifest);
});

test('zip-capped: recovery CLI aborts a forged declared size', async () => {
  // The CLI was the last raw unzipSync caller: a planted archive
  // declaring a tiny db.enc while expanding far past it ran the
  // full inflate before any bound or signature check. Both CLI
  // extraction sites (full decrypt + manifest-only external-blob
  // probe) now go through unzipSyncCapped.
  const archive = zipSync({
    'manifest.json': [strToU8('{"exportedAt":"2026-12-30T00:00:00.000Z"}'), { level: 6 }],
    'db.enc': [repetitive(4 * 1024 * 1024, 0x66), { level: 6 }],
  });
  const forged = forgeOriginalSize(archive, 'db.enc', 64);
  await assert.rejects(
    decryptBackupArchive({ backupFile: forged, recoveryFile: '{}', passphrase: 'x' }),
    /expands beyond its declared size/
  );
  // Forged manifest (the filtered probe's entry) aborts the same way
  // on the full-decrypt path.
  const forgedManifest = forgeOriginalSize(
    zipSync({
      'manifest.json': [repetitive(2 * 1024 * 1024, 0x20), { level: 6 }],
      'db.enc': [strToU8('container'), { level: 6 }],
    }),
    'manifest.json', 64);
  await assert.rejects(
    decryptBackupArchive({ backupFile: forgedManifest, recoveryFile: '{}', passphrase: 'x' }),
    /expands beyond its declared size/
  );
  const cliSource = readFileSync(new URL('./bitkey-recovery.ts', import.meta.url), 'utf8');
  assert.ok(!/(?<![A-Za-z])unzipSync\(/.test(cliSource), 'no raw unzipSync left in the recovery CLI');
  assert.equal((cliSource.match(/unzipSyncCapped\(/g) || []).length, 2, 'both CLI sites capped');
});
