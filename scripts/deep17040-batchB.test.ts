import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  RemoteAttachmentIndexCorruptError,
  loadRemoteAttachmentIndex,
  saveRemoteAttachmentIndex,
} from '../src/handlers/backup';
import { ensureBackupSignerKey } from '../src/services/backup-v4';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep17040 batch B: a present-but-corrupt remote attachment index
// (downloaded bytes fail parse/shape, or over the 16 MiB cap with
// existence confirmed) used to throw a plain error, so the run never
// overwrote it: every backup re-uploaded all blobs and retention
// pruning skipped forever. It now throws a typed corrupt error and
// the caller rebuilds/overwrites it like an unauthenticated index
// (pruning still skips that round, generation stays monotonic).
// Transport/permission failures stay plain errors, fail-closed, and
// the remote index is never overwritten.

const diverseKey = (step: number, offset: number) =>
  createHash('sha256').update(`diverse-${step}-${offset}`).digest().toString('base64'); // arithmetic progression is low-entropy now

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      sqlite.prepare(sql).run(...values);
      return { success: true, meta: { changes: 1 } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: 'deep17040-test-secret-0123456789abcdef',
    ACCOUNT_ENCRYPTION_KEY: diverseKey(7, 1),
    BACKUP_SETTINGS_ENCRYPTION_KEY: diverseKey(11, 3),
  } as unknown as Env;
  return { sqlite, env };
}

const emptyIndex = (): any => ({
  blobs: new Map([['c1/a1', { sizeBytes: 10, sha256Hex: 'a'.repeat(64) }]]),
  archives: new Map([['bitkey_backup_x.zip', ['c1/a1']]]),
  archiveRegisteredAt: new Map(),
  rebuildFailures: new Map(),
  destinationBinding: '', generation: 0, present: false, authenticated: true,
});

const isCorrupt = (error: unknown) => error instanceof RemoteAttachmentIndexCorruptError;
const isNotCorrupt = (error: unknown) =>
  error instanceof Error && !(error instanceof RemoteAttachmentIndexCorruptError);

test('deep17040 B: corrupt index self-heals by signed overwrite, generation monotonic', async (ctx) => {
  const f = await fixture(ctx);
  await ensureBackupSignerKey(f.env);
  let stored: Uint8Array | null = null;
  let puts = 0;
  const session: any = {
    download: async () => {
      if (!stored) throw new Error('WebDAV download failed: 404');
      return { bytes: stored };
    },
    exists: async () => !!stored,
    list: async () => ({ provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [] }),
    putFile: async (_path: string, bytes: Uint8Array) => { puts += 1; stored = bytes; },
  };

  await saveRemoteAttachmentIndex(session, emptyIndex(), f.env, 'destination-A');
  const gen1 = JSON.parse(new TextDecoder().decode(stored!)).generation;
  assert.ok(gen1 > 1000000000000, 'first generation is timestamp-floored (deep117840)');
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);

  // Corrupt JSON on the destination: typed error, and the caller's
  // rebuilt path (discard + save a fresh signed index) overwrites it.
  stored = new TextEncoder().encode('{not json');
  await assert.rejects(loadRemoteAttachmentIndex(session, f.env, 'destination-A'), isCorrupt);
  await saveRemoteAttachmentIndex(session, emptyIndex(), f.env, 'destination-A');
  const healed = JSON.parse(new TextDecoder().decode(stored!));
  assert.equal(healed.generation, gen1 + 1, 'generation is recorded max + 1, never restarted');
  const loaded = await loadRemoteAttachmentIndex(session, f.env, 'destination-A');
  assert.equal(loaded.authenticated, true, 'overwritten index authenticates next run');
  assert.equal(loaded.blobs.get('c1/a1')?.sizeBytes, 10);

  // Shape-corrupt and over-cap bytes are the same typed failure, and
  // a second corruption heals again with the next generation.
  stored = new TextEncoder().encode(JSON.stringify({ version: 2, blobs: {}, archives: {} }));
  await assert.rejects(loadRemoteAttachmentIndex(session, f.env, 'destination-A'), isCorrupt);
  stored = new Uint8Array(16 * 1024 * 1024 + 1).fill(0x20);
  await assert.rejects(loadRemoteAttachmentIndex(session, f.env, 'destination-A'), isCorrupt);
  await saveRemoteAttachmentIndex(session, emptyIndex(), f.env, 'destination-A');
  assert.equal(JSON.parse(new TextDecoder().decode(stored!)).generation, gen1 + 2);
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);
  assert.equal(puts, 3);
});

test('deep17040 B: over-cap download is corrupt only with existence confirmed', async () => {
  const oversize = async () => { throw new Error('Remote backup response exceeds size limit'); };
  const presentItem = {
    path: 'attachments/.nodewarden-attachment-index.v1.json',
    name: '.nodewarden-attachment-index.v1.json',
    isDirectory: false, size: 20 * 1024 * 1024, modifiedAt: null,
  };
  const session = (over: Record<string, unknown>): any => ({
    download: oversize,
    exists: async () => true,
    list: async () => ({ provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [] }),
    ...over,
  });

  // exists confirms the file is there -> corrupt (rebuild/overwrite).
  await assert.rejects(loadRemoteAttachmentIndex(session({})), isCorrupt);
  // exists fails but listing confirms presence -> corrupt.
  await assert.rejects(loadRemoteAttachmentIndex(session({
    exists: async () => { throw new Error('WebDAV existence check failed: 530'); },
    list: async () => ({
      provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [presentItem],
    }),
  })), isCorrupt);
  // Existence unconfirmable -> plain fail-closed error, never corrupt.
  await assert.rejects(loadRemoteAttachmentIndex(session({
    exists: async () => { throw new Error('WebDAV existence check failed: 403'); },
    list: async () => { throw new Error('WebDAV listing failed: 403'); },
  })), isNotCorrupt);
  // Confirmed absent despite the size error -> trusted-empty, as before.
  const absent = await loadRemoteAttachmentIndex(session({ exists: async () => false }));
  assert.equal(absent.present, false);
  assert.equal(absent.authenticated, true);
});

test('deep17040 B: transport failure is not corrupt and never overwrites', async (ctx) => {
  const f = await fixture(ctx);
  await ensureBackupSignerKey(f.env);
  let stored: Uint8Array | null = null;
  let puts = 0;
  let downloadError: Error | null = null;
  const session: any = {
    download: async () => {
      if (downloadError) throw downloadError;
      if (!stored) throw new Error('WebDAV download failed: 404');
      return { bytes: stored };
    },
    exists: async () => true,
    list: async () => ({ provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [] }),
    putFile: async (_path: string, bytes: Uint8Array) => { puts += 1; stored = bytes; },
  };
  await saveRemoteAttachmentIndex(session, emptyIndex(), f.env, 'destination-A');
  const goodBytes = stored!;
  const putsAfterSave = puts;

  // 403 with the file present: plain error (caller neither trusts nor
  // rebuilds, so no persist happens) and the stored index is intact.
  downloadError = new Error('S3 download failed: 403');
  await assert.rejects(loadRemoteAttachmentIndex(session, f.env, 'destination-A'), isNotCorrupt);
  assert.equal(puts, putsAfterSave, 'no overwrite attempted on transport failure');
  assert.equal(stored, goodBytes, 'remote index bytes untouched');

  // Once readable again the same index still authenticates.
  downloadError = null;
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);

  // Caller wiring: only the typed corrupt error sets the rebuilt flag
  // that gates the overwrite; pruning stays gated on a trusted index.
  const backup = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  assert.ok(backup.includes('if (error instanceof RemoteAttachmentIndexCorruptError) {'),
    'corrupt index takes the rebuilt path');
  assert.ok(backup.includes('} else if (remoteAttachmentIndexRebuilt) {'),
    'overwrite is gated on trusted-or-rebuilt');
  assert.ok(backup.includes('if (!remoteAttachmentIndexTrusted) {'),
    'pruning is gated on a trusted index (skips the rebuild round)');
});
