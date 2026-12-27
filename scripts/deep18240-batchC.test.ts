import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  MAX_WEBDAV_REMOTE_PATH_SEGMENTS,
  normalizeBackupSettingsInput,
  parseBackupSettings,
} from '../src/services/backup-config';
import { remoteInspectManifestWarnings } from '../src/handlers/backup';
import { buildResetImportTargetStatements } from '../src/services/backup-import';
import { manifestIntegrityWarnings } from './bitkey-recovery';

// deep18240 batch C (backup surface):
// 1. WebDAV remotePath save-time segment cap (41) — deeper paths
//    could never run attachment sync within the subrequest budget.
// 2. Remote inspect + recovery CLI surface manifest pending-skip /
//    no-inner-encryption warnings (unverified-labelled for V4).
// 3. Restore swap clears backup_key_pop_challenges, creating the
//    lazily-created table first so its absence cannot fail the swap.

const pathOf = (segments: number) =>
  Array.from({ length: segments }, (_, i) => `s${i}`).join('/');

function webdavInput(remotePath: string) {
  return {
    destinations: [{
      id: 'd1', name: 'DAV', type: 'webdav', includeAttachments: true,
      destination: {
        baseUrl: 'https://dav.example.test', username: 'user',
        password: 'pw', remotePath,
      },
      schedule: {
        enabled: true, intervalHours: 24, startTime: '03:00',
        timezone: 'UTC', retentionCount: 30,
      },
    }],
  } as any;
}

function s3Input(rootPath: string) {
  return {
    destinations: [{
      id: 'd1', name: 'S3', type: 's3', includeAttachments: true,
      destination: {
        endpoint: 'https://s3.example.test', bucket: 'bucket',
        addressingStyle: 'path-style', region: 'auto',
        accessKeyId: 'ak', secretAccessKey: 'sk', rootPath,
      },
      schedule: {
        enabled: true, intervalHours: 24, startTime: '03:00',
        timezone: 'UTC', retentionCount: 30,
      },
    }],
  } as any;
}

test('deep18240: WebDAV remotePath over 41 segments is refused at save, 41 and below pass', () => {
  assert.equal(MAX_WEBDAV_REMOTE_PATH_SEGMENTS, 41);
  for (const segments of [1, 40, 41]) {
    const saved = normalizeBackupSettingsInput(
      webdavInput(pathOf(segments)), { destinations: [] } as any, 'dav.example.test');
    assert.equal((saved.destinations[0].destination as any).remotePath, pathOf(segments));
  }
  // Empty segments (double slashes, trailing slash) do not count,
  // matching the sync batch-size segment counter.
  const padded = `${pathOf(41).split('/').join('//')}/`;
  assert.ok(normalizeBackupSettingsInput(
    webdavInput(padded), { destinations: [] } as any, 'dav.example.test'));
  for (const segments of [42, 100]) {
    assert.throws(
      () => normalizeBackupSettingsInput(
        webdavInput(pathOf(segments)), { destinations: [] } as any, 'dav.example.test'),
      new RegExp(`WebDAV remote path must have at most 41 segments \\(got ${segments}\\)`));
  }
  // A stored legacy path deeper than the cap still loads (so the
  // admin can open the panel and shorten it); only saving refuses.
  const stored = parseBackupSettings(JSON.stringify(webdavInput(pathOf(60))));
  assert.equal((stored.destinations[0].destination as any).remotePath, pathOf(60));
});

test('deep18240: S3 rootPath is not segment-capped', () => {
  const saved = normalizeBackupSettingsInput(
    s3Input(pathOf(100)), { destinations: [] } as any, 's3.example.test');
  assert.equal((saved.destinations[0].destination as any).rootPath, pathOf(100));
});

const manifest = (overrides: Record<string, unknown>) => ({
  formatVersion: 4, exportedAt: '2026-12-26T00:00:00.000Z', appVersion: 'test',
  storageKind: null, tableCounts: {}, includes: { attachments: true },
  blobSummary: { attachmentFiles: 0, totalBytes: 0, largestObjectBytes: 0 },
  ...overrides,
} as any);

test('deep18240: inspect warnings carry pending-skip and no-inner-layer, unverified-labelled', () => {
  // V4 server-side: signature unverified, both warnings labelled.
  const v4 = remoteInspectManifestWarnings(
    manifest({ skippedPendingAttachments: 3 }), false);
  assert.equal(v4.length, 2);
  assert.match(v4[0], /^Unverified manifest: 3 pending attachment\(s\)/);
  assert.match(v4[0], /does not contain them/);
  assert.match(v4[1], /^Unverified manifest: This backup has no inner encryption layer/);
  assert.match(v4[1], /plaintext restore archive/);
  // Verified plaintext archive: same warnings, no unverified label.
  const verified = remoteInspectManifestWarnings(
    manifest({ skippedPendingAttachments: 1 }), true);
  assert.equal(verified.length, 2);
  assert.ok(verified.every((warning) => !warning.startsWith('Unverified')));
  // Complete double-layer archive: no manifest warnings.
  assert.deepEqual(remoteInspectManifestWarnings(manifest({
    skippedPendingAttachments: 0, innerEncryption: 'xaes-256-gcm-v1',
  }), false), []);
  // Inner layer present but pending skipped: only the pending warning.
  const pendingOnly = remoteInspectManifestWarnings(manifest({
    skippedPendingAttachments: 2, innerEncryption: 'xaes-256-gcm-v1',
  }), true);
  assert.equal(pendingOnly.length, 1);
  assert.match(pendingOnly[0], /2 pending attachment/);
  // Unreadable manifest / malformed counts: no invented warnings,
  // and an unrecognized innerEncryption value is not a known layer.
  assert.deepEqual(remoteInspectManifestWarnings(null, false), []);
  const malformed = remoteInspectManifestWarnings(manifest({
    skippedPendingAttachments: '3', innerEncryption: 'rot13',
  }), true);
  assert.equal(malformed.length, 1);
  assert.match(malformed[0], /no inner encryption layer/);
  // Bounded: never more than 2 warnings, each at most 512 chars,
  // even with a huge (safe-integer) forged count.
  const huge = remoteInspectManifestWarnings(
    manifest({ skippedPendingAttachments: Number.MAX_SAFE_INTEGER }), false);
  assert.ok(huge.length <= 2 && huge.every((warning) => warning.length <= 512));
});

test('deep18240: recovery CLI no longer filters the no-inner-encryption warning', () => {
  const innerText = 'BACKUP_ENCRYPTION_KEY is not set: this backup has no inner '
    + 'encryption layer, so restoring it uploads the plaintext restore archive.';
  const pendingText = '2 pending attachment(s) had no uploaded blob and were '
    + 'skipped; this backup does not contain them';
  // Manifest carries both texts and the payload really is single-layer.
  assert.deepEqual(
    manifestIntegrityWarnings(
      { sizeWarnings: [innerText, pendingText], skippedPendingAttachments: 2 }, false),
    [pendingText, innerText]);
  // Legacy archive without the inner warning text: synthesized from
  // the actual decrypted payload, pending falls back to the count.
  const legacy = manifestIntegrityWarnings({ skippedPendingAttachments: 5 }, false);
  assert.equal(legacy.length, 2);
  assert.match(legacy[0], /^5 pending attachment\(s\)/);
  assert.match(legacy[1], /no inner encryption layer/);
  // Double-layer payload: no inner warning even if the manifest
  // text claims otherwise (payload is the ground truth).
  assert.deepEqual(
    manifestIntegrityWarnings({ sizeWarnings: [innerText] }, true), []);
  assert.deepEqual(manifestIntegrityWarnings({}, true), []);
  // Bounded against a manifest stuffed with pending warnings.
  const stuffed = manifestIntegrityWarnings({
    sizeWarnings: Array.from({ length: 50 }, () => pendingText.repeat(20)),
  }, false);
  assert.ok(stuffed.length <= 5);
  assert.ok(stuffed.every((warning) => warning.length <= 512));
});

function fakeDb(sqlite: DatabaseSync): any {
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({
      success: true,
      meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
    }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  return {
    prepare,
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
}

const RESET_TABLES = [
  'attachments', 'ciphers', 'folders', 'webauthn_credentials',
  'domain_settings', 'user_revisions', 'sends',
  'trusted_two_factor_device_tokens', 'auth_requests',
  'webauthn_challenges', 'devices', 'invites', 'users', 'config',
  'used_refresh_tokens', 'refresh_tokens', 'totp_login_replays',
  'used_user_verification_tokens',
];

test('deep18240: restore swap clears backup_key_pop_challenges (table present)', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  for (const table of RESET_TABLES) sqlite.exec(`CREATE TABLE ${table} (id TEXT)`);
  sqlite.exec(`CREATE TABLE backup_key_pop_challenges (
    challenge_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, key_id TEXT NOT NULL,
    challenge_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL)`);
  sqlite.prepare(
    'INSERT INTO backup_key_pop_challenges VALUES (?, ?, ?, ?, ?, ?)')
    .run('c1', 'old-admin', 'key1', 'hash', Date.now() + 60_000, 'now');
  const db = fakeDb(sqlite);
  await db.batch(buildResetImportTargetStatements(db));
  const row = sqlite.prepare(
    'SELECT COUNT(*) AS n FROM backup_key_pop_challenges').get() as any;
  assert.equal(row.n, 0);
});

test('deep18240: restore swap succeeds when backup_key_pop_challenges does not exist yet', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  for (const table of RESET_TABLES) sqlite.exec(`CREATE TABLE ${table} (id TEXT)`);
  const db = fakeDb(sqlite);
  // CREATE TABLE IF NOT EXISTS precedes the DELETE in the same
  // batch, so a fresh instance (table never created) cannot fail
  // the whole swap; the created table matches the lazy schema.
  await db.batch(buildResetImportTargetStatements(db));
  const columns = (sqlite.prepare(
    'PRAGMA table_info(backup_key_pop_challenges)').all() as any[])
    .map((column) => column.name);
  assert.deepEqual(columns, [
    'challenge_id', 'user_id', 'key_id', 'challenge_hash', 'expires_at', 'created_at',
  ]);
});
