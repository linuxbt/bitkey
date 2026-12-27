import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { handleRegister } from '../src/handlers/accounts';
import { handleAdminDeleteInvite } from '../src/handlers/admin';
import { loadRemoteAttachmentIndex, saveRemoteAttachmentIndex } from '../src/handlers/backup';
import { LIMITS } from '../src/config/limits';
import { AuthService } from '../src/services/auth';
import { ensureBackupSignerKey } from '../src/services/backup-v4';
import {
  pruneRemoteBackupArchives,
  setBackupDnsResolverForTests,
} from '../src/services/backup-uploader';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { inviteId } from '../src/utils/invite-id';
import type { Env, User } from '../src/types';

// deep117840 batch 2 (backup/admin/accounts):
// C1 a duplicate copy deleted on the destination no longer blocks
//    orphan-blob pruning forever: prune reports the missing/listed
//    sets, only a missing countable archive stays fail-closed, and
//    onPruned unregisters listing-confirmed-missing duplicates.
// C2 index anti-rollback: a save with no recorded state floors the
//    generation at the current time instead of restarting the
//    counter; an unauthenticated index's claimed generation is
//    never trusted.
// H1 admin invite delete resolves legacy rows by SQL-selecting
//    non-hash rows (EXISTS probe first) instead of paging the
//    whole table before proof.
// G1 RSA SPKI probe also requires exponent 65537 and an odd modulus.
// A1 TOTP budget comment: login and step-up each get 5/hour.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'error', () => undefined);
  ctx.mock.method(console, 'warn', () => undefined);
  const queries: string[] = [];
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      queries.push(sql);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => { queries.push(sql); return sqlite.prepare(sql).get(...values) ?? null; },
    all: async () => { queries.push(sql); return { success: true, results: sqlite.prepare(sql).all(...values) }; },
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(48).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, db, env, queries };
}

// ---- C1 ----

const PREFERRED = 'bitkey_backup_20261221_030000_abc12.zip';
const COUNTABLE = 'bitkey_backup_20261220_030000_def34.zip';
const DUPLICATE = 'bitkey_backup_20261220_030000_copy1.zip';
const MISSING_COUNTABLE = 'bitkey_backup_20261219_030000_98765.zip';

function webDavRecord() {
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = {
    baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '',
  } as any;
  return record;
}

function mockWebDav(ctx: test.TestContext, deleted: string[]) {
  const entry = (href: string, isDirectory: boolean) =>
    `<response><href>${href}</href><propstat><prop>`
    + `<resourcetype>${isDirectory ? '<collection/>' : ''}</resourcetype>`
    + `<getcontentlength>10</getcontentlength>`
    + `<getlastmodified>Mon, 21 Dec 2026 03:00:00 GMT</getlastmodified>`
    + `</prop></propstat></response>`;
  const listings: Record<string, string> = {
    '/': [
      entry(`/${PREFERRED}`, false),
      entry(`/${COUNTABLE}`, false),
      entry('/attachments/', true),
    ].join(''),
    '/attachments': [
      entry('/attachments/.nodewarden-attachment-index.v1.json', false),
      entry('/attachments/c1/', true),
    ].join(''),
    '/attachments/c1': [
      entry('/attachments/c1/a1', false),
      entry('/attachments/c1/orphan', false),
    ].join(''),
  };
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') {
      const body = listings[pathname.replace(/\/$/, '') || '/'];
      if (body === undefined) return new Response(null, { status: 404 });
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${body}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') {
      deleted.push(pathname.slice(1));
      return new Response(null, { status: 204 });
    }
    if (init.method === 'HEAD') {
      return deleted.includes(pathname.slice(1))
        ? new Response(null, { status: 404 })
        : new Response(null, { status: 200, headers: { 'Content-Length': '10' } });
    }
    return new Response(null, { status: 405 });
  });
}

test('deep117840 C1: missing duplicate does not block orphan prune; result carries missing/listed', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  mockWebDav(ctx, deleted);
  let outcome: any = null;
  await pruneRemoteBackupArchives(webDavRecord(), null, 'backup.example.test', PREFERRED, {
    archiveAttachmentRefs: new Map([
      [PREFERRED, ['c1/a1']],
      [COUNTABLE, ['c1/a1']],
      [DUPLICATE, ['c1/a1']],
    ]),
    registeredArchiveNames: new Set([PREFERRED, COUNTABLE]),
    onPruned: async (result) => { outcome = result; },
  });
  assert.deepEqual(deleted, ['attachments/c1/orphan'],
    'orphan blob reclaimed despite the remotely-deleted duplicate');
  assert.equal(outcome.attachmentPruneError, null);
  assert.deepEqual(outcome.missingRegisteredNames, [DUPLICATE]);
  assert.ok(outcome.listedArchiveNames.includes(PREFERRED));
  assert.ok(outcome.listedArchiveNames.includes(COUNTABLE));
  assert.ok(!outcome.listedArchiveNames.includes(DUPLICATE),
    'listing confirms the duplicate is gone, so onPruned may unregister it');

  // onPruned wiring: only duplicates confirmed missing are
  // unregistered; a missing countable archive is never dropped there.
  const backup = read('src/handlers/backup.ts');
  assert.match(backup, /deduped\.duplicates\.has\(fileName\)\s*\n\s*&& missing\.has\(fileName\) && !listed\.has\(fileName\)/);
});

test('deep117840 C1: missing countable archive stays fail-closed', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  mockWebDav(ctx, deleted);
  let outcome: any = null;
  await pruneRemoteBackupArchives(webDavRecord(), null, 'backup.example.test', PREFERRED, {
    archiveAttachmentRefs: new Map([
      [PREFERRED, ['c1/a1']],
      [COUNTABLE, ['c1/a1']],
      [DUPLICATE, ['c1/a1']],
      [MISSING_COUNTABLE, ['c1/a1']],
    ]),
    registeredArchiveNames: new Set([PREFERRED, COUNTABLE, MISSING_COUNTABLE]),
    onPruned: async (result) => { outcome = result; },
  });
  assert.deepEqual(deleted, [], 'no blob deleted while a countable archive is missing');
  assert.match(outcome.attachmentPruneError, /missing from the destination listing/);
  assert.match(outcome.attachmentPruneError, new RegExp(MISSING_COUNTABLE));
  assert.deepEqual(
    [...outcome.missingRegisteredNames].sort(),
    [DUPLICATE, MISSING_COUNTABLE].sort());
});

// ---- C2 ----

test('deep117840 C2: no-state save floors generation at now; claimed generation untrusted', async (ctx) => {
  const f = await fixture(ctx);
  await ensureBackupSignerKey(f.env);
  let stored: Uint8Array | null = null;
  const session: any = {
    download: async () => {
      if (!stored) throw new Error('WebDAV download failed: 404');
      return { bytes: stored };
    },
    exists: async () => !!stored,
    list: async () => ({ provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [] }),
    putFile: async (_path: string, bytes: Uint8Array) => { stored = bytes; },
  };
  const emptyIndex = (extra: Record<string, unknown> = {}): any => ({
    blobs: new Map([['c1/a1', { sizeBytes: 10, sha256Hex: 'a'.repeat(64) }]]),
    archives: new Map([['bitkey_backup_x.zip', ['c1/a1']]]),
    archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
    ...extra,
  });
  const generationOf = (bytes: Uint8Array) =>
    JSON.parse(new TextDecoder().decode(bytes)).generation as number;

  // First save (no recorded state): generation starts at the
  // current time, not at 1.
  const before = Date.now();
  const first = emptyIndex();
  await saveRemoteAttachmentIndex(session, first, f.env, 'destination-A');
  const firstBytes = stored!;
  assert.ok(first.generation > before, `generation ${first.generation} floored at now`);
  assert.equal(generationOf(firstBytes), first.generation);
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);

  // With recorded state, numbering is the recorded generation + 1.
  const second = await loadRemoteAttachmentIndex(session, f.env, 'destination-A');
  await saveRemoteAttachmentIndex(session, second, f.env, 'destination-A');
  assert.equal(second.generation, first.generation + 1);

  // State row lost: the present index is unauthenticated, and the
  // rebuild save floors at now again — a tampered self-reported
  // generation on the unauthenticated object is ignored.
  f.sqlite.exec("DELETE FROM config WHERE key LIKE 'backup.remote-attachment-index-state.v1.%'");
  const rebuilt = await loadRemoteAttachmentIndex(session, f.env, 'destination-A');
  assert.equal(rebuilt.authenticated, false);
  rebuilt.generation = 999_999_999_999_999;
  const beforeRebuild = Date.now();
  await saveRemoteAttachmentIndex(session, rebuilt, f.env, 'destination-A');
  assert.ok(rebuilt.generation > beforeRebuild, 'rebuild generation floored at now');
  assert.ok(rebuilt.generation < 999_999_999_999_999,
    'unauthenticated claimed generation not trusted');
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);

  // Replaying the pre-loss index no longer authenticates.
  stored = firstBytes;
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, false,
    'old generation cannot roll the registry back after a state-loss rebuild');
});

// ---- H1 ----

test('deep117840 H1: invite delete resolves legacy by SQL, proof still after resolution', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (input: string) => input === 'good-hash');
  const admin = {
    id: 'owner', email: 'owner@example.test', role: 'admin', status: 'active',
    masterPasswordHash: 'stored-verifier', securityStamp: 'stamp-1',
    totpSecret: null, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null,
    yubikeyKey5: null, yubikeyNfc: false,
  } as unknown as User;
  // Proof re-reads the actor row (deep2760): it must match the snapshot.
  f.sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('owner','owner@example.test','stored-verifier','key',1,6,256,4,'stamp-1','admin','active','now','now')"
  ).run();
  const insert = f.sqlite.prepare(
    "INSERT INTO invites(code,created_by,status,expires_at,created_at,updated_at) VALUES(?,'owner','active','2999-01-01','now','now')");
  const deleteInvite = (id: string, body?: Record<string, unknown>) =>
    handleAdminDeleteInvite(new Request(`https://vault.test/api/admin/invites/${id}`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    }), f.env, admin, id);
  const proof = { masterPasswordHash: 'good-hash' };
  const rowCount = (code: string) => Number((f.sqlite.prepare(
    'SELECT COUNT(*) AS n FROM invites WHERE code = ?').get(code) as any).n);

  // Many stored-hash rows, no legacy rows: unknown id is a 404
  // before proof (empty body, no proof burned) and the whole table
  // is never paged through listInvites.
  for (let i = 0; i < 1200; i += 1) insert.run(i.toString(16).padStart(64, '0'));
  f.queries.length = 0;
  const unknown = await deleteInvite('f'.repeat(64));
  assert.equal(unknown.status, 404, 'unknown id 404s before proof');
  assert.ok(f.queries.some((sql) => /EXISTS\(SELECT 1 FROM invites/.test(sql)),
    'EXISTS probe used when no legacy rows exist');
  assert.ok(!f.queries.some((sql) => /ORDER BY created_at/.test(sql)),
    'listInvites full-table paging not used');

  // Legacy plaintext rows past one scan page, target sorting last.
  for (let i = 0; i < 600; i += 1) insert.run(`a${i.toString(16).padStart(39, '0')}`);
  const legacyCode = 'z'.repeat(40);
  insert.run(legacyCode);
  const legacyId = await inviteId(legacyCode);
  const noProof = await deleteInvite(legacyId);
  assert.equal(noProof.status, 400, 'resolved legacy target reaches the proof gate');
  assert.match(await noProof.text(), /masterPasswordHash is required/);
  assert.equal(rowCount(legacyCode), 1, 'nothing deleted without proof');
  assert.equal((await deleteInvite(legacyId, proof)).status, 204, 'legacy invite deletable');
  assert.equal(rowCount(legacyCode), 0);

  // Stored-hash row: direct primary-key resolution, unchanged.
  const hashCode = 'b'.repeat(64);
  insert.run(hashCode);
  assert.equal((await deleteInvite(hashCode, proof)).status, 204);
  assert.equal(rowCount(hashCode), 0);

  // Coexisting duplicate stock (plaintext row + its hash row): the
  // hash row resolves directly first, then the legacy row.
  const bothCode = 'c'.repeat(40);
  const bothId = await inviteId(bothCode);
  insert.run(bothCode);
  insert.run(bothId);
  assert.equal((await deleteInvite(bothId, proof)).status, 204);
  assert.equal(rowCount(bothId), 0, 'hash row deleted first');
  assert.equal(rowCount(bothCode), 1, 'legacy row still present');
  assert.equal((await deleteInvite(bothId, proof)).status, 204);
  assert.equal(rowCount(bothCode), 0, 'legacy row deleted on the second call');
});

// ---- G1 ----

test('deep117840 G1: RSA probe requires exponent 65537 and odd modulus', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'getUserCount', async () => 0);
  const b64 = (bytes: number, fill: number) => Buffer.alloc(bytes, fill).toString('base64');
  const wrappedKey = `2.${b64(16, 1)}|${b64(80, 2)}|${b64(32, 3)}`;
  const enc7 = `7.${b64(96, 9)}`;
  const register = (publicKey: string) => handleRegister(new Request(
    'https://vault.example.test/api/accounts/register',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'owner@example.test',
        masterPasswordHash: `${'A'.repeat(43)}=`,
        key: wrappedKey,
        keys: { publicKey, encryptedPrivateKey: enc7 },
      }),
    },
  ), {
    DB: {},
    JWT_SECRET: randomBytes(48).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  } as unknown as Env);

  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');

  // Genuine key (e = 65537, odd modulus) passes the gate.
  const good = await register(toB64(spki));
  assert.doesNotMatch(await good.text(), /publicKey is not a valid base64 public key/);

  // Exponent 65539 (01 00 03): same SPKI length, imports fine, but
  // JWK e is AQAD, not AQAB.
  const wrongExponent = Uint8Array.from(spki);
  wrongExponent[wrongExponent.length - 1] = 3;
  const badExponent = await register(toB64(wrongExponent));
  assert.equal(badExponent.status, 400);
  assert.match(await badExponent.text(), /publicKey is not a valid base64 public key/);

  // Even modulus (low bit cleared; the modulus INTEGER's last byte
  // sits just before the 5-byte exponent INTEGER): imports fine,
  // but no real RSA modulus is even.
  const evenModulus = Uint8Array.from(spki);
  evenModulus[evenModulus.length - 6] &= 0xfe;
  const badModulus = await register(toB64(evenModulus));
  assert.equal(badModulus.status, 400);
  assert.match(await badModulus.text(), /publicKey is not a valid base64 public key/);

  // Stock keys re-sent unchanged are not re-judged (write-side only).
  const accounts = read('src/handlers/accounts.ts');
  assert.match(accounts, /body\.publicKey !== user\.publicKey/);
  assert.match(accounts, /nextPublicKey !== user\.publicKey/);
});

// ---- A1 ----

test('deep117840 A1: TOTP budget comment states both surfaces get 5/hour', () => {
  assert.equal(LIMITS.rateLimit.totpMaxAttemptsPerHour, 5);
  const limits = read('src/config/limits.ts');
  assert.match(limits, /login surface[\s\S]*?step-up proof surface[\s\S]*?5\/hour on each side, not 5\/hour shared/);
});
