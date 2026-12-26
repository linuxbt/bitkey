import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { strToU8, unzipSync, zipSync } from 'fflate';
import { isLowEntropyServerKey } from '../src/config/known-dummy-secrets';
import {
  assertBackupInnerKeyDecryptable,
  assertBackupInnerKeyValid,
  backupInnerKeyLowEntropy,
  decryptBackupInner,
  encryptBackupInner,
} from '../src/services/backup-inner-crypto';
import {
  backupSettingsKeyLowEntropy,
  decryptBackupSettingsRuntime,
  encryptBackupSettingsEnvelope,
} from '../src/services/backup-settings-crypto';
import { backupInnerKeyGateError } from '../src/handlers/backup';
import { handleCiphersImport } from '../src/handlers/import';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { encrypt as xaesEncrypt } from '../src/crypto/backup-v4/xaes';
import { readExternalBlobFile } from './bitkey-recovery';
import { readZipText } from '../webapp/src/components/ImportPage';
import { buildBitwardenZipBytes, uniqueAttachmentFileName } from '../webapp/src/lib/export-formats';
import type { Env } from '../src/types';

// deep25440 batch 3 (backup / import / frontend):
// C1 low-entropy backup keys refuse encrypt/write, decrypt with warning.
// C2 import replay bumps revision only when stored rows are newer.
// C3 recovery CLI external blobs refuse symlinks.
// C4 web import ZIP normalized duplicate paths refused.
// C5 export ZIP collision key is NFC + lowercase.
// D1/D2/D4/D6/D7/D9/D11 frontend guards (source-level where the
//    behavior is component-local).

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const lowKey = Buffer.alloc(32, 9).toString('base64');
const goodKey = () => randomBytes(32).toString('base64');
const baseEnv = (over: Record<string, unknown> = {}): Env => ({
  JWT_SECRET: 'jwt-secret-value-that-is-long-enough-0123456789',
  ACCOUNT_ENCRYPTION_KEY: goodKey(),
  BACKUP_SETTINGS_ENCRYPTION_KEY: goodKey(),
  BACKUP_ENCRYPTION_KEY: goodKey(),
  ...over,
} as unknown as Env);

test('deep25440 C1: low-entropy backup keys refuse encrypt, decrypt with warning', async (ctx) => {
  ctx.mock.method(console, 'warn', () => undefined);
  assert.equal(isLowEntropyServerKey(lowKey), true);
  assert.equal(isLowEntropyServerKey(goodKey()), false);

  // Inner layer: encrypt + creation pre-flight refuse; restore gate
  // (decrypt path) still passes so old archives stay restorable.
  const lowInner = baseEnv({ BACKUP_ENCRYPTION_KEY: lowKey });
  assert.equal(backupInnerKeyLowEntropy(lowInner), true);
  assert.throws(() => assertBackupInnerKeyValid(lowInner), /BACKUP_ENCRYPTION_KEY/);
  assert.doesNotThrow(() => assertBackupInnerKeyDecryptable(lowInner));
  assert.equal(backupInnerKeyGateError(lowInner, true), null);
  const manifest = new TextEncoder().encode('{"formatVersion":4}');
  await assert.rejects(
    encryptBackupInner(new TextEncoder().encode('{}'), manifest, lowInner),
    /BACKUP_ENCRYPTION_KEY/);

  // A container sealed under the low-entropy key before the gate
  // still decrypts (built by hand, since encrypt now refuses).
  const dbJson = new TextEncoder().encode('{"users":[]}');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', manifest));
  const domain = new TextEncoder().encode('bitkey.backup-inner.v1\0');
  const aad = new Uint8Array(domain.length + digest.length);
  aad.set(domain, 0); aad.set(digest, domain.length);
  const { ciphertext, nonce } = await xaesEncrypt(
    new Uint8Array(Buffer.alloc(32, 9)), dbJson, aad);
  const magic = new TextEncoder().encode('BKINNER1');
  const container = new Uint8Array(magic.length + nonce.length + ciphertext.length);
  container.set(magic, 0); container.set(nonce, magic.length);
  container.set(ciphertext, magic.length + nonce.length);
  assert.deepEqual(await decryptBackupInner(container, manifest, lowInner), dbJson);

  // Settings: write refuses, existing envelope still decrypts.
  const lowSettings = baseEnv({ BACKUP_SETTINGS_ENCRYPTION_KEY: lowKey });
  assert.equal(backupSettingsKeyLowEntropy(lowSettings), true);
  await assert.rejects(
    encryptBackupSettingsEnvelope('{"destinations":[]}', lowSettings),
    /BACKUP_SETTINGS_ENCRYPTION_KEY/);
  const key = await crypto.subtle.importKey(
    'raw', Buffer.alloc(32, 9), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, new TextEncoder().encode('{"destinations":[]}')));
  const envelope = JSON.stringify({
    version: 3,
    runtime: {
      iv: Buffer.from(iv).toString('base64'),
      ciphertext: Buffer.from(sealed).toString('base64'),
    },
  });
  assert.equal(await decryptBackupSettingsRuntime(envelope, lowSettings), '{"destinations":[]}');

  // Good keys are unaffected on both paths.
  const good = baseEnv();
  assert.doesNotThrow(() => assertBackupInnerKeyValid(good));
  const roundTrip = await encryptBackupInner(dbJson, manifest, good);
  assert.deepEqual(await decryptBackupInner(roundTrip, manifest, good), dbJson);
  const sealedGood = await encryptBackupSettingsEnvelope('{"destinations":[]}', good);
  assert.equal(await decryptBackupSettingsRuntime(sealedGood, good), '{"destinations":[]}');
});

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function importFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'error', () => undefined);
  ctx.mock.method(console, 'warn', () => undefined);
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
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
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'jwt-secret-value-that-is-long-enough-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown) => new Request('https://vault.test/api/ciphers/import', {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': '203.0.113.10',
      'Content-Type': 'application/json',
      'Idempotency-Key': 'deep25440-batch3-import',
    },
    body: JSON.stringify(body),
  });
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { sqlite, env, req, one };
}

test('deep25440 C2: replay bumps revision only when stored rows are newer', async (ctx) => {
  const f = await importFixture(ctx);
  const payload = {
    folders: [],
    folderRelationships: [],
    ciphers: [{ type: 1, name: enc(1), login: { username: enc(2) } }],
  };
  let res = await handleCiphersImport(f.req(payload), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const row = f.one('SELECT updated_at FROM ciphers');
  const revision1 = f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date;
  assert.ok(Date.parse(revision1) >= Date.parse(row.updated_at));

  // Ordinary replay: revision already covers the rows, no bump.
  res = await handleCiphersImport(f.req(payload), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(res.headers.get('X-Import-Replayed-Items'), '1');
  assert.equal(
    f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date,
    revision1, 'replay does not bump unconditionally');

  // First attempt landed rows but died before the bump: revision is
  // older than the stored row. The replay repairs exactly that.
  f.sqlite.prepare('UPDATE user_revisions SET revision_date=? WHERE user_id=?')
    .run('2020-01-01T00:00:00.000Z', OWNER);
  res = await handleCiphersImport(f.req(payload), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const revision2 = f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date;
  assert.ok(Date.parse(revision2) > Date.parse(row.updated_at),
    'replay bumps past the stored row updated_at');

  // And the next replay is quiet again.
  res = await handleCiphersImport(f.req(payload), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(
    f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date,
    revision2);
});

test('deep25440 C3: recovery CLI external blob refuses symlinks', (ctx) => {
  const dir = mkdtempSync(join(tmpdir(), 'bitkey-ext-blob-'));
  ctx.after(() => rmSync(dir, { recursive: true, force: true }));
  const outside = join(dir, 'outside.bin');
  writeFileSync(outside, 'secret-outside');
  mkdirSync(join(dir, 'blobs', 'attachments', 'cipher1'), { recursive: true });
  writeFileSync(join(dir, 'blobs', 'attachments', 'cipher1', 'att1'), 'blob-bytes');
  assert.equal(
    readExternalBlobFile(join(dir, 'blobs'), 'cipher1/att1', 1024)?.toString(),
    'blob-bytes');
  assert.equal(readExternalBlobFile(join(dir, 'blobs'), 'cipher1/missing', 1024), null);

  // Symlinked blob file: refused, target never read.
  symlinkSync(outside, join(dir, 'blobs', 'attachments', 'cipher1', 'att2'));
  assert.throws(
    () => readExternalBlobFile(join(dir, 'blobs'), 'cipher1/att2', 1024),
    /symbolic link/);

  // Symlinked intermediate directory: refused too.
  mkdirSync(join(dir, 'elsewhere'), { recursive: true });
  writeFileSync(join(dir, 'elsewhere', 'att3'), 'x');
  symlinkSync(join(dir, 'elsewhere'), join(dir, 'blobs', 'attachments', 'cipher2'));
  assert.throws(
    () => readExternalBlobFile(join(dir, 'blobs'), 'cipher2/att3', 1024),
    /symbolic link/);
});

test('deep25440 C4: web import ZIP normalized duplicate paths refused', () => {
  // Backslash vs slash spellings of one path.
  const zip1 = zipSync({
    'a\\export.json': strToU8('{"one":1}'),
    'a/export.json': strToU8('{"two":2}'),
  });
  assert.throws(() => readZipText(zip1, 'protonpass_json'), /duplicate/i);
  // Case variants of one path.
  const zip2 = zipSync({
    'Export.json': strToU8('{"one":1}'),
    'export.json': strToU8('{"two":2}'),
  });
  assert.throws(() => readZipText(zip2, 'protonpass_json'), /duplicate/i);
  // NFC vs NFD spellings of one name.
  const nfc = 'café/export.json'.normalize('NFC');
  const nfd = 'café/export.json'.normalize('NFD');
  assert.notEqual(nfc, nfd);
  const zip3 = zipSync({ [nfc]: strToU8('{"one":1}'), [nfd]: strToU8('{"two":2}') });
  assert.throws(() => readZipText(zip3, 'protonpass_json'), /duplicate/i);
  // Distinct paths still import.
  const zip4 = zipSync({
    'a/export.json': strToU8('{"good":1}'),
    'a/other.json': strToU8('{"other":1}'),
  });
  assert.equal(readZipText(zip4, 'protonpass_json').text, '{"good":1}');
  // Bitwarden ZIP path shares the guard.
  const page = read('webapp/src/components/ImportPage.tsx');
  assert.match(page, /validateBitwardenZipEntries[\s\S]*?assertNoDuplicateZipEntry\(seenEntryKeys, name\)/);
});

test('deep25440 C5: export ZIP collision key is NFC + lowercase', () => {
  const used = new Set<string>();
  const nfc = 'café.txt'.normalize('NFC');
  const nfd = 'café.txt'.normalize('NFD');
  assert.equal(uniqueAttachmentFileName('c1', nfc, used), nfc);
  const second = uniqueAttachmentFileName('c1', nfd, used);
  assert.notEqual(second.normalize('NFC'), nfc, 'NFD twin gets a suffix, not an overwrite');
  const third = uniqueAttachmentFileName('c1', 'CAFÉ.TXT'.normalize('NFC'), used);
  assert.ok(third.includes('(2)'), `case twin suffixes after NFC twins: ${third}`);
  const names = Object.keys(unzipSync(buildBitwardenZipBytes('{}', [
    { cipherId: 'c1', fileName: nfc, bytes: new Uint8Array([1]) },
    { cipherId: 'c1', fileName: nfd, bytes: new Uint8Array([2]) },
  ])));
  assert.equal(names.length, 3, 'both attachments survive in the archive');
});

test('deep25440 D1/D2: BackupCenter generation guard, input reset, stacked dialogs', () => {
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(page, /localFileCheckGenerationRef/);
  assert.match(page, /generation !== localFileCheckGenerationRef\.current/);
  assert.match(page, /input\.value = '';/);
  // Lower confirm dialogs close before the password prompt opens.
  const localRun = page.slice(page.indexOf('async function runLocalRestore'));
  assert.ok(
    localRun.indexOf('setConfirmLocalRestoreOpen(false)')
      < localRun.indexOf("action: 'import'"),
    'local restore closes lower dialogs before password prompt');
  const remoteRun = page.slice(page.indexOf('async function runRemoteRestore'));
  assert.ok(
    remoteRun.indexOf('setConfirmRemoteReplaceOpen(false)')
      < remoteRun.indexOf("action: 'restoreRemote'"),
    'remote restore closes lower dialogs before password prompt');
});

test('deep25440 D4: English browser preference terminates locale detection', () => {
  const i18n = read('webapp/src/lib/i18n.ts');
  const enCheck = i18n.indexOf("normalized.startsWith('en-')");
  const zhCheck = i18n.indexOf("normalized.startsWith('zh')");
  assert.ok(enCheck > 0 && enCheck < zhCheck,
    'en is matched inside the preference loop, before later entries');
});

test('deep25440 D6: settings field-help sits outside label', () => {
  const page = read('webapp/src/components/SettingsPage.tsx');
  for (const key of [
    'txt_theme_saved_locally',
    'txt_display_language_help',
    'txt_offline_unlock_opt_in_help',
    'txt_password_hint_register_help',
    'txt_yubikey_reconfigure_help',
    'txt_account_passkey_name_help',
  ]) {
    const idx = page.indexOf(`field-help">{t('${key}')}`);
    assert.ok(idx > 0, key);
    const before = page.slice(Math.max(0, idx - 200), idx);
    assert.ok(before.includes('</label>'), `${key} help is after the closing label`);
  }
});

test('deep25440 D7: recovery key verify sequence guards', () => {
  const panel = read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx');
  assert.match(panel, /readBackSeqRef/);
  assert.match(panel, /importSeqRef/);
  assert.match(panel, /seq !== readBackSeqRef\.current/);
  assert.match(panel, /seq !== importSeqRef\.current/);
});

test('deep25440 D9: public Send hidden text is masked until revealed', () => {
  const page = read('webapp/src/components/PublicSendPage.tsx');
  assert.match(page, /decTextHidden: asRecord\(source\.text\)\?\.hidden === true/);
  assert.match(page, /sendData\.decTextHidden && !textRevealed/);
  assert.match(page, /setTextRevealed\(false\)/);
});

test('deep25440 D11: App localStorage access is guarded', () => {
  const app = read('webapp/src/App.tsx');
  assert.match(app, /function safeLocalStorageGet/);
  assert.match(app, /function safeLocalStorageSet/);
  for (const line of app.split('\n')) {
    if (line.includes('window.localStorage.getItem') || line.includes('window.localStorage.setItem')) {
      assert.ok(
        line.includes('return window.localStorage')
          || line.trim().startsWith('window.localStorage.setItem(key')
          || line.includes('LAST_ACTIVITY_STORAGE_KEY'),
        `unguarded localStorage line: ${line.trim()}`);
    }
  }
});
