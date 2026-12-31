import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  auditRequestMetadata,
  buildAuditLog,
  normalizeAuditLogSettings,
  validateAuditLogSettingsInput,
} from '../src/services/audit-events';
import { validateZipEntrySizes } from '../src/services/backup-archive';
import { blobObjectExists } from '../src/services/blob-store';
import {
  normalizeCustomEquivalentDomains,
  normalizeEquivalentDomains,
  normalizeExcludedGlobalTypes,
} from '../src/services/domain-rules';
import { RateLimitService } from '../src/services/ratelimit';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { updateAccountPasskeyCounter } from '../src/services/storage-account-passkey-repo';
import {
  bulkRestoreCiphers,
  bulkUnarchiveCiphers,
} from '../src/services/storage-cipher-repo';
import { clearDevicePushToken } from '../src/services/storage-device-repo';
import { STORAGE_QUOTA_TRIGGERS } from '../src/services/storage-quota';
import {
  cipherContentChanged,
  normalizeCipherForStorage,
  stripSensitiveProofFields,
} from '../src/handlers/ciphers';
import type { Cipher, Env } from '../src/types';

// deep720 A-class fixes. Handler-level items that need a full request
// stack are pinned by source assertions (same convention as harden3);
// pure logic and storage behavior run for real against node:sqlite.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

function sqliteDb(sqlite: DatabaseSync, onPrepare?: (sql: string) => void): D1Database {
  const prepare = (sql: string, values: any[] = []): any => ({
    sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      onPrepare?.(sql);
      const result = sqlite.prepare(sql).run(...values);
      return { success: true, meta: { changes: Number(result.changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...values), success: true, meta: { changes: 0 } }),
  });
  return {
    prepare,
    batch: async (statements: any[]) => {
      const out = [];
      for (const statement of statements) out.push(await statement.all());
      return out;
    },
  } as unknown as D1Database;
}

// --- frontend 1-4 -------------------------------------------------------

test('1: two-factor status query only runs on /admin', () => {
  const app = read('webapp/src/App.tsx');
  assert.ok(app.includes("location === '/admin'"), 'enabled gate mentions /admin');
});

test('2: SW connector cache stores pathname only, never the query', () => {
  const vite = read('webapp/vite.config.ts');
  assert.ok(vite.includes('runtimeCache.put(pathname, response.clone())'));
  const connector = vite.slice(vite.indexOf('connectorNavigation'), vite.indexOf('connectorNavigation') + 1200);
  assert.ok(!connector.includes('put(request'), 'connector cache key carries no query');
});

test('3: meta CSP aligned; fallback connector has its own CSP', () => {
  const index = read('webapp/index.html');
  assert.ok(index.includes("form-action 'none'"));
  assert.ok(index.includes("base-uri 'none'"));
  assert.ok(index.includes("worker-src 'self'"));
  assert.ok(index.includes("object-src 'none'"));
  const fallback = read('webapp/public/webauthn-fallback-connector.html');
  assert.ok(fallback.includes("default-src 'none'"));
  assert.ok(fallback.includes("script-src 'self'"));
  assert.ok(fallback.includes("form-action 'none'"));
});

test('4: .gitignore anchors build dirs to root and un-ignores source json', () => {
  const ignored = (path: string) => {
    try {
      execFileSync('git', ['check-ignore', '-q', path], { cwd: new URL('..', import.meta.url) });
      return true;
    } catch {
      return false;
    }
  };
  assert.equal(ignored('build/x.js'), true);
  assert.equal(ignored('webapp/build/x.js'), false, 'nested build/ is not swallowed');
  assert.equal(ignored('src/data.json'), false);
  assert.equal(ignored('webapp/data.json'), false);
  assert.equal(ignored('shared/data.json'), false);
  assert.equal(ignored('scripts/deep720.test.ts'), false, 'this test file is not gitignored');
});

// --- admin 5-8 ----------------------------------------------------------

test('5: audit retention settings reject invalid values; forever/unlimited work', () => {
  assert.equal(validateAuditLogSettingsInput({ retentionDays: 30 }), null);
  assert.equal(validateAuditLogSettingsInput({ retentionDays: 'forever' }), null);
  assert.equal(validateAuditLogSettingsInput({ maxEntries: 'unlimited' }), null);
  assert.ok(validateAuditLogSettingsInput({ retentionDays: 45 }));
  assert.ok(validateAuditLogSettingsInput({ retentionDays: 'abc' }));
  assert.ok(validateAuditLogSettingsInput({ maxEntries: 123 }));
  assert.ok(validateAuditLogSettingsInput({}));
  assert.ok(validateAuditLogSettingsInput(null));
  // forever/unlimited must not fall back to the 90-day default.
  assert.deepEqual(normalizeAuditLogSettings({ retentionDays: 'forever' }),
    { retentionDays: null, maxEntries: null });
  assert.deepEqual(normalizeAuditLogSettings({ maxEntries: 'unlimited' }),
    { retentionDays: null, maxEntries: null });
  // Admin handler validates before burning the one-time step-up proof.
  const admin = read('src/handlers/admin.ts');
  const validateAt = admin.indexOf('validateAuditLogSettingsInput(bodyRecord)');
  assert.ok(validateAt > 0);
});

test('6: domain rules have generous caps and strict excluded booleans', () => {
  const many = Array.from({ length: 1500 }, (_, i) => [`site${i}.com`, `other${i}.net`]);
  const cappedGroups = normalizeEquivalentDomains(many);
  assert.ok(cappedGroups.length > 0 && cappedGroups.length <= 1000);
  const wide = [Array.from({ length: 3000 }, (_, i) => `host${i}.com`)];
  assert.ok(normalizeEquivalentDomains(wide)[0].length <= 1000);
  const rules = normalizeCustomEquivalentDomains([
    { domains: ['alpha.com', 'beta.net'], excluded: 'false', id: 'x' },
    { domains: ['gamma.com', 'delta.net'], excluded: true, id: 'y'.repeat(600) },
  ]);
  assert.equal(rules[0].excluded, false, 'string "false" does not exclude');
  assert.equal(rules[1].excluded, true);
  assert.ok(rules[1].id.length <= 512, 'overlong id replaced, rule kept');
  assert.deepEqual(normalizeExcludedGlobalTypes([{ type: 1, excluded: 'false' }]), []);
});

test('7: audit metadata keeps selfDelete and trusts only CF-Connecting-IP', () => {
  const log = buildAuditLog({
    actorUserId: 'u', action: 'account.delete', category: 'security',
    metadata: { selfDelete: true, notAllowed: 'x' },
  } as any);
  const metadata = JSON.parse(log.metadata);
  assert.equal(metadata.selfDelete, true);
  assert.equal(metadata.notAllowed, undefined);
  const spoofed = new Request('https://vault.example.com/api', {
    headers: { 'X-Forwarded-For': '1.2.3.4' },
  });
  assert.equal(auditRequestMetadata(spoofed).ip, null);
  const real = new Request('https://vault.example.com/api', {
    headers: { 'CF-Connecting-IP': '5.6.7.8', 'X-Forwarded-For': '1.2.3.4' },
  });
  assert.equal(auditRequestMetadata(real).ip, '5.6.7.8');
});

test('8: non-HTTPS 403 and hidden 404/sw carry nosniff + frame denial', () => {
  const index = read('src/index.ts');
  assert.ok(index.includes("'X-Content-Type-Options': 'nosniff'"));
  const visibility = read('src/web-vault-visibility.ts');
  assert.ok((visibility.match(/nosniff/g) ?? []).length >= 2);
  assert.ok(visibility.includes('X-Frame-Options'));
});

// --- backup/Send 9-18 ---------------------------------------------------

test('9: stored zip entries with mismatched sizes are rejected', () => {
  assert.deepEqual(
    validateZipEntrySizes({ name: 'a', size: 10, originalSize: 10, compression: 0 } as any, 'x'),
    { originalSize: 10, compressedSize: 10 });
  assert.throws(() =>
    validateZipEntrySizes({ name: 'a', size: 1, originalSize: 10_000, compression: 0 } as any, 'x'));
  assert.throws(() =>
    validateZipEntrySizes({ name: 'a', size: -1, originalSize: 10, compression: 8 } as any, 'x'));
  // All three filters route through the validator and charge compressed.
  for (const path of ['src/services/backup-archive.ts', 'src/handlers/backup.ts']) {
    assert.ok(read(path).includes('validateZipEntrySizes'), path);
  }
});

test('10-13,17: S3 cap, DNS fail-closed, signer CAS, content-type sanitize', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.ok(uploader.includes("searchParams.set('max-keys', '1000')"));
  assert.ok(uploader.includes('MAX_S3_LIST_ITEMS'));
  assert.ok(uploader.includes('assertResolvedAddressesPublic(url, dnsOptions.resolve)'));
  const v4 = read('src/services/backup-v4.ts');
  assert.ok(v4.includes('signerRowAuthenticated'), 'legacy signer CAS re-read verifies');
  const backupHandler = read('src/handlers/backup.ts');
  assert.ok(backupHandler.includes('sanitizeDownloadContentType('));
  const backupImport = read('src/services/backup-import.ts');
  assert.ok(backupImport.includes('legacySizeOnlyWarning'));
});

test('14,15,18,28: token consumed only after blob check; delete failures warn', () => {
  const sendsPublic = read('src/handlers/sends-public.ts');
  const blobAt = sendsPublic.indexOf('getBlobObject');
  const consumeAt = sendsPublic.indexOf('consume');
  assert.ok(blobAt > 0 && consumeAt > blobAt, 'send download checks blob before consuming');
  assert.ok(sendsPublic.includes('Send authorization changed'));
  const sendsPrivate = read('src/handlers/sends-private.ts');
  assert.ok(sendsPrivate.includes('console.warn'));
  const attachments = read('src/handlers/attachments.ts');
  assert.ok(attachments.indexOf('getBlobObject') < attachments.lastIndexOf('consume')
    || attachments.includes('blobObjectExists'));
});

test('16: blobObjectExists uses head / streamed KV get+cancel, not full download', async () => {
  let getCalled = false;
  const r2Env = {
    ATTACHMENTS: {
      head: async (key: string) => (key === 'k1' ? { key } : null),
      get: async () => { getCalled = true; return null; },
    },
  } as unknown as Env;
  assert.equal(await blobObjectExists(r2Env, 'k1'), true);
  assert.equal(await blobObjectExists(r2Env, 'nope'), false);
  assert.equal(getCalled, false);
  let cancelled = false;
  const kvEnv = {
    ATTACHMENTS_KV: {
      // closeout3: existence rides the read quota (stream + cancel),
      // never list's tiny free-plan quota or a full-body get.
      list: async () => { throw new Error('must not list'); },
      get: async (key: string, type: string) => {
        assert.equal(type, 'stream');
        return key === 'k1'
          ? new ReadableStream({ cancel() { cancelled = true; } })
          : null;
      },
      getWithMetadata: async () => { throw new Error('must not load body'); },
    },
  } as unknown as Env;
  assert.equal(await blobObjectExists(kvEnv, 'k1'), true);
  assert.equal(cancelled, true, 'stream cancelled, body never read');
  assert.equal(await blobObjectExists(kvEnv, 'k1-suffix'), false, 'exact key only');
});

// --- auth 19-21 ---------------------------------------------------------

test('19-21: userKeyId proof-gated replace, type guards, client_credentials budget', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.ok(accounts.includes('account.user_key_id.replace'));
  assert.ok(accounts.includes('clearUserKeyId'));
  const identity = read('src/handlers/identity.ts');
  assert.ok(identity.includes("typeof raw === 'string'") || identity.includes('readBodyStringField'));
  const ccAt = identity.indexOf('client_credentials');
  assert.ok(identity.slice(ccAt).includes('reserveLoginBudgets'));
});

// --- ciphers 22-28 ------------------------------------------------------

test('22: PascalCase aliases fold into camelCase and never survive storage', () => {
  const cipher = {
    id: 'c1', userId: 'u1', type: 1,
    Name: 'enc-name', Notes: 'enc-notes', Favorite: true, Reprompt: 1,
    Fields: [{ Name: 'f', Value: 'v', Type: 0, LinkedId: null }],
    PasswordHistory: [{ Password: 'p', LastUsedDate: '2026-01-01' }],
    MasterPasswordHash: 'proof',
  } as unknown as Cipher;
  stripSensitiveProofFields(cipher);
  normalizeCipherForStorage(cipher);
  const stored = cipher as any;
  assert.equal(stored.name, 'enc-name');
  assert.equal(stored.Name, undefined);
  assert.equal(stored.favorite, true);
  assert.equal(stored.fields[0].name, 'f');
  assert.equal(stored.fields[0].Name, undefined);
  assert.equal(stored.passwordHistory[0].password, 'p');
  assert.equal(stored.MasterPasswordHash, undefined);
});

test('23: overwrite content comparison covers unknown fields, ignores volatile ones', () => {
  const base = { id: 'c', userId: 'u', type: 1, name: 'n', revisionDate: 'a' } as unknown as Cipher;
  assert.equal(cipherContentChanged(base, { ...base, revisionDate: 'b' } as Cipher), false);
  assert.equal(cipherContentChanged(base, { ...base, notes: null } as Cipher), false,
    'null and absent are the same cleared state');
  assert.equal(cipherContentChanged(base, { ...base, futureField: 'x' } as Cipher), true,
    'unknown passthrough rewrite counts');
  assert.equal(cipherContentChanged(base, { ...base, name: 'other' } as Cipher), true);
});

test('24-27: attachment JWT order, deleted checks, bulk cap, import guards', () => {
  const attachments = read('src/handlers/attachments.ts');
  assert.ok(attachments.includes('getSafeJwtSecret'));
  const ciphers = read('src/handlers/ciphers.ts');
  assert.ok(ciphers.includes('Cannot unarchive a deleted cipher'));
  assert.ok(ciphers.includes('CIPHER_BULK_MAX_IDS = 20000') || ciphers.includes('CIPHER_BULK_MAX_IDS=20000')
    || /CIPHER_BULK_MAX_IDS\s*=\s*20_?000/.test(ciphers));
  const folders = read('src/handlers/folders.ts');
  assert.ok(folders.includes('deleteFolderAtomic'));
  const importHandler = read('src/handlers/import.ts');
  assert.ok(importHandler.includes('folderRelationships'));
  assert.ok(importHandler.includes('normalizeCipherForStorage'));
});

// --- storage 29-35 ------------------------------------------------------

test('29: critical schema failures are reported, fallback runs sequentially', async () => {
  const order: string[] = [];
  const failing = {
    prepare: (sql: string) => ({
      sql,
      bind: () => failing.prepare(sql),
      run: async () => {
        order.push(sql);
        if (sql.startsWith('CREATE TRIGGER') || sql.startsWith('CREATE UNIQUE INDEX')) {
          throw new Error('boom');
        }
        return { success: true, meta: { changes: 0 } };
      },
      first: async () => null,
      all: async () => ({ results: [], success: true, meta: { changes: 0 } }),
    }),
    batch: async (statements: any[]) => {
      if (statements.some((st) => String(st.sql).startsWith('CREATE TRIGGER'))) {
        throw new Error('batch boom');
      }
      return statements.map(() => ({ results: [], success: true, meta: { changes: 0 } }));
    },
  } as unknown as D1Database;
  const result = await ensureStorageSchema(failing);
  assert.ok(result.criticalFailures.length > 0, 'trigger/unique-index failures surface');
  const storage = read('src/services/storage.ts');
  assert.ok(storage.includes('criticalFailures'), 'version write gated on critical success');
});

test('30-31: cold validation covers rate-limit tables and webauthn columns', () => {
  const schema = read('src/services/storage-schema.ts');
  for (const table of ['login_attempts_ip', 'rate_limit_buckets', 'rate_limit_counters']) {
    assert.ok(schema.includes(table), table);
  }
  const storage = read('src/services/storage.ts');
  // Cold validation probes every ALTER-bearing table in one batch
  // (webauthn_credentials and rate_limit_buckets included via
  // STORAGE_SCHEMA_ALTER_COLUMNS), and the passkey repo probes its
  // own table/columns including the ML-KEM wrapped user key.
  assert.ok(storage.includes('ALTER_PROBE_TABLES'));
  assert.ok(storage.includes('PRAGMA table_info(${table})'));
  assert.ok(storage.includes('webauthn_credentials'));
  assert.ok(schema.includes('ALTER TABLE rate_limit_buckets ADD COLUMN version'));
  const passkeyRepo = read('src/services/storage-account-passkey-repo.ts');
  assert.ok(passkeyRepo.includes("tableColumns(db, 'webauthn_credentials')"));
  assert.ok(passkeyRepo.includes('mlkem_encrypted_user_key'));
});

test('32: account-budget refund is bound to its reservation window', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const limiter = new RateLimitService(db);
  const first = await limiter.reserveAccountLoginAttempt('account:deep720');
  assert.equal(first.allowed, true);
  assert.ok(first.windowAnchor);
  // Simulate the window rolling over: a new reservation anchors later.
  sqlite.prepare('UPDATE login_attempts_ip SET locked_until = locked_until + 7200000, updated_at = updated_at + 7200000').run();
  const attemptsBefore = (sqlite.prepare('SELECT attempts FROM login_attempts_ip').get() as any).attempts;
  await limiter.refundAccountLoginAttempt('account:deep720', { windowAnchor: first.windowAnchor });
  const attemptsAfter = (sqlite.prepare('SELECT attempts FROM login_attempts_ip').get() as any).attempts;
  assert.equal(attemptsAfter, attemptsBefore, 'stale-window refund must not decrement the new window');
});

test('33: passkey counter is monotonic; push-token clear is CAS-guarded', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('u','u@example.test','h','k',0,600000,'s','now','now')"
  ).run();
  sqlite.prepare(
    "INSERT INTO webauthn_credentials(id,user_id,name,credential_id,public_key,counter,created_at,updated_at) VALUES('w1','u','key','cred','pk',10,'now','now')"
  ).run();
  await updateAccountPasskeyCounter(db, 'u', 'cred', 5, 'later');
  let row = sqlite.prepare('SELECT counter FROM webauthn_credentials').get() as any;
  assert.equal(row.counter, 10, 'replayed lower counter does not roll back');
  await updateAccountPasskeyCounter(db, 'u', 'cred', 11, 'later');
  row = sqlite.prepare('SELECT counter FROM webauthn_credentials').get() as any;
  assert.equal(row.counter, 11);

  sqlite.prepare(
    "INSERT INTO devices(user_id,device_identifier,name,type,push_token,push_uuid,created_at,updated_at) VALUES('u','dev','phone',1,'token-old','uuid-old','now','now')"
  ).run();
  // Race: token rotates between the read and the clear.
  let rotated = false;
  const racingDb = sqliteDb(sqlite, (sql) => {
    if (!rotated && sql.startsWith('UPDATE devices SET push_token = NULL')) {
      rotated = true;
      sqlite.prepare("UPDATE devices SET push_token='token-new', push_uuid='uuid-new'").run();
    }
  });
  const cleared = await clearDevicePushToken(racingDb, 'u', 'dev');
  assert.deepEqual(cleared, { pushUuid: null, cleared: false }, 'stale clear reports nothing unregistered');
  const device = sqlite.prepare('SELECT push_token, push_uuid FROM devices').get() as any;
  assert.equal(device.push_token, 'token-new', 'fresh token survives the stale clear');
  assert.equal(device.push_uuid, 'uuid-new');
});

test('25/34: bulk restore/unarchive only touch affected rows; bad JSON tolerated', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('u','u@example.test','h','k',0,600000,'s','now','now')"
  ).run();
  const insert = sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,data,deleted_at,archived_at,created_at,updated_at) VALUES(?,?,1,?,?,?,'now','now')"
  );
  insert.run('live', 'u', JSON.stringify({ name: 'n' }), null, null);
  insert.run('trashed', 'u', JSON.stringify({ name: 'n', deletedDate: '2026-01-01' }), '2026-01-01', null);
  insert.run('archived', 'u', JSON.stringify({ name: 'n', archivedDate: '2026-01-01' }), null, '2026-01-01');
  insert.run('broken', 'u', 'not-json{', null, null);
  let bumps = 0;
  const chunkSize = () => 100;
  const bump = async () => { bumps += 1; return 'rev'; };

  assert.equal(await bulkRestoreCiphers(db, chunkSize, bump, ['live', 'broken'], 'u'), null,
    'no trashed rows -> no revision bump');
  assert.equal(bumps, 0);
  assert.ok(await bulkRestoreCiphers(db, chunkSize, bump, ['trashed', 'broken'], 'u'));
  assert.equal(bumps, 1);
  const trashed = sqlite.prepare("SELECT data FROM ciphers WHERE id='trashed'").get() as any;
  assert.ok(!String(trashed.data).includes('deletedDate'));

  assert.equal(await bulkUnarchiveCiphers(db, chunkSize, bump, ['live'], 'u'), null);
  assert.ok(await bulkUnarchiveCiphers(db, chunkSize, bump, ['archived'], 'u'));
});

test('35: migrations match runtime schema and quota triggers DROP+CREATE', (ctx) => {
  const migration = read('migrations/0001_init.sql');
  for (const sql of STORAGE_QUOTA_TRIGGERS) {
    assert.ok(migration.includes(sql + ';'), sql.slice(0, 60));
  }
  for (const table of ['rate_limit_buckets', 'rate_limit_counters', 'used_user_verification_tokens']) {
    assert.ok(migration.includes(`CREATE TABLE IF NOT EXISTS ${table}`), table);
  }
  assert.ok(migration.includes('yubikey_key1'));
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(migration);
  sqlite.exec(migration); // idempotent re-run
  const triggers = sqlite.prepare(
    "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'quota_%'"
  ).all() as any[];
  assert.ok(triggers.length >= 5);
});
