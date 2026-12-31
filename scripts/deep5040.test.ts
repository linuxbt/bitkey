import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { cipherToResponse, sanitizeResponseDate } from '../src/handlers/ciphers';
import { normalizeIconHost } from '../src/router-public';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { unzipBackupArchiveEntries } from '../src/services/backup-archive';
import { zipSync, strToU8 } from 'fflate';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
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
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  return { sqlite, db, storage: new StorageService(db, 'test-key') };
}

function insertCipher(sqlite: any, id: string, deletedAt: string | null, data = '{"login":null}') {
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO ciphers (id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at)
     VALUES (?, 'u1', 1, NULL, 'n', NULL, 0, ?, 0, NULL, ?, ?, NULL, ?)`
  ).run(id, data, now, now, deletedAt);
}

test('deep5040: bulk permanent delete pins exact stamps in chunked json_each deletes', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  const stamps = new Map<string, string>();
  for (let i = 0; i < 30; i += 1) {
    const stamp = new Date(Date.now() - i * 1000).toISOString();
    insertCipher(sqlite, `c${i}`, stamp);
    stamps.set(`c${i}`, stamp);
  }
  // Restored + re-trashed after the read: fresh stamp must survive.
  insertCipher(sqlite, 'survivor', new Date().toISOString());
  stamps.set('survivor', new Date(Date.now() - 999_000).toISOString());
  const { deletedIds, revisionDate } = await storage.bulkDeleteCiphers(
    [...stamps.keys()], 'u1', { expectedDeletedAtById: stamps });
  assert.equal(deletedIds.length, 30);
  assert.ok(revisionDate);
  const left: any = sqlite.prepare(`SELECT id FROM ciphers`).all();
  assert.deepEqual(left.map((r: any) => r.id), ['survivor']);
});

test('deep5040: corrupt rows are visible to bulk affected-row reads as stubs', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  insertCipher(sqlite, 'bad', null, '{corrupt');
  insertCipher(sqlite, 'good', null);
  assert.equal((await storage.getCiphersByIds(['bad', 'good'], 'u1')).length, 1);
  const withCorrupt: any[] = await storage.getCiphersByIdsIncludingCorrupt(['bad', 'good'], 'u1');
  assert.equal(withCorrupt.length, 2);
  assert.equal(withCorrupt.find((c) => c.id === 'bad').__corruptCipherData, true);
  // Bulk soft-delete actually trashes the corrupt row by column.
  const changedOut = { changed: 0 };
  await storage.bulkSoftDeleteCiphers(['bad'], 'u1', null, changedOut);
  assert.equal(changedOut.changed, 1);
  const row: any = sqlite.prepare(`SELECT deleted_at, data FROM ciphers WHERE id='bad'`).get();
  assert.ok(row.deleted_at);
  assert.equal(row.data, '{corrupt');
});

test('deep5040: garbage legacy dates are sanitized at the response layer only', () => {
  assert.equal(sanitizeResponseDate('2024-01-02T03:04:05.000Z'), '2024-01-02T03:04:05.000Z');
  assert.equal(sanitizeResponseDate('garbage'), '1970-01-01T00:00:00.000Z');
  const response: any = cipherToResponse({
    id: 'c1', userId: 'u1', type: 1, folderId: null, name: null, notes: null,
    favorite: false, reprompt: 0, key: null,
    createdAt: 'not-a-date', updatedAt: 'also-bad',
    archivedAt: 'junk', deletedAt: 'junk',
    login: null, card: null, identity: null, secureNote: null, sshKey: null,
    fields: null, passwordHistory: null,
  } as any, []);
  assert.equal(response.creationDate, '1970-01-01T00:00:00.000Z');
  assert.equal(response.revisionDate, '1970-01-01T00:00:00.000Z');
  // Trash/archive semantics preserved: still nonempty.
  assert.ok(response.deletedDate);
  assert.ok(response.archivedDate);
});

test('deep5040: icon host reserved suffixes and equivalent-domain suffixes', () => {
  for (const host of ['a.private', 'a.ip', 'a.mail', 'a.domain', 'router.fritz.box', 'fritz.box']) {
    assert.equal(normalizeIconHost(host), null, host);
  }
  assert.equal(normalizeIconHost('example.com'), 'example.com');
  for (const suffix of ['r.appspot.com', 'pages.gitlab.io', 'convex.cloud', 'okta-emea.com', 'vf.force.com', 'content.force.com']) {
    assert.equal(normalizeEquivalentDomain(`tenant.${suffix}`), `tenant.${suffix}`, suffix);
  }
});

test('deep5040: ZIP selective unzip never inflates prototype-chain names', () => {
  const zip = zipSync({
    'manifest.json': strToU8('{}'),
    '__proto__': strToU8('polluted'),
    'constructor': strToU8('polluted'),
  });
  const out = unzipBackupArchiveEntries(zip, { 'manifest.json': 1024 });
  assert.deepEqual(Object.keys(out), ['manifest.json']);
});

test('deep5040: static wiring for the remaining fixes', () => {
  const pub = read('src/router-public.ts');
  assert.ok(pub.includes('publicTokenPrecheck'));
  assert.ok(pub.includes('verifyWebSocketConnectionToken'));
  const sync = read('src/handlers/sync.ts');
  assert.ok(sync.includes('vaultData.user')); // profile rides the snapshot batch
  const sensitive = read('src/services/sensitive-operation.ts');
  assert.ok(sensitive.includes('freshActorAfterProof'));
  for (const file of ['src/handlers/backup.ts', 'src/handlers/domains.ts', 'src/handlers/accounts.ts']) {
    assert.ok(read(file).includes('freshActorAfterProof'), file);
  }
  assert.ok(read('src/utils/response.ts').includes('X-NodeWarden-New-Recovery-Code'));
  const devices = read('src/handlers/devices.ts');
  assert.ok(devices.includes('refundNewDeviceBudget'));
  assert.ok(devices.includes('removedTrusted > 0 || removedSessions > 0'));
  assert.ok(devices.includes('safeWriteAuditEventSampled(env, registerAudit'));
  assert.ok(read('src/handlers/accounts.ts').includes('account.profile.update:${user.id}'));
  assert.ok(read('src/services/backup-import.ts').includes('withPreparedAttachments'));
  assert.ok(!read('src/handlers/import.ts').includes(`includes('"format_version"')`));
  const sends = read('webapp/src/components/SendsPage.tsx');
  assert.ok(sends.includes('requestDiscardDraft'));
  assert.ok(read('webapp/src/lib/api/send.ts').includes('if (!text.length)'));
  assert.ok(read('webapp/src/lib/clipboard.ts').includes('copyWriteQueue'));
  assert.ok(read('webapp/src/lib/password-generator.ts').includes('customWordCount'));
  const gitignore = read('.gitignore');
  for (const name of ['vault.zip', 'passwords.zip', 'logins.zip', 'recovery.txt',
    'master-password.txt', 'api-key.txt', 'session.json', 'vault_export.json']) {
    assert.ok(gitignore.split('\n').includes(name), name);
    assert.ok(read('webapp/vite.config.ts').includes(`**/${name}`), name);
  }
  const validate = read('scripts/validate-supply-chain.mjs');
  assert.ok(validate.includes('preview_id is a placeholder'));
  assert.ok(validate.includes('preview_bucket_name is a placeholder'));
  const passkeys = read('src/handlers/account-passkeys.ts');
  assert.ok(passkeys.includes("blob.userKeyLabel !== 'bitkey-passkey-userkey'"));
  assert.ok(passkeys.includes('mlkemPublicKey.length !== 2092'));
});
