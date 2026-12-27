import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { formatAttachments, isValidEncString } from '../src/handlers/ciphers';
import { buildAuditLog } from '../src/services/audit-events';
import { normalizeCustomEquivalentDomains } from '../src/services/domain-rules';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { bulkDeleteFolders, deleteFolderAtomic } from '../src/services/storage-folder-repo';
import { saveAccountPasskeyCredential } from '../src/services/storage-account-passkey-repo';
import { tombstoneAllBackupTrustAnchors } from '../src/services/backup-v4';
import type { Env } from '../src/types';

// deep2160 low-regression fixes (3 new Medium + 1 medium-low + lows).
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function sqliteDb(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const stmt = sqlite.prepare(sql);
      if (/^\s*(SELECT|INSERT[\s\S]*RETURNING)/i.test(sql) && /RETURNING/i.test(sql)) {
        const rows = stmt.all(...values);
        return { success: true, results: rows, meta: { changes: rows.length } };
      }
      return { success: true, meta: { changes: Number(stmt.run(...values).changes) } };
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  return { sqlite, db };
}

test('EncString segments are base64 charset, padding only at end, mod4 != 1', () => {
  assert.equal(isValidEncString('2.aaaa|bbbb|cccc'), true);
  assert.equal(isValidEncString('2.aa==|bb==|cc=='), true);
  assert.equal(isValidEncString('7.aa-_'), true);
  assert.equal(isValidEncString('2.a|bbbb|cccc'), false, 'length mod 4 == 1');
  assert.equal(isValidEncString('2.aaaaa|bbbb|cccc'), false, 'length mod 4 == 1');
  assert.equal(isValidEncString('2.aa=a|bbbb|cccc'), false, 'padding in middle');
  assert.equal(isValidEncString('2.aa!a|bbbb|cccc'), false, 'bad charset');
  assert.equal(isValidEncString('2.aa#a|bbbb|cccc'), false, 'bad charset');
  assert.equal(isValidEncString('2.aaaa|bbbb|ccc='), true);
});

test('attachment size/sizeName recomputed from stored size', () => {
  const formatted = formatAttachments([
    { id: '11111111-1111-4111-8111-111111111111', cipherId: 'c1', fileName: '2.aaaa|bbbb|cccc', size: -5, sizeName: 'huge!!', key: null } as any,
    { id: '11111111-1111-4111-8111-111111111112', cipherId: 'c1', fileName: '2.aaaa|bbbb|cccc', size: 2048.5, sizeName: 'x', key: null } as any,
    { id: '11111111-1111-4111-8111-111111111113', cipherId: 'c1', fileName: '2.aaaa|bbbb|cccc', size: 2048, sizeName: 'x', key: null } as any,
  ]);
  assert.equal(formatted?.[0].size, '0');
  assert.equal(formatted?.[0].sizeName, '0 Bytes');
  assert.equal(formatted?.[1].size, '0');
  assert.equal(formatted?.[2].size, '2048');
  assert.equal(formatted?.[2].sizeName, '2.00 KB');
});

test('custom domain duplicate id regenerated; tenant suffixes added', () => {
  const rules = normalizeCustomEquivalentDomains([
    { id: 'same', domains: ['example.com', 'example.net'] },
    { id: 'same', domains: ['example.org', 'example.io'] },
  ]);
  assert.equal(rules.length, 2);
  assert.notEqual(rules[0].id, rules[1].id);
  for (const suffix of ['github.dev', 'gitpod.io', 'csb.app', 'stackblitz.io', 'ngrok.app']) {
    assert.notEqual(
      normalizeEquivalentDomain(`alice.${suffix}`),
      normalizeEquivalentDomain(`bob.${suffix}`),
      `${suffix} tenants must not collapse to one root`,
    );
  }
});

test('audit whitelist keeps changedDevices/cleared', () => {
  const log = buildAuditLog({
    action: 'device.trust.update', category: 'device',
    metadata: { changedDevices: ['d1', 'd2'], cleared: true },
  });
  const metadata = JSON.parse(log.metadata);
  assert.equal(metadata.changedDevices, 2);
  assert.equal(metadata.cleared, true);
});

test('folder delete bump/audit count is the actual deleted count', async (ctx) => {
  const { sqlite, db } = sqliteDb(ctx);
  sqlite.exec(
    'CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, created_at TEXT, updated_at TEXT);' +
    'CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, folder_id TEXT, data TEXT, updated_at TEXT);' +
    'CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT);'
  );
  sqlite.prepare("INSERT INTO folders VALUES('f1','owner','n','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')").run();
  const first = await deleteFolderAtomic(db, 'f1', 'owner', '2026-01-02T00:00:00.000Z');
  assert.equal(first.deletedCount, 1);
  assert.ok(first.revisionDate);
  const again = await deleteFolderAtomic(db, 'f1', 'owner', '2026-01-03T00:00:00.000Z');
  assert.equal(again.deletedCount, 0);
  assert.equal(again.revisionDate, null, 'no bump for a folder already gone');
  const rev = sqlite.prepare('SELECT revision_date FROM user_revisions WHERE user_id=?').get('owner') as any;
  assert.equal(rev.revision_date, first.revisionDate);

  sqlite.prepare("INSERT INTO folders VALUES('f2','owner','n','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')").run();
  let bumps = 0;
  const bulk = await bulkDeleteFolders(db, 'owner', ['f2', 'missing'], async () => { bumps++; return 'rev'; });
  assert.equal(bulk.deletedCount, 1);
  assert.ok(bulk.revisionDate); // deep31440: bump in same batch, callback unused
  assert.equal(bumps, 0);
  const bulkNone = await bulkDeleteFolders(db, 'owner', ['missing'], async () => { bumps++; return 'rev'; });
  assert.equal(bulkNone.deletedCount, 0);
  assert.equal(bulkNone.revisionDate, null);
  assert.equal(bumps, 0, 'no bump when nothing was deleted');
});

test('passkey cap is atomic in the insert', async (ctx) => {
  const { sqlite, db } = sqliteDb(ctx);
  sqlite.exec("CREATE TABLE users(id TEXT PRIMARY KEY, status TEXT, security_stamp TEXT); INSERT INTO users VALUES('owner','active','stamp')");
  const safeBind = (stmt: any, ...values: any[]) => stmt.bind(...values.map((v) => v ?? null));
  const cred = (n: number): any => ({
    id: `id-${n}`, userId: 'owner', purpose: 'login', name: 'k',
    publicKey: 'pk', credentialId: `cred-${n}`, counter: 0, type: 'public-key',
    aaGuid: null, transports: null, encryptedUserKey: null, encryptedPublicKey: null,
    encryptedPrivateKey: null, encryptedDirectUserKey: null, supportsPrf: false,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
  });
  for (let n = 0; n < 5; n++) {
    assert.equal(await saveAccountPasskeyCredential(db, safeBind, cred(n)), true);
  }
  assert.equal(await saveAccountPasskeyCredential(db, safeBind, cred(5)), false, '6th refused atomically');
  assert.equal(await saveAccountPasskeyCredential(db, safeBind, cred(0)), true, 'existing row update still allowed');
});

test('restore tombstones every trust anchor before row deletion', async (ctx) => {
  const { sqlite, db } = sqliteDb(ctx);
  const env = { DB: db, ACCOUNT_ENCRYPTION_KEY: createHash('sha256').update('deep2160-account').digest().toString('base64') } as unknown as Env;
  await tombstoneAllBackupTrustAnchors(env); // creates tables
  sqlite.prepare("INSERT INTO backup_signer_key(singleton,key_id,alg,public_key,private_key,created_at,mac,epoch) VALUES(1,'signer1','a','p','s','2026-01-01','m',3)").run();
  sqlite.prepare("INSERT INTO backup_trust_anchor_state(state_key,epoch,subject,mac) VALUES('signer',3,'signer1','x')").run();
  sqlite.prepare("INSERT INTO backup_public_keys(key_id,kem,public_key,format_version,status,created_at,updated_at,epoch) VALUES('rec1','k','p',1,'active','2026-01-01','2026-01-01',0)").run();
  await tombstoneAllBackupTrustAnchors(env);
  const signer = sqlite.prepare("SELECT epoch, subject FROM backup_trust_anchor_state WHERE state_key='signer'").get() as any;
  assert.equal(signer.epoch, 4);
  assert.equal(signer.subject, '');
  const recovery = sqlite.prepare("SELECT epoch, subject FROM backup_trust_anchor_state WHERE state_key='recovery'").get() as any;
  assert.equal(recovery.subject, '', 'legacy epoch-0 recovery row tombstoned too');
  assert.ok(recovery.epoch >= 1);
  const importer = read('src/services/backup-import.ts');
  assert.ok(importer.indexOf('tombstoneAllBackupTrustAnchors(env)')
    < importer.indexOf('DELETE FROM ${table}'), 'tombstone runs before deletes');
});

test('sync snapshot is one batch; non-EncString folders filtered', () => {
  const sync = read('src/handlers/sync.ts');
  assert.ok(sync.includes('storage.getSyncSnapshot(userId'));
  assert.ok(!sync.includes('getSyncBootstrap'));
  assert.ok(sync.includes('isValidEncString(folder.name)'));
  const storage = read('src/services/storage.ts');
  const snapshot = storage.slice(storage.indexOf('async getSyncSnapshot'));
  assert.ok(snapshot.includes("'SELECT revision_date FROM user_revisions"));
  assert.ok(snapshot.includes('allCiphersStatement(this.db, userId)'));
  assert.equal((snapshot.slice(0, snapshot.indexOf('async getUserCount')).match(/batchStatements/g) || []).length, 1,
    'revision/passkey/vault share one batch');
});

test('retention copies, backup guards, and low fixes are wired', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.ok(uploader.includes('renamed copies of a generation'));
  assert.ok(uploader.includes('totalListBytes > 32 * 1024 * 1024'));
  assert.ok(read('src/services/backup-archive.ts').includes("another user's folder"));
  const config = read('src/services/backup-config.ts');
  assert.ok(config.includes('prev.region') && config.includes('prev.addressingStyle'));
  assert.ok(read('src/handlers/import.ts').includes("action: 'cipher.import'"));
  assert.ok(read('src/services/storage-admin-repo.ts').includes('no silent 48-char truncation'));
  assert.ok(read('src/handlers/admin.ts').includes('limitRaw === null ? 500'));
  assert.ok(read('src/handlers/accounts.ts').includes('reserveStepUpProofBudget(env, user.id)'));
  assert.ok(read('src/handlers/attachments.ts').includes('pendingIds.size > 0'));
  const attachRepo = read('src/services/storage-attachment-repo.ts');
  assert.ok((attachRepo.match(/TRIM\((?:current_cipher\.|next_cipher\.)?deleted_at/g) || []).length >= 4); // deep4320 trim form
  assert.ok(read('webapp/src/components/vault/vault-page-helpers.tsx').includes("parsed.protocol !== 'http:'"));
  assert.ok(read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx').includes('secret: false'));
  assert.ok(read('scripts/validate-supply-chain.mjs').includes("redirect: 'error'"));
  assert.ok(read('src/crypto/backup-v4/xaes.ts').includes('only the settled subkey is cached'));
  assert.ok(read('webapp/src/lib/kdf.ts').includes('stranded'));
  assert.ok(read('src/services/push-relay.ts').includes('PUSH_RESPONSE_MAX_BYTES = 64 * 1024'));
});
