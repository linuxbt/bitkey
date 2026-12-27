import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { isUriChecksumOnlyChange } from '../src/handlers/ciphers';
import { sanitizeSendData } from '../src/handlers/sends-shared';
import { normalizeIconHost } from '../src/router-public';
import { buildAuditLog } from '../src/services/audit-events';
import { mapUserDomainSettingsRow } from '../src/services/storage-domain-rules-repo';
import { deleteFolderAtomic } from '../src/services/storage-folder-repo';
import { saveAccountPasskeyCredential } from '../src/services/storage-account-passkey-repo';
import { bulkDeleteSends } from '../src/services/storage-send-repo';
import { sanitizeZipFileName } from '../webapp/src/lib/export-formats';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function sqliteDb(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const stmt = sqlite.prepare(sql);
      if (/RETURNING/i.test(sql)) {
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

// Medium-low 1: 2FA passkey insert is stamp-guarded.
test('deep3120: passkey insert with stale expectedSecurityStamp refused', async (ctx) => {
  const { sqlite, db } = sqliteDb(ctx);
  sqlite.exec("CREATE TABLE users(id TEXT PRIMARY KEY, status TEXT, security_stamp TEXT); INSERT INTO users VALUES('owner','active','stamp-new')");
  const safeBind = (stmt: any, ...values: any[]) => stmt.bind(...values.map((v) => v ?? null));
  const cred = (stamp: string): any => ({
    id: 'id-1', userId: 'owner', purpose: 'twoFactor', name: 'k',
    publicKey: 'pk', credentialId: 'cred-1', counter: 0, type: 'public-key',
    aaGuid: null, transports: null, encryptedUserKey: null, encryptedPublicKey: null,
    encryptedPrivateKey: null, encryptedDirectUserKey: null, supportsPrf: false,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    expectedSecurityStamp: stamp,
  });
  assert.equal(await saveAccountPasskeyCredential(db, safeBind, cred('stamp-old')), false);
  assert.equal(await saveAccountPasskeyCredential(db, safeBind, cred('stamp-new')), true);
  // handler passes the guard and distinguishes false causes
  const handler = read('src/handlers/account-passkeys.ts');
  assert.match(handler, /expectedSecurityStamp: freshUser\.securityStamp/);
  assert.match(handler, /Account changed concurrently; retry/);
});

// Medium-low 2: URI checksum-only comparison is normalized + stable.
test('deep3120: checksum-only change detection', () => {
  const existing: any = {
    id: 'c1', userId: 'u1', type: 1, name: '2.aaaa|bbbb|cccc', folderId: null,
    favorite: false, reprompt: 0, key: null, archivedAt: null, deletedAt: null,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    login: { username: '2.aaaa|bbbb|cccc', uris: [{ uri: '2.aaaa|bbbb|cccc', uriChecksum: null, match: null }] },
  };
  // alias shape + null/absent differences + only checksum added
  const repair: any = {
    ...existing, notes: null,
    login: { username: '2.aaaa|bbbb|cccc', uris: [{ Uri: '2.aaaa|bbbb|cccc', UriChecksum: '2.dddd|eeee|ffff' }] },
  };
  assert.equal(isUriChecksumOnlyChange(existing, repair), true);
  const uriChanged: any = {
    ...existing,
    login: { username: '2.aaaa|bbbb|cccc', uris: [{ uri: '2.xxxx|yyyy|zzzz', uriChecksum: '2.dddd|eeee|ffff', match: null }] },
  };
  assert.equal(isUriChecksumOnlyChange(existing, uriChanged), false);
  const keyChanged: any = { ...repair, key: '2.aaaa|bbbb|cccc' };
  assert.equal(isUriChecksumOnlyChange(existing, keyChanged), false);
  const archived: any = { ...repair, archivedAt: '2026-01-02T00:00:00.000Z' };
  assert.equal(isUriChecksumOnlyChange(existing, archived), false);
});

// Medium-low 3: regional tenant suffixes do not collapse.
test('deep3120: regional tenant suffixes keep the tenant label', () => {
  const pairs: Array<[string, string]> = [
    ['bucket-a.nyc3.digitaloceanspaces.com', 'bucket-b.nyc3.digitaloceanspaces.com'],
    ['bucket-a.us-east-1.linodeobjects.com', 'bucket-b.us-east-1.linodeobjects.com'],
    ['app-a.eastus.azurecontainer.io', 'app-b.eastus.azurecontainer.io'],
    ['env-a.us-east-1.elasticbeanstalk.com', 'env-b.us-east-1.elasticbeanstalk.com'],
    ['bucket-a.s3.us-west-004.backblazeb2.com', 'bucket-b.s3.us-west-004.backblazeb2.com'],
    ['bucket-a.s3.us-east-1.wasabisys.com', 'bucket-b.s3.us-east-1.wasabisys.com'],
    ['bucket-a.s3-fips.us-east-1.amazonaws.com', 'bucket-b.s3-fips.us-east-1.amazonaws.com'],
    ['bucket-a.s3-object-lambda.us-east-1.amazonaws.com', 'bucket-b.s3-object-lambda.us-east-1.amazonaws.com'],
    ['bucket-a.s3-accelerate.dualstack.amazonaws.com', 'bucket-b.s3-accelerate.dualstack.amazonaws.com'],
    ['alice.app.github.dev', 'bob.app.github.dev'],
    ['alice.preview.app.github.dev', 'bob.preview.app.github.dev'],
    ['alice.eu.pythonanywhere.com', 'bob.eu.pythonanywhere.com'],
    ['proj-a.readthedocs.org', 'proj-b.readthedocs.org'],
    ['app-a.herokudns.com', 'app-b.herokudns.com'],
    ['ws-a.ws-eu01.gitpod.io', 'ws-b.ws-eu01.gitpod.io'],
    ['blog-a.blogspot.de', 'blog-b.blogspot.de'],
    ['blog-a.blogspot.co.uk', 'blog-b.blogspot.co.uk'],
  ];
  for (const [a, b] of pairs) {
    assert.notEqual(normalizeEquivalentDomain(a), normalizeEquivalentDomain(b), a);
    assert.ok(normalizeEquivalentDomain(a).includes(a.split('.')[0]), a);
  }
  assert.equal(normalizeEquivalentDomain('nyc3.digitaloceanspaces.com'), '');
  assert.equal(normalizeEquivalentDomain('s3.us-west-004.backblazeb2.com'), '');
});

test('deep3120: domain read derives equivalent from custom rules', () => {
  const settings = mapUserDomainSettingsRow('u1', {
    // stale stored copy is wider than the (excluded) custom rule
    equivalent_domains: JSON.stringify([['example.com', 'evil.example.net']]),
    custom_equivalent_domains: JSON.stringify([
      { id: 'r1', domains: ['example.com', 'example.org'], excluded: true },
    ]),
    excluded_global_equivalent_domains: '[]',
    updated_at: null,
  });
  assert.deepEqual(settings.equivalentDomains, []);
  const legacy = mapUserDomainSettingsRow('u1', {
    equivalent_domains: JSON.stringify([['example.com', 'example.org']]),
    custom_equivalent_domains: null,
    excluded_global_equivalent_domains: '[]',
    updated_at: null,
  });
  assert.deepEqual(legacy.equivalentDomains, [['example.com', 'example.org']]);
});

test('deep3120: folder delete clears $.FolderId references', async (ctx) => {
  const { sqlite, db } = sqliteDb(ctx);
  sqlite.exec(
    'CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, created_at TEXT, updated_at TEXT);' +
    'CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, folder_id TEXT, data TEXT, updated_at TEXT);' +
    'CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT);'
  );
  sqlite.prepare("INSERT INTO folders VALUES('f1','owner','n','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')").run();
  sqlite.prepare("INSERT INTO ciphers VALUES('c1','owner',NULL,?,?)")
    .run(JSON.stringify({ FolderId: 'f1', name: 'x' }), '2026-01-01T00:00:00.000Z');
  const result = await deleteFolderAtomic(db, 'f1', 'owner', '2026-01-02T00:00:00.000Z');
  assert.equal(result.deletedCount, 1);
  const row = sqlite.prepare('SELECT data FROM ciphers WHERE id=?').get('c1') as any;
  assert.equal(JSON.parse(row.data).FolderId, undefined);
});

test('deep3120: bulk delete sends returns actual deleted ids', async (ctx) => {
  const { sqlite, db } = sqliteDb(ctx);
  sqlite.exec('CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT)');
  sqlite.prepare("INSERT INTO sends VALUES('s1','owner'),('s2','owner'),('s3','other')").run();
  let bumps = 0;
  const result = await bulkDeleteSends(db, () => 90, async () => { bumps++; return 'rev'; },
    ['s1', 's2', 'missing', 's3'], 'owner');
  assert.deepEqual(result.deletedIds.sort(), ['s1', 's2']);
  assert.equal(result.revisionDate, 'rev');
  assert.equal(bumps, 1);
  const none = await bulkDeleteSends(db, () => 90, async () => { bumps++; return 'rev'; },
    ['missing'], 'owner');
  assert.deepEqual(none, { revisionDate: null, deletedIds: [] });
  assert.equal(bumps, 1, 'no revision bump when nothing deleted');
});

test('deep3120: send text/fileName trimmed, zip name byte-truncated', () => {
  assert.equal(sanitizeSendData({ text: '  2.aaaa|bbbb|cccc  ', hidden: true }, 'text')?.text,
    '2.aaaa|bbbb|cccc');
  assert.equal(sanitizeSendData({ fileName: ' 2.aaaa|bbbb|cccc ' }, 'file')?.fileName,
    '2.aaaa|bbbb|cccc');
  const long = `${'密'.repeat(200)}.txt`;
  const safe = sanitizeZipFileName(long);
  assert.ok(new TextEncoder().encode(safe).byteLength <= 240, safe);
  assert.ok(safe.endsWith('.txt'));
  assert.equal(sanitizeZipFileName('normal.txt'), 'normal.txt');
});

test('deep3120: icon host IDN TLD + label shape', () => {
  assert.equal(normalizeIconHost('example.xn--p1ai'), 'example.xn--p1ai');
  assert.equal(normalizeIconHost('münchen.de'), 'xn--mnchen-3ya.de');
  assert.equal(normalizeIconHost('-foo.example.com'), null);
  assert.equal(normalizeIconHost('foo-.example.com'), null);
  assert.equal(normalizeIconHost('foo.example.123'), null);
  assert.equal(normalizeIconHost('foo.example.com'), 'foo.example.com');
});

test('deep3120: audit metadata booleans + kem/publicKeyBytes kept', () => {
  const log = buildAuditLog({
    action: 'account.key.update', category: 'security',
    metadata: {
      updatedKey: true, updatedPrivateKey: false, updatedPublicKey: 'yes',
      sessionsRevoked: true, kem: 'ML-KEM-1024', publicKeyBytes: 1568,
      secret: 'nope',
    },
  });
  const metadata = JSON.parse(log.metadata);
  assert.equal(metadata.updatedKey, true);
  assert.equal(metadata.updatedPrivateKey, false);
  assert.equal(metadata.updatedPublicKey, undefined, 'non-boolean dropped');
  assert.equal(metadata.sessionsRevoked, true);
  assert.equal(metadata.kem, 'ML-KEM-1024');
  assert.equal(metadata.publicKeyBytes, 1568);
  assert.equal(metadata.secret, undefined);
});

test('deep3120: source guards', () => {
  // step-up pre-checks / short-circuits
  assert.match(read('src/handlers/devices.ts'), /hasExtendableTrustedTwoFactorTokenByDevice/);
  assert.match(read('src/handlers/devices.ts'), /hasDeviceDeleteTargets/);
  assert.match(read('src/handlers/accounts.ts'), /same-secret re-submit/);
  assert.match(read('src/handlers/accounts.ts'), /identical key slots/);
  assert.match(read('src/handlers/identity.ts'), /rawToken\.length > 4096/);
  assert.match(read('src/handlers/identity.ts'), /await persistPushTokenAndVerify\(env, storage/);
  // remote restore validates original payload first
  const importer = read('src/services/backup-import.ts');
  const remote = importer.slice(importer.indexOf('importRemoteBackupArchiveBytes'));
  assert.ok(remote.indexOf('validateBackupPayloadContents(parsed.payload')
    < remote.indexOf('prepareRemoteAttachmentPayload'), 'validate before prepare');
  // frontend manifest cap, maintenance slot, fallback reset
  assert.match(read('webapp/src/lib/api/backup.ts'), /16 \* 1024 \* 1024/);
  assert.match(read('src/index.ts'), /scheduledTimeMs \}\)/);
  assert.match(read('webapp/public/webauthn-fallback-connector.js'), /running = false;\s+showMessage\("error", text\.unsupported\)/);
  // folder name never falls back to ciphertext
  assert.doesNotMatch(read('webapp/src/lib/folder-tree.ts'), /decName \|\| folder\.name/);
  assert.doesNotMatch(read('webapp/src/components/vault/VaultSidebar.tsx'), /decName \|\| folder\.name/);
  // export capped read, invite clear + validity, api-key copy
  assert.match(read('webapp/src/hooks/useVaultSendActions.ts'), /readResponseBytesWithProgress\(/);
  assert.match(read('webapp/src/App.tsx'), /setInviteCodeFromUrl\(''\);\s+clearCachedInviteCode\(\);/);
  assert.match(read('webapp/src/components/AdminPage.tsx'), /inviteHoursValid/);
  assert.match(read('webapp/src/components/SettingsPage.tsx'), /secret: !!sensitive/);
  // icon body cancel
  assert.match(read('src/router-public.ts'), /resp\.body\?\.cancel\(\)/);
  // CI: sync direct node, semgrep read-only, gitignore shapes
  assert.match(read('.github/workflows/sync-global-domains.yml'), /node scripts\/sync-global-domains\.mjs/);
  assert.doesNotMatch(read('.github/workflows/sync-global-domains.yml'), /npm run domains:sync/);
  assert.match(read('.github/workflows/security-extra.yml'), /:\/src:ro"/);
  for (const p of ['logins.json', 'bitwarden.csv', 'bitkey.json', 'my-passwords.csv']) {
    assert.ok(read('.gitignore').split('\n').includes(p), p);
  }
  assert.match(read('CONTRIBUTING.md'), /node scripts\/validate-supply-chain\.mjs --lockfile\nnode scripts\/validate-supply-chain\.mjs --lockfile-registry\nnpm ci --legacy-peer-deps/);
});
