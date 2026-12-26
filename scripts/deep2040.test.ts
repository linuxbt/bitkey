import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { zipSync, strToU8 } from 'fflate';
import { isValidEncString, normalizeCipherForStorage } from '../src/handlers/ciphers';
import { sanitizeSendData, reclaimExpiredPendingSendUploads } from '../src/handlers/sends-shared';
import { reclaimExpiredPendingAttachments } from '../src/handlers/attachments';
import { handleUpdateDomains } from '../src/handlers/domains';
import { createRemoteAttachmentLoader } from '../src/handlers/backup';
import { s3BucketBaseUrl } from '../src/services/backup-config';
import { normalizeCustomEquivalentDomains, normalizeEquivalentDomains } from '../src/services/domain-rules';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { applyCors } from '../src/utils/response';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { assertZipCentralDirectoryBounds } from './bitkey-recovery.js';
// @ts-ignore -- plain .mjs gate module, no type declarations
import { validateLockfileRoot, validateNpmrc } from './validate-supply-chain.mjs';
import type { Env } from '../src/types';

// deep2040 low-regression fixes.
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('lost-trust step-up passes the rotated-code sink', () => {
  const src = read('src/handlers/devices.ts');
  const fn = src.slice(src.indexOf('handleReportLostTrust'), src.indexOf('handleGetDevices'));
  assert.ok(fn.includes('verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult)'));
  assert.ok(fn.includes('attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult)'));
  // Device audit only on actual change (register / lost-trust / rename).
  assert.ok(src.includes('if (registerChanged) {')); // deep5040 sampled form
  assert.ok(fn.includes('if (clearedKeys > 0 || clearedTokens > 0) await writeAuditEvent'));
  assert.ok(src.includes("if ((before?.deviceNote || '') !== name) await safeWriteAuditEventSampled"));
  // Delete-all devices and admin delete-user unregister push.
  assert.ok(src.includes('unregisterPushWithRetryAudit')); // deep31440: retry+audit wrapper
  assert.ok(read('src/handlers/admin.ts').includes('unregisterPushWithRetryAudit')); // deep31440
});

test('remember token rotation deletes older same-category tokens, keeps permanent expiry', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
  };
  await ensureStorageSchema(db);
  const nowIso = new Date().toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('u1','u@example.test','h','k',1,6,'s',?,?)"
  ).run(nowIso, nowIso);
  const storage = new StorageService(db);
  const permanent = Date.UTC(2099, 11, 31);
  const soon = Date.now() + 30 * 24 * 3600 * 1000;
  assert.equal(await storage.saveTrustedTwoFactorDeviceToken('old-token', 'u1', 'dev1', permanent, false), true);
  assert.equal(await storage.saveTrustedTwoFactorDeviceToken('web-token', 'u1', 'dev1', soon, true), true);
  assert.equal(await storage.saveTrustedTwoFactorDeviceToken('new-token', 'u1', 'dev1', soon, false), true);
  const rows = sqlite.prepare(
    'SELECT token, expires_at FROM trusted_two_factor_device_tokens ORDER BY token'
  ).all() as any[];
  // Old client token retired, web token (other category) untouched,
  // and the replacement inherited the permanent expiry.
  assert.equal(rows.length, 2);
  const client = rows.find((r) => String(r.token).startsWith('client:'));
  const web = rows.find((r) => String(r.token).startsWith('web:'));
  assert.ok(client && web);
  assert.equal(Number(client.expires_at), permanent);
  assert.equal(Number(web.expires_at), soon);
});

test('recover-2fa per-IP lock key includes the account hash', () => {
  const src = read('src/handlers/accounts.ts');
  assert.ok(src.includes("recoverLimitKey = `${clientIdentifier}:recover-2fa:${accountBudgetKey.slice('account:recover2fa:'.length)}`"));
});

test('Send hidden is forced boolean', () => {
  assert.equal(sanitizeSendData({ text: '2.a|b|c', hidden: 'false' })?.hidden, false);
  assert.equal(sanitizeSendData({ text: '2.a|b|c', hidden: true })?.hidden, true);
  assert.equal(sanitizeSendData({ text: '2.a|b|c', hidden: 1 })?.hidden, false);
});

test('EncString rejects whitespace/control, bad types, bad segment counts', () => {
  assert.equal(isValidEncString('2.aaaa|bbbb|cccc'), true);
  assert.equal(isValidEncString('7.aaaa'), true);
  assert.equal(isValidEncString('0.aaaa|bbbb'), true);
  assert.equal(isValidEncString('3.aaaa'), true);
  assert.equal(isValidEncString('5.aaaa|bbbb'), true);
  assert.equal(isValidEncString(' 2.aaaa|bbbb|cccc'), false);
  assert.equal(isValidEncString('2.aaaa|bbbb|cccc\n'), false);
  assert.equal(isValidEncString('2.aa aa|bbbb|cccc'), false);
  assert.equal(isValidEncString('8.aaaa'), false);
  assert.equal(isValidEncString('02.aaaa|bbbb|cccc'), false);
  assert.equal(isValidEncString('2.aaaa|bbbb'), false);
  assert.equal(isValidEncString('7.aaaa|bbbb'), false);
  assert.equal(isValidEncString('2.aaaa||cccc'), false);
});

test('cipher scalars clamp to int32, fido2 creationDate canonicalized, stray payload nulled', () => {
  const cipher: any = {
    type: 1,
    login: {
      username: '2.a|b|c',
      uris: [{ uri: '2.a|b|c', match: 9999999999 }],
      fido2Credentials: [{ credentialId: '2.a|b|c', creationDate: '2999-01-01T00:00:00Z' }],
    },
    card: { number: '2.a|b|c' },
    fields: [{ type: -9999999999, linkedId: 9999999999, name: '2.a|b|c', value: '2.a|b|c' }],
  };
  normalizeCipherForStorage(cipher);
  assert.equal(cipher.login.uris[0].match, null); // deep31440: match only null/0-5
  assert.equal(cipher.fields[0].type, -2147483648);
  assert.equal(cipher.fields[0].linkedId, 2147483647);
  assert.ok(Date.parse(cipher.login.fido2Credentials[0].creationDate) <= Date.now() + 5 * 60 * 1000);
  assert.equal(cipher.card, null);
  assert.ok(cipher.login);
});

test('pending reclaim bumps the owner revision (attachments and Sends)', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
  };
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('u1','u@example.test','h','k',1,6,'s',?,?)"
  ).run(now, now);
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1','u1',1,'n','{}','now','now')"
  ).run();
  const old = Date.now() - 1000 * 60 * 60 * 24;
  sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES('a1','c1','n',5,'s','k',1,?)"
  ).run(old);
  const future = new Date(Date.now() + 3600_000).toISOString();
  sqlite.prepare(
    `INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date,file_upload_pending,file_upload_pending_since)
     VALUES('s1','u1',1,'n','{"id":"f1","size":5}','k','now','now',?,1,?)`
  ).run(future, old);
  const env = {
    DB: db,
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    ATTACHMENTS_KV: {
      getWithMetadata: async () => ({ value: null, metadata: null }),
      put: async () => undefined,
      delete: async () => undefined,
      list: async () => ({ keys: [], list_complete: true }),
    },
  } as unknown as Env;
  const storage = new StorageService(db);
  const before = await storage.getRevisionDate('u1');
  assert.equal(await reclaimExpiredPendingAttachments(env), 1);
  const afterAttachments = await storage.getRevisionDate('u1');
  assert.notEqual(afterAttachments, before);
  assert.equal(await reclaimExpiredPendingSendUploads(env), 1);
  assert.notEqual(await storage.getRevisionDate('u1'), afterAttachments);
});

test('export skips 404 attachments with a counted warning', () => {
  const src = read('webapp/src/hooks/useVaultSendActions.ts');
  assert.ok(src.includes('skippedMissingAttachments += 1'));
  assert.ok(src.includes("t('txt_export_attachments_skipped_missing', { count: skippedMissingAttachments })"));
  assert.ok(read('webapp/src/lib/api/vault.ts').includes('error.status = resp.status'));
});

test('recovery CLI zip precheck: stored mismatch and compressed cap', () => {
  const good = zipSync({ 'manifest.json': strToU8('{}') }, { level: 0 });
  assertZipCentralDirectoryBounds(good);
  // Patch the central-directory compressed size of the stored entry.
  const patched = new Uint8Array(good);
  const view = new DataView(patched.buffer);
  let central = -1;
  for (let i = 0; i + 4 <= patched.length; i += 1) {
    if (view.getUint32(i, true) === 0x02014b50) { central = i; break; }
  }
  assert.ok(central > 0);
  view.setUint32(central + 20, 999, true);
  assert.throws(() => assertZipCentralDirectoryBounds(patched), /stored entry size mismatch|compressed size/);
});

test('web archive precheck bounds entries/duplicates/cumulative sizes', () => {
  const src = read('webapp/src/lib/api/backup.ts');
  assert.ok(src.includes('entryCount > 10_000 || seenNames.has(file.name)'));
  assert.ok(src.includes('archiveBoundsExceeded'));
});

test('S3 bucket rejects dot segments', () => {
  const base = {
    type: 's3', endpoint: 'https://s3.example.com/prefix', region: 'us-east-1',
    accessKeyId: 'x', secretAccessKey: 'y', addressingStyle: 'path-style',
  } as any;
  assert.throws(() => s3BucketBaseUrl({ ...base, bucket: '..' }), /Invalid S3 bucket/);
  assert.throws(() => s3BucketBaseUrl({ ...base, bucket: '.' }), /Invalid S3 bucket/);
  assert.ok(s3BucketBaseUrl({ ...base, bucket: 'my-bucket' }).href.includes('/prefix/my-bucket'));
});

test('external attachment single-file fallback passes the signed cap', async () => {
  let seenMax: number | undefined;
  const loader = createRemoteAttachmentLoader({
    blobNames: ['blob1'],
    blobSizes: new Map([['blob1', 1234]]),
    downloadBatch: async () => { throw new Error('batch down'); },
    downloadSingle: async (_name, maxBytes) => { seenMax = maxBytes; return new Uint8Array(3); },
  });
  assert.equal((await loader.loadAttachment('blob1'))?.byteLength, 3);
  assert.equal(seenMax, 1234);
  assert.ok(read('src/durable/backup-transfer-runner.ts').includes('BACKUP_ALLOWED_HOSTS, cap)'));
});

test('S3 continuation token length cap', () => {
  assert.ok(read('src/services/backup-uploader.ts').includes('continuationToken.length > 8192'));
});

test('Send path URL scrubbed to hash; invite link hash form', () => {
  assert.ok(read('webapp/src/App.tsx').includes('`/#/send/${accessId}'));
  assert.ok(read('src/handlers/admin.ts').includes('/#/register?invite=${encodeURIComponent(code)}'));
});

test('shell and sw.js revalidate; SW checks hourly', () => {
  const env = {} as Env;
  const shell = applyCors(
    new Request('https://vault.example.com/'),
    new Response('<html></html>', { headers: { 'Content-Type': 'text/html' } }),
    env
  );
  assert.equal(shell.headers.get('Cache-Control'), 'no-cache');
  const sw = applyCors(
    new Request('https://vault.example.com/sw.js'),
    new Response('x', { headers: { 'Content-Type': 'application/javascript', 'Cache-Control': 'public, max-age=86400' } }),
    env
  );
  assert.equal(sw.headers.get('Cache-Control'), 'no-cache');
  const asset = applyCors(
    new Request('https://vault.example.com/assets/app-abc123.js'),
    new Response('x', { headers: { 'Content-Type': 'application/javascript', 'Cache-Control': 'public, max-age=31536000, immutable' } }),
    env
  );
  assert.equal(asset.headers.get('Cache-Control'), 'public, max-age=31536000, immutable');
  assert.ok(read('webapp/src/lib/pwa.ts').includes('window.setInterval'));
});

test('equivalent-domain totals accumulate once and cumulatively', () => {
  const groups = Array.from({ length: 15 }, (_, g) =>
    Array.from({ length: 1000 }, (_, i) => `d${g}-${i}.com`));
  const normalized = normalizeEquivalentDomains(groups);
  assert.equal(normalized.reduce((sum, g) => sum + g.length, 0), 15000);
  const rules = groups.map((domains, i) => ({ id: `r${i}`, domains, excluded: false }));
  const custom = normalizeCustomEquivalentDomains(
    [...rules, ...Array.from({ length: 10 }, (_, g) => ({
      id: `x${g}`,
      domains: Array.from({ length: 1000 }, (_, i) => `x${g}-${i}.com`),
      excluded: false,
    }))]
  );
  assert.ok(custom.reduce((sum, r) => sum + r.domains.length, 0) <= 20000);
});

test('domains non-array is a 400 before step-up', async () => {
  const env = { DB: {} } as unknown as Env;
  const request = new Request('https://vault.example.com/api/settings/domains', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ equivalentDomains: 'example.com', masterPasswordHash: 'x' }),
  });
  const response = await handleUpdateDomains(request, env, 'u1');
  assert.equal(response.status, 400);
  assert.ok((await response.text()).includes('must be an array'));
});

test('public suffixes cover cloudfront and regional AWS tenants', () => {
  assert.equal(normalizeEquivalentDomain('cloudfront.net'), '');
  assert.equal(normalizeEquivalentDomain('app.d123.cloudfront.net'), 'd123.cloudfront.net');
  assert.equal(normalizeEquivalentDomain('execute-api.us-east-1.amazonaws.com'), '');
  assert.equal(normalizeEquivalentDomain('x.abc.execute-api.us-east-1.amazonaws.com'),
    'abc.execute-api.us-east-1.amazonaws.com');
  assert.equal(normalizeEquivalentDomain('s3-website-us-east-1.amazonaws.com'), '');
});

test('supply-chain gate: root lifecycle scripts and .npmrc', () => {
  const root = { name: 'nodewarden', version: '2.2.0' };
  const pkg = { name: 'nodewarden', version: '2.2.0', scripts: { postinstall: 'evil' } };
  assert.ok(validateLockfileRoot(root, pkg).some((p: string) => p.includes('postinstall')));
  assert.deepEqual(validateLockfileRoot(root, { ...pkg, scripts: { build: 'vite build' } }), []);
  assert.ok(validateNpmrc('registry=https://evil.example/\n').length > 0);
  assert.ok(validateNpmrc('script-shell=/bin/sh\n').length > 0);
  assert.deepEqual(validateNpmrc('# comment\nlegacy-peer-deps=true\n'), []);
  const gi = read('.gitignore');
  for (const pat of ['*.1pux', '*.psafe3', '*.keytab', '.vault-token', '*kubeconfig*']) {
    assert.ok(gi.includes(pat), pat);
  }
});

test('cipher-blob expansion caps arrays; pCloud invite removed; icon comment fixed', () => {
  const blob = read('webapp/src/lib/cipher-blob.ts');
  assert.ok(blob.includes('cappedArray<CipherField>(content.fields, 200)'));
  assert.ok(blob.includes('cappedArray<Record<string, unknown>>(fido2Credentials, 50)'));
  assert.ok(!read('webapp/src/lib/backup-recommendations.ts').includes('invite=GITx'));
  assert.ok(read('src/types/index.ts').includes('only the exact value "0"'));
  assert.ok(read('Bitkey-Beginners-Guide.md').includes('WEBAUTHN_RP_NAME'));
  assert.ok(read('Bitkey-Beginners-Guide.md').includes('YUBICO_VALIDATION_URLS'));
});
