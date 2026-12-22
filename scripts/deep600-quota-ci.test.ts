import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { sweepOrphanedAttachmentBlobs } from '../src/handlers/attachments';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import {
  parseYubicoValidationUrl,
  verifyYubicoOtp,
} from '../src/utils/yubico-otp';
import type { Env } from '../src/types';
// @ts-expect-error plain .mjs validator, no type declarations
import { validateLockfileRegistry } from './validate-supply-chain.mjs';

// deep600 quota/CI shard regressions: #9 orphan sweep coverage,
// #10 maintenance scan discipline, #11 registry copy binding,
// #12 registry gate on install paths, #16 Yubico outbound bounds,
// #17 equivalent-domain public suffixes.

test('#11: registry binding validates every same-name@version copy', async () => {
  const integrity = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
  const forgedIntegrity = 'sha512-' + Buffer.alloc(64, 9).toString('base64');
  const resolved = 'https://registry.npmjs.org/a/-/a-1.0.0.tgz';
  const packages = {
    '': { name: 'root', version: '1.0.0', dependencies: { a: '^1.0.0', b: '^1.0.0' } },
    'node_modules/a': { version: '1.0.0', resolved, integrity },
    'node_modules/b': { version: '1.0.0', resolved: 'https://registry.npmjs.org/b/-/b-1.0.0.tgz', integrity, dependencies: { a: '^1.0.0' } },
    // Second copy of a@1.0.0: forged tarball identity and a forged
    // transitive edge. Checking only the first copy missed both.
    'node_modules/b/node_modules/a': {
      version: '1.0.0',
      resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
      integrity: forgedIntegrity,
      dependencies: { evil: '^1.0.0' },
    },
  };
  let fetches = 0;
  const problems = await validateLockfileRegistry(packages, async (name: string, version: string) => {
    fetches += 1;
    return {
      name,
      version,
      dependencies: name === 'b' ? { a: '^1.0.0' } : {},
      dist: {
        integrity,
        tarball: name === 'a' ? resolved : 'https://registry.npmjs.org/b/-/b-1.0.0.tgz',
      },
    };
  });
  assert.equal(fetches, 2, 'registry document fetched once per identity');
  assert.ok(
    problems.some((p: string) => p.includes('node_modules/b/node_modules/a') && p.includes('dist identity')),
    problems.join('\n')
  );
  assert.ok(
    problems.some((p: string) => p.includes('node_modules/b/node_modules/a') && p.includes('dependencies differ')),
    problems.join('\n')
  );
});

test('#12: every npm ci path runs the registry gate first', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  for (const [name, script] of Object.entries<string>(pkg.scripts)) {
    const ciAt = script.indexOf('npm ci');
    if (ciAt === -1) continue;
    const gateAt = script.indexOf('--lockfile-registry');
    assert.ok(gateAt !== -1 && gateAt < ciAt, `${name} must validate registry metadata before npm ci`);
  }
  for (const workflow of ['security-extra.yml', 'sync-global-domains.yml']) {
    const text = readFileSync(new URL(`../.github/workflows/${workflow}`, import.meta.url), 'utf8');
    const lines = text.split('\n');
    lines.forEach((line, index) => {
      if (!line.includes('npm ci --legacy-peer-deps') || line.trim().startsWith('#')) return;
      const before = lines.slice(Math.max(0, index - 12), index).join('\n');
      assert.ok(
        before.includes('--lockfile-registry') || before.includes('validate-supply-chain.mjs\n'),
        `${workflow}:${index + 1} npm ci without a preceding supply-chain gate`
      );
    });
  }
});

test('#16: Yubico validation is https-only, timed out, and size-capped', async () => {
  assert.equal(parseYubicoValidationUrl('http://api.yubico.com/wsapi/2.0/verify'), null);
  assert.equal(parseYubicoValidationUrl('ftp://api.yubico.com/verify'), null);
  assert.equal(parseYubicoValidationUrl('https://user:pass@api.yubico.com/verify'), null);
  assert.ok(parseYubicoValidationUrl('https://api.yubico.com/wsapi/2.0/verify'));

  const otp = 'c'.repeat(44);
  const credentials = { clientId: '1', secretKey: Buffer.alloc(20, 1).toString('base64') };
  const originalFetch = globalThis.fetch;
  let calls = 0;
  let seenInit: RequestInit | undefined;
  try {
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      calls += 1;
      seenInit = init;
      return new Response('x'.repeat(64 * 1024), { status: 200 });
    }) as typeof fetch;

    // Plaintext endpoint: never fetched, OTP never leaves the Worker.
    const httpEnv = { YUBICO_VALIDATION_URLS: 'http://api.example.test/verify' } as unknown as Env;
    assert.equal(await verifyYubicoOtp(httpEnv, otp, credentials), false);
    assert.equal(calls, 0);

    // Oversized https response: rejected by the byte cap, with a
    // timeout signal and no redirect following.
    const httpsEnv = { YUBICO_VALIDATION_URLS: 'https://api.example.test/verify' } as unknown as Env;
    assert.equal(await verifyYubicoOtp(httpsEnv, otp, credentials), false);
    assert.equal(calls, 1);
    assert.ok(seenInit?.signal instanceof AbortSignal, 'fetch carries a timeout signal');
    assert.equal(seenInit?.redirect, 'manual');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('#17: equivalent domains never truncate to a public suffix', () => {
  // Global-group entries that used to truncate to the suffix itself.
  assert.equal(normalizeEquivalentDomain('amazon.com.be'), 'amazon.com.be');
  assert.equal(normalizeEquivalentDomain('ebay.co.th'), 'ebay.co.th');
  assert.equal(normalizeEquivalentDomain('airbnb.com.co'), 'airbnb.com.co');
  assert.equal(normalizeEquivalentDomain('airbnb.co.cr'), 'airbnb.co.cr');
  assert.equal(normalizeEquivalentDomain('yandex.com.ge'), 'yandex.com.ge');
  assert.equal(normalizeEquivalentDomain('www.amazon.com.be'), 'amazon.com.be');
  // A public suffix itself can never be an equivalent-domain root.
  assert.equal(normalizeEquivalentDomain('com.be'), '');
  assert.equal(normalizeEquivalentDomain('co.th'), '');
  assert.equal(normalizeEquivalentDomain('net.cn'), '');
  assert.equal(normalizeEquivalentDomain('github.io'), '');
  assert.equal(normalizeEquivalentDomain('atlassian.net'), '');
  // Multi-tenant platforms: tenants stay distinct.
  assert.equal(normalizeEquivalentDomain('alice.github.io'), 'alice.github.io');
  assert.equal(normalizeEquivalentDomain('alice.atlassian.net'), 'alice.atlassian.net');
  assert.equal(normalizeEquivalentDomain('alice.pages.dev'), 'alice.pages.dev');
  assert.equal(normalizeEquivalentDomain('alice.run.app'), 'alice.run.app');
  assert.equal(normalizeEquivalentDomain('alice.r2.dev'), 'alice.r2.dev');
  assert.equal(normalizeEquivalentDomain('alice.up.railway.app'), 'alice.up.railway.app');
  assert.equal(normalizeEquivalentDomain('alice.blogspot.com'), 'alice.blogspot.com');
  // Locality / state-sector suffixes.
  assert.equal(normalizeEquivalentDomain('school.k12.ca.us'), 'school.k12.ca.us');
  assert.equal(normalizeEquivalentDomain('k12.ca.us'), '');
  assert.equal(normalizeEquivalentDomain('school.edu.nsw.au'), 'school.edu.nsw.au');
  // Ordinary hosts still collapse to the registrable domain.
  assert.equal(normalizeEquivalentDomain('login.example.com'), 'example.com');
  assert.equal(normalizeEquivalentDomain('login.example.co.uk'), 'example.co.uk');
  assert.equal(normalizeEquivalentDomain('***.example.com'), 'example.com');
});

test('#10: maintenance sweep splits OR deletes and tiers heavy scans daily', () => {
  const src = readFileSync(new URL('../src/services/maintenance-sweep.ts', import.meta.url), 'utf8');
  assert.ok(!src.includes('expires_at < ? OR used_at IS NOT NULL'), 'webauthn OR delete full-scans');
  assert.ok(!src.includes('expires_at < ? OR absolute_expires_at < ?'), 'refresh OR delete full-scans');
  assert.ok(src.includes('idx_webauthn_challenges_used'), 'partial used_at index ensured');
  assert.ok(src.includes('idx_webauthn_challenges_expires'), 'expires_at index ensured');
  assert.ok(src.includes('reconcile: dailyCapsRun'), 'COUNT(*) reconciliation is daily, not hourly');
});

test('#9: orphan sweep covers Send files and restore staging', async (ctx) => {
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
  const now = Date.now();
  const iso = new Date(now).toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('u1','o@example.test','h','k',1,6,'s',?,?)"
  ).run(iso, iso);
  sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1','u1',1,'n','{}','now','now')"
  ).run();
  sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key) VALUES('a1','c1','n',3,'s','k')"
  ).run();
  sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('s-live','u1',1,'n',?,'k','now','now','2999-01-01')"
  ).run(JSON.stringify({ id: 'f-live', size: 3 }));
  // Pending promotion protects its staged copy.
  sqlite.prepare('INSERT INTO config(key,value) VALUES(?,?)').run(
    'restore.pending-promotion.v1',
    JSON.stringify({
      stagingPrefix: 'restore-staging/tok/',
      stagedBlobs: [{ stagedKey: 'restore-staging/tok/c1/a1', liveKey: 'c1/a1', size: 3 }],
    })
  );

  const old = new Date(now - 8 * 24 * 60 * 60 * 1000);
  const twoHoursAgo = new Date(now - 2 * 60 * 60 * 1000);
  const blobs = new Map<string, Date>([
    ['c1/a1', old],
    ['sends/s-live/f-live', old],
    ['sends/s-gone/f-gone', twoHoursAgo],
    ['restore-staging/tok/c1/a1', old],
    ['restore-staging/old/c1/a-gone', old],
    ['restore-staging/young/c1/a-young', twoHoursAgo],
  ]);
  const env = {
    DB: db,
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS: {
      list: async () => ({
        objects: [...blobs.entries()].map(([key, uploaded]) => ({ key, uploaded })),
        truncated: false,
        cursor: undefined,
      }),
      delete: async (key: string) => { blobs.delete(key); },
      get: async () => null,
    },
  } as unknown as Env;

  const result = await sweepOrphanedAttachmentBlobs(env, { nowMs: now });
  assert.equal(result.deleted, 2, 'send orphan + week-old staging orphan');
  assert.deepEqual([...blobs.keys()].sort(), [
    'c1/a1',
    'restore-staging/tok/c1/a1',
    'restore-staging/young/c1/a-young',
    'sends/s-live/f-live',
  ]);
});
