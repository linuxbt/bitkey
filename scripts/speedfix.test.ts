import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { primaryConsistentDb } from '../src/services/storage';
import {
  ensureAccountPasskeySchema,
  markAccountPasskeySchemaReady,
} from '../src/services/storage-account-passkey-repo';
import { RateLimitService } from '../src/services/ratelimit';

// speedfix: client first login ~10s, sync 5-12s over remote D1.
// Root cause for sync: handleSync reads through a fresh
// withSession('first-primary') handle every request. The
// account-passkey schema-ready mark is keyed by handle identity,
// so getSyncBootstrap re-ran ensureAccountPasskeySchema's ~11
// serial DDL round trips (CREATE/PRAGMA/index) on EVERY sync.
// The session handle must inherit the base handle's ready marks.
test('primary session handle inherits schema-ready marks (no DDL per sync)', async () => {
  let prepares = 0;
  const makeHandle = (): any => ({
    prepare() {
      prepares++;
      const stmt: any = {
        bind() { return stmt; },
        async run() { return { success: true, meta: { changes: 0 } }; },
        async all() { return { success: true, results: [] }; },
        async first() { return null; },
      };
      return stmt;
    },
    async batch() { return []; },
    withSession() { return makeHandle(); },
  });
  const base = makeHandle();
  markAccountPasskeySchemaReady(base);
  RateLimitService.markTablesReady(base);

  const session = primaryConsistentDb(base);
  assert.notEqual(session, base);
  await ensureAccountPasskeySchema(session);
  assert.equal(prepares, 0, 'sync bootstrap must not re-run passkey DDL');
  assert.equal(RateLimitService.tablesReady(session), true);
});

// An unmarked base must stay unmarked: the carry-over must not
// invent readiness for a database that never verified its schema.
test('primary session handle does not invent readiness', async () => {
  const base: any = {
    prepare() { throw new Error('not called in this assertion'); },
    async batch() { return []; },
    withSession() {
      return {
        prepare() { throw new Error('not called in this assertion'); },
        async batch() { return []; },
      };
    },
  };
  const session = primaryConsistentDb(base);
  assert.equal(RateLimitService.tablesReady(session), false);
});

// Sync stages: bootstrap and vault payload are independent reads;
// run them in one stage instead of bootstrap -> cache -> vault.
// The cache write must not block the response (waitUntil).
test('sync reads bootstrap and vault in parallel, cache put off-path', () => {
  const sync = readFileSync('src/handlers/sync.ts', 'utf8');
  assert.match(sync, /Promise\.all\(\[\s*storage\.getSyncBootstrap\(userId\),\s*storage\.getSyncVaultData\(/);
  assert.match(sync, /ctx\.waitUntil\(cacheWrite\)/);
  assert.doesNotMatch(sync, /await writeSyncCache\(/);
});

// Login stages: budget reservation and user lookup are independent
// (verification still waits for both, denial still refunds), so
// they share one stage instead of two serial D1 round trips.
test('login reserves budgets and looks up user in parallel', () => {
  const identity = readFileSync('src/handlers/identity.ts', 'utf8');
  assert.match(
    identity,
    /Promise\.all\(\[\s*rateLimit\.reserveLoginBudgets\(loginIdentifier, accountIdentifier\),\s*storage\.getLoginLookup\(email, deviceInfo\.deviceIdentifier\),?\s*\]\)/
  );
});
