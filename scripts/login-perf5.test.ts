import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { isRestoreQuiesceActive, runWithQuiesceRequestMemo } from '../src/services/backup-import';

// perf5: zero-loss merges + same-form TOTP.
// 1. Quiesce gate: a "quiesced" answer is memoized per request for
//    5s; a "not quiesced" answer only for the 1s global-cache TTL,
//    so a lease acquired mid-login is seen by the next stage.
test('quiesce answer is memoized per request, not across requests', async () => {
  let reads = 0;
  const db: any = {
    prepare() {
      return {
        bind() { return this; },
        async first() { reads++; return null; },
      };
    },
  };
  await runWithQuiesceRequestMemo(async () => {
    assert.equal(await isRestoreQuiesceActive(db), false);
    assert.equal(await isRestoreQuiesceActive(db), false);
    assert.equal(reads, 1, 'memoized inside the request');
    // A false answer must not outlive the 1s cache: a later stage
    // re-reads once, then memoizes the fresh answer again.
    await new Promise((resolve) => setTimeout(resolve, 1_100));
    assert.equal(await isRestoreQuiesceActive(db), false);
    assert.equal(reads, 2, 'false answer re-read after 1s');
    assert.equal(await isRestoreQuiesceActive(db), false);
    assert.equal(reads, 2);
  });
});

// 2. Same-form TOTP: the login form carries an optional TOTP field and
//    performPasswordLogin sends it in the first token request.
test('login form submits optional TOTP in the first token request', () => {
  const authViews = readFileSync('webapp/src/components/AuthViews.tsx', 'utf8');
  assert.match(authViews, /txt_totp_code_optional/);
  assert.match(authViews, /autoComplete="one-time-code"/);
  const appAuth = readFileSync('webapp/src/lib/app-auth.ts', 'utf8');
  assert.match(appAuth, /trimmedTotp\s*\n?\s*\? \{ totpCode: trimmedTotp, twoFactorProvider: 0 \}/);
});

// 3. Profile no longer blocks entering the app: the anchor pin is
//    verified locally on the token's accountKeys, and finalizeLogin
//    settles the profile fetch in the background.
test('anchor pin verified from token material; profile fetch is background', () => {
  const appAuth = readFileSync('webapp/src/lib/app-auth.ts', 'utf8');
  assert.match(appAuth, /await verifyProfileAccountKeys\(profile\);/);
  const app = readFileSync('webapp/src/App.tsx', 'utf8');
  assert.doesNotMatch(app, /hydratedProfile = await login\.profilePromise/);
  assert.match(app, /void login\.profilePromise\.then\(/);
});

// 4. Cold vault load skips revision-date; sync carries the stamp.
test('cold sync skips revision-date and stamps from sync response', () => {
  const vaultSync = readFileSync('webapp/src/lib/api/vault-sync.ts', 'utf8');
  assert.match(vaultSync, /hasSnapshotToValidate \? await getVaultRevisionDate\(authedFetch\) : 0/);
  assert.match(vaultSync, /body\?\.revisionStamp/);
  const sync = readFileSync('src/handlers/sync.ts', 'utf8');
  assert.match(sync, /revisionStamp: new Date\(revisionDate\)\.getTime\(\)/);
});

// 5. Write path: create-cipher save + revision bump is one batch;
//    router consumes API + daily-write budgets in parallel.
test('cipher save and revision bump share one round trip', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const { ensureStorageSchema } = await import('../src/services/storage-schema');
  const { StorageService } = await import('../src/services/storage');
  const sqlite = new DatabaseSync(':memory:');
  let trips = 0;
  const exec = (sql: string, values: any[]) => {
    if (/RETURNING|^\s*(SELECT|PRAGMA)/i.test(sql)) {
      return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
    }
    const r = sqlite.prepare(sql).run(...values);
    return { success: true, results: [], meta: { changes: Number(r.changes) } };
  };
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const stmt: any = {
        bind(...b: any[]) { values = b; return stmt; },
        async run() { trips++; return exec(sql, values); },
        async all() { trips++; return exec(sql, values); },
        async first() { trips++; return sqlite.prepare(sql).get(...values) ?? null; },
        _exec() { return exec(sql, values); },
      };
      return stmt;
    },
    async batch(stmts: any[]) {
      trips++;
      sqlite.exec('BEGIN');
      try { const out = stmts.map((s) => s._exec()); sqlite.exec('COMMIT'); return out; }
      catch (e) { sqlite.exec('ROLLBACK'); throw e; }
    },
  };
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    'INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)'
  ).run('user-1', 'owner@example.com', 'hash', 'key', 1, 6, 'stamp', now, now);
  const storage = new StorageService(db);
  trips = 0;
  const { revisionDate: revision, created } = await storage.saveCipherAndBumpRevision({
    id: 'cipher-1', userId: 'user-1', type: 1, name: '2.enc', favorite: false,
    createdAt: now, updatedAt: now, deletedAt: null,
  } as any);
  assert.equal(trips, 1, 'save + revision in one batch');
  assert.equal(created, true);
  assert.ok(revision && revision >= now);
  const row = sqlite.prepare('SELECT id FROM ciphers WHERE id = ?').get('cipher-1') as any;
  assert.equal(row.id, 'cipher-1');
  sqlite.close();

  const router = readFileSync('src/router.ts', 'utf8');
  assert.match(router, /const \[rateLimitCheck, dailyLimitDenied\] = await Promise\.all\(/);
  const ciphers = readFileSync('src/handlers/ciphers.ts', 'utf8');
  assert.match(ciphers, /saveCipherAndBumpRevision\(cipher, createStamp\)/);
});
