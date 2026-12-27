import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { buildAuditLog } from '../src/services/audit-events';
import { handleBulkDeleteCiphers, handleDeleteCipherCompat } from '../src/handlers/ciphers';
import { handleSync } from '../src/handlers/sync';
import { RateLimitService } from '../src/services/ratelimit';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import type { Cipher, Env } from '../src/types';

// delete-perf: the official client's soft delete paid save, revision
// bump and audit insert as three sequential remote round trips (plus
// a duplicate cipher read on the compat DELETE path), on top of
// quiesce + auth + API budget + bulk budget stages. Over a
// high-latency D1 that stacked to ten-plus seconds. The checks are
// unchanged; the writes now share one batch.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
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
  ).run('owner', 'owner@example.test', 'verifier', 'key', 1, 6, 'stamp', now, now);
  const env = { DB: db, JWT_SECRET: 'x'.repeat(40), ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 11).toString('base64') } as unknown as Env;
  return { sqlite, db, env, trips: () => trips, resetTrips: () => { trips = 0; } };
}

const cipher = (over: Partial<Cipher> = {}): Cipher => ({
  id: 'cipher-1', userId: 'owner', type: 1, folderId: null, name: '2.AAAA|BBBB|CCCC', notes: null,
  favorite: false, reprompt: 0, key: null, createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z', archivedAt: null, deletedAt: null,
  login: { username: '2.AAAA|BBBB|CCCC' }, ...over,
} as Cipher);

test('soft delete save + revision + audit share one batch round trip', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  await storage.saveCipher(cipher());
  const trashed = cipher({
    deletedAt: '2026-01-02T00:00:00.000Z',
    updatedAt: '2026-01-02T00:00:00.000Z',
  });
  f.resetTrips();
  const { saved, revisionDate } = await storage.softDeleteCipherWithRevisionAndAudit(
    trashed,
    '2026-01-01T00:00:00.000Z',
    buildAuditLog({ actorUserId: 'owner', action: 'cipher.delete.soft', category: 'data', level: 'security', targetType: 'cipher', targetId: 'cipher-1', metadata: {} })
  );
  assert.equal(saved, true);
  assert.ok(revisionDate);
  assert.equal(f.trips(), 1, 'CAS save + revision + audit in one batch');
  assert.ok(f.sqlite.prepare("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").get().deleted_at);
  assert.ok(f.sqlite.prepare("SELECT revision_date FROM user_revisions WHERE user_id='owner'").get().revision_date);
  assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS n FROM audit_logs WHERE action='cipher.delete.soft'").get().n, 1);
});

test('lost CAS race leaves no revision bump or audit event', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  await storage.saveCipher(cipher());
  const trashed = cipher({
    deletedAt: '2026-01-02T00:00:00.000Z',
    updatedAt: '2026-01-02T00:00:00.000Z',
  });
  const { saved, revisionDate } = await storage.softDeleteCipherWithRevisionAndAudit(
    trashed,
    '2025-12-31T00:00:00.000Z',
    buildAuditLog({ actorUserId: 'owner', action: 'cipher.delete.soft', category: 'data', level: 'security', targetType: 'cipher', targetId: 'cipher-1', metadata: {} })
  );
  assert.equal(saved, false);
  assert.equal(revisionDate, null);
  assert.equal(f.sqlite.prepare("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").get().deleted_at, null);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM user_revisions').get().n, 0);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM audit_logs').get().n, 0);
});

test('compat DELETE reads the cipher once and deletes with audit + revision', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  await storage.saveCipher(cipher());
  // Production marks rate-limit tables ready after schema init;
  // mirror that so the count is the delete path, not first-use DDL.
  RateLimitService.markTablesReady(f.db);
  f.resetTrips();
  const res = await handleDeleteCipherCompat(
    new Request('https://vault.example.test/api/ciphers/cipher-1', { method: 'DELETE' }),
    f.env, 'owner', 'cipher-1'
  );
  assert.equal(res.status, 200);
  // getCipher + its attachments read + bulk-budget batch + final
  // write batch. Before: getCipher + budget + getCipher again +
  // save + revision + audit.
  assert.equal(f.trips(), 4);
  assert.ok(f.sqlite.prepare("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").get().deleted_at);
  assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS n FROM audit_logs WHERE action='cipher.delete.soft'").get().n, 1);
  assert.ok(f.sqlite.prepare("SELECT revision_date FROM user_revisions WHERE user_id='owner'").get().revision_date);
});

test('bulk soft delete chunks + revision + audit share one batch', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  await storage.saveCipher(cipher());
  await storage.saveCipher(cipher({ id: 'cipher-2' }));
  RateLimitService.markTablesReady(f.db);
  f.resetTrips();
  const res = await handleBulkDeleteCiphers(
    new Request('https://vault.example.test/api/ciphers/delete', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: ['cipher-1', 'cipher-2'] }),
    }),
    f.env, 'owner'
  );
  assert.equal(res.status, 204);
  // getCiphersByIds + bulk-budget batch + chunk update batch +
  // revision/audit batch (the revision bump is gated on the chunk
  // actually changing rows, so it cannot ride the same batch).
  assert.equal(f.trips(), 4, `bulk delete trips=${f.trips()}`);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers WHERE deleted_at IS NOT NULL').get().n, 2);
  assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS n FROM audit_logs WHERE action='cipher.delete.soft.bulk'").get().n, 1);
});

test('auth context user + device share one batch round trip', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  f.resetTrips();
  const { user, device } = await storage.getAuthContext('owner', 'dev-1');
  assert.equal(user?.id, 'owner');
  assert.equal(device, null);
  assert.equal(f.trips(), 1);
  const auth = readFileSync('src/services/auth.ts', 'utf8');
  assert.match(auth, /getAuthContext\(/);
});

test('sync bootstrap and vault payload are one batch each; response is no-store', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  // Recent trash date: sync drops items past the trash retention
  // window, so a fixed old date would age out of the payload.
  const trashedAt = new Date().toISOString();
  // Sync drops legacy non-UUID ids and non-canonical EncStrings
  // (they break strict clients' whole sync parse), so the trashed
  // cipher carries a UUID id and canonical encrypted fields.
  const enc = `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(32, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`;
  await storage.saveCipher(cipher({
    id: '11111111-1111-4111-8111-111111111111',
    name: enc, login: { username: enc },
    deletedAt: trashedAt, updatedAt: trashedAt,
  }));
  await storage.updateRevisionDate('owner');
  markAccountPasskeySchemaReady(f.db);
  f.resetTrips();
  const bootstrap = await storage.getSyncBootstrap('owner');
  assert.ok(bootstrap.revisionDate);
  assert.equal(f.trips(), 1, 'revision + passkeys in one batch');
  f.resetTrips();
  const vault = await storage.getSyncVaultData('owner', { excludeSends: false, excludeDomains: false });
  assert.equal(vault.ciphers.length, 1);
  assert.equal(vault.ciphers[0].deletedAt, trashedAt);
  assert.equal(f.trips(), 1, 'ciphers+folders+sends+attachments+domains in one batch');

  const user = await storage.getUserById('owner');
  const res = await handleSync(
    new Request('https://vault.example.test/api/sync'),
    f.env, 'owner', user!
  );
  assert.equal(res.status, 200);
  // A private max-age let clients serve a pre-delete sync body from
  // HTTP cache; the deleted item reappeared until the TTL expired.
  assert.match(res.headers.get('Cache-Control') || '', /no-store/);
  const body: any = await res.json();
  assert.equal(body.ciphers.length, 1);
  assert.ok(body.ciphers[0].deletedDate, 'trashed cipher syncs with deletedDate so clients drop it from the vault view');
  assert.ok(body.revisionStamp > 0);
});
