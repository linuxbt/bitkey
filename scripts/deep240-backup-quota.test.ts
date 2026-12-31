import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  RestoreQuiesceWriteBlockedError,
  gateD1WritesDuringRestoreQuiesce,
} from '../src/services/backup-import';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import {
  BackupRunInvalidatedError,
  pruneRemoteBackupArchives,
  setBackupDnsResolverForTests,
} from '../src/services/backup-uploader';
import { handleUploadAttachment, sweepOrphanedAttachmentBlobs } from '../src/handlers/attachments';
import { runMaintenanceSweep, MAINTENANCE_CAPS } from '../src/services/maintenance-sweep';
import { cleanupRateLimitTables } from '../src/services/ratelimit';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import worker from '../src/index';
import type { Env } from '../src/types';

// Regression tests for deep240 shard B (backup/restore + quota lifecycle):
// 2  quiesce write gate + cron dummy/quiesce guards;
// 3  in-flight revalidation before every prune delete;
// 4  oversized attachments switch to external-only on remote runs and
//    fail with reachable guidance on local export;
// 16 upload-vs-delete race cleanup + orphan blob reconciliation;
// 17 per-user caps for session/trusted/audit/challenge tables;
// 18 rate-limit bucket hard ceiling + deterministic cleanup.

const count = (sqlite: DatabaseSync, sql: string) =>
  (sqlite.prepare(sql).get() as any).n as number;

async function fixture(ctx: test.TestContext, options: { withBackupKey?: boolean } = {}) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql) || /RETURNING/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, results, meta: { changes: results.length } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
  await ensureStorageSchema(db);
  const blobs = new Map<string, { bytes: Uint8Array; uploadedAtMs: number }>();
  const blobControl = { onPut: null as ((key: string) => void) | null };
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('hex'),
    ACCOUNT_ENCRYPTION_KEY: createHash('sha256').update('240quota-account-key').digest().toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    ATTACHMENTS: {
      get: async (key: string) => {
        const entry = blobs.get(key);
        if (!entry) return null;
        return {
          body: new Response(entry.bytes).body,
          size: entry.bytes.byteLength,
          httpMetadata: { contentType: 'application/octet-stream' },
        };
      },
      put: async (key: string, value: any) => {
        const bytes = value instanceof ReadableStream
          ? new Uint8Array(await new Response(value).arrayBuffer())
          : new Uint8Array(value);
        blobs.set(key, { bytes, uploadedAtMs: Date.now() });
        blobControl.onPut?.(key);
      },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ limit, cursor }: { limit: number; cursor?: string }) => {
        const keys = [...blobs.keys()].sort();
        const start = cursor ? keys.indexOf(cursor) + 1 : 0;
        const page = keys.slice(start, start + limit);
        const truncated = start + page.length < keys.length;
        return {
          objects: page.map((key) => ({ key, uploaded: new Date(blobs.get(key)!.uploadedAtMs) })),
          truncated,
          cursor: truncated ? page[page.length - 1] : undefined,
        };
      },
    },
  } as unknown as Env;
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  if (options.withBackupKey) {
    const pair = await generateHybridKeyPair();
    await registerBackupPublicKey(
      env,
      (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
      'admin'
    );
  }
  return { sqlite, env, blobs, blobControl };
}

function insertCipherAndAttachment(sqlite: DatabaseSync, size: number, pending = 0) {
  const now = new Date().toISOString();
  sqlite.exec(
    `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
       VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');
     INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since)
       VALUES ('a1','c1','a.bin',${size},'${size}','7.AA==',${pending},${pending ? Date.now() : 'NULL'});`
  );
}

test('2: gated D1 refuses writes once quiesce is live, reads still pass', async (ctx) => {
  const f = await fixture(ctx);
  const gated = gateD1WritesDuringRestoreQuiesce(f.env.DB);
  await gated.prepare("INSERT INTO config(key, value) VALUES('k1', 'v1')").run();

  f.sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?)')
    .run('restore.quiesce.v1', `tok:${Date.now() + 60_000}`);
  // Quiesce answer is cached 1s per DB; let the false entry expire.
  await new Promise((resolve) => setTimeout(resolve, 1100));

  await assert.rejects(
    gated.prepare("UPDATE config SET value = 'v2' WHERE key = 'k1'").run(),
    RestoreQuiesceWriteBlockedError);
  await assert.rejects(
    gated.prepare('WITH x AS (SELECT 1) DELETE FROM config WHERE key = ?').bind('k1').run(),
    RestoreQuiesceWriteBlockedError);
  await assert.rejects(
    gated.batch([gated.prepare("INSERT INTO config(key, value) VALUES('k2', 'v')")]),
    RestoreQuiesceWriteBlockedError);
  // Reads, including literals mentioning write keywords, pass through.
  const row = await gated.prepare('SELECT value FROM config WHERE key = ?').bind('k1').first<any>();
  assert.equal(row.value, 'v1');
  const literal = await gated.prepare("SELECT 'delete from config' AS v").first<any>();
  assert.equal(literal.v, 'delete from config');
  assert.equal(count(f.sqlite, "SELECT COUNT(*) AS n FROM config WHERE key = 'k2'"), 0);
});

test('2: scheduled work skips on dummy secret and during restore quiesce', async (ctx) => {
  const f = await fixture(ctx);
  const waitUntils: Promise<unknown>[] = [];
  const execCtx = { waitUntil: (p: Promise<unknown>) => { waitUntils.push(p); } } as any;

  // Dummy secret: returns before touching the database at all.
  let prepares = 0;
  const countingDb = new Proxy(f.env.DB, {
    get(target, prop) {
      if (prop === 'prepare') prepares += 1;
      const value = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  await worker.scheduled({} as any, { ...f.env, DB: countingDb, JWT_SECRET: 'replace-with-a-real-secret' } as Env, execCtx);
  assert.equal(prepares, 0, 'dummy-secret scheduled run never touches D1');
  assert.equal(waitUntils.length, 0);

  // Quiesce live: expired rows the maintenance sweep would delete stay.
  const past = Date.now() - 1000;
  f.sqlite.prepare(
    `INSERT INTO refresh_tokens(token,user_id,expires_at,security_stamp,created_at,last_used_at,absolute_expires_at)
     VALUES('expired-tok','u1',?,'stamp',?,?,?)`
  ).run(past, past, past, past);
  f.sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?)')
    .run('restore.quiesce.v1', `tok:${Date.now() + 60_000}`);
  await worker.scheduled({} as any, f.env, execCtx);
  await Promise.all(waitUntils);
  assert.equal(
    count(f.sqlite, "SELECT COUNT(*) AS n FROM refresh_tokens WHERE token = 'expired-tok'"),
    1, 'no purge/maintenance ran across the quiesce');
});

test('3: prune revalidates before every delete and aborts on invalidation', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  const entry = (name: string, day: string) =>
    `<response><href>/${name}</href><propstat><prop><resourcetype/>` +
    `<getcontentlength>10</getcontentlength><getlastmodified>${day}</getlastmodified></prop></propstat></response>`;
  const listing = [
    entry('bitkey_backup_20261221_030000_aaa11.zip', 'Mon, 21 Dec 2026 03:00:00 GMT'),
    entry('bitkey_backup_20261220_030000_bbb22.zip', 'Sun, 20 Dec 2026 03:00:00 GMT'),
    entry('bitkey_backup_20261219_030000_ccc33.zip', 'Sat, 19 Dec 2026 03:00:00 GMT'),
    entry('bitkey_backup_20261218_030000_anc00.zip', 'Fri, 18 Dec 2026 03:00:00 GMT'),
  ].join('');
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') {
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${listing}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') {
      deleted.push(pathname.slice(1));
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  });
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  let checks = 0;
  await assert.rejects(
    pruneRemoteBackupArchives(record, 1, 'backup.example.test', 'bitkey_backup_20261221_030000_aaa11.zip', {
      assertStillValid: async () => {
        checks += 1;
        if (checks === 2) {
          throw new BackupRunInvalidatedError('destination was changed during the run');
        }
      },
    }),
    BackupRunInvalidatedError);
  assert.deepEqual(deleted, ['bitkey_backup_20261220_030000_bbb22.zip'],
    'exactly one delete landed before invalidation; the next was stopped');
});

test('4: oversized attachments go external-only remotely, fail clearly locally', async (ctx) => {
  const f = await fixture(ctx, { withBackupKey: true });
  const size = 65 * 1024 * 1024;
  insertCipherAndAttachment(f.sqlite, size);
  const bytes = new Uint8Array(size);
  bytes[0] = 7;
  bytes[size - 1] = 9;
  f.blobs.set('c1/a1', { bytes, uploadedAtMs: Date.now() });

  await assert.rejects(
    buildBackupArchive(f.env, new Date(), { includeAttachments: true }),
    /remote backup destination with attachments enabled/,
    'local export fails with reachable guidance instead of a bare size error');

  const archive = await buildBackupArchive(f.env, new Date(), {
    includeAttachments: true,
    externalAttachmentsWhenOversized: true,
  });
  assert.equal(archive.manifest.attachmentStorage, 'external');
  assert.ok(archive.manifest.sizeWarnings?.some((w) => /external blobs/.test(w)));
  const files = unzipSync(archive.bytes);
  assert.equal(files['attachments/c1/a1.bin'], undefined, 'no inline attachment bytes');
  assert.ok(files['db.enc'], 'encrypted database still in archive');
  assert.equal(
    archive.manifest.attachmentBlobs?.[0]?.sha256Hex,
    createHash('sha256').update(bytes).digest('hex'),
    'manifest hash binds the external blob');
  assert.ok(archive.bytes.byteLength < 1024 * 1024, 'archive itself stays small');
});

test('4: external-only archive refuses bare local import with guidance', async (ctx) => {
  const f = await fixture(ctx);
  const manifest = {
    formatVersion: 4,
    exportedAt: new Date().toISOString(),
    attachmentStorage: 'external',
    attachmentBlobs: [{ cipherId: 'c1', attachmentId: 'a1', blobName: 'c1/a1', sizeBytes: 3 }],
  };
  const db = {
    config: [], users: [], domain_settings: [], user_revisions: [],
    folders: [], ciphers: [], attachments: [{ id: 'a1', cipher_id: 'c1', size: 3 }],
    webauthn_credentials: [],
  };
  const bytes = zipSync({
    'manifest.json': new TextEncoder().encode(JSON.stringify(manifest)),
    'db.json': new TextEncoder().encode(JSON.stringify(db)),
  });
  await assert.rejects(parseBackupArchive(bytes, f.env), /external blobs on the backup destination/);
  const parsed = await parseBackupArchive(bytes, f.env, { allowExternalAttachmentBlobs: true });
  assert.equal(parsed.payload.db.attachments.length, 1);
});

test('16: upload losing the race with delete removes its blob', async (ctx) => {
  const f = await fixture(ctx);
  insertCipherAndAttachment(f.sqlite, 7, 1);
  // The delete wins while the blob write is in flight: row gone before
  // the upload promotes its claim.
  f.blobControl.onPut = (key) => {
    if (key === 'c1/a1') f.sqlite.exec("DELETE FROM attachments WHERE id = 'a1'");
  };
  const request = new Request('https://example.test/api/ciphers/c1/attachment/a1', {
    method: 'PUT',
    body: 'payload',
    headers: { 'Content-Length': '7' },
  });
  const response = await handleUploadAttachment(request, f.env, 'u1', 'c1', 'a1');
  assert.equal(response.status, 404);
  assert.equal(f.blobs.has('c1/a1'), false, 'just-written blob removed, no orphan');
});

test('16: orphan sweep deletes only unreferenced old attachment blobs', async (ctx) => {
  const f = await fixture(ctx);
  // The sweep is setup-gated (deep360 MH1): without the registered
  // flag it must delete nothing, so mark setup complete here.
  f.sqlite.prepare("INSERT INTO config(key, value) VALUES('registered', 'true')").run();
  insertCipherAndAttachment(f.sqlite, 3);
  const old = Date.now() - 2 * 60 * 60 * 1000;
  f.blobs.set('c1/a1', { bytes: new Uint8Array(3), uploadedAtMs: old });
  f.blobs.set('c1/a-gone', { bytes: new Uint8Array(3), uploadedAtMs: old });
  f.blobs.set('c1/a-young', { bytes: new Uint8Array(3), uploadedAtMs: Date.now() });
  f.blobs.set('sends/s1/f1', { bytes: new Uint8Array(3), uploadedAtMs: old });
  f.blobs.set('restore-staging/tok/c1/a2', { bytes: new Uint8Array(3), uploadedAtMs: old });
  const result = await sweepOrphanedAttachmentBlobs(f.env);
  // deep600 #9: unreferenced Send blob also swept; restore-staging
  // younger than 7 days is kept as a manual-recovery source.
  assert.equal(result.deleted, 2);
  assert.deepEqual([...f.blobs.keys()].sort(), [
    'c1/a-young', 'c1/a1', 'restore-staging/tok/c1/a2',
  ]);
});

test('17: maintenance sweep enforces per-user session/trusted/audit/challenge caps', async (ctx) => {
  const f = await fixture(ctx);
  const now = Date.now();
  const future = now + 24 * 60 * 60 * 1000;
  // 105 refresh families for u1 -> newest 100 kept.
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 105)
     INSERT INTO refresh_tokens(token,user_id,expires_at,security_stamp,created_at,last_used_at,absolute_expires_at,family_id)
     SELECT 'tok-' || n, 'u1', ${future}, 'stamp', ${now}, ${now} + n, ${future},
            CASE WHEN n = 105 THEN 'fam-1' ELSE NULL END FROM seq`
  );
  // 1005 used digests in fam-1 -> newest 1000; 3 orphans -> gone.
  // Orphans exist when D1 does not enforce the FK cascade; simulate that.
  f.sqlite.exec('PRAGMA foreign_keys = OFF');
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 1005)
     INSERT INTO used_refresh_tokens(token,family_id,used_at)
     SELECT 'used-' || n, 'fam-1', ${now} + n FROM seq;
     INSERT INTO used_refresh_tokens(token,family_id,used_at) VALUES
       ('orphan-1','gone',${now}),('orphan-2','gone',${now}),('orphan-3','gone',${now})`
  );
  f.sqlite.exec('PRAGMA foreign_keys = ON');
  // 15 trusted tokens for one device -> newest 10.
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 15)
     INSERT INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at)
     SELECT 'trust-' || n, 'u1', 'dev-1', ${future} + n FROM seq`
  );
  // 25 challenges one scope/user -> newest 20; expired ones go too.
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 25)
     INSERT INTO webauthn_challenges(challenge_hash,scope,user_id,expires_at,used_at,created_at)
     SELECT 'chal-' || n, 'login', 'u1', ${future}, NULL, ${now} + n FROM seq;
     INSERT INTO webauthn_challenges(challenge_hash,scope,user_id,expires_at,used_at,created_at) VALUES
       ('chal-old','login','u1',${now - 1000},NULL,${now - 2000})`
  );
  // Audit hard ceiling per actor (50005 -> 50000).
  const iso = new Date(now).toISOString();
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ${MAINTENANCE_CAPS.auditLogsPerActor + 5})
     INSERT INTO audit_logs(id,actor_user_id,action,category,level,created_at)
     SELECT printf('audit-%06d', n), 'u1', 'test', 'system', 'info', '${iso}' FROM seq`
  );

  const result = await runMaintenanceSweep(f.env, now, { forceHeavyCaps: true });
  assert.equal(result.skipped, false);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM refresh_tokens'), 100);
  assert.equal(count(f.sqlite, "SELECT COUNT(*) AS n FROM refresh_tokens WHERE token = 'tok-105'"), 1,
    'newest family kept');
  assert.equal(count(f.sqlite, "SELECT COUNT(*) AS n FROM used_refresh_tokens WHERE family_id = 'fam-1'"), 1000);
  assert.equal(count(f.sqlite, "SELECT COUNT(*) AS n FROM used_refresh_tokens WHERE family_id = 'gone'"), 0);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens'), 10);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM webauthn_challenges'), 20);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM audit_logs'), MAINTENANCE_CAPS.auditLogsPerActor);
});

test('18: rate-limit buckets drain expired rows and respect the hard ceiling', async (ctx) => {
  const f = await fixture(ctx);
  const now = Date.now();
  f.sqlite.exec(
    `CREATE TABLE IF NOT EXISTS rate_limit_buckets (
       bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL,
       expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
     CREATE TABLE IF NOT EXISTS login_attempts_ip (
       ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL,
       locked_until INTEGER, updated_at INTEGER NOT NULL)`
  );
  // 1200 expired buckets: one cleanup drains all (bounded batches loop).
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 1200)
     INSERT INTO rate_limit_buckets(bucket_key,count,expires_at,updated_at)
     SELECT 'ip-' || n || ':public:1', 1, ${now - 1000}, ${now - 2000} FROM seq`
  );
  await cleanupRateLimitTables(f.env.DB, now);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM rate_limit_buckets'), 0);

  // 100100 unexpired buckets + one instance daily bucket (oldest):
  // ceiling trims to 100000 caller buckets, instance bucket survives.
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 100100)
     INSERT INTO rate_limit_buckets(bucket_key,count,expires_at,updated_at)
     SELECT 'ip-' || n || ':public:2', 1, ${now + 60000} + n, ${now} FROM seq;
     INSERT INTO rate_limit_buckets(bucket_key,count,expires_at,updated_at)
     VALUES('instance:vaultWrites:2', 5, ${now + 1000}, ${now})`
  );
  await cleanupRateLimitTables(f.env.DB, now);
  assert.equal(
    count(f.sqlite, "SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key NOT LIKE 'instance:%'"),
    100000);
  assert.equal(
    count(f.sqlite, "SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:%'"),
    1, 'instance daily-quota bucket never trimmed');
});
