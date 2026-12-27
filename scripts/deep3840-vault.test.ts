import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  cipherToResponse,
  handleArchiveCipher,
  handleUnarchiveCipher,
  handleUpdateCipher,
} from '../src/handlers/ciphers';
import {
  handleGetAttachment,
  handlePublicDownloadAttachment,
} from '../src/handlers/attachments';
import {
  bulkDeleteFolders,
  clearFolderFromCiphers,
  deleteFolderAtomic,
} from '../src/services/storage-folder-repo';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createFileDownloadToken } from '../src/utils/jwt';
import type { Env } from '../src/types';

// deep3840 group A: pure rekey/first-set-key draws on the existing
// cipher-overwrite allowance; PascalCase Name/Data sealed-blob
// clearing is alias-aware; single archive/unarchive touches only
// archivedAt/updatedAt; folder-delete JSON predicates never clear
// the folder_id column; the attachments table is authoritative over
// legacy embedded metadata; a trashed cipher's public attachment
// download 404s without burning the single-use ticket.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const JWT_SECRET = 's'.repeat(40);
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(4) } };

const SEALED_KEY = '7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUAICAgICAgICAgICAgICAgKhBVgYv0Nrko2amiRGV+TzKpzC4h7OgW2U27gDWFABJn5IyMgF4g07To71X/N35+0fzL0w4Vt8YAOe5A/b6A3UdQ8gFD/GAduSsoU4zzKb3h5FNnk9CkDsPnX03f0fT+IzXE+mRHUYkrxsHUs1pw==';
const sealedBlob = (envelopeSeed: string) => JSON.stringify({
  format_version: 1,
  wrapped_cek: '2.CyickrjPKoZ3gSJsvOeAvw==|ng1CQjZpRTHk5MSSE8qCJmp78+OiyYJaafHE7wwjnXrZ5NRKvofGltEx6KPU15D7P1kuEQ0j7JaxrUzHVh3KGJIO2Qw0IOsy4T9jcJKV7E8=|xdjXmdk3YtUVBWKULPyT9FOsXjLw/0oD0QOemcS9e6Y=',
  envelope: envelopeSeed.repeat(16),
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => /RETURNING/i.test(sql)
      ? { success: true, meta: { changes: 1 }, results: sqlite.prepare(sql).all(...values) }
      : { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } },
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
  await ensureStorageSchema(db);
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const accountKey = 'BP+3H39Tx197LLf0UdwgJXZ/uwmUbW5YDMXMQJ9wuw8=';
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  let blobGets = 0;
  const env = {
    DB: db,
    JWT_SECRET,
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: {
      get: async () => {
        blobGets += 1;
        return {
          body: new Response('bytes').body,
          size: 5,
          httpMetadata: { contentType: 'application/octet-stream' },
        };
      },
      put: async () => {},
      delete: async () => {},
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body: unknown = {}, method = 'PUT') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedCipher = (id: string, over: Record<string, any> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,?,?,?,NULL,0,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, over.type ?? 1, over.folderId ?? null,
      over.name === undefined ? enc(1) : over.name,
      JSON.stringify(over.dataObj ?? { login: { username: enc(2), password: enc(4) } }),
      over.reprompt ?? 0, over.key ?? null,
      '2026-01-01T00:00:00.000Z', over.updatedAt ?? '2026-01-01T00:00:00.000Z',
      over.archivedAt ?? null, over.deletedAt ?? null
    );
  };
  const seedFolder = (id: string) => {
    sqlite.prepare('INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)')
      .run(id, OWNER, enc(40), '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const seedAttachment = (id: string, cipherId: string) => {
    sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key) VALUES(?,?,?,?,?,?)'
    ).run(id, cipherId, enc(30), 5, '5 Bytes', enc(31));
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const overwriteCount = () => Number(one(
    "SELECT COALESCE(SUM(count),0) AS c FROM rate_limit_buckets WHERE bucket_key LIKE '%:cipher-overwrite:%'"
  ).c);
  const exhaustOverwrite = () => {
    const windowStart = Math.floor(Date.now() / 1000 / 3600) * 3600;
    for (const start of [windowStart, windowStart + 3600]) {
      sqlite.prepare('INSERT OR REPLACE INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?,20,?,?)')
        .run(`${OWNER}:cipher-overwrite:${start}`, (start + 3600) * 1000, Date.now());
    }
  };
  return {
    sqlite, db, env, req, seedCipher, seedFolder, seedAttachment,
    one, overwriteCount, exhaustOverwrite, blobGets: () => blobGets,
  };
}

test('deep3840: pure rekey and first-set key burn overwrite allowance once', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { key: enc(3) });
  let res = await handleUpdateCipher(f.req({ ...base, key: enc(9) }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c1').key, enc(9));
  assert.equal(f.overwriteCount(), 1, 'pure rekey charged');

  f.seedCipher('c2', { key: null });
  res = await handleUpdateCipher(f.req({ ...base, key: enc(8) }), f.env, OWNER, 'c2');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c2').key, enc(8));
  assert.equal(f.overwriteCount(), 2, 'first-setting a key charged');

  // Content edit that also rekeys: one charge, not two.
  f.seedCipher('c3', { key: enc(3) });
  res = await handleUpdateCipher(f.req({
    ...base, login: { username: enc(2), password: enc(6) }, key: enc(9),
  }), f.env, OWNER, 'c3');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.overwriteCount(), 3, 'content+key charged once');

  // Checksum-only repair (key unchanged): no charge, no updatedAt churn.
  f.seedCipher('c4', {
    dataObj: { login: { username: enc(2), password: enc(4), uris: [{ uri: enc(5), match: null }] } },
  });
  res = await handleUpdateCipher(f.req({
    ...base,
    login: { username: enc(2), password: enc(4), uris: [{ uri: enc(5), uriChecksum: enc(6), match: null }] },
  }), f.env, OWNER, 'c4');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.overwriteCount(), 3, 'checksum repair not charged');
  assert.equal(f.one('SELECT updated_at FROM ciphers WHERE id=?', 'c4').updated_at,
    '2026-01-01T00:00:00.000Z');
});

test('deep3840: over-allowance pure rekey/first-set key take bulk-overwrite proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { key: enc(3) });
  f.seedCipher('c2', { key: null });
  f.exhaustOverwrite();

  let res = await handleUpdateCipher(f.req({ ...base, key: enc(9) }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /bulk-overwriting/i);
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c1').key, enc(3), 'refused rekey did not land');

  res = await handleUpdateCipher(f.req({ ...base, key: enc(8) }), f.env, OWNER, 'c2');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /bulk-overwriting/i);
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c2').key, null, 'refused first-set did not land');

  // One proof lands the rekey and resets the allowance block.
  res = await handleUpdateCipher(f.req({
    ...base, key: enc(9), masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c1').key, enc(9));
  res = await handleUpdateCipher(f.req({ ...base, key: enc(8) }), f.env, OWNER, 'c2');
  assert.equal(res.status, 200, 'allowance reset by the proof');
});

test('deep3840: PascalCase Name/Data sealed-blob clearing is alias-aware', async (ctx) => {
  const f = await fixture(ctx);
  const oldBlob = sealedBlob('QUJD');
  const newBlob = sealedBlob('REVG');
  const seedSealed = (id: string) => f.seedCipher(id, {
    name: null, key: SEALED_KEY, dataObj: { data: oldBlob, login: null },
  });
  const storedData = (id: string) => JSON.parse(f.one('SELECT data FROM ciphers WHERE id=?', id).data).data;

  // PascalCase Name-only field save replaces (clears) the old blob,
  // so the edit is not swallowed by it.
  seedSealed('s1');
  let res = await handleUpdateCipher(f.req({
    type: 1, Name: enc(7), login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT name FROM ciphers WHERE id=?', 's1').name, enc(7));
  assert.equal(storedData('s1'), null, 'old sealed blob cleared on PascalCase Name save');

  // camelCase name beside a new PascalCase Data blob keeps the new blob.
  seedSealed('s2');
  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(7), Data: newBlob, login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 's2');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(storedData('s2'), newBlob, 'new PascalCase Data blob not mistakenly cleared');

  // PascalCase Name + PascalCase Data keeps the new blob too.
  seedSealed('s3');
  res = await handleUpdateCipher(f.req({
    type: 1, Name: enc(7), Data: newBlob, login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 's3');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(storedData('s3'), newBlob);
});

test('deep3840: single archive/unarchive preserves SSH/typed payload verbatim', async (ctx) => {
  const f = await fixture(ctx);
  const sshKey = { privateKey: 'legacy-private', publicKey: enc(9), keyFingerprint: 'fp', extra: 'keep' };
  const login = { username: enc(2), password: enc(4) };
  f.seedCipher('ssh1', { type: 5, dataObj: { sshKey, login } });

  let res = await handleArchiveCipher(f.req({}), f.env, OWNER, 'ssh1');
  assert.equal(res.status, 200, await res.clone().text());
  let row = f.one('SELECT data, archived_at, updated_at FROM ciphers WHERE id=?', 'ssh1');
  assert.ok(row.archived_at, 'archived');
  assert.notEqual(row.updated_at, '2026-01-01T00:00:00.000Z');
  let payload = JSON.parse(row.data);
  assert.deepEqual(payload.sshKey, sshKey, 'archive did not wipe SSH payload');
  assert.deepEqual(payload.login, login, 'archive did not wipe typed payload');

  res = await handleUnarchiveCipher(f.req({}), f.env, OWNER, 'ssh1');
  assert.equal(res.status, 200, await res.clone().text());
  row = f.one('SELECT data, archived_at FROM ciphers WHERE id=?', 'ssh1');
  assert.equal(row.archived_at, null, 'unarchived');
  payload = JSON.parse(row.data);
  assert.deepEqual(payload.sshKey, sshKey, 'unarchive did not wipe SSH payload');
  assert.deepEqual(payload.login, login);
});

test('deep3840: folder-delete JSON predicates never clear folder_id column', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder('folder-live');
  f.seedFolder('folder-doomed');
  // Filed in the live folder (column); stale JSON references the
  // doomed folder under each legacy spelling.
  f.seedCipher('j1', { folderId: 'folder-live', dataObj: { folderId: 'folder-doomed', login: null } });
  f.seedCipher('j2', { folderId: 'folder-live', dataObj: { folder_id: 'folder-doomed', login: null } });
  f.seedCipher('j3', { folderId: 'folder-live', dataObj: { FolderId: 'folder-doomed', login: null } });
  // Filed in the doomed folder by column: cleared as before.
  f.seedCipher('col1', { folderId: 'folder-doomed', dataObj: { folderId: 'folder-doomed', login: null } });

  await clearFolderFromCiphers(f.db, OWNER, 'folder-doomed');
  for (const id of ['j1', 'j2', 'j3']) {
    const row = f.one('SELECT folder_id, data FROM ciphers WHERE id=?', id);
    assert.equal(row.folder_id, 'folder-live', `${id} keeps its live filing`);
    const payload = JSON.parse(row.data);
    assert.equal(payload.folderId, undefined, `${id} JSON folderId cleared`);
    assert.equal(payload.folder_id, undefined, `${id} JSON folder_id cleared`);
    assert.equal(payload.FolderId, undefined, `${id} JSON FolderId cleared`);
  }
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', 'col1').folder_id, null,
    'column predicate still clears the column');

  // Single-folder atomic delete: same split.
  f.seedFolder('folder-doomed2');
  f.seedCipher('j4', { folderId: 'folder-live', dataObj: { folderId: 'folder-doomed2', login: null } });
  f.seedCipher('col2', { folderId: 'folder-doomed2', dataObj: { login: null } });
  const atomic = await deleteFolderAtomic(f.db, 'folder-doomed2', OWNER, new Date().toISOString());
  assert.equal(atomic.deletedCount, 1);
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', 'j4').folder_id, 'folder-live');
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', 'col2').folder_id, null);

  // Bulk folder delete: same split.
  f.seedFolder('folder-doomed3');
  f.seedCipher('j5', { folderId: 'folder-live', dataObj: { FolderId: 'folder-doomed3', login: null } });
  f.seedCipher('col3', { folderId: 'folder-doomed3', dataObj: { login: null } });
  const bulk = await bulkDeleteFolders(f.db, OWNER, ['folder-doomed3'],
    async () => new Date().toISOString());
  assert.equal(bulk.deletedCount, 1);
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', 'j5').folder_id, 'folder-live');
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', 'col3').folder_id, null);
});

test('deep3840: attachments table wins over legacy embedded metadata', async (ctx) => {
  const f = await fixture(ctx);
  const legacy = {
    login: { username: enc(2), password: enc(4) },
    attachments: [{ id: '22222222-2222-4222-8222-222222222222', fileName: enc(20), key: enc(21) }],
    attachments2: { '22222222-2222-4222-8222-222222222222': { fileName: enc(22), key: enc(23) } },
  };
  f.seedCipher('11111111-1111-4111-8111-111111111111', { dataObj: legacy });
  f.seedAttachment('22222222-2222-4222-8222-222222222222', '11111111-1111-4111-8111-111111111111');

  const response = cipherToResponse({
    id: '11111111-1111-4111-8111-111111111111', userId: OWNER, type: 1, name: enc(1), notes: null,
    folderId: null, favorite: false, reprompt: 0, key: null,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    archivedAt: null, deletedAt: null, ...legacy,
  } as any, [{
    id: '22222222-2222-4222-8222-222222222222', cipherId: '11111111-1111-4111-8111-111111111111', fileName: enc(30), size: 5,
    sizeName: '5 Bytes', key: enc(31),
  } as any]);
  assert.equal(response.attachments?.[0]?.fileName, enc(30), 'cipherToResponse uses DB fileName');
  assert.equal(response.attachments?.[0]?.key, enc(31), 'cipherToResponse uses DB key');

  const res = await handleGetAttachment(
    new Request('https://vault.test/api/x'), f.env, OWNER, '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222');
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(body.fileName, enc(30), 'getAttachment uses DB fileName');
  assert.equal(body.key, enc(31), 'getAttachment uses DB key');
});

test('deep3840: public download of trashed cipher 404s without burning ticket', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('11111111-1111-4111-8111-111111111111', { deletedAt: '2026-01-02T00:00:00.000Z' });
  f.seedAttachment('22222222-2222-4222-8222-222222222222', '11111111-1111-4111-8111-111111111111');
  const token = await createFileDownloadToken('11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', JWT_SECRET, 'stamp-1');
  const download = () => handlePublicDownloadAttachment(
    new Request(`https://vault.test/api/attachments/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222?token=${encodeURIComponent(token)}`),
    f.env, '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222');

  let res = await download();
  assert.equal(res.status, 404, 'trashed cipher attachment does not download');
  assert.equal(f.blobGets(), 0, 'blob not fetched');
  assert.equal(f.one('SELECT COUNT(*) AS c FROM used_attachment_download_tokens').c, 0,
    'single-use ticket not burned');

  // After restore the same ticket still works exactly once.
  f.sqlite.prepare('UPDATE ciphers SET deleted_at=NULL WHERE id=?').run('11111111-1111-4111-8111-111111111111');
  res = await download();
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(await res.text(), 'bytes');
  res = await download();
  assert.equal(res.status, 401, 'ticket consumed by the successful download');
});
