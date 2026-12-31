import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { unzipSync, zipSync } from 'fflate';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import {
  backupDestinationIdentity,
  verifyRemoteBackupArchiveSignature,
} from '../src/handlers/backup';
import { buildBackupArchive, validateBackupPayloadContents } from '../src/services/backup-archive';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import {
  BackupRunInvalidatedError,
  pruneOrphanedRemoteAttachmentBlobsChunk,
  pruneRemoteBackupArchives,
  setBackupDnsResolverForTests,
  type OrphanedAttachmentBlobScanCursor,
} from '../src/services/backup-uploader';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env } from '../src/types';

// Backup-domain hardening:
// 3. validateBackupPayloadContents gates every restore-insert
//    NOT NULL field (exact identity text, non-empty text, safe
//    integers, exact role/status enums) so a legacy/forged row
//    fails at build time instead of mid-restore.
//    Grandfather anchor: the oldest countable archive is retained
//    permanently on top of retention (N+1), so slow poisoning can
//    never prune the last pre-incident restore point.
// 4. Archive signature precheck runs whole in a dedicated DO
//    instance (raw bytes in, verdict out), never on the ordinary
//    Worker CPU budget or behind the backup job lease.
// 5. Orphan-blob cleanup is a resumable, request-budgeted chunk
//    scan; each chunk can run in its own DO instance.

const TS = '2026-12-21T03:00:00.000Z';

function validPayload(): any {
  return {
    manifest: { tableCounts: {}, attachmentBlobs: [] },
    db: {
      config: [{ key: 'k1', value: 'v' }],
      users: [{
        id: 'u1', email: 'owner@example.test', name: null, master_password_hint: null,
        master_password_hash: 'hash', key: '7.AA==', private_key: '7.AA==', public_key: null,
        account_signatures: null, kdf_type: 1, kdf_iterations: 6, kdf_memory: 256,
        kdf_parallelism: 4, security_stamp: null, role: 'admin', status: 'active',
        verify_devices: null, totp_secret: null, totp_recovery_code: null, yubikey_nfc: null,
        created_at: TS, updated_at: TS,
      }],
      domain_settings: [{
        user_id: 'u1', equivalent_domains: '[]', custom_equivalent_domains: null,
        excluded_global_equivalent_domains: '[]', updated_at: TS,
      }],
      user_revisions: [{ user_id: 'u1', revision_date: TS }],
      folders: [{ id: 'f1', user_id: 'u1', name: '2.enc', created_at: TS, updated_at: TS }],
      ciphers: [{
        id: 'c1', user_id: 'u1', type: 1, folder_id: 'f1', name: null, notes: null,
        favorite: null, data: '{}', reprompt: null, key: null,
        created_at: TS, updated_at: TS, archived_at: null, deleted_at: null,
      }],
      attachments: [{
        id: 'a1', cipher_id: 'c1', file_name: '2.enc', size: 3, size_name: '3 B', key: null,
      }],
      webauthn_credentials: [{
        id: 'w1', user_id: 'u1', purpose: null, name: 'key', public_key: 'pk',
        credential_id: 'cred1', counter: 0, type: null, aa_guid: null, transports: null,
        encrypted_user_key: null, supports_prf: 0, created_at: TS, updated_at: TS,
      }],
    },
  };
}
const validFiles = () => ({ 'attachments/c1/a1.bin': new Uint8Array([1, 2, 3]) });

test('3: every restore-insert field is gated (null and deleted)', () => {
  validateBackupPayloadContents(validPayload(), validFiles());
  const gated: Array<[string, string]> = [
    ['config', 'key'], ['config', 'value'],
    ['users', 'id'], ['users', 'email'], ['users', 'master_password_hash'],
    ['users', 'key'], ['users', 'role'], ['users', 'status'],
    ['users', 'created_at'], ['users', 'updated_at'],
    ['domain_settings', 'user_id'], ['domain_settings', 'equivalent_domains'],
    ['domain_settings', 'excluded_global_equivalent_domains'], ['domain_settings', 'updated_at'],
    ['user_revisions', 'user_id'], ['user_revisions', 'revision_date'],
    ['folders', 'id'], ['folders', 'user_id'], ['folders', 'name'],
    ['folders', 'created_at'], ['folders', 'updated_at'],
    ['ciphers', 'id'], ['ciphers', 'user_id'], ['ciphers', 'type'],
    ['ciphers', 'data'], ['ciphers', 'created_at'], ['ciphers', 'updated_at'],
    ['attachments', 'id'], ['attachments', 'cipher_id'],
    ['attachments', 'file_name'], ['attachments', 'size_name'],
    ['webauthn_credentials', 'id'], ['webauthn_credentials', 'user_id'],
    ['webauthn_credentials', 'name'], ['webauthn_credentials', 'public_key'],
    ['webauthn_credentials', 'credential_id'], ['webauthn_credentials', 'counter'],
    ['webauthn_credentials', 'supports_prf'],
    ['webauthn_credentials', 'created_at'], ['webauthn_credentials', 'updated_at'],
  ];
  assert.equal(gated.length, 40);
  for (const [table, field] of gated) {
    for (const mode of ['null', 'delete'] as const) {
      const payload = structuredClone(validPayload());
      if (mode === 'null') payload.db[table][0][field] = null;
      else delete payload.db[table][0][field];
      assert.throws(
        () => validateBackupPayloadContents(payload, validFiles()),
        (error: unknown) => error instanceof Error
          && error.message.includes(`${table}.${field}`),
        `${table}.${field} ${mode} must throw naming table.field`);
    }
  }
});

test('3: exact enums, padded identities, integer and empty-text gates', () => {
  const bad = (mutate: (payload: any) => void, pattern: RegExp, label: string) => {
    const payload = structuredClone(validPayload());
    mutate(payload);
    assert.throws(
      () => validateBackupPayloadContents(payload, validFiles()), pattern, label);
  };
  // role/status: illegal values and whitespace padding (no trim).
  bad((p) => { p.db.users[0].role = 'owner'; }, /users\.role/, 'illegal role');
  bad((p) => { p.db.users[0].role = ' admin'; }, /users\.role/, 'padded role');
  bad((p) => { p.db.users[0].status = 'disabled'; }, /users\.status/, 'illegal status');
  bad((p) => { p.db.users[0].status = 'active '; }, /users\.status/, 'padded status');
  // Identity/timestamp text must be exact.
  for (const [table, field] of [
    ['users', 'id'], ['users', 'email'], ['config', 'key'],
    ['folders', 'user_id'], ['ciphers', 'id'], ['attachments', 'cipher_id'],
    ['webauthn_credentials', 'credential_id'], ['webauthn_credentials', 'public_key'],
    ['users', 'created_at'], ['user_revisions', 'revision_date'],
  ] as const) {
    bad((p) => { p.db[table][0][field] = ` ${p.db[table][0][field]} `; },
      new RegExp(`${table}\\.${field}`), `padded ${table}.${field}`);
  }
  // folder_id: whitespace-only is not "no folder"; padded id neither.
  bad((p) => { p.db.ciphers[0].folder_id = '   '; }, /ciphers\.folder_id/, 'blank folder_id');
  bad((p) => { p.db.ciphers[0].folder_id = ' f1'; }, /ciphers\.folder_id/, 'padded folder_id');
  // Safe integers only.
  bad((p) => { p.db.ciphers[0].type = 1.5; }, /ciphers\.type/, 'fractional type');
  bad((p) => { p.db.ciphers[0].type = '1'; }, /ciphers\.type/, 'string type');
  bad((p) => { p.db.webauthn_credentials[0].counter = '0'; },
    /webauthn_credentials\.counter/, 'string counter');
  bad((p) => { p.db.webauthn_credentials[0].supports_prf = true; },
    /webauthn_credentials\.supports_prf/, 'boolean supports_prf');
  bad((p) => { p.db.users[0].verify_devices = 0.5; }, /users\.verify_devices/, 'fractional verify_devices');
  bad((p) => { p.db.users[0].yubikey_nfc = '1'; }, /users\.yubikey_nfc/, 'string yubikey_nfc');
  // Non-empty text.
  for (const [table, field] of [
    ['users', 'master_password_hash'], ['users', 'key'], ['ciphers', 'data'],
    ['folders', 'name'], ['attachments', 'file_name'], ['attachments', 'size_name'],
    ['webauthn_credentials', 'name'], ['domain_settings', 'equivalent_domains'],
    ['domain_settings', 'excluded_global_equivalent_domains'],
  ] as const) {
    bad((p) => { p.db[table][0][field] = ''; },
      new RegExp(`${table}\\.${field}`), `empty ${table}.${field}`);
  }
  // config.value: boolean/object rejected, empty string and 0 fine.
  bad((p) => { p.db.config[0].value = true; }, /config\.value/, 'boolean config value');
  bad((p) => { p.db.config[0].value = {}; }, /config\.value/, 'object config value');
  // Errors name table.field, never the offending value.
  bad((p) => { p.db.users[0].master_password_hash = 987654321; },
    /^(?!.*987654321).*users\.master_password_hash/, 'hash value not leaked');
  bad((p) => { p.db.users[0].email = ' sentinel@example.test '; },
    /^(?!.*sentinel).*users\.email/, 'email value not leaked');

  // Positive controls: nullable/legacy shapes still validate.
  const ok = (mutate: (payload: any) => void, label: string) => {
    const payload = structuredClone(validPayload());
    mutate(payload);
    validateBackupPayloadContents(payload, validFiles());
    assert.ok(true, label);
  };
  ok(() => undefined, 'purpose null, custom domains null, nullable cipher/user columns');
  ok((p) => { p.db.config[0].value = ''; }, 'empty config value');
  ok((p) => { p.db.config[0].value = 0; }, 'numeric config value');
  ok((p) => { p.db.ciphers[0].folder_id = null; }, 'null folder_id');
  ok((p) => { p.db.users[0].verify_devices = 1; p.db.users[0].yubikey_nfc = 0; },
    'integer verify_devices/yubikey_nfc');
  ok((p) => { p.db.webauthn_credentials[0].purpose = 'twoFactor'; }, 'twoFactor purpose');
});

// ---- shared WebDAV mock ----

interface MockState {
  archives: string[];
  blobs: Map<string, string[]>;
  deleted: string[];
  deleteAttempts: string[];
  requests: Array<{ method: string; path: string }>;
  failDelete: Set<string>;
  failList: Set<string>;
}

function mockState(archives: string[] = [], blobs = new Map<string, string[]>()): MockState {
  return {
    archives: [...archives], blobs, deleted: [], deleteAttempts: [],
    requests: [], failDelete: new Set(), failList: new Set(),
  };
}

function webDavRecord() {
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = {
    baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '',
  };
  return record;
}

function installWebDavMock(ctx: test.TestContext, state: MockState): void {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const entry = (href: string, isDirectory: boolean) =>
    `<response><href>${href}</href><propstat><prop>`
    + `<resourcetype>${isDirectory ? '<collection/>' : ''}</resourcetype>`
    + `<getcontentlength>10</getcontentlength>`
    + `<getlastmodified>Mon, 21 Dec 2026 03:00:00 GMT</getlastmodified>`
    + `</prop></propstat></response>`;
  const exists = (path: string): boolean => {
    if (state.archives.includes(path)) return true;
    const match = path.match(/^attachments\/([^/]+)\/([^/]+)$/);
    return !!match && (state.blobs.get(match[1]) || []).includes(match[2]);
  };
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const path = decodeURIComponent(new URL(String(input)).pathname).replace(/^\//, '');
    state.requests.push({ method: init.method || 'GET', path });
    if (init.method === 'PROPFIND') {
      if (state.failList.has(path)) return new Response(null, { status: 500 });
      let body: string | null = null;
      if (path === '') {
        body = state.archives.map((name) => entry(`/${name}`, false)).join('')
          + entry('/attachments/', true);
      } else if (path === 'attachments') {
        body = entry('/attachments/.nodewarden-attachment-index.v1.json', false)
          + [...state.blobs.keys()].sort().map((dir) => entry(`/attachments/${dir}/`, true)).join('');
      } else if (path.startsWith('attachments/')) {
        const dir = path.slice('attachments/'.length);
        if (state.blobs.has(dir)) {
          body = state.blobs.get(dir)!.map((name) => entry(`/attachments/${dir}/${name}`, false)).join('');
        }
      }
      if (body === null) return new Response(null, { status: 404 });
      return new Response(
        `<?xml version="1.0"?><multistatus xmlns="DAV:">${body}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') {
      state.deleteAttempts.push(path);
      if (state.failDelete.has(path)) return new Response(null, { status: 500 });
      state.deleted.push(path);
      state.archives = state.archives.filter((name) => name !== path);
      const match = path.match(/^attachments\/([^/]+)\/([^/]+)$/);
      if (match && state.blobs.has(match[1])) {
        state.blobs.set(match[1], state.blobs.get(match[1])!.filter((name) => name !== match[2]));
      }
      return new Response(null, { status: 204 });
    }
    if (init.method === 'HEAD') {
      return new Response(null, { status: exists(path) ? 200 : 404 });
    }
    return new Response(null, { status: 405 });
  });
}

const A = {
  d100: 'bitkey_backup_20260912_030000_a1000.zip',
  d95: 'bitkey_backup_20260917_030000_a0950.zip',
  d10: 'bitkey_backup_20261211_030000_a0010.zip',
  d1: 'bitkey_backup_20261220_030000_a0001.zip',
  seed: 'bitkey_backup_20260101_030000_seed0.zip',
  mid: 'bitkey_backup_20260601_030000_mid00.zip',
  mid2: 'bitkey_backup_20260901_030000_mid20.zip',
};

test('grandfather: retention 2 over ages 100/95/10/1 deletes only the 95-day archive', async (ctx) => {
  const state = mockState([A.d100, A.d95, A.d10, A.d1]);
  installWebDavMock(ctx, state);
  let outcome: any = null;
  const pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 2, 'backup.example.test', A.d1,
    {
      registeredArchiveNames: new Set([A.d100, A.d95, A.d10, A.d1]),
      onPruned: async (result) => { outcome = result; },
    });
  assert.equal(pruned, 1);
  assert.deepEqual(state.deleted, [A.d95], 'middle archive pruned, oldest anchor kept');
  assert.deepEqual(
    [...outcome.retainedArchiveNames].sort(), [A.d1, A.d10, A.d100].sort(),
    'retention N keeps N+1 including the anchor');
});

test('grandfather: bootstrap seed, null/within-retention/single unchanged', async (ctx) => {
  // The first archive ever becomes the permanent anchor.
  let state = mockState([A.seed, A.mid, A.d1]);
  installWebDavMock(ctx, state);
  let pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 1, 'backup.example.test', A.d1,
    { registeredArchiveNames: new Set([A.seed, A.mid, A.d1]) });
  assert.equal(pruned, 1);
  assert.deepEqual(state.deleted, [A.mid], 'seed anchor + newest kept at retention 1');

  for (const [retention, files] of [
    [null, [A.seed, A.mid, A.d1]],
    [5, [A.seed, A.mid, A.d1]],
    [1, [A.d1]],
    [2, [A.mid, A.d1]],
  ] as Array<[number | null, string[]]>) {
    state = mockState(files);
    installWebDavMock(ctx, state);
    pruned = await pruneRemoteBackupArchives(
      webDavRecord(), retention, 'backup.example.test', A.d1,
      { registeredArchiveNames: new Set(files) });
    assert.equal(pruned, 0, `retention ${retention} over ${files.length} archives prunes nothing`);
    assert.deepEqual(state.deleted, []);
  }
});

test('grandfather: unregistered oldest and invalid/future times', async (ctx) => {
  // Unregistered oldest file never anchors and is never deleted;
  // the oldest REGISTERED archive anchors instead.
  let state = mockState([A.seed, A.mid, A.mid2, A.d1]);
  installWebDavMock(ctx, state);
  let pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 1, 'backup.example.test', A.d1,
    { registeredArchiveNames: new Set([A.mid, A.mid2, A.d1]) });
  assert.equal(pruned, 1);
  assert.deepEqual(state.deleted, [A.mid2]);
  assert.ok(state.archives.includes(A.seed), 'unregistered file untouched');
  assert.ok(state.archives.includes(A.mid), 'oldest registered archive anchored');

  // Invalid registered time (0) on the filename-oldest archive:
  // it cannot anchor, the next-oldest valid archive does.
  state = mockState([A.seed, A.mid, A.mid2, A.d1]);
  installWebDavMock(ctx, state);
  pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 2, 'backup.example.test', A.d1,
    {
      registeredArchiveNames: new Set([A.seed, A.mid, A.mid2, A.d1]),
      archiveRegisteredAtMs: new Map([[A.seed, 0]]),
    });
  assert.equal(pruned, 1);
  assert.deepEqual(state.deleted, [A.seed], 'invalid-age archive is excess, valid oldest anchored');

  // No usable age anywhere: no anchor, plain retention applies.
  state = mockState([A.seed, A.mid, A.d1]);
  installWebDavMock(ctx, state);
  pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 1, 'backup.example.test', A.d1,
    {
      registeredArchiveNames: new Set([A.seed, A.mid, A.d1]),
      archiveRegisteredAtMs: new Map([[A.seed, 0], [A.mid, Number.NaN], [A.d1, 0]]),
    });
  assert.equal(pruned, 2, 'no anchor without a usable age');

  // Future registered time clamps to now: that archive sorts as
  // newest (retained by retention), the genuinely oldest valid
  // archive anchors, the middle one is excess.
  state = mockState([A.seed, A.mid, A.mid2, A.d1]);
  installWebDavMock(ctx, state);
  pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 2, 'backup.example.test', A.d1,
    {
      registeredArchiveNames: new Set([A.seed, A.mid, A.mid2, A.d1]),
      archiveRegisteredAtMs: new Map([[A.seed, Date.UTC(2099, 0, 1)]]),
    });
  assert.equal(pruned, 1);
  assert.deepEqual(state.deleted, [A.mid2]);
  assert.ok(state.archives.includes(A.mid), 'oldest valid archive anchored');
});

test('grandfather: anchor attachment blobs are never orphan-deleted', async (ctx) => {
  const state = mockState(
    [A.seed, A.mid, A.d1],
    new Map([['c1', ['a1', 'anchor-blob', 'mid-blob', 'orphan']]]));
  installWebDavMock(ctx, state);
  const pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 1, 'backup.example.test', A.d1,
    {
      registeredArchiveNames: new Set([A.seed, A.mid, A.d1]),
      archiveAttachmentRefs: new Map([
        [A.d1, ['c1/a1']],
        [A.mid, ['c1/mid-blob']],
        [A.seed, ['c1/anchor-blob']],
      ]),
    });
  assert.equal(pruned, 1);
  assert.deepEqual(
    [...state.deleted].sort(),
    [A.mid, 'attachments/c1/mid-blob', 'attachments/c1/orphan'].sort());
  assert.ok(state.blobs.get('c1')!.includes('anchor-blob'), 'anchor blob kept');
  assert.ok(state.blobs.get('c1')!.includes('a1'), 'referenced blob kept');
});

// ---- precheck ----

function fakePrecheckEnv(handler: (url: string, init: any) => Promise<Response>) {
  const calls: Array<{ instance: string; url: string; init: any }> = [];
  const env = {
    BACKUP_TRANSFER_RUNNER: {
      idFromName: (name: string) => name,
      get: (instance: string) => ({
        fetch: async (url: string, init: any) => {
          calls.push({ instance, url, init });
          return handler(url, init);
        },
      }),
    },
  } as unknown as Env;
  return { env, calls };
}

test('4: wrapper POSTs raw bytes to the dedicated precheck instance', async () => {
  const garbage = new TextEncoder().encode('not a zip at all');
  const { env, calls } = fakePrecheckEnv(async () =>
    Response.json({ signatureVerified: true, warning: null, hasInner: true }));
  const result = await verifyRemoteBackupArchiveSignature(env, garbage);
  assert.deepEqual(result, { signatureVerified: true, warning: null, hasInner: true },
    'verdict comes from the DO, garbage bytes and all');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].instance, 'backup-archive-precheck');
  assert.equal(
    new URL(calls[0].url).pathname, '/internal/precheck-backup-archive-signature');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers['Content-Type'], 'application/octet-stream');
  assert.deepEqual([...calls[0].init.body], [...garbage], 'archive bytes sent verbatim');
});

test('4: wrapper fails closed on transport failure, bad verdict, oversize', async () => {
  let fake = fakePrecheckEnv(async () => { throw new Error('DO unreachable'); });
  let result = await verifyRemoteBackupArchiveSignature(fake.env, new Uint8Array([1]));
  assert.equal(result.signatureVerified, false);
  assert.match(result.warning || '', /DO unreachable/);

  fake = fakePrecheckEnv(async () =>
    Response.json({ error: 'precheck exploded' }, { status: 500 }));
  result = await verifyRemoteBackupArchiveSignature(fake.env, new Uint8Array([1]));
  assert.equal(result.signatureVerified, false);
  assert.match(result.warning || '', /precheck exploded/);

  fake = fakePrecheckEnv(async () => Response.json({ verified: true }));
  result = await verifyRemoteBackupArchiveSignature(fake.env, new Uint8Array([1]));
  assert.equal(result.signatureVerified, false, 'malformed verdict shape fails closed');

  fake = fakePrecheckEnv(async () => { throw new Error('must not be called'); });
  result = await verifyRemoteBackupArchiveSignature(
    fake.env, new Uint8Array(64 * 1024 * 1024 + 1));
  assert.equal(result.signatureVerified, false);
  assert.match(result.warning || '', /too large/);
  assert.equal(fake.calls.length, 0, 'oversize fails locally, no DO round trip');
});

// ---- DB fixture for the real runner route + build gate ----

async function dbFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first(column?: string) {
          const row = sqlite.prepare(sql).get(...values) as any;
          if (!row) return null;
          return column ? row[column] ?? null : row;
        },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return db; },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin');
  const now = new Date().toISOString();
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','${now}','${now}');`);
  return { sqlite, env, pair };
}

function runnerWithState(env: Env) {
  const store = new Map<string, any>();
  const storage: any = {
    get: async (key: string) => store.get(key),
    put: async (key: string, value: any) => { store.set(key, value); },
    delete: async (key: string) => { store.delete(key); },
  };
  storage.transaction = async (fn: any) => fn(storage);
  return new BackupTransferRunner({ storage } as any, env) as any;
}

test('4: real runner route verifies, rejects tampering, 413s, ignores job lease', async (ctx) => {
  const { env, pair } = await dbFixture(ctx);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({
    privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey,
    container: files['db.enc'],
  });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  const plainZip = zipSync({
    'manifest.json': files['manifest.json'],
    'signature.json': files['signature.json'],
    'db.json': plain,
  });

  const runner = runnerWithState(env);
  const precheck = (body: Uint8Array, headers: Record<string, string> = {}) => runner.fetch(
    new Request('https://backup-transfer/internal/precheck-backup-archive-signature', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', ...headers },
      body: body as BodyInit,
    }));

  let response = await precheck(plainZip);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(),
    { signatureVerified: true, warning: null, hasInner: false });

  // Tampered db.json: verdict false, still a 200 verdict payload.
  const tamperedPlain = Uint8Array.from(plain);
  tamperedPlain[tamperedPlain.length - 2] ^= 1;
  response = await precheck(zipSync({
    'manifest.json': files['manifest.json'],
    'signature.json': files['signature.json'],
    'db.json': tamperedPlain,
  }));
  assert.equal(response.status, 200);
  const tampered = await response.json() as any;
  assert.equal(tampered.signatureVerified, false);
  assert.match(tampered.warning, /dbJsonHash does not match/);

  // Oversize: declared Content-Length refused before reading, and
  // an actually-oversize body refused on its real length.
  response = await precheck(new Uint8Array([1, 2, 3]),
    { 'Content-Length': String(64 * 1024 * 1024 + 1) });
  assert.equal(response.status, 413, 'declared oversize refused');
  response = await precheck(new Uint8Array(64 * 1024 * 1024 + 1));
  assert.equal(response.status, 413, 'actual oversize refused');

  // Job lease held by a backup run: precheck still runs (no lease).
  const token = await runner.acquireJob('manual:u1');
  assert.ok(token);
  response = await precheck(plainZip);
  assert.equal(response.status, 200);
  assert.equal((await response.json() as any).signatureVerified, true);
});

test('3: buildBackupArchive refuses a legacy bad row, ships no archive', async (ctx) => {
  const { sqlite, env } = await dbFixture(ctx);
  const now = new Date().toISOString();
  sqlite.exec(`INSERT INTO ciphers (id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at)
    VALUES ('c1','u1',1,'   ','login','',0,'{}',0,'7.AA==','${now}','${now}');`);
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }),
    /ciphers\.folder_id/,
    'whitespace folder_id fails the build instead of shipping an unrestorable archive');
});

// ---- prune chunk ----

async function runAllChunks(
  state: MockState, referenced: ReadonlySet<string>, budget = 36
) {
  const record = webDavRecord();
  let cursor: OrphanedAttachmentBlobScanCursor | null = null;
  const deleted: string[] = [];
  const perChunkRequests: number[] = [];
  let failedCount = 0;
  let chunks = 0;
  do {
    const before = state.requests.length;
    const result = await pruneOrphanedRemoteAttachmentBlobsChunk(
      record, 'backup.example.test', referenced, cursor, budget);
    perChunkRequests.push(state.requests.length - before);
    deleted.push(...result.deleted);
    failedCount += result.failedCount;
    cursor = result.nextCursor;
    chunks += 1;
    assert.ok(chunks < 1000, 'chunk scan terminates');
  } while (cursor);
  return { deleted, failedCount, chunks, perChunkRequests };
}

test('5: 120 cipher directories scan in budget-bounded chunks', async (ctx) => {
  const blobs = new Map<string, string[]>();
  for (let i = 0; i < 120; i += 1) {
    blobs.set(`c${String(i).padStart(3, '0')}`, i === 0 ? ['keep-me', 'orphan'] : ['orphan']);
  }
  const state = mockState([], blobs);
  installWebDavMock(ctx, state);
  const outcome = await runAllChunks(state, new Set(['c000/keep-me']));
  assert.ok(outcome.chunks > 1, 'scan actually chunked');
  assert.ok(outcome.perChunkRequests.every((count) => count <= 36),
    `every chunk within budget: ${outcome.perChunkRequests.join(',')}`);
  assert.equal(outcome.deleted.length, 120);
  assert.equal(new Set(outcome.deleted).size, 120, 'no blob deleted twice');
  assert.equal(outcome.failedCount, 0);
  assert.ok(state.blobs.get('c000')!.includes('keep-me'), 'referenced blob never deleted');
});

test('5: single directory with 100 orphans splits by entry cursor', async (ctx) => {
  const names = Array.from({ length: 100 }, (_, i) => `o${String(i).padStart(3, '0')}`);
  const state = mockState([], new Map([['c1', [...names, 'keep-me']]]));
  installWebDavMock(ctx, state);
  const outcome = await runAllChunks(state, new Set(['c1/keep-me']));
  assert.ok(outcome.chunks > 1);
  assert.ok(outcome.perChunkRequests.every((count) => count <= 36));
  assert.equal(outcome.deleted.length, 100);
  assert.equal(new Set(outcome.deleted).size, 100);
  const attempts = state.deleteAttempts.filter((path) => path.startsWith('attachments/c1/o'));
  assert.equal(attempts.length, 100, 'each orphan delete attempted exactly once');
  assert.ok(state.blobs.get('c1')!.includes('keep-me'));
});

test('5: failures are counted once, never retried, scan completes', async (ctx) => {
  const state = mockState([], new Map([
    ['c1', ['a', 'bad', 'c']],
    ['c2', ['x']],
    ['c3', ['y']],
  ]));
  state.failDelete.add('attachments/c1/bad');
  state.failList.add('attachments/c2');
  installWebDavMock(ctx, state);
  const outcome = await runAllChunks(state, new Set());
  assert.deepEqual([...outcome.deleted].sort(), ['c1/a', 'c1/c', 'c3/y']);
  assert.equal(outcome.failedCount, 2, 'one delete failure + one listing failure');
  assert.equal(
    state.deleteAttempts.filter((path) => path === 'attachments/c1/bad').length, 1,
    'failed delete not retried');
});

test('5: chunk budget/cursor validation', async (ctx) => {
  const state = mockState([], new Map([['c1', ['a']]]));
  installWebDavMock(ctx, state);
  await assert.rejects(
    pruneOrphanedRemoteAttachmentBlobsChunk(
      webDavRecord(), 'backup.example.test', new Set(), null, 3),
    /budget is too small/);
  await assert.rejects(
    pruneOrphanedRemoteAttachmentBlobsChunk(
      webDavRecord(), 'backup.example.test', new Set(),
      { dirIndex: -1, afterEntry: null }),
    /cursor is invalid/);
  assert.deepEqual(state.deleted, []);
});

test('5: fencing mismatch on the chunk route deletes nothing', async (ctx) => {
  const state = mockState([A.d1], new Map([['c1', ['orphan']]]));
  installWebDavMock(ctx, state);
  const destination = webDavRecord();
  const runner = runnerWithState({ BACKUP_ALLOWED_HOSTS: 'backup.example.test' } as Env);
  const response = await runner.fetch(new Request(
    'https://backup-transfer/internal/prune-orphan-attachment-blobs-chunk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        destination,
        referencedBlobNames: [],
        cursor: null,
        fencing: {
          destinationId: destination.id,
          destinationIdentity: 'not-the-destination-identity',
          trigger: 'manual',
          archiveKeyId: 'k',
          signerKeyId: 's',
        },
      }),
    }));
  assert.equal(response.status, 409);
  const payload = await response.json() as any;
  assert.equal(payload.invalidated, true);
  assert.deepEqual(state.deleted, [], 'zero deletions on fencing mismatch');
  assert.equal(state.requests.length, 0, 'destination never contacted');
  assert.ok(backupDestinationIdentity(destination).length > 0);
});

test('5: invalidation from the chunk runner propagates, never a prune warning', async (ctx) => {
  const state = mockState([A.d1], new Map([['c1', ['orphan']]]));
  installWebDavMock(ctx, state);
  await assert.rejects(
    pruneRemoteBackupArchives(webDavRecord(), 1, 'backup.example.test', A.d1, {
      registeredArchiveNames: new Set([A.d1]),
      archiveAttachmentRefs: new Map([[A.d1, []]]),
      orphanScanChunkRunner: async () => {
        throw new BackupRunInvalidatedError('destination was changed during the run');
      },
    }),
    BackupRunInvalidatedError);
  assert.deepEqual(state.deleted, []);
});
