import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCreateAttachment } from '../src/handlers/attachments';
import { cipherToResponse, handleCreateCipher } from '../src/handlers/ciphers';
import { handleUpdateDomains } from '../src/handlers/domains';
import { handleCreateFolder } from '../src/handlers/folders';
import {
  handleCreateFileSendV2,
  handleCreateSend,
} from '../src/handlers/sends-private';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { createAttachmentForUpload } from '../src/services/storage-attachment-repo';
import { createFolderWithRevision } from '../src/services/storage-folder-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// Concurrent-create vs user-key rotation race: the rotation guard
// only re-checks revision + security stamp inside its batch, not
// the id set. A create that began before the rotation snapshot
// must therefore (a) pre-bump the revision before its INSERT when
// insert and bump are separate statements (Send text/file,
// attachment), so the rotation guard fails, and (b) carry the
// entry security stamp as an INSERT predicate, so a rotation that
// committed first refuses the old-key row. Cipher/folder insert
// and bump in one batch, so the predicate alone closes both
// orders. Legacy typed containers stored only under PascalCase
// fold into camelCase in cipherToResponse instead of vanishing.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const future = () => new Date(Date.now() + 7 * 86400_000).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const log: string[] = [];
  let onBatch: ((sqls: string[]) => boolean) | null = null;
  const prepare = (sql: string, values: any[] = []): any => ({
    _sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      log.push(sql);
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
    },
    first: async () => {
      log.push(sql);
      return sqlite.prepare(sql).get(...values) ?? null;
    },
    all: async () => {
      log.push(sql);
      return { success: true, results: sqlite.prepare(sql).all(...values) };
    },
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      if (onBatch
        && onBatch(statements.map((statement) => statement._sql || ''))) {
        onBatch = null;
      }
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const env = {
    DB: db,
    JWT_SECRET: 'rotation-create-race-test-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64'),
    ATTACHMENTS_KV: {
      put: async () => undefined,
      getWithMetadata: async () => ({ value: null, metadata: null }),
      delete: async () => undefined,
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const storedHash = await new AuthService(env).hashPasswordServer('correct-client-hash');
  sqlite.prepare(
    `INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
       kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES(?,'owner@example.test',?,'key',1,6,256,4,'stamp-a','admin','active','now','now')`,
  ).run(OWNER, storedHash);
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1',?,1,?,'{}','now','now')",
  ).run(OWNER, enc(1));
  const req = (body: unknown, path = '/api/x') =>
    new Request(`https://vault.test${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  // A create whose body parse lands after the rotation commits:
  // entry stamp is captured first, then json() flips the stamp
  // (the rotation commit) before validation/insert runs.
  const racingReq = (body: unknown, path = '/api/x') => ({
    url: `https://vault.test${path}`,
    headers: new Headers({ 'Content-Type': 'application/json' }),
    json: async () => {
      sqlite.prepare(
        "UPDATE users SET security_stamp = 'stamp-b' WHERE id = ?").run(OWNER);
      return body;
    },
  }) as unknown as Request;
  const one = (sql: string, ...args: unknown[]) =>
    sqlite.prepare(sql).get(...(args as any[])) as any;
  const count = (table: string) =>
    Number(one(`SELECT COUNT(*) AS n FROM ${table}`).n);
  return {
    sqlite, db, env, req, racingReq, one, count, log,
    setOnBatch: (hook: (sqls: string[]) => boolean) => { onBatch = hook; },
  };
}

const textSendBody = () => ({
  type: 0, name: enc(11), key: enc(12),
  text: { text: enc(13), hidden: false }, deletionDate: future(),
});
const fileSendBody = () => ({
  type: 1, name: enc(14), key: enc(15), file: { fileName: enc(16) },
  fileLength: 4, deletionDate: future(),
});
const cipherBody = () => ({
  type: 1, name: enc(21), login: { username: enc(22), password: enc(23) },
});

test('rotation race: repo stamp predicates refuse old stamp, accept current', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY);

  // Attachment repo.
  const attachment = {
    id: 'a-old', cipherId: 'c1', fileName: enc(31), size: 4,
    sizeName: '4 B', key: enc(32),
  } as any;
  assert.equal(
    await createAttachmentForUpload(f.db, attachment, OWNER, 100, 'stamp-old'),
    false, 'old stamp refused');
  assert.equal(f.count('attachments'), 0);
  assert.equal(
    await createAttachmentForUpload(f.db, attachment, OWNER, 100, 'stamp-a'),
    true, 'current stamp lands');
  assert.equal(f.count('attachments'), 1);

  // Folder repo (insert+bump batch).
  const folder = {
    id: 'f-old', userId: OWNER, name: enc(33),
    createdAt: 'now', updatedAt: 'now',
  } as any;
  const refused = await createFolderWithRevision(
    f.db, folder, new Date().toISOString(), 'stamp-old');
  assert.equal(refused.stored, false);
  assert.equal(f.count('folders'), 0);
  const landed = await createFolderWithRevision(
    f.db, folder, new Date().toISOString(), 'stamp-a');
  assert.equal(landed.stored, true);
  assert.equal(f.count('folders'), 1);

  // Cipher create (deduped statement via the storage wrapper).
  const now = new Date().toISOString();
  const cipher = {
    id: 'c-old', userId: OWNER, type: 1, name: enc(34), notes: null,
    folderId: null, favorite: false, reprompt: 0, key: null,
    login: { username: enc(35), password: enc(36) },
    createdAt: now, updatedAt: now, archivedAt: null, deletedAt: null,
  } as any;
  const refusedCipher = await storage.saveCipherAndBumpRevision(cipher, 'stamp-old');
  assert.equal(refusedCipher.cipher, null, 'old stamp refused');
  assert.equal(f.one("SELECT COUNT(*) AS n FROM ciphers WHERE id = 'c-old'").n, 0);
  const landedCipher = await storage.saveCipherAndBumpRevision(cipher, 'stamp-a');
  assert.equal(landedCipher.created, true);
  // Dedup replay under a stale stamp still returns the existing
  // row (it inserts nothing), never a fresh old-key row.
  f.sqlite.prepare(
    "UPDATE users SET security_stamp = 'stamp-b' WHERE id = ?").run(OWNER);
  const replay = await storage.saveCipherAndBumpRevision(
    { ...cipher, id: 'c-replay' }, 'stamp-a');
  assert.equal(replay.created, false);
  assert.equal(replay.cipher?.id, 'c-old', 'replay returns the original row');
  assert.equal(f.one("SELECT COUNT(*) AS n FROM ciphers WHERE id = 'c-replay'").n, 0);

  // Send repo predicate (pre-existing) pinned alongside.
  const send = {
    id: 's-old', userId: OWNER, type: 0, name: enc(37), notes: null,
    data: JSON.stringify({ text: enc(38), hidden: false }), key: enc(39),
    passwordHash: null, passwordSalt: null, passwordIterations: null,
    authType: 0, emails: null, maxAccessCount: null, accessCount: 0,
    disabled: false, hideEmail: null, createdAt: now, updatedAt: now,
    expirationDate: null, deletionDate: future(),
  } as any;
  assert.equal(
    await storage.saveSend(send, { expectedSecurityStamp: 'stamp-a' }), false,
    'pre-rotation stamp refused after the flip');
  assert.equal(f.count('sends'), 0);
  assert.equal(
    await storage.saveSend(send, { expectedSecurityStamp: 'stamp-b' }), true);
  assert.equal(f.count('sends'), 1);
});

test('rotation race: pre-bump precedes Send/attachment INSERT, post-bump retained', async (ctx) => {
  const f = await fixture(ctx);
  const order = (insertTable: string) => {
    const insertAt = f.log.findIndex((sql) =>
      sql.includes(`INSERT INTO ${insertTable}`));
    const bumps = f.log
      .map((sql, index) => (sql.includes('INSERT INTO user_revisions') ? index : -1))
      .filter((index) => index >= 0);
    assert.ok(insertAt >= 0, `${insertTable} insert ran`);
    assert.ok(bumps.some((index) => index < insertAt),
      `pre-bump before ${insertTable} insert`);
    assert.ok(bumps.some((index) => index > insertAt),
      `post-bump after ${insertTable} insert`);
  };

  f.log.length = 0;
  const text = await handleCreateSend(
    f.req(textSendBody(), '/api/sends'), f.env, OWNER);
  assert.equal(text.status, 200, await text.clone().text());
  order('sends');

  f.log.length = 0;
  const file = await handleCreateFileSendV2(
    f.req(fileSendBody(), '/api/sends/file/v2'), f.env, OWNER);
  assert.equal(file.status, 200, await file.clone().text());
  order('sends');

  f.log.length = 0;
  const attachment = await handleCreateAttachment(
    f.req({ fileName: enc(41), key: enc(42), fileSize: 4 },
      '/api/ciphers/c1/attachment/v2'),
    f.env, OWNER, 'c1');
  assert.equal(attachment.status, 200, await attachment.clone().text());
  order('attachments');
});

test('rotation race: rotation committing mid-create refuses every create surface', async (ctx) => {
  const cases: Array<{
    name: string;
    table: string;
    run: (f: Awaited<ReturnType<typeof fixture>>) => Promise<Response>;
  }> = [
    {
      name: 'text send', table: 'sends',
      run: (f) => handleCreateSend(
        f.racingReq(textSendBody(), '/api/sends'), f.env, OWNER),
    },
    {
      name: 'file send', table: 'sends',
      run: (f) => handleCreateFileSendV2(
        f.racingReq(fileSendBody(), '/api/sends/file/v2'), f.env, OWNER),
    },
    {
      name: 'attachment', table: 'attachments',
      run: (f) => handleCreateAttachment(
        f.racingReq({ fileName: enc(51), key: enc(52), fileSize: 4 },
          '/api/ciphers/c1/attachment/v2'),
        f.env, OWNER, 'c1'),
    },
    {
      name: 'cipher', table: 'ciphers',
      run: (f) => handleCreateCipher(
        f.racingReq(cipherBody(), '/api/ciphers'), f.env, OWNER),
    },
    {
      name: 'folder', table: 'folders',
      run: (f) => handleCreateFolder(
        f.racingReq({ name: enc(53) }, '/api/folders'), f.env, OWNER),
    },
  ];
  for (const { name, table, run } of cases) {
    const f = await fixture(ctx);
    const before = f.count(table);
    const res = await run(f);
    assert.equal(res.status, 409, `${name}: ${await res.clone().text()}`);
    assert.equal(f.count(table), before, `${name}: no old-key row landed`);
  }
});

test('rotation race: normal creates still land on every surface', async (ctx) => {
  const f = await fixture(ctx);
  const folder = await handleCreateFolder(
    f.req({ name: enc(61) }, '/api/folders'), f.env, OWNER);
  assert.equal(folder.status, 200, await folder.clone().text());
  const cipher = await handleCreateCipher(
    f.req(cipherBody(), '/api/ciphers'), f.env, OWNER);
  assert.equal(cipher.status, 200, await cipher.clone().text());
  const text = await handleCreateSend(
    f.req(textSendBody(), '/api/sends'), f.env, OWNER);
  assert.equal(text.status, 200, await text.clone().text());
  const file = await handleCreateFileSendV2(
    f.req(fileSendBody(), '/api/sends/file/v2'), f.env, OWNER);
  assert.equal(file.status, 200, await file.clone().text());
  const attachment = await handleCreateAttachment(
    f.req({ fileName: enc(62), key: enc(63), fileSize: 4 },
      '/api/ciphers/c1/attachment/v2'),
    f.env, OWNER, 'c1');
  assert.equal(attachment.status, 200, await attachment.clone().text());
  assert.equal(f.count('folders'), 1);
  assert.equal(f.count('ciphers'), 2);
  assert.equal(f.count('sends'), 2);
  assert.equal(f.count('attachments'), 1);
});

test('rotation race: equivalent-domain write refuses a stamp moved after proof', async (ctx) => {
  const f = await fixture(ctx);
  const body = {
    equivalentDomains: [['example.com', 'example.org']],
    masterPasswordHash: 'correct-client-hash',
  };
  const saved = await handleUpdateDomains(
    f.req(body, '/api/settings/domains'), f.env, OWNER);
  assert.equal(saved.status, 200, await saved.clone().text());
  assert.equal(f.count('domain_settings'), 1);

  // Rotation commits between the freshness check and the write
  // batch: the stamp predicate refuses the stale-proof upsert.
  f.setOnBatch((sqls) => {
    if (!sqls.some((sql) => sql.includes('INSERT INTO domain_settings'))) {
      return false;
    }
    f.sqlite.prepare(
      "UPDATE users SET security_stamp = 'stamp-b' WHERE id = ?").run(OWNER);
    return true;
  });
  const refused = await handleUpdateDomains(
    f.req({
      equivalentDomains: [['other.test', 'other.example']],
      masterPasswordHash: 'correct-client-hash',
    }, '/api/settings/domains'),
    f.env, OWNER);
  assert.equal(refused.status, 409, await refused.clone().text());
  const row = f.one('SELECT equivalent_domains AS domains FROM domain_settings');
  assert.match(row.domains, /example\.com/);
  assert.doesNotMatch(row.domains, /other\.test/);
});

function legacyCipher(over: Record<string, unknown>): any {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    userId: OWNER, type: 1, name: enc(71), notes: null, folderId: null,
    favorite: false, reprompt: 0, key: null, login: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
    ...over,
  };
}

test('legacy typed containers: PascalCase folds out, plaintext inner nulls', () => {
  const cases: Array<{
    name: string;
    cipher: any;
    check: (response: any) => void;
  }> = [
    {
      name: 'Card', cipher: legacyCipher({
        type: 3,
        Card: { Number: enc(72), Brand: enc(73), CardholderName: 'plain-name' },
      }),
      check: (r) => {
        assert.equal(r.card.number, enc(72));
        assert.equal(r.card.brand, enc(73));
        assert.equal(r.card.cardholderName, null, 'plaintext inner nulls');
        assert.equal('Card' in r, false);
      },
    },
    {
      name: 'Identity', cipher: legacyCipher({
        type: 4,
        Identity: { FirstName: enc(74), Email: 'plain@example.test' },
      }),
      check: (r) => {
        assert.equal(r.identity.firstName, enc(74));
        assert.equal(r.identity.email, null);
        assert.equal('Identity' in r, false);
      },
    },
    {
      name: 'BankAccount', cipher: legacyCipher({
        type: 6,
        BankAccount: { BankName: enc(75), AccountNumber: 'plain-acct' },
      }),
      check: (r) => {
        assert.equal(r.bankAccount.bankName, enc(75));
        assert.equal(r.bankAccount.accountNumber, null);
        assert.equal('BankAccount' in r, false);
      },
    },
    {
      name: 'DriversLicense', cipher: legacyCipher({
        type: 7,
        DriversLicense: { LicenseNumber: enc(76), FirstName: 'plain-first' },
      }),
      check: (r) => {
        assert.equal(r.driversLicense.licenseNumber, enc(76));
        assert.equal(r.driversLicense.firstName, null);
        assert.equal('DriversLicense' in r, false);
      },
    },
    {
      name: 'Passport', cipher: legacyCipher({
        type: 8,
        Passport: { PassportNumber: enc(77), Surname: 'plain-surname' },
      }),
      check: (r) => {
        assert.equal(r.passport.passportNumber, enc(77));
        assert.equal(r.passport.surname, null);
        assert.equal('Passport' in r, false);
      },
    },
    {
      name: 'SecureNote Type', cipher: legacyCipher({
        type: 2, SecureNote: { Type: 1 },
      }),
      check: (r) => {
        assert.equal(r.secureNote.type, 1);
        assert.equal('SecureNote' in r, false);
      },
    },
    {
      name: 'SshKey PrivateKey', cipher: legacyCipher({
        type: 5,
        SshKey: {
          PrivateKey: enc(78), PublicKey: enc(79), KeyFingerprint: enc(80),
        },
      }),
      check: (r) => {
        assert.equal(r.sshKey.privateKey, enc(78), 'real private key, not placeholder');
        assert.equal(r.sshKey.publicKey, enc(79));
        assert.equal(r.sshKey.keyFingerprint, enc(80));
        assert.equal('SshKey' in r, false);
      },
    },
    {
      name: 'Fields', cipher: legacyCipher({
        Fields: [{ Name: enc(81), Value: enc(82), Type: 0 }],
      }),
      check: (r) => {
        assert.equal(r.fields[0].name, enc(81));
        assert.equal(r.fields[0].value, enc(82));
        assert.equal('Fields' in r, false);
      },
    },
    {
      name: 'PasswordHistory', cipher: legacyCipher({
        PasswordHistory: [{
          Password: enc(83), LastUsedDate: '2026-01-02T00:00:00.000Z',
        }],
      }),
      check: (r) => {
        assert.equal(r.passwordHistory[0].password, enc(83));
        assert.equal(r.passwordHistory[0].lastUsedDate, '2026-01-02T00:00:00.000Z');
        assert.equal('PasswordHistory' in r, false);
      },
    },
  ];
  for (const { name, cipher, check } of cases) {
    check(cipherToResponse(cipher, []));
    void name;
  }
});

test('legacy typed containers: camel wins, Attachments/snake never fold', () => {
  // Both spellings: camelCase wins, PascalCase deleted.
  const both: any = cipherToResponse(legacyCipher({
    type: 3,
    card: { number: enc(84) },
    Card: { Number: enc(85), Brand: enc(86) },
    fields: [{ name: enc(87), value: enc(88), type: 0 }],
    Fields: [{ Name: enc(89), Value: enc(90), Type: 0 }],
  }), []);
  assert.equal(both.card.number, enc(84), 'camel card wins');
  assert.equal(both.card.brand, undefined, 'Pascal sibling does not merge in');
  assert.equal(both.fields[0].name, enc(87), 'camel fields win');
  assert.equal('Card' in both, false);
  assert.equal('Fields' in both, false);

  // Camel null is a present value and wins over the Pascal copy
  // (foldPascalAliases only fills an absent camelCase key).
  const camelNull: any = cipherToResponse(legacyCipher({
    type: 3, card: null, Card: { Number: enc(91) },
  }), []);
  assert.equal(camelNull.card, null);

  // Attachments never folds: the table is authoritative, a legacy
  // embedded copy must not resurrect.
  const embedded: any = cipherToResponse(legacyCipher({
    Attachments: [{
      Id: '22222222-2222-4222-8222-222222222222',
      FileName: enc(92), Key: enc(93),
    }],
    attachments2: { '22222222-2222-4222-8222-222222222222': { fileName: enc(92) } },
  }), []);
  assert.equal(embedded.attachments, null);
  assert.equal('Attachments' in embedded, false);
  assert.equal('attachments2' in embedded, false);

  // Snake typed spellings stay delete-only.
  const snake: any = cipherToResponse(legacyCipher({
    type: 6,
    bank_account: { bankName: enc(94) },
    secure_note: { type: 1 },
    ssh_key: { privateKey: enc(95) },
    drivers_license: { licenseNumber: enc(96) },
    password_history: [{ password: enc(97) }],
  }), []);
  assert.equal(snake.bankAccount, null);
  assert.equal(snake.passwordHistory, null);
  for (const key of [
    'bank_account', 'secure_note', 'ssh_key', 'drivers_license', 'password_history',
  ]) {
    assert.equal(key in snake, false, `${key} deleted, not folded`);
  }
});
