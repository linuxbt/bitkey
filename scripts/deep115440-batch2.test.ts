import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  canonicalizeSealedCipherBlob,
  parseSealedCipherBlob,
} from '../shared/cipher-blob';
import {
  handleCreateCipher,
  handleUpdateCipher,
  validateCipherEncryptedFieldsForCompatibility,
} from '../src/handlers/ciphers';
import { isCanonicalEncString } from '../src/utils/canonical-base64';
import {
  hasArithmeticProgressionPattern,
  isLowEntropyServerKey,
} from '../src/config/known-dummy-secrets';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep115440 batch 2 (encryption spellings):
// H-L1 a newly written sealed blob is stored re-serialized in
//      producer order; a stored row echoed verbatim and reads
//      stay untouched.
// H-L2 type 7 EncString segments must be padded standard base64;
//      legacy type 2 unpadded segments stay accepted.
// H-L3 the low-entropy gate also judges base64/base64url/hex
//      alphabet-index progressions (padding stripped, every
//      character inside one alphabet); write/seal paths only.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const wrapped = `7.${Buffer.alloc(72, 9).toString('base64')}`;
const envelope = Buffer.alloc(48, 4).toString('base64');
const canonicalSealed = JSON.stringify({
  format_version: 1, wrapped_cek: wrapped, envelope,
});
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'error', () => undefined);
  ctx.mock.method(console, 'warn', () => undefined);
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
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
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('hex'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown) => new Request('https://vault.test/api/x', {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedCipher = (id: string, payload: Record<string, unknown>) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,0,?,0,?,?,?,NULL,NULL)'
    ).run(
      id, OWNER, enc(1), JSON.stringify(payload), wrapped,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
    );
  };
  const storedData = (id: string) => {
    const row = sqlite.prepare('SELECT data FROM ciphers WHERE id = ?')
      .get(id) as any;
    return JSON.parse(row.data).data;
  };
  return { env, req, seedCipher, storedData };
}

test('H-L1: canonicalizeSealedCipherBlob re-serializes every respelling', () => {
  const prettyReordered = JSON.stringify(
    { envelope, format_version: 1, wrapped_cek: wrapped }, null, 2);
  const escapedEnvelope =
    `\\u${envelope.charCodeAt(0).toString(16).padStart(4, '0')}${envelope.slice(1)}`;
  const escaped =
    `{"envelope":"${escapedEnvelope}","format\\u005fversion":1.0,` +
    `"wrapped_cek":"${wrapped}"}`;
  for (const respelling of [
    canonicalSealed,
    prettyReordered,
    escaped,
    `  ${canonicalSealed}\n`,
  ]) {
    assert.equal(
      canonicalizeSealedCipherBlob(respelling, wrapped), canonicalSealed);
  }

  // A legacy type 2 wrapped_cek survives verbatim inside the
  // canonical outer spelling.
  const legacyCek =
    `2.${Buffer.alloc(16, 3).toString('base64')}|` +
    `${Buffer.alloc(48, 5).toString('base64')}|` +
    `${Buffer.alloc(32, 6).toString('base64')}`;
  assert.equal(
    canonicalizeSealedCipherBlob(
      JSON.stringify({ envelope, wrapped_cek: legacyCek, format_version: 1 }),
      wrapped),
    JSON.stringify({ format_version: 1, wrapped_cek: legacyCek, envelope }));

  // Extra and duplicate keys, a wrong outer key, and garbage are
  // refused for writing — while the lenient read parse is unchanged.
  const extra = JSON.stringify({
    format_version: 1, wrapped_cek: wrapped, envelope, note: 'plaintext',
  });
  const duplicate =
    `{"format_version":1,"wrapped_cek":"${wrapped}",` +
    `"envelope":"plaintext","envelope":"${envelope}"}`;
  assert.ok(parseSealedCipherBlob(extra, wrapped));
  assert.ok(parseSealedCipherBlob(duplicate, wrapped));
  assert.equal(canonicalizeSealedCipherBlob(extra, wrapped), null);
  assert.equal(canonicalizeSealedCipherBlob(duplicate, wrapped), null);
  assert.equal(canonicalizeSealedCipherBlob(canonicalSealed, enc(3)), null);
  assert.equal(canonicalizeSealedCipherBlob('not json', wrapped), null);
  assert.equal(canonicalizeSealedCipherBlob(null, wrapped), null);
});

test('H-L1: create/update store the canonical blob; stored echo untouched', async (ctx) => {
  const f = await fixture(ctx);
  const prettyReordered = JSON.stringify(
    { envelope, format_version: 1, wrapped_cek: wrapped }, null, 2);

  let res = await handleCreateCipher(f.req({
    type: 1, name: enc(1), login: { username: enc(2) },
    key: wrapped, data: prettyReordered,
  }), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const created: any = await res.json();
  assert.equal(created.data, canonicalSealed);
  assert.equal(f.storedData(created.id), canonicalSealed);

  // A non-echo update respelling lands canonical too.
  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(1), notes: enc(9), login: { username: enc(2) },
    key: wrapped, data: ` ${canonicalSealed} `,
  }), f.env, OWNER, created.id);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.storedData(created.id), canonicalSealed);

  // A legacy row stored in a non-canonical spelling: echoing it
  // verbatim keeps it byte-identical (still editable), and the
  // first rewrite in another spelling canonicalizes it.
  f.seedCipher('legacy-cipher', {
    login: { username: enc(2) }, data: prettyReordered,
  });
  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(1), notes: enc(10), login: { username: enc(2) },
    key: wrapped, data: prettyReordered,
  }), f.env, OWNER, 'legacy-cipher');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.storedData('legacy-cipher'), prettyReordered);

  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(1), notes: enc(11), login: { username: enc(2) },
    key: wrapped, data: canonicalSealed,
  }), f.env, OWNER, 'legacy-cipher');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.storedData('legacy-cipher'), canonicalSealed);
});

test('H-L2: type 7 requires padded standard base64, type 2 legacy kept', () => {
  // Producer spellings (padding present exactly when needed).
  assert.equal(isCanonicalEncString('7.QUJD'), true);
  assert.equal(isCanonicalEncString('7.QQ=='), true);
  assert.equal(isCanonicalEncString('7.QUE='), true);
  assert.equal(isCanonicalEncString('7.+/8='), true);
  // Unpadded, url-alphabet, and nonzero-trailing-bit spellings.
  assert.equal(isCanonicalEncString('7.QQ'), false);
  assert.equal(isCanonicalEncString('7.QUE'), false);
  assert.equal(isCanonicalEncString('7.QUJDRA'), false);
  assert.equal(isCanonicalEncString('7.-_8'), false);
  assert.equal(isCanonicalEncString('7.-_8='), false);
  assert.equal(isCanonicalEncString('7.QR=='), false);
  // Legacy type 2 segments keep the unpadded tolerance.
  assert.equal(isCanonicalEncString('2.QQ|QUE|QUJD'), true);
  assert.equal(isCanonicalEncString('2.QQ==|QUE=|QUJD'), true);
  assert.equal(isCanonicalEncString('2.abc|def|ghi'), false);

  // Cipher write validation follows: a new unpadded type 7 field
  // is refused, padded type 7 and unpadded type 2 pass, and a
  // stored unpadded type 7 echoed verbatim stays editable.
  const base: any = {
    id: 'c1', type: 1, name: '7.QQ', notes: null, favorite: false,
    reprompt: 0, login: null, card: null, identity: null, secureNote: null,
    sshKey: null, fields: null, passwordHistory: null, attachments: null,
    folderId: null, organizationId: null, collectionIds: null, key: null,
    deletedAt: null, archivedAt: null, creationDate: null, revisionDate: null,
  };
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(base) || '',
    /canonical base64/);
  assert.equal(
    validateCipherEncryptedFieldsForCompatibility({ ...base, name: '7.QQ==' }),
    null);
  assert.equal(
    validateCipherEncryptedFieldsForCompatibility(
      { ...base, name: '2.QQ|QUE|QUJD' }),
    null);
  assert.equal(
    validateCipherEncryptedFieldsForCompatibility(base, [{ ...base }]),
    null);
});

test('H-L3: alphabet-index progressions are low entropy', () => {
  const standard =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const url =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const hex = '0123456789abcdef';
  const progression = (alphabet: string, start: number, step: number, n: number) =>
    Array.from(
      { length: n },
      (_, i) => alphabet[(start + i * step) % alphabet.length],
    ).join('');

  // 32-byte-key-shaped spellings whose indices step constantly
  // across alphabet boundaries (Z->a, z->0, 9->+/ or 9->-_), so
  // neither char codes nor decoded bytes step.
  const base64Key = `${progression(standard, 2, 5, 43)}=`;
  const urlKey = `${progression(url, 2, 7, 43)}=`;
  const hexKey = progression(hex, 0, 5, 32);
  const hexUpperKey = progression('0123456789ABCDEF', 1, 3, 40);
  const hexMixedKey = hexKey.split('')
    .map((char, i) => (i % 2 ? char.toUpperCase() : char)).join('');
  for (const patterned of [base64Key, urlKey, hexKey, hexUpperKey, hexMixedKey]) {
    assert.equal(hasArithmeticProgressionPattern(patterned), true, patterned);
    assert.equal(isLowEntropyServerKey(patterned), true, patterned);
  }
  // Padding is stripped before judging; wrapping past the end of
  // the alphabet still counts.
  assert.equal(
    hasArithmeticProgressionPattern(progression(standard, 2, 5, 43)), true);
  assert.equal(
    hasArithmeticProgressionPattern(`${progression(standard, 2, 5, 42)}==`),
    true);
  assert.equal(
    hasArithmeticProgressionPattern(progression(standard, 60, 3, 20)), true);

  // deep127440 A4: one deviation is a near-progression and still
  // counts; a spelling mixing the standard and
  // url alphabets is inside no single alphabet and is not judged
  // as one; short progressions stay under the length floor.
  const base64Miss = base64Key.slice(0, 10)
    + standard[(standard.indexOf(base64Key[10]) + 1) % standard.length]
    + base64Key.slice(11);
  const hexMiss = hexKey.slice(0, 10)
    + hex[(hex.indexOf(hexKey[10]) + 1) % hex.length]
    + hexKey.slice(11);
  assert.equal(hasArithmeticProgressionPattern(base64Miss), true);
  assert.equal(isLowEntropyServerKey(base64Miss), true);
  assert.equal(hasArithmeticProgressionPattern(hexMiss), true);
  assert.equal(
    hasArithmeticProgressionPattern(urlKey.replace(/_/g, '+')), false);
  assert.equal(
    hasArithmeticProgressionPattern(progression(standard, 0, 5, 7)), false);
  assert.equal(
    isLowEntropyServerKey(randomBytes(32).toString('base64')), false);

  // The gate still only blocks write/seal/encrypt, never opening
  // or decrypting what a patterned key already sealed.
  assert.match(
    read('src/services/account-secret-crypto.ts'),
    /purpose === 'seal' && isLowEntropyServerKey/);
  assert.match(
    read('src/services/backup-inner-crypto.ts'),
    /purpose === 'encrypt' && isLowEntropyServerKey/);
  assert.match(
    read('src/services/backup-settings-crypto.ts'),
    /purpose === 'encrypt' && isLowEntropyServerKey/);
});
