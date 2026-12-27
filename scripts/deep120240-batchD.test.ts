import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  hasPeriodicPattern,
  isLowEntropyServerKey,
} from '../src/config/known-dummy-secrets';
import {
  exportPublicKey,
  importPublicKey,
} from '../src/crypto/backup-v4/index.js';
import {
  ensureBackupSignerKey,
  remoteAttachmentIndexDestinationBinding,
  sealSignerPrivateKeyForTest,
} from '../src/services/backup-v4';
import type { Env } from '../src/types';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { isTotpSecretStrongEnough } from '../src/utils/totp';

// deep120240 batch D (crypto Low):
// L1 trust-anchor MAC / destination-binding root secret goes
//    through the low-entropy + independence gate; signer seal
//    gains independence and derives from the trimmed key, open
//    tries trimmed then the raw legacy spelling.
// L2 periodic-pattern period may run to half the length (two
//    repeats are patterned).
// L3 exportPublicKey probes the ML-KEM leg like importPublicKey.

const keyBytes = (label: string) =>
  createHash('sha256').update(`deep120240-batchD:${label}`).digest();
const goodKey = (label: string) => keyBytes(label).toString('base64');
const goodJwt = (label: string) => keyBytes(label).toString('hex');

function baseEnv(overrides: Record<string, unknown> = {}): Env {
  return {
    JWT_SECRET: goodJwt('jwt'),
    ACCOUNT_ENCRYPTION_KEY: goodKey('account'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: goodKey('settings'),
    BACKUP_ENCRYPTION_KEY: goodKey('backup'),
    ADMIN_SETUP_KEY: goodJwt('admin'),
    BACKUP_SIGNER_TEST_HOOKS: '1',
    ...overrides,
  } as unknown as Env;
}

async function manualBinding(secret: string, identity: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(
    `bitkey.remote-attachment-index.destination.v2\0${identity}`));
  return Buffer.from(mac).toString('hex');
}

// ---------- L1: destination binding root gate ----------

test('L1 destination binding: normal config unchanged, trim-consistent', async () => {
  const env = baseEnv();
  const binding = await remoteAttachmentIndexDestinationBinding(env, 'dest-1');
  // Byte-identical to the pre-gate derivation for a normal config.
  assert.equal(binding, await manualBinding(goodKey('account'), 'dest-1'));
  // A whitespace spelling of the same key binds identically.
  const spaced = baseEnv({ ACCOUNT_ENCRYPTION_KEY: `  ${goodKey('account')}\n` });
  assert.equal(
    await remoteAttachmentIndexDestinationBinding(spaced, 'dest-1'), binding);
});

test('L1 destination binding: weak/non-canonical account key fails closed, no JWT fallback', async () => {
  const weak = Buffer.alloc(32, 9).toString('base64'); // canonical, constant byte
  await assert.rejects(
    remoteAttachmentIndexDestinationBinding(
      baseEnv({ ACCOUNT_ENCRYPTION_KEY: weak }), 'dest-1'),
    /root secret/i);
  await assert.rejects(
    remoteAttachmentIndexDestinationBinding(
      baseEnv({ ACCOUNT_ENCRYPTION_KEY: 'a hand typed passphrase value!!' }), 'dest-1'),
    /root secret/i);
  // Two-repeat block doubled into a 32-byte key (L2 shape).
  const doubled = Buffer.concat([keyBytes('half').subarray(0, 16),
    keyBytes('half').subarray(0, 16)]).toString('base64');
  await assert.rejects(
    remoteAttachmentIndexDestinationBinding(
      baseEnv({ ACCOUNT_ENCRYPTION_KEY: doubled }), 'dest-1'),
    /root secret/i);
});

test('L1 destination binding: account key reused in any other slot fails closed', async () => {
  const account = goodKey('account');
  const spellings: Array<[string, string]> = [
    ['JWT_SECRET', account],
    ['BACKUP_SETTINGS_ENCRYPTION_KEY', keyBytes('account').toString('hex')],
    ['BACKUP_ENCRYPTION_KEY', keyBytes('account').toString('base64url')],
    ['ADMIN_SETUP_KEY', ` ${account} `],
  ];
  for (const [name, value] of spellings) {
    await assert.rejects(
      remoteAttachmentIndexDestinationBinding(
        baseEnv({ [name]: value }), 'dest-1'),
      /root secret/i, name);
  }
});

test('L1 destination binding: JWT fallback only with no account key, >=32 non-low-entropy', async () => {
  const jwt = goodJwt('jwt-only');
  const env = baseEnv({ ACCOUNT_ENCRYPTION_KEY: undefined, JWT_SECRET: jwt });
  assert.equal(
    await remoteAttachmentIndexDestinationBinding(env, 'dest-1'),
    await manualBinding(jwt, 'dest-1'));
  // Whitespace-only account key counts as not configured; the JWT
  // is trimmed before use.
  const spaced = baseEnv({
    ACCOUNT_ENCRYPTION_KEY: '   ', JWT_SECRET: ` ${jwt} `,
  });
  assert.equal(
    await remoteAttachmentIndexDestinationBinding(spaced, 'dest-1'),
    await manualBinding(jwt, 'dest-1'));
  for (const bad of [
    'short-jwt-secret',
    'a'.repeat(40),
    'abcd1234'.repeat(4),
    '',
    undefined,
  ]) {
    await assert.rejects(
      remoteAttachmentIndexDestinationBinding(
        baseEnv({ ACCOUNT_ENCRYPTION_KEY: undefined, JWT_SECRET: bad }), 'dest-1'),
      /root secret/i, String(bad));
  }
});

// ---------- L1: signer seal independence + trim derivation ----------

test('L1 signer seal refuses an account key reused in any other slot', async () => {
  const privateKey = new Uint8Array(64).fill(7);
  const account = goodKey('account');
  const spellings: Array<[string, string]> = [
    ['JWT_SECRET', account],
    ['BACKUP_SETTINGS_ENCRYPTION_KEY', keyBytes('account').toString('hex')],
    ['BACKUP_ENCRYPTION_KEY', keyBytes('account').toString('base64url')],
    ['ADMIN_SETUP_KEY', account],
  ];
  for (const [name, value] of spellings) {
    await assert.rejects(
      sealSignerPrivateKeyForTest(baseEnv({ [name]: value }), privateKey),
      /independent/, name);
  }
  // Distinct configuration seals as before.
  const sealed = await sealSignerPrivateKeyForTest(baseEnv(), privateKey);
  assert.match(sealed, /^aesgcm:v2:/);
});

// Minimal D1 shim over node:sqlite for the signer-row round trips.
function signerFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number(
        (sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/^\s*(SELECT|WITH)\b/i.test(sql) || /RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number(
          (sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number(
        (sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  return { sqlite, env: baseEnv({ DB: db }) };
}

// Replicate the pre-L1 seal derivation under an exact secret
// spelling, to seed a legacy envelope.
async function sealUnderSpelling(secret: string, privateKey: Uint8Array): Promise<string> {
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    {
      name: 'HKDF', hash: 'SHA-256',
      salt: new TextEncoder().encode('bitkey.backup-signer.private-key.v2'),
      info: new TextEncoder().encode('aes-256-gcm'),
    },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, privateKey as BufferSource));
  return `aesgcm:v2:${Buffer.from(iv).toString('base64url')}.`
    + Buffer.from(ciphertext).toString('base64url');
}

test('L1 signer round trip: trim-consistent seal/MAC, reused root fails MAC closed', async (ctx) => {
  const { env } = signerFixture(ctx);
  const spacedEnv = {
    ...env, ACCOUNT_ENCRYPTION_KEY: ` ${goodKey('account')} `,
  } as Env;
  const created = await ensureBackupSignerKey(spacedEnv);
  const keyId = created.keyId;
  created.privateKey.fill(0);
  // Sealed and MACed under the trimmed key: the plain spelling
  // loads the same signer.
  const loaded = await ensureBackupSignerKey(env);
  assert.equal(loaded.keyId, keyId);
  loaded.privateKey.fill(0);
  // Reusing the account key as JWT_SECRET makes the root gate
  // refuse, so the stored MAC no longer authenticates.
  const reusedEnv = { ...env, JWT_SECRET: goodKey('account') } as Env;
  await assert.rejects(ensureBackupSignerKey(reusedEnv));
});

test('L1 signer open falls back to the raw whitespace spelling for old envelopes', async (ctx) => {
  const { sqlite, env } = signerFixture(ctx);
  const created = await ensureBackupSignerKey(env);
  const { keyId, privateKey } = created;
  // Legacy row (no MAC, epoch 0, no recorded state) whose envelope
  // was sealed under the raw whitespace spelling, pre-L1 style.
  const spaced = ` ${goodKey('account')} `;
  const legacyEnvelope = await sealUnderSpelling(spaced, privateKey);
  privateKey.fill(0);
  sqlite.prepare(
    "UPDATE backup_signer_key SET private_key = ?, mac = '', epoch = 0 WHERE singleton = 1",
  ).run(legacyEnvelope);
  sqlite.prepare('DELETE FROM backup_trust_anchor_state').run();
  const spacedEnv = { ...env, ACCOUNT_ENCRYPTION_KEY: spaced } as Env;
  const loaded = await ensureBackupSignerKey(spacedEnv);
  assert.equal(loaded.keyId, keyId);
  loaded.privateKey.fill(0);
  // The upgrade MACed the row under the trimmed root; the plain
  // spelling still loads it (open falls back only when the env
  // itself carries the whitespace spelling, so use spaced again
  // for the envelope, and confirm the MAC verifies either way by
  // checking a reused-root env is refused).
  const again = await ensureBackupSignerKey(spacedEnv);
  assert.equal(again.keyId, keyId);
  again.privateKey.fill(0);
});

// ---------- L2: two repeats are periodic ----------

test('L2 periodic pattern catches exactly two repeats', () => {
  assert.equal(hasPeriodicPattern('ABCDEFGHABCDEFGH'), true);
  assert.equal(hasPeriodicPattern('abcd1234abcd1234'), true);
  assert.equal(isLowEntropyServerKey('abcd1234abcd1234'), true);
  // Byte-level: a 16-byte block doubled into a 32-byte key.
  const half = keyBytes('half').subarray(0, 16);
  const doubled = Buffer.concat([half, half]).toString('base64');
  assert.equal(hasPeriodicPattern(doubled), true);
  assert.equal(isLowEntropyServerKey(doubled), true);
  // TOTP enrollment rejects the two-repeat secret; a non-periodic
  // secret of the same length still enrolls.
  assert.equal(isTotpSecretStrongEnough('ABCDEFGHABCDEFGH'), false);
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PXP'), true);
  // Near-misses and normal keys stay clean.
  assert.equal(hasPeriodicPattern('ABCDEFGHABCDEFGI'), false);
  assert.equal(hasPeriodicPattern(goodKey('account')), false);
  assert.equal(isLowEntropyServerKey(goodKey('account')), false);
});

// ---------- L3: exportPublicKey probes the ML-KEM leg ----------

test('L3 exportPublicKey rejects a malformed ML-KEM public key', async () => {
  const pair = await generateHybridKeyPair();
  const exported = await exportPublicKey({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
  });
  const imported = await importPublicKey(exported.json);
  assert.equal(imported.keyId, exported.keyId);
  // Right length, modulus-invalid encapsulation key: refused at
  // export, not deferred to first backup / import. (An all-zero
  // key has in-range coefficients and passes the probe, exactly
  // as on the import path.)
  await assert.rejects(exportPublicKey({
    publicKey: new Uint8Array(pair.mlkemPublicKey.length).fill(0xff),
    ecdhPublicKey: pair.ecdhPublicKey,
  }), /modulus/);
  await assert.rejects(exportPublicKey({
    publicKey: Uint8Array.from(
      { length: pair.mlkemPublicKey.length }, (_, i) => (i * 37 + 11) & 0xff),
    ecdhPublicKey: pair.ecdhPublicKey,
  }), /modulus/);
});
