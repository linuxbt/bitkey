import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import {
  MAX_BACKUP_DB_ENC_BYTES,
  MAX_BACKUP_DB_JSON_BYTES,
  assertBackupArchiveExportedAtConfirmed,
  backupV4ContainerOverheadBytes,
  inspectBackupArchiveFileNameChecksum,
  parseBackupArchive,
} from '../src/services/backup-archive';
import {
  addTrustedBackupSignerKey,
  assertPlaintextRestoreSignature,
  decryptBackupV4Container,
  encryptBackupV4Payload,
  ensureBackupSignerKey,
  generateBackupRecoveryKey,
  issueBackupKeyPopChallenge,
  registerBackupPublicKey,
  resetBackupSignerKey,
  verifyAndConsumeBackupKeyPopChallenge,
} from '../src/services/backup-v4';
import { verifyExistingTwoFactorStepUp, type TwoFactorStepUpResult } from '../src/services/two-factor-step-up';
import { handleRegisterBackupPublicKey } from '../src/handlers/backup';
import {
  handleBootstrapTwoFactorYubiKeyConfig,
  handleChangePassword,
  handleDisableTwoFactorProvider,
  handleGetTotpRecoveryCode,
  handlePutTwoFactorYubiKeyConfig,
  handleSetKeys,
  handleSetTotpStatus,
} from '../src/handlers/accounts';
import {
  BACKUP_SIGNATURE_SCHEME,
  BACKUP_SIGNATURE_SCHEME_V5,
  BACKUP_SIGNATURE_SUITE,
  buildAttachmentsDigestInput,
  generateBackupSignerKey,
  generateBackupSlhSignerKey,
  signBackupDualDigestMlDsa,
  signBackupDualDigestSlh,
} from '../src/crypto/backup-signing.js';
import { exportPublicKey, serializeRecoveryFile } from '../src/crypto/backup-v4/index.js';
import { base64UrlToBytes, bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env, User } from '../src/types';

// Regression tests for the deep60 recovery-surface fixes:
// 1. old signed archive replay needs exportedAt confirmation,
// 2. recovery public-key registration requires proof of possession,
// 3. signer sealing-key rotation has a reset escape hatch,
// 4. pinned signer keyId is the server-computed public-key fingerprint,
// 5. db.enc cap covers real V4 container overhead,
// 6. recovery-code lifecycle (one-time step-up, no pre-mint, no revival).

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:deep60-recovery:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update('batch4:deep60-recovery:jwt').digest('hex');
async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('owner','owner@example.test','verifier','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: fixtureJwt(),
    ACCOUNT_ENCRYPTION_KEY: fixtureKey('account'),
  } as unknown as Env;
  return { sqlite, db, env };
}

function archiveZip(exportedAt: string, signedExportedAt = exportedAt): Uint8Array {
  const encoder = new TextEncoder();
  return zipSync({
    'manifest.json': encoder.encode(JSON.stringify({ formatVersion: 4, exportedAt })),
    'signature.json': encoder.encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME,
      signedFields: { exportedAt: signedExportedAt },
    })),
    'db.json': encoder.encode('{}'),
  }, { level: 0 });
}

test('1. inspect returns signed exportedAt with stale flag; restore confirmation must echo it', async () => {
  const old = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const bytes = archiveZip(old);
  const integrity = await inspectBackupArchiveFileNameChecksum(bytes, 'bitkey_backup.zip');
  assert.equal(integrity.exportedAt, old);
  assert.equal(integrity.signedExportedAt, old);
  assert.equal(integrity.exportedAtStale, true);
  assert.ok((integrity.exportedAtAgeDays ?? 0) >= 29);

  const fresh = new Date().toISOString();
  const freshIntegrity = await inspectBackupArchiveFileNameChecksum(archiveZip(fresh), 'bitkey_backup.zip');
  assert.equal(freshIntegrity.exportedAtStale, false);

  // Missing or mismatched confirmation is refused; exact echo passes.
  await assert.rejects(assertBackupArchiveExportedAtConfirmed(bytes, ''), /confirmation is required/);
  await assert.rejects(assertBackupArchiveExportedAtConfirmed(bytes, fresh), /does not match/);
  assert.equal(await assertBackupArchiveExportedAtConfirmed(bytes, old), old);

  // Signed value wins over a forged manifest timestamp.
  const forged = archiveZip(fresh, old);
  const forgedIntegrity = await inspectBackupArchiveFileNameChecksum(forged, 'bitkey_backup.zip');
  assert.equal(forgedIntegrity.exportedAt, old);
  assert.equal(forgedIntegrity.manifestExportedAt, fresh);
  await assert.rejects(assertBackupArchiveExportedAtConfirmed(forged, fresh), /does not match/);
});

test('2. registration proof of possession: wrong key cannot answer, right key registers once', async (ctx) => {
  const f = await fixture(ctx);
  const passphrase = 'Correct horse battery staple 42!';
  const material = await generateBackupRecoveryKey(passphrase);
  const publicKeyJson = (await exportPublicKey({
    publicKey: material.publicKey, ecdhPublicKey: material.ecdhPublicKey,
  })).json;
  const recoveryFileJson = serializeRecoveryFile(material.recoveryFile);

  const challenge = await issueBackupKeyPopChallenge(f.env, publicKeyJson, 'owner');
  // A different recovery key cannot decrypt the challenge container.
  const other = await generateBackupRecoveryKey(passphrase);
  await assert.rejects(decryptBackupV4Container(
    base64UrlToBytes(challenge.container),
    { recoveryFile: serializeRecoveryFile(other.recoveryFile), passphrase }
  ));
  // Guessed response does not consume or verify.
  assert.equal(await verifyAndConsumeBackupKeyPopChallenge(f.env, {
    challengeId: challenge.challengeId, userId: 'owner', publicKeyJson,
    response: '00'.repeat(32),
  }), false);

  const recovered = await decryptBackupV4Container(
    base64UrlToBytes(challenge.container),
    { recoveryFile: recoveryFileJson, passphrase }
  );
  const response = Array.from(recovered, (b) => b.toString(16).padStart(2, '0')).join('');
  assert.equal(await verifyAndConsumeBackupKeyPopChallenge(f.env, {
    challengeId: challenge.challengeId, userId: 'owner', publicKeyJson, response,
  }), true);
  // Single-use: replaying the same response fails.
  assert.equal(await verifyAndConsumeBackupKeyPopChallenge(f.env, {
    challengeId: challenge.challengeId, userId: 'owner', publicKeyJson, response,
  }), false);

  // Handler refuses registration without PoP even with master password.
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  const admin = {
    id: 'owner', email: 'owner@example.test', role: 'admin', status: 'active',
    masterPasswordHash: 'verifier', securityStamp: 'stamp',
    totpSecret: null, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null,
    yubikeyKey5: null, yubikeyNfc: false,
  } as unknown as User;
  const register = (body: Record<string, unknown>) => handleRegisterBackupPublicKey(
    new Request('https://vault.example.test/api/admin/backup/public-key', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }), f.env, admin);
  const noPop = await register({ masterPasswordHash: 'hash', publicKeyJson });
  assert.equal(noPop.status, 400);
  assert.match(await noPop.text(), /proof of possession/);

  const challenge2 = await issueBackupKeyPopChallenge(f.env, publicKeyJson, 'owner');
  const recovered2 = await decryptBackupV4Container(
    base64UrlToBytes(challenge2.container),
    { recoveryFile: recoveryFileJson, passphrase }
  );
  const ok = await register({
    masterPasswordHash: 'hash',
    publicKeyJson,
    popChallengeId: challenge2.challengeId,
    popResponse: Array.from(recovered2, (b) => b.toString(16).padStart(2, '0')).join(''),
  });
  assert.equal(ok.status, 200);
});

test('3. signer reset recovers from sealing-secret rotation; previous signer not auto-pinned (deep600 #5)', async (ctx) => {
  const f = await fixture(ctx);
  const first = await ensureBackupSignerKey(f.env);
  // Rotate the sealing secret: the stored private key no longer unseals.
  const rotatedEnv = {
    ...f.env,
    ACCOUNT_ENCRYPTION_KEY: fixtureKey('account-rotated'),
  } as Env;
  await assert.rejects(ensureBackupSignerKey(rotatedEnv), /signer-key\/reset/);

  const reset = await resetBackupSignerKey(rotatedEnv, 'owner', { pinPreviousSigner: true });
  assert.notEqual(reset.keyId, first.keyId);
  // deep600 #5: an unopenable envelope is indistinguishable from a
  // D1-injected signer, so it is never auto-pinned (manual pin only).
  assert.equal(reset.previousKeyId, null);
  assert.equal(reset.pinnedPreviousSigner, false);
  // Backup signing works again under the new secret.
  const adopted = await ensureBackupSignerKey(rotatedEnv);
  assert.equal(adopted.keyId, reset.keyId);
  // After the admin manually pins the previous signer legs
  // (out-of-band confirmed), its old dual archives verify again.
  const firstSlh = await generateBackupSlhSignerKey();
  await addTrustedBackupSignerKey(rotatedEnv, first.keyId, bytesToBase64Url(first.publicKey));
  await addTrustedBackupSignerKey(rotatedEnv, firstSlh.keyId, bytesToBase64Url(firstSlh.publicKey));
  const manifest = new TextEncoder().encode('{"formatVersion":4}');
  const dbJson = new TextEncoder().encode('{"users":[]}');
  const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
  const signedFields = {
    keyId: 'a'.repeat(64),
    signerKeyId: first.keyId,
    exportedAt: '2026-01-01T00:00:00.000Z',
    dbJsonHash: sha(dbJson),
    archiveManifestHash: sha(manifest),
    attachmentsHash: sha(new TextEncoder().encode(buildAttachmentsDigestInput([]))),
    signatureSuite: BACKUP_SIGNATURE_SUITE,
    slhSignerKeyId: firstSlh.keyId,
  };
  await assertPlaintextRestoreSignature(rotatedEnv, {
    'manifest.json': manifest,
    'db.json': dbJson,
    'signature.json': new TextEncoder().encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME_V5,
      alg: first.alg,
      signerKeyId: first.keyId,
      signature: signBackupDualDigestMlDsa(first.privateKey, signedFields),
      secondSignature: {
        alg: firstSlh.alg,
        signerKeyId: firstSlh.keyId,
        signature: signBackupDualDigestSlh(firstSlh.privateKey, signedFields),
      },
      signedFields,
    })),
  });
});

test('4. pinned signer keyId must be the server-computed fingerprint of the public key', async (ctx) => {
  const f = await fixture(ctx);
  const signer = await generateBackupSignerKey();
  await assert.rejects(
    addTrustedBackupSignerKey(f.env, 'b'.repeat(64), bytesToBase64Url(signer.publicKey)),
    /fingerprint/
  );
  // Correct fingerprint (any case) registers and is stored normalized.
  await addTrustedBackupSignerKey(f.env, signer.keyId.toUpperCase(), bytesToBase64Url(signer.publicKey));
  const row = f.sqlite.prepare('SELECT key_id FROM backup_trusted_signer_keys').get() as any;
  assert.equal(row.key_id, signer.keyId);
});

test('5. db.enc cap covers real container overhead at the db.json limit', async (ctx) => {
  const f = await fixture(ctx);
  const pair = await generateHybridKeyPair();
  const manifestJson = new TextEncoder().encode(JSON.stringify({
    formatVersion: 4, exportedAt: new Date().toISOString(), appVersion: 'test',
    tableCounts: {}, includes: { attachments: false },
  }));
  const payload = new Uint8Array(1024 * 1024).fill(7);
  const container = await encryptBackupV4Payload(
    payload, manifestJson, pair.mlkemPublicKey, pair.ecdhPublicKey);
  const overhead = container.byteLength - payload.byteLength;
  assert.ok(overhead > 28, `container overhead ${overhead} must exceed the old 28B allowance`);
  assert.ok(overhead <= backupV4ContainerOverheadBytes(payload.byteLength),
    `overhead ${overhead} within formula allowance`);
  assert.equal(
    MAX_BACKUP_DB_ENC_BYTES,
    MAX_BACKUP_DB_JSON_BYTES + backupV4ContainerOverheadBytes(MAX_BACKUP_DB_JSON_BYTES));

  // An archive whose db.enc is db.json-limit + measured overhead is not
  // rejected for size (it is rejected later as an encrypted archive the
  // server cannot restore directly, which is the expected message).
  const nearLimit = zipSync({
    'manifest.json': manifestJson,
    'db.enc': new Uint8Array(MAX_BACKUP_DB_JSON_BYTES + overhead),
  }, { level: 0 });
  await assert.rejects(
    parseBackupArchive(nearLimit, f.env),
    /Encrypted Backup V4 archives cannot be restored by the server/);
  // Beyond the formula cap it is a size rejection again.
  const overLimit = zipSync({
    'manifest.json': manifestJson,
    'db.enc': new Uint8Array(MAX_BACKUP_DB_ENC_BYTES + 1),
  }, { level: 0 });
  await assert.rejects(parseBackupArchive(overLimit, f.env), /database payload is too large/);
});

const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';

function lifecycleUser(over: Partial<User> = {}): User {
  return {
    id: 'owner', email: 'owner@example.test', role: 'admin', status: 'active',
    masterPasswordHash: 'verifier', securityStamp: 'stamp',
    totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: RECOVERY,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null,
    yubikeyKey5: null, yubikeyNfc: false, apiKey: 'api', updatedAt: 'now',
    ...over,
  } as unknown as User;
}

test('6a. recovery-code step-up is one-time when the caller surfaces the rotation', async (ctx) => {
  const f = await fixture(ctx);
  const user = lifecycleUser();
  const saved: Array<string | null> = [];
  const storage = {
    countAccountPasskeyCredentialsByUserId: async () => 0,
    consumeTotpLoginCounter: async () => true,
    saveUser: async (u: User) => { saved.push(u.totpRecoveryCode); },
    createAuditLog: async () => {},
  } as unknown as StorageService;
  const sink: TwoFactorStepUpResult = {};
  assert.equal(
    await verifyExistingTwoFactorStepUp(f.env, storage, user, { recoveryCode: RECOVERY }, sink),
    true);
  assert.ok(sink.newRecoveryCode);
  assert.notEqual(sink.newRecoveryCode, RECOVERY);
  assert.equal(user.totpRecoveryCode, sink.newRecoveryCode);
  assert.deepEqual(saved, [sink.newRecoveryCode]);
  // The presented code is dead; the replacement works (and rotates again).
  assert.equal(
    await verifyExistingTwoFactorStepUp(f.env, storage, user, { recoveryCode: RECOVERY }, {}),
    false);
  const sink2: TwoFactorStepUpResult = {};
  assert.equal(
    await verifyExistingTwoFactorStepUp(
      f.env, storage, user, { recoveryCode: sink.newRecoveryCode }, sink2),
    true);
  assert.notEqual(sink2.newRecoveryCode, sink.newRecoveryCode);
});

test('6b. no pre-mint without a factor; disable clears; re-enable mints fresh', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);

  // No factor: recovery-code endpoint refuses to pre-mint.
  const noFactor = lifecycleUser({ totpSecret: null, totpRecoveryCode: null });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => noFactor);
  const premint = await handleGetTotpRecoveryCode(new Request(
    'https://vault.example.test/api/accounts/totp/recovery-code', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'hash' }),
    }), f.env, 'owner');
  assert.equal(premint.status, 400);
  assert.equal(noFactor.totpRecoveryCode, null);

  // Disable the last factor (step-up via recovery code): code is cleared,
  // and the rotated replacement is not surfaced as if still valid.
  const user = lifecycleUser();
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  const disabled = await handleDisableTwoFactorProvider(new Request(
    'https://vault.example.test/api/two-factor/disable', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 0, masterPasswordHash: 'hash', recoveryCode: RECOVERY }),
    }), f.env, 'owner');
  assert.equal(disabled.status, 200);
  assert.equal(user.totpSecret, null);
  assert.equal(user.totpRecoveryCode, null);
  assert.equal(disabled.headers.get('X-NodeWarden-New-Recovery-Code'), null);
  const disabledBody = await disabled.json() as any;
  assert.equal(disabledBody.recoveryCodeCleared, true);
  assert.equal(disabledBody.newRecoveryCode, undefined);

  // Re-enable: a fresh code is minted, never the pre-disable one. Even a
  // stale code left in the row is overwritten on first-factor enable.
  user.totpRecoveryCode = RECOVERY;
  const secret = 'JBSWY3DPEHPK3PXQ';
  const { createHmac } = await import('node:crypto');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0; let value = 0; const secretBytes: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char); bits += 5;
    if (bits >= 8) { secretBytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const counter = Math.floor(Date.now() / 30000);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', Buffer.from(secretBytes)).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const token = String(((digest[offset] & 0x7f) << 24 | digest[offset + 1] << 16
    | digest[offset + 2] << 8 | digest[offset + 3]) % 1000000).padStart(6, '0');
  const enabled = await handleSetTotpStatus(new Request(
    'https://vault.example.test/api/accounts/totp', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, secret, token, masterPasswordHash: 'hash' }),
    }), f.env, 'owner');
  assert.equal(enabled.status, 200);
  const enabledBody = await enabled.json() as any;
  assert.ok(enabledBody.recoveryCode);
  assert.notEqual(enabledBody.recoveryCode, RECOVERY);
  assert.equal(user.totpRecoveryCode, enabledBody.recoveryCode);
});

test('6c. recovery-code endpoint returns the rotated replacement after step-up use', async (ctx) => {
  const f = await fixture(ctx);
  const user = lifecycleUser();
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  const resp = await handleGetTotpRecoveryCode(new Request(
    'https://vault.example.test/api/accounts/totp/recovery-code', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'hash', recoveryCode: RECOVERY }),
    }), f.env, 'owner');
  assert.equal(resp.status, 200);
  const body = await resp.json() as any;
  assert.notEqual(body.code, RECOVERY);
  assert.equal(body.code, body.newRecoveryCode);
  assert.equal(resp.headers.get('X-NodeWarden-New-Recovery-Code'), body.code);
});


test('6d. validation failures never burn the code; post-step-up failures surface the rotation', async (ctx) => {
  const f = await fixture(ctx);
  const user = lifecycleUser({ kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 } as Partial<User>);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);

  const post = (handler: any, body: Record<string, unknown>) => handler(new Request(
    'https://vault.example.test/api/x', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'hash', ...body }),
    }), f.env, 'owner');
  // Parameter validation runs before step-up: a malformed request
  // must not burn the one-time recovery code — no rotation header,
  // and the stored code is still the live one for the next attempt.
  let code = RECOVERY;
  const expectUnconsumedFailure = async (resp: Response, pattern: RegExp) => {
    assert.equal(resp.status, 400);
    assert.match(await resp.text(), pattern);
    assert.equal(resp.headers.get('X-NodeWarden-New-Recovery-Code'), null);
    assert.equal(user.totpRecoveryCode, code);
  };

  await expectUnconsumedFailure(
    await post(handlePutTwoFactorYubiKeyConfig, { recoveryCode: code }),
    /Yubico Client ID and Secret Key are required/);
  await expectUnconsumedFailure(
    await post(handleBootstrapTwoFactorYubiKeyConfig, { otp: 'invalid', recoveryCode: code }),
    /Invalid YubiKey OTP/);
  await expectUnconsumedFailure(
    await post(handleSetKeys, { key: 'garbage', recoveryCode: code }),
    /key is not a valid encrypted string/);
  await expectUnconsumedFailure(
    await post(handleChangePassword, { recoveryCode: code }),
    /newMasterPasswordHash and key must be provided together/);
  // Replacing the authenticator: step-up via recovery code is
  // consumed first, then a bad token for the new secret fails — the
  // rotated replacement must ride the header (and be the stored
  // code), or the user silently loses their only recovery path.
  const totpFailure = await post(handleSetTotpStatus, {
    enabled: true, secret: 'JBSWY3DPEHPK3PXQ', token: '000000', recoveryCode: code,
  });
  assert.equal(totpFailure.status, 400);
  assert.match(await totpFailure.text(), /Invalid TOTP token/);
  const rotated = totpFailure.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== code);
  assert.equal(user.totpRecoveryCode, rotated);
  code = rotated;

  // A failed step-up consumes nothing: no header, stored code unchanged.
  // (Valid Yubico shape, so the request reaches step-up at all.)
  const failed = await post(handlePutTwoFactorYubiKeyConfig, {
    yubicoClientId: '12345', yubicoSecretKey: 'abcDEF123+/=',
    recoveryCode: 'AAAA BBBB CCCC DDDD EEEE FFFF GGGG HHHH',
  });
  assert.equal(failed.status, 400);
  assert.match(await failed.text(), /step-up verification failed/);
  assert.equal(failed.headers.get('X-NodeWarden-New-Recovery-Code'), null);
  assert.equal(user.totpRecoveryCode, code);
});

// Keep the service-level registration import referenced: direct in-process
// callers (fixtures) bypass the handler PoP gate by design.
void registerBackupPublicKey;
void exportPublicKey;
