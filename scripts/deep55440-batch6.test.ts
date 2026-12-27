import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  hasArithmeticProgressionPattern,
  isArithmeticProgression,
  isLowEntropyServerKey,
} from '../src/config/known-dummy-secrets';
import { isTotpSecretStrongEnough } from '../src/utils/totp';
import {
  createWebSocketConnectionToken,
  verifyWebSocketConnectionToken,
} from '../src/utils/websocket-connection-token';
import {
  createAccountPasskeyToken,
  verifyAccountPasskeyToken,
} from '../src/utils/account-passkeys';
import {
  AUDIT_DELETE_MAX_BATCHES_PER_CALL,
  clearAuditLogsWithStatus,
} from '../src/services/storage-admin-repo';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';

// deep55440 batch 6: H1-H4, D-L1, I1-I3, J2-J3. Functional checks
// where the logic is pure; source anchors pin handler/UI wiring
// with no headless harness.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const jsonSegment = (value: unknown) =>
  b64url(new TextEncoder().encode(JSON.stringify(value)));

async function hmacSegment(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign(
    'HMAC', key, new TextEncoder().encode(data));
  return b64url(new Uint8Array(signature));
}

test('H2: arithmetic progressions are low entropy (string, decoded bytes, wrap)', () => {
  // String char codes stepping by one / by three.
  assert.equal(hasArithmeticProgressionPattern('abcdefghijklmnop'), true);
  assert.equal(hasArithmeticProgressionPattern('ACEGIKMOQSUWY'), true);
  assert.equal(isLowEntropyServerKey('abcdefghijklmnop'), true);
  // deep127440 A4: one deviation is a near-progression, still
  // low entropy for server keys.
  assert.equal(hasArithmeticProgressionPattern('abcdefghijklmnox'), true);
  // Constant sequence is the distinct-floor case, not a progression.
  assert.equal(isArithmeticProgression(new Array(16).fill(7), 256), false);
  // Decoded bytes 0,8,16,...248: diverse base64 text, stepped bytes.
  const stepped = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 8) % 256));
  assert.equal(isLowEntropyServerKey(stepped.toString('base64')), true);
  // Byte progression wrapping past 255 (generator masking to a byte).
  const wrapped = Buffer.from(Array.from({ length: 32 }, (_, i) => (250 + i * 11) % 256));
  assert.equal(hasArithmeticProgressionPattern(wrapped.toString('base64')), true);
  // Hex spelling of stepped bytes is judged too.
  assert.equal(hasArithmeticProgressionPattern(stepped.toString('hex')), true);
  // Random keys and short values are unaffected.
  assert.equal(isLowEntropyServerKey(randomBytes(32).toString('base64')), false);
  assert.equal(hasArithmeticProgressionPattern('abcd'), false);
  assert.equal(hasArithmeticProgressionPattern(''), false);
  assert.equal(hasArithmeticProgressionPattern(null), false);
});

test('H2: TOTP enrollment refuses base32 index progressions only', () => {
  assert.equal(isTotpSecretStrongEnough('ABCDEFGHIJKLMNOP'), false);
  // Step 2 over the alphabet indices.
  assert.equal(isTotpSecretStrongEnough('ACEGIKMOQSUWY246'), false);
  // Step 1 wrapping Z -> 2 (modulus 32): ...XYZ234567ABCDEF
  assert.equal(isTotpSecretStrongEnough('XYZ234567ABCDEF'), false);
  // Ordinary enrolled secrets still pass.
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PXP'), true);
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PXQ'), true);
});

test('H3: websocket token requires canonical segments and a 43-char signature', async () => {
  const secret = 'ws-token-test-secret-0123456789abcdef';
  const token = await createWebSocketConnectionToken(
    'user-1', Date.now() + 60_000, secret);
  const [payload, signature] = token.split('.');
  assert.equal(signature.length, 43);
  const claims = await verifyWebSocketConnectionToken(token, secret);
  assert.equal(claims?.userId, 'user-1');

  // Padded spelling of the same signed bytes is refused.
  assert.equal(await verifyWebSocketConnectionToken(`${payload}.${signature}=`, secret), null);
  assert.equal(await verifyWebSocketConnectionToken(`${payload}=.${signature}`, secret), null);
  // Truncated / extended signatures are refused.
  assert.equal(await verifyWebSocketConnectionToken(`${payload}.${signature.slice(0, 42)}`, secret), null);
  assert.equal(await verifyWebSocketConnectionToken(`${payload}.${signature}A`, secret), null);
  // Nonzero trailing bits in the final signature character decode to
  // the same bytes under a lenient decoder; canonical form refuses.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const lastIndex = alphabet.indexOf(signature[signature.length - 1]);
  assert.equal(lastIndex % 4, 0);
  const nonCanonical = `${payload}.${signature.slice(0, -1)}${alphabet[lastIndex + 1]}`;
  assert.equal(await verifyWebSocketConnectionToken(nonCanonical, secret), null);

  // Extra claim fields never ride a valid signature.
  const extraPayload = jsonSegment({
    userId: 'user-1',
    expiresAt: Date.now() + 60_000,
    nonce: 'nonce-1',
    scope: 'notifications.websocket',
    admin: true,
  });
  const extraSignature = await hmacSegment(
    secret, `bitkey:websocket-connection-token:v1:${extraPayload}`);
  assert.equal(
    await verifyWebSocketConnectionToken(`${extraPayload}.${extraSignature}`, secret),
    null);
});

test('H3: account-passkey token requires canonical segments and exact header', async () => {
  const env = { JWT_SECRET: 'passkey-token-test-secret-0123456789' } as any;
  const token = await createAccountPasskeyToken(env, {
    scope: 'Authentication',
    challenge: 'challenge-1',
    userId: null,
    rpId: 'vault.example.test',
  });
  const verified = await verifyAccountPasskeyToken(env, token, 'Authentication');
  assert.equal(verified?.challenge, 'challenge-1');

  const [header, payload, signature] = token.split('.');
  assert.equal(signature.length, 43);
  assert.equal(await verifyAccountPasskeyToken(
    env, `${header}.${payload}.${signature}=`, 'Authentication'), null);
  assert.equal(await verifyAccountPasskeyToken(
    env, `${header}=.${payload}.${signature}`, 'Authentication'), null);

  // A correctly signed token whose header carries an extra field
  // (kid) is refused: the producer mints exactly {alg, typ}.
  const kidHeader = jsonSegment({ alg: 'HS256', typ: 'JWT', kid: 'attacker' });
  const kidData = `${kidHeader}.${payload}`;
  const kidToken = `${kidData}.${await hmacSegment(env.JWT_SECRET, kidData)}`;
  assert.equal(await verifyAccountPasskeyToken(env, kidToken, 'Authentication'), null);

  // A correctly signed payload with an extra claim is refused too.
  const now = Date.now();
  const extraPayload = jsonSegment({
    typ: 'nodewarden.account-passkey.challenge.v1',
    scope: 'Authentication',
    challenge: 'challenge-1',
    userId: null,
    rpId: 'vault.example.test',
    iat: now,
    exp: now + 60_000,
    admin: true,
  });
  const extraData = `${header}.${extraPayload}`;
  const extraToken = `${extraData}.${await hmacSegment(env.JWT_SECRET, extraData)}`;
  assert.equal(await verifyAccountPasskeyToken(env, extraToken, 'Authentication'), null);
});

test('H1: ML-KEM passkey blob is stored in canonical re-serialized form', () => {
  const handler = read('src/handlers/account-passkeys.ts');
  assert.match(handler, /deep55440 H1: store the canonical spelling only/);
  assert.match(handler, /mlkemEncryptedUserKey = JSON\.stringify\(\{\s*v: blob\.v,\s*kem: blob\.kem,\s*mlkemCt: blob\.mlkemCt,\s*ecdhCt: blob\.ecdhCt,\s*mlkemPk: blob\.mlkemPk,\s*ecdhPk: blob\.ecdhPk,\s*ecdhEncryptedPrivateKey: blob\.ecdhEncryptedPrivateKey,\s*userKey: blob\.userKey,\s*userKeyLabel: blob\.userKeyLabel,\s*\}\);/);
});

test('H4: web decrypt wipes per-pass copies, never the aliased user key', async () => {
  // No item key: itemEnc/itemMac alias the caller's user key, which
  // must survive the decrypt untouched.
  const userEnc = new Uint8Array(32).fill(9);
  const userMac = new Uint8Array(32).fill(7);
  const cipher = { name: 'plain-name', notes: null } as any;
  const decrypted = await decryptSingleCipher(cipher, userEnc, userMac);
  assert.equal(decrypted.decName, 'plain-name');
  assert.deepEqual([...userEnc], new Array(32).fill(9));
  assert.deepEqual([...userMac], new Array(32).fill(7));

  const vaultDecrypt = read('webapp/src/lib/vault-decrypt.ts');
  assert.match(vaultDecrypt, /Promise\.allSettled/);
  assert.match(vaultDecrypt, /userEnc\.fill\(0\);\s*userMac\.fill\(0\);/);
  assert.match(vaultDecrypt, /sendKeyRaw\?\.fill\(0\);\s*derived\?\.enc\.fill\(0\);\s*derived\?\.mac\.fill\(0\);/);
  const decryptCipher = read('webapp/src/lib/decrypt-cipher.ts');
  assert.match(decryptCipher, /Promise\.allSettled/);
  assert.match(decryptCipher, /if \(itemEnc !== userEnc\) itemEnc\.fill\(0\);\s*if \(itemMac !== userMac\) itemMac\.fill\(0\);/);
});

test('D-L1: legacy signer public-key read wipes the unsealed private key', () => {
  const backup = read('src/services/backup-v4.ts');
  assert.match(backup, /deep55440 D-L1: this read only needs the public key/);
  assert.match(backup, /const signer = await loadAuthenticatedSigner\(env, row\);\s*try \{\s*return \{ keyId: signer\.keyId, publicKey: bytesToBase64Url\(signer\.publicKey\) \};\s*\} finally \{\s*\/\/ deep55440 D-L1[^\n]*\n\s*\/\/ unsealed legacy signer private key must not linger\.\s*signer\.privateKey\.fill\(0\);/);
});

test('I1: login push token binds device incarnation and reuses re-read verification', () => {
  const identity = read('src/handlers/identity.ts');
  assert.match(identity, /import \{ persistPushTokenAndVerify \} from '\.\/devices';/);
  assert.match(identity, /const registered = await persistPushTokenAndVerify\(env, storage, \{/);
  assert.match(identity, /expectedCreatedAt: device\.createdAt \?\? null,\s*previousPushToken: device\.pushToken \?\? null,/);
  const devices = read('src/handlers/devices.ts');
  assert.match(devices, /export async function persistPushTokenAndVerify\(/);
});

test('I2: audit clear reports truncation; UI warns and refetches instead of zeroing', async () => {
  let calls = 0;
  const cappedDb: any = {
    prepare: () => ({
      bind: () => ({
        run: async () => { calls += 1; return { meta: { changes: 5000 } }; },
      }),
    }),
  };
  const capped = await clearAuditLogsWithStatus(cappedDb);
  assert.equal(capped.deleted, AUDIT_DELETE_MAX_BATCHES_PER_CALL * 5000);
  assert.equal(capped.truncated, true);
  assert.equal(calls, AUDIT_DELETE_MAX_BATCHES_PER_CALL);

  const drainedDb: any = {
    prepare: () => ({
      bind: () => ({ run: async () => ({ meta: { changes: 3 } }) }),
    }),
  };
  assert.deepEqual(await clearAuditLogsWithStatus(drainedDb),
    { deleted: 3, truncated: false });

  const admin = read('src/handlers/admin.ts');
  assert.match(admin, /const \{ deleted, truncated \} = await clearAuditLogsWithStatus\(env\.DB\);/);
  assert.match(admin, /jsonResponse\(\{ object: 'auditLogClear', deleted, truncated \}\)/);

  const page = read('webapp/src/components/LogCenterPage.tsx');
  assert.match(page, /clearResult\.truncated/);
  assert.match(page, /onNotify\('warning', t\('txt_logs_clear_truncated'\)\);\s*void load\(0\);/);

  for (const locale of ['de', 'en', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv', 'zh-CN', 'zh-TW']) {
    const text = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    assert.match(text, /"txt_logs_clear_truncated": "[^"]+",/, locale);
  }
});

test('I3: admin sensitive reads and retrieve-keys leave sampled audit', () => {
  const admin = read('src/handlers/admin.ts');
  for (const action of [
    'admin.users.list',
    'admin.audit.list',
    'admin.audit.settings.read',
    'admin.invites.list',
  ]) {
    assert.match(admin, new RegExp(`auditAdminSensitiveRead\\(env, actorUser, '${action.replaceAll('.', '\\.')}'`), action);
  }
  // Metadata is request metadata only.
  assert.match(admin, /metadata: auditRequestMetadata\(request\),\s*\}, `\$\{action\}:\$\{actorUser\.id\}`\);/);

  const devices = read('src/handlers/devices.ts');
  assert.match(devices, /action: 'device\.keys\.retrieve',/);
  assert.match(devices, /metadata: auditRequestMetadata\(request\),\s*\}, `device\.keys\.retrieve:\$\{userId\}:\$\{normalized\}`\);/);
});

test('J2: login passkey create and key-set update bump the user revision', () => {
  const handler = read('src/handlers/account-passkeys.ts');
  assert.match(handler, /async function bumpRevisionAfterLoginPasskeyChange\(/);
  assert.match(handler, /await storage\.updateRevisionDate\(userId\);/);
  const bumps = handler.match(/await bumpRevisionAfterLoginPasskeyChange\(storage, userId\);/g);
  assert.equal(bumps?.length, 2);
  assert.match(handler, /await bumpRevisionAfterLoginPasskeyChange\(storage, userId\);\s*await safeWriteAuditEvent\(env, \{\s*actorUserId: userId,\s*action: 'account\.passkey\.create',/);
  assert.match(handler, /await bumpRevisionAfterLoginPasskeyChange\(storage, userId\);\s*await safeWriteAuditEvent\(env, \{\s*actorUserId: userId,\s*action: 'account\.passkey\.encryption\.enable',/);
});

test('J3: new-device and passkey-challenge 429s carry Retry-After', () => {
  const devices = read('src/handlers/devices.ts');
  assert.match(devices, /response\.headers\.set\(\s*'Retry-After', String\(allowance\.retryAfterSeconds \|\| 3600\)\);/);

  const handler = read('src/handlers/account-passkeys.ts');
  assert.match(handler, /function challengeTooManyResponse\(\): Response \{\s*const response = errorResponse\(\s*'Too many passkey challenges in flight\. Try again shortly\.', 429\);\s*response\.headers\.set\('Retry-After', '60'\);/);
  const sites = handler.match(/challengeTooManyResponse\(\)/g);
  // Definition plus the four challenge-issuance call sites.
  assert.equal(sites?.length, 5);
  assert.doesNotMatch(handler, /errorResponse\('Too many passkey challenges in flight[^)]*, 429\)(?!;)/);
});
