import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validateRecoveryPassphrase } from '../src/crypto/backup-v4/passphrase-policy';
import { handleRequest } from '../src/router';
import type { Env } from '../src/types';
import { createAccountSignatures } from '../webapp/src/lib/account-signatures';
import { isAccountAnchorPinError, verifyProfileAccountKeys } from '../webapp/src/lib/api/auth';
import { bytesToBase64, createXaesKey } from '../webapp/src/lib/crypto';
import {
  validateExportPasswordStrength,
  validateMasterPasswordStrength,
} from '../webapp/src/lib/password-security';

// deep125040 batch C (trust anchor + passphrase gates):
// 1. Medium: the account-anchor pin lookup only recognised a pin
//    whose recorded profileId matched the presented id, so a server
//    swapping BOTH the account id and the anchor landed in a fresh
//    pin slot and silently TOFU re-pinned. With no exact match, any
//    existing pin is now the comparison anchor: the change-confirm
//    / stripped-anchor-reject flow takes over. A legitimate account
//    switch costs one confirmation, then each account matches its
//    own slot exactly.
// 2. Low: the exactly periodic "Abcd123!Abcd123!" cleared the
//    master-password, export-password and recovery-passphrase
//    creation gates. All three now reject an exact period
//    (period <= length/2, truncated final repeat included).
//    Creation/setting only — verification paths never call these
//    validators, so existing periodic passwords keep working.
// 3. Low: reused server secrets (e.g. ACCOUNT_ENCRYPTION_KEY set
//    equal to JWT_SECRET after setup) produced no runtime signal.
//    The router warns once per isolate and keeps serving.

const read = (path: string) =>
  readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// ---- 1. anchor pin fallback ----

const localEntries = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  configurable: true,
  value: {
    getItem: (name: string) => localEntries.get(name) ?? null,
    setItem: (name: string, value: string) => localEntries.set(name, value),
    removeItem: (name: string) => localEntries.delete(name),
    key: (index: number) => [...localEntries.keys()][index] ?? null,
    get length() { return localEntries.size; },
  },
});

const PIN_PREFIX = 'bitkey.web.account-anchor-pin.v1:';

async function anchorProfile(seed: number, id: string, email = `${id}@example.test`) {
  const publicKeyBytes = new Uint8Array(64).fill(seed);
  const signatures = await createAccountSignatures(publicKeyBytes, createXaesKey());
  return {
    id, email, name: 'Pin', key: 'key', role: 'admin',
    accountKeys: {
      publicKeyEncryptionKeyPair: {
        publicKey: bytesToBase64(publicKeyBytes),
        signedPublicKey: signatures.signedPublicKey,
      },
      signatureKeyPair: { verifyingKey: signatures.verifyingKey },
      securityState: { securityState: signatures.securityState },
    },
  } as any;
}

function installConfirm(ctx: test.TestContext, answer: { value: boolean }) {
  const old = Object.getOwnPropertyDescriptor(globalThis, 'confirm');
  ctx.after(() => {
    if (old) Object.defineProperty(globalThis, 'confirm', old);
    else delete (globalThis as any).confirm;
  });
  const state = { calls: 0 };
  Object.defineProperty(globalThis, 'confirm', {
    configurable: true,
    value: () => { state.calls += 1; return answer.value; },
  });
  return state;
}

test('deep125040: swapped id + swapped anchor prompts instead of silent TOFU', async (ctx) => {
  localEntries.clear();
  const answer = { value: false };
  const confirm = installConfirm(ctx, answer);

  const original = await anchorProfile(1, 'user-a');
  await verifyProfileAccountKeys(original);
  assert.equal(confirm.calls, 0, 'first pin on a fresh browser still TOFUs');
  assert.ok(localEntries.has(`${PIN_PREFIX}id:user-a`));

  // Server swaps the account id AND the whole anchor: previously a
  // fresh slot, silently re-pinned. Now the existing pin is the
  // comparison anchor and refusal blocks the login.
  const swapped = await anchorProfile(2, 'user-b');
  await assert.rejects(verifyProfileAccountKeys(swapped), (error: unknown) => {
    assert.ok(isAccountAnchorPinError(error));
    assert.match((error as Error).message, /not confirmed/i);
    return true;
  });
  assert.equal(confirm.calls, 1, 'swapped anchor prompts');
  assert.ok(!localEntries.has(`${PIN_PREFIX}id:user-b`),
    'refused anchor is not pinned');
  assert.ok(localEntries.has(`${PIN_PREFIX}id:user-a`), 'original pin untouched');

  // Stripped anchor under a new id is a downgrade, not a fresh
  // legacy account, while any pin exists on this browser.
  const stripped = { ...swapped, accountKeys: null };
  await assert.rejects(verifyProfileAccountKeys(stripped), (error: unknown) => {
    assert.ok(isAccountAnchorPinError(error));
    assert.match((error as Error).message, /downgrade/i);
    return true;
  });
  assert.equal(confirm.calls, 1, 'stripped anchor rejects without prompting');

  // Legitimate account switch: one confirmation, then both
  // accounts match their own slots with no further prompt.
  answer.value = true;
  await verifyProfileAccountKeys(swapped);
  assert.equal(confirm.calls, 2, 'legitimate switch costs one confirmation');
  assert.ok(localEntries.has(`${PIN_PREFIX}id:user-b`));
  await verifyProfileAccountKeys(original);
  await verifyProfileAccountKeys(swapped);
  assert.equal(confirm.calls, 2, 'exact slot matches never prompt');
});

test('deep125040: legacy email-slot pin for this account still migrates first', async (ctx) => {
  localEntries.clear();
  const confirm = installConfirm(ctx, { value: false });

  const other = await anchorProfile(1, 'user-a');
  await verifyProfileAccountKeys(other);

  // Older build pinned user-c under its email slot; the exact
  // profileId match must win over the foreign-pin fallback, so the
  // upgrade migrates silently instead of prompting.
  const legacy = await anchorProfile(3, 'user-c');
  localEntries.set(
    PIN_PREFIX + encodeURIComponent('user-c@example.test'),
    JSON.stringify({
      profileId: 'user-c',
      publicKey: legacy.accountKeys.publicKeyEncryptionKeyPair.publicKey,
      verifyingKey: legacy.accountKeys.signatureKeyPair.verifyingKey,
    }),
  );
  await verifyProfileAccountKeys(legacy);
  assert.equal(confirm.calls, 0, 'matching legacy pin migrates without a prompt');
  assert.ok(localEntries.has(`${PIN_PREFIX}id:user-c`), 'migrated to the id slot');
  assert.ok(!localEntries.has(PIN_PREFIX + encodeURIComponent('user-c@example.test')),
    'legacy slot removed after migration');
});

// ---- 2. periodic passphrase gates ----

test('deep125040: periodic passwords fail all three creation gates', () => {
  // The reported example, exact double repeat.
  assert.equal(validateMasterPasswordStrength('Abcd123!Abcd123!'),
    'txt_master_password_too_predictable');
  assert.equal(validateExportPasswordStrength('Abcd123!Abcd123!'),
    'txt_export_password_too_weak');
  assert.match(validateRecoveryPassphrase('Abcd123!Abcd123!') || '',
    /repeated pattern/);

  // Truncated final repeat still counts (period <= length/2).
  assert.equal(validateMasterPasswordStrength('Abcd123!Abcd123!Ab'),
    'txt_master_password_too_predictable');
  assert.equal(validateMasterPasswordStrength('Abc123!Abc123!Ab'),
    'txt_master_password_too_predictable');
  assert.equal(validateExportPasswordStrength('Abcd123!Abcd123!A'),
    'txt_export_password_too_weak');
  assert.match(validateRecoveryPassphrase('Abc123!Abc123!Ab') || '',
    /repeated pattern/);

  // Near misses and strong values still pass: one changed
  // character breaks the period, and a repeat whose period is
  // more than half the length is not periodic by this rule.
  assert.equal(validateMasterPasswordStrength('Abcd123!Abcd124!'), null);
  assert.equal(validateMasterPasswordStrength('Tr7!vQ9#zLmP2xKd'), null);
  assert.equal(validateExportPasswordStrength('Abcd123!Abcd124!'), null);
  assert.equal(validateExportPasswordStrength('Abcd123!Abcd12'), null);
  // deep127440 A4: one deviation from the period no longer passes.
  assert.match(validateRecoveryPassphrase('Abcd123!Abcd124!') || '',
    /repeated pattern/);
  assert.equal(validateRecoveryPassphrase('Correct-Horse-Battery-42'), null);
});

test('deep125040: periodic check is creation-only, verification untouched', () => {
  // The recovery policy runs where a recovery file is created,
  // never where one is opened: private-key-file.ts calls it once
  // (encrypt side), and the decrypt side does not reference it.
  const priv = read('src/crypto/backup-v4/private-key-file.ts');
  assert.equal(priv.match(/validateRecoveryPassphrase\(/g)?.length, 1);
  const decryptSide = priv.slice(priv.indexOf('decryptHybridPrivateKeyFile'));
  assert.doesNotMatch(decryptSide, /validateRecoveryPassphrase/);
});

// ---- 3. reused server secrets warn once, service continues ----

test('deep125040: router warns once per isolate on reused server secrets', async (ctx) => {
  const warnings: string[] = [];
  const originalWarn = console.warn;
  console.warn = (...args: unknown[]) => { warnings.push(args.join(' ')); };
  ctx.after(() => { console.warn = originalWarn; });

  const sharedBytes = Buffer.from(
    Array.from({ length: 32 }, (_, i) => (i * 37 + 11) % 256));
  const distinctBytes = Buffer.from(
    Array.from({ length: 32 }, (_, i) => (i * 53 + 7) % 256));
  const call = (env: Partial<Env>) => handleRequest(
    new Request('https://vault.example.test/api/config'),
    env as Env,
  );
  const reuseWarnings = () =>
    warnings.filter((line) => /share the same value/.test(line)).length;

  const distinct = await call({
    JWT_SECRET: sharedBytes.toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: distinctBytes.toString('base64'),
  });
  assert.equal(distinct.status, 200);
  assert.equal(reuseWarnings(), 0, 'distinct secrets do not warn');

  // Same bytes in a different encoding still count as reuse, the
  // request is still served, and the warning fires only once.
  const reused = {
    JWT_SECRET: sharedBytes.toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: sharedBytes.toString('hex'),
  };
  assert.equal((await call(reused)).status, 200, 'reuse warns, never refuses');
  assert.equal(reuseWarnings(), 1);
  assert.equal((await call(reused)).status, 200);
  assert.equal(reuseWarnings(), 1, 'once per isolate');
});
