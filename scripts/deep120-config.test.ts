import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { isKnownDummySecret, knownDummyServerSecretName } from '../src/config/known-dummy-secrets';
import { deleteBlobObject, getBlobObject, hasDualBlobStorage, putBlobObject } from '../src/services/blob-store';
import { isBackendRequestPath, isWebVaultHidden } from '../src/web-vault-visibility';
import { isTotpEnabled, isTotpSecretStrongEnough, totpSecretByteLength } from '../src/utils/totp';
import { copyTextToClipboard } from '../webapp/src/lib/clipboard';
import { bumpLockGeneration, getLockGeneration } from '../webapp/src/lib/lock-generation';
import type { Env } from '../src/types';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// --- (22) public dummy secrets are rejected fail-closed ---

test('22: known dummy/placeholder secret shapes are detected', () => {
  assert.equal(isKnownDummySecret('replace-with-a-local-random-string-value'), true);
  assert.equal(isKnownDummySecret('CHANGE-ME-generate-a-random-value'), true);
  // Base64 32-byte key whose plaintext is a labelled dummy (old example shape).
  const dummyKey = Buffer.from('LOCAL-DEV-ONLY-account-key-000000').toString('base64');
  assert.equal(isKnownDummySecret(dummyKey), true);
  const realKey = Buffer.from(new Uint8Array(32).map((_, i) => i * 7 + 1)).toString('base64');
  assert.equal(isKnownDummySecret(realKey), false);
  assert.equal(isKnownDummySecret(''), false);
  assert.equal(isKnownDummySecret(undefined), false);
});

test('22: every secret placeholder in .dev.vars.example is rejected', () => {
  const example = read('.dev.vars.example');
  for (const name of ['JWT_SECRET', 'ACCOUNT_ENCRYPTION_KEY', 'BACKUP_SETTINGS_ENCRYPTION_KEY', 'ADMIN_SETUP_KEY']) {
    const match = example.match(new RegExp(`^#?\\s*${name}=(.+)$`, 'm'));
    assert.ok(match, `${name} present in example`);
    assert.equal(isKnownDummySecret(match[1].trim()), true, `${name} placeholder must be rejected`);
  }
  const env = { JWT_SECRET: 'x'.repeat(40), ACCOUNT_ENCRYPTION_KEY: 'CHANGE-ME' } as Env;
  assert.equal(knownDummyServerSecretName(env), 'ACCOUNT_ENCRYPTION_KEY');
  // Router wires the guard into the request path (fail-closed 500).
  assert.match(read('src/router.ts'), /knownDummyServerSecretName\(env\)/);
});

// --- (23) KV+R2 dual binding ---

function fakeDualEnv() {
  const r2 = new Map<string, { body: string; size: number }>();
  const kv = new Map<string, { value: ArrayBuffer; metadata: unknown }>();
  const env = {
    ATTACHMENTS: {
      async get(key: string) {
        const hit = r2.get(key);
        return hit ? { body: new Response(hit.body).body, size: hit.size, httpMetadata: {} } : null;
      },
      async put(key: string, value: string) { r2.set(key, { body: value, size: value.length }); },
      async delete(key: string) { r2.delete(key); },
    },
    ATTACHMENTS_KV: {
      async getWithMetadata(key: string) {
        const hit = kv.get(key);
        return hit ? { value: hit.value, metadata: hit.metadata } : { value: null, metadata: null };
      },
      async put(key: string, value: string, opts: { metadata: unknown }) {
        kv.set(key, { value: new TextEncoder().encode(value).buffer as ArrayBuffer, metadata: opts.metadata });
      },
      async delete(key: string) { kv.delete(key); },
    },
  } as unknown as Env;
  return { env, r2, kv };
}

test('23: dual-bound reads fall back to KV, writes go to R2, deletes cover both', async () => {
  const { env, r2, kv } = fakeDualEnv();
  assert.equal(hasDualBlobStorage(env), true);
  // Pre-migration object only in KV stays visible.
  kv.set('c/a', { value: new TextEncoder().encode('old').buffer as ArrayBuffer, metadata: { size: 3 } });
  const old = await getBlobObject(env, 'c/a');
  assert.equal(await new Response(old!.body).text(), 'old');
  // New write lands in R2 only and shadows the KV copy.
  await putBlobObject(env, 'c/a', 'new!', { size: 4 });
  assert.equal(r2.get('c/a')?.body, 'new!');
  assert.equal(await new Response((await getBlobObject(env, 'c/a'))!.body).text(), 'new!');
  // Delete removes both copies; the KV copy must not resurrect.
  await deleteBlobObject(env, 'c/a');
  assert.equal(r2.has('c/a'), false);
  assert.equal(kv.has('c/a'), false);
  assert.equal(await getBlobObject(env, 'c/a'), null);
});

// --- (30) HIDE_WEB_VAULT must not break official-client Passkey connector ---

test('30: connector pages/scripts are backend paths, web vault UI is not', () => {
  for (const name of ['webauthn-connector', 'webauthn-fallback-connector', 'webauthn-mobile-connector']) {
    assert.equal(isBackendRequestPath(`/${name}.html`), true, name);
    assert.equal(isBackendRequestPath(`/${name}.js`), true, name);
  }
  assert.equal(isBackendRequestPath('/'), false);
  assert.equal(isBackendRequestPath('/vault'), false);
  assert.equal(isWebVaultHidden({ HIDE_WEB_VAULT: '1' } as Env), true);
});

// --- (31) CSV formula neutralization: secret cells stay exact (doc claim scope) ---

test('31: CSV escape exempts password/TOTP columns, neutralizes the rest', () => {
  const source = read('webapp/src/lib/export-formats.ts');
  assert.match(source, /CSV_EXACT_SECRET_COLUMNS = new Set\(\[9, 10\]\)/);
  assert.match(source, /escapeCsvCell\(cell, CSV_EXACT_SECRET_COLUMNS\.has\(index\)\)/);
});

// --- (32) lock-generation gate on async Send/invite clipboard writes ---

test('32: stale lock generation drops the copy before writing', async () => {
  const writes: string[] = [];
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { clipboard: { writeText: async (t: string) => { writes.push(t); }, readText: async () => writes.at(-1) ?? '' } },
  });
  const generationAtActionStart = getLockGeneration();
  bumpLockGeneration(); // vault locked while the async action was in flight
  assert.equal(
    await copyTextToClipboard('https://vault.example/send#key', { notify: false, lockGeneration: generationAtActionStart }),
    false,
  );
  assert.deepEqual(writes, []);
  // A copy started in the current generation still works.
  assert.equal(
    await copyTextToClipboard('https://vault.example/send#key', { notify: false, clearAfterMs: 0, lockGeneration: getLockGeneration() }),
    true,
  );
  assert.deepEqual(writes, ['https://vault.example/send#key']);
  // Send create/update and invite creation capture + pass the generation.
  const sendActions = read('webapp/src/hooks/useVaultSendActions.ts');
  assert.equal(sendActions.match(/copyTextToClipboard\(shareUrl, \{ notify: false, lockGeneration \}\)/g)?.length, 2);
  assert.match(read('webapp/src/hooks/useAdminActions.ts'), /copyTextToClipboard\(invite\.inviteLink, \{[^}]*lockGeneration[^}]*\}\)/);
});

// --- (33) TOTP enrollment entropy floor ---

test('33: enrollment requires >=10 secret bytes (16 base32 chars); legacy verify unchanged', () => {
  assert.equal(totpSecretByteLength('JBSWY3DPEHPK3PXP'), 10); // common 16-char secret
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PXP'), true);
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PX'), false); // 15 chars -> 9 bytes
  assert.equal(isTotpSecretStrongEnough('JBSWY3DP'), false); // 8 chars -> 5 bytes
  assert.equal(isTotpSecretStrongEnough(''), false);
  assert.equal(isTotpSecretStrongEnough('not base32 !!'), false);
  // Existing short secrets still count as enabled (login/disable path).
  assert.equal(isTotpEnabled('JBSWY3DP'), true);
  // Both enrollment handlers gate on the floor.
  const accounts = read('src/handlers/accounts.ts');
  assert.equal(accounts.match(/isTotpSecretStrongEnough\(/g)?.length, 2);
});
