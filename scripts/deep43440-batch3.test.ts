import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { Encoder } from 'cbor-x';
import { validateCipherEncryptedFieldsForCompatibility } from '../src/handlers/ciphers';
import { openAccountSecret, sealAccountSecret } from '../src/services/account-secret-crypto';
import { exportPublicKey, importPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import {
  isCanonicalBase64,
  isCanonicalBase64Segment,
  isCanonicalEncString,
} from '../src/utils/canonical-base64';
import { isTotpSecretStrongEnough } from '../src/utils/totp';
import {
  createAccountSignatures,
  verifyAccountPublicKey,
} from '../webapp/src/lib/account-signatures';
import {
  buildAccountPasskeyPrfKeySetFromPrfKey,
  unlockVaultKeyWithAccountPasskeyPrf,
} from '../webapp/src/lib/account-passkeys';
import { bytesToBase64, createXaesKey } from '../webapp/src/lib/crypto';
// @ts-expect-error plain .mjs validator without types
import {
  compareWranglerConfigs,
  validateDomainSync,
  validateLockfileTopLevel,
} from './validate-supply-chain.mjs';

// deep43440 batch 3 (frontend / supply chain / crypto / docs).
// No URL or domain substring includes anywhere below: exact
// equality, regexes and Sets only.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');

// ---------- F frontend (structure; behavior where reachable) ----------

test('F1 SW cacheFirst degrades to network when caches fail', () => {
  const src = read('webapp/vite.config.ts');
  const start = src.indexOf('async function cacheFirst');
  assert.ok(start > 0);
  const body = src.slice(start, start + 3200);
  assert.match(body, /try \{/);
  assert.match(body, /catch \{/);
  assert.match(body, /catch \{ shellCache = null; \}/);
  assert.match(body, /catch \{ runtimeCache = null; \}/);
  assert.match(body, /fetch\(/);
});

test('F2 first controllerchange is silent, later takeover notifies', () => {
  const src = read('webapp/src/lib/pwa.ts');
  assert.match(src, /let hadController/);
  assert.match(src, /hadController = true/);
});

test('F3 offline shell falls back across caches with shell validation', () => {
  const src = read('webapp/vite.config.ts');
  assert.match(src, /for \(const key of \['\/', '\/index\.html'\]\)/);
  assert.match(src, /caches\.match\(key\)/);
  assert.match(src, /isShellResponse\(cached/);
});

test('F4 Escape handlers guard IME composition', () => {
  for (const file of [
    'webapp/src/components/ConfirmDialog.tsx',
    'webapp/src/components/VaultPage.tsx',
    'webapp/src/components/vault/VaultListPanel.tsx',
  ]) {
    assert.match(read(file), /isComposing/, file);
  }
});

test('F5 ToastHost list has no aria-live, items keep role only', () => {
  const src = read('webapp/src/components/ToastHost.tsx');
  assert.doesNotMatch(src, /aria-live=/);
  assert.match(src, /role=\{toast\.type === 'error' \? 'alert' : 'status'\}/);
});

test('F6 menu selection returns focus to the trigger (create excepted)', () => {
  assert.match(read('webapp/src/components/vault/VaultListPanel.tsx'), /data-mobile-filter-trigger/);
  const page = read('webapp/src/components/VaultPage.tsx');
  assert.match(page, /handleSelectSortMode/);
  assert.match(page, /sortMenuRef\.current\?\.querySelector\('button'\)\?\.focus\(\)|sortMenuRef\.current.*focus\(\)/s);
});

test('F7 list checkbox labels and aria-current on selected rows', () => {
  const panel = read('webapp/src/components/vault/VaultListPanel.tsx');
  assert.match(panel, /aria-label=\{t\('txt_select_device_name', \{ name: props\.cipher\.decName \|\| t\('txt_no_name'\) \}\)\}/);
  assert.match(panel, /<button type=\"button\" className=\"row-main\" aria-current=\{props\.selected \? 'true' : undefined\}/);
  const sends = read('webapp/src/components/SendsPage.tsx');
  assert.match(sends, /aria-current=/);
  assert.match(sends, /aria-label=\{t\('txt_select_device_name', \{ name: send\.decName \|\| t\('txt_no_name'\) \}\)\}/);
});

test('F8 ancestorRequiresClick covers http ancestors too', async () => {
  const mod = await import(new URL('../webapp/public/webauthn-connector.js', import.meta.url).href);
  const origin = 'https://vault.example.test';
  assert.equal(mod.ancestorRequiresClick(['http://evil.example.test'], origin), true);
  assert.equal(mod.ancestorRequiresClick(['https://evil.example.test'], origin), true);
  assert.equal(mod.ancestorRequiresClick([origin], origin), false);
});

test('F9 kdf worker messageerror + postMessage failure clears pending', () => {
  const src = read('webapp/src/lib/kdf.ts');
  assert.match(src, /messageerror/);
  assert.match(src, /failWorker/);
  assert.match(src, /postMessage/);
  assert.match(src, /clearTimeout/);
});

test('F10 App scroll activity listener is passive + capture', () => {
  const src = read('webapp/src/App.tsx');
  assert.match(src, /'scroll'[^;]*passive: true[^;]*capture: true/s);
  assert.match(src, /removeEventListener\('scroll'[^;]*capture: true/s);
});

test('F11 VaultDetailView copy/show labels name the field, existing keys', () => {
  const src = read('webapp/src/components/vault/VaultDetailView.tsx');
  const labels = src.match(/aria-label=\{`[^`]*\}`\}/g) || [];
  assert.ok(labels.length >= 8, `field-named labels: ${labels.length}`);
});

// ---------- G supply chain ----------

test('G1 public walk checks every path segment and rejects non-files', () => {
  const src = read('webapp/vite.config.ts');
  assert.match(src, /isFile\(\)/);
  assert.match(src, /secret|SECRET/);
});

test('G2 template pair pins main/build/assets known values', () => {
  const kv = read('wrangler.kv.toml');
  const plain = read('wrangler.toml');
  const opts = { warnings: [], compareRoutes: true, templatePair: true };
  assert.deepEqual(compareWranglerConfigs(kv, plain, 'wrangler.toml', opts), []);
  const drifted = plain.replace('main = "src/index.ts"', 'main = "src/evil.ts"');
  assert.notEqual(drifted, plain);
  assert.ok(compareWranglerConfigs(kv, drifted, 'wrangler.toml', opts).length > 0);
  const driftedAssets = plain.replace('html_handling = "none"', 'html_handling = "auto-trailing-slash"');
  assert.ok(compareWranglerConfigs(kv, driftedAssets, 'wrangler.toml', opts).length > 0);
});

test('G3 duplicate D1/DO/migration identity blocks are refused', () => {
  const kv = read('wrangler.kv.toml');
  const dup = `${kv}\n[[d1_databases]]\nbinding = "DB"\ndatabase_name = "again"\n`;
  const problems = compareWranglerConfigs(kv, dup, 'wrangler.my.toml', { warnings: [] });
  assert.ok(problems.some((p: string) => /duplicate/i.test(p)), problems.join('\n'));
});

test('G4 pinned ID formats: UUID, KV 32hex, zone_id 32hex', () => {
  const kv = read('wrangler.kv.toml');
  const badZone = `${kv}\n[[routes]]\npattern = "vault.example.com"\ncustom_domain = true\nzone_id = "not-a-zone-id"\n`;
  const problems = compareWranglerConfigs(kv, badZone, 'wrangler.my.toml', { warnings: [] });
  assert.ok(problems.some((p: string) => /zone_id/.test(p)), problems.join('\n'));
  const src = read('scripts/validate-supply-chain.mjs');
  assert.match(src, /database_id/);
  assert.match(src, /preview_database_id/);
  assert.match(src, /\[0-9a-fA-F\]\{32\}/);
});

test('G5 ensure-kv table headers tolerate spaces', () => {
  const src = read('scripts/ensure-kv.cjs');
  assert.match(src, /kv_namespaces/);
  assert.match(src, /\\s\*\\\[\\\[\\s\*kv_namespaces\\s\*\\\]\]|\\\[\\\[\\s\*kv_namespaces/);
});

test('G6 lockfile top level is exactly five keys, v3, name/version match', () => {
  const pkg = { name: 'bitkey', version: '1.2.3' };
  const good = {
    name: 'bitkey', version: '1.2.3', lockfileVersion: 3, requires: true, packages: {},
  };
  assert.deepEqual(validateLockfileTopLevel(good, pkg), []);
  assert.ok(validateLockfileTopLevel({ ...good, extra: 1 }, pkg).length > 0);
  assert.ok(validateLockfileTopLevel({ ...good, lockfileVersion: 2 }, pkg).length > 0);
  assert.ok(validateLockfileTopLevel({ ...good, version: '9.9.9' }, pkg).length > 0);
  const { requires: _dropped, ...missing } = good;
  assert.ok(validateLockfileTopLevel(missing, pkg).length > 0);
});

test('G7 gitignore credential/export shapes + MUST_IGNORE anchors + fs.deny', () => {
  const ignore = read('.gitignore');
  for (const pattern of [
    '*credential*.yaml', '*token*.yml', '*auth*.ini', '*session*.toml',
    '*cookies*.yaml', 'api-key.json', 'api_key.json', 'backup*.gz',
    'export*.gz', 'vault*.gz',
  ]) {
    assert.ok(new Set(ignore.split('\n').map((l) => l.trim())).has(pattern), pattern);
  }
  const validator = read('scripts/validate-supply-chain.mjs');
  for (const anchor of ['credentials.yaml', 'api-key.json', 'backup.gz']) {
    assert.match(validator, new RegExp(`'${anchor.replace('.', '\\.')}'`));
  }
  assert.match(read('webapp/vite.config.ts'), /api-key\.json/);
});

test('G8 workflows pin actions to 40hex, docker to digest, no dangerous triggers', () => {
  const dir = new URL('../.github/workflows/', import.meta.url);
  const files = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
  assert.ok(files.length >= 3);
  for (const file of files) {
    const src = readFileSync(new URL(file, dir), 'utf8');
    assert.doesNotMatch(src, /pull_request_target/, file);
    assert.doesNotMatch(src, /write-all/, file);
    for (const line of src.replace(/\\\n\s*/g, ' ').split('\n')) {
      if (line.trim().startsWith('#')) continue;
      const uses = /^\s*-?\s*uses:\s*(\S+)/.exec(line);
      if (uses) {
        const hashAt = uses[1].indexOf('#');
        const value = hashAt >= 0 ? uses[1].slice(0, hashAt) : uses[1];
        assert.ok(
          value.startsWith('./') || /@[0-9a-f]{40}$/.test(value),
          `${file}: uses ${value}`,
        );
      }
      // Every digest reference is a full sha256, and a docker run
      // (continuations already joined) carries one for its image.
      for (const digest of line.matchAll(/@sha256:([0-9a-zA-Z]+)/g)) {
        assert.match(digest[1], /^[0-9a-f]{64}$/, `${file}: ${line.trim()}`);
      }
      if (/docker\s+run\s/.test(line)) {
        assert.match(line, /[\w./-]+@sha256:[0-9a-f]{64}(\s|$)/, `${file}: ${line.trim()}`);
      }
      const image = /(?:image|container):\s*(\S+)/.exec(line);
      if (image && !image[1].startsWith('$')) {
        assert.match(image[1], /@sha256:[0-9a-f]{64}$/, `${file}: ${line.trim()}`);
      }
    }
  }
});

test('G9 i18n-validate enforces the three-way locale set equality', () => {
  const src = read('scripts/i18n-validate.cjs');
  assert.match(src, /AVAILABLE_LOCALES/);
  assert.match(src, /localeSetErrors/);
});

test('G10 recovery entry compares realpaths, not a suffix', () => {
  const src = read('scripts/bitkey-recovery.ts');
  assert.match(src, /realpathSync\(process\.argv\[1\]\)/);
  assert.doesNotMatch(src, /endsWith\('bitkey-recovery\.ts'\)/);
});

test('G11 domain meta sourceUrls are exactly the two upstream files', () => {
  const rules = JSON.parse(read('src/static/global_domains.bitwarden.json'));
  const meta = JSON.parse(read('src/static/global_domains.bitwarden.meta.json'));
  assert.deepEqual(validateDomainSync(rules, meta), []);
  const extra = {
    ...meta,
    sourceUrls: [...(meta.sourceUrls || []), 'https://raw.githubusercontent.com/bitwarden/server/main/evil.cs'],
  };
  assert.ok(validateDomainSync(rules, extra).length > 0);
  const traversal = {
    ...meta,
    sourceUrls: (meta.sourceUrls || []).map((u: string) => u.replace('/src/', '/../src/')),
  };
  assert.ok(validateDomainSync(rules, traversal).length > 0);
});

// ---------- H crypto / docs ----------

test('H1 seal refuses a low-entropy ACCOUNT key, open still reads', async () => {
  const weak = b64(new Uint8Array(32)); // all-zero key, 2 distinct chars
  await assert.rejects(
    sealAccountSecret('totp-secret', weak, 'user-1', 'totp_secret'),
    /low entropy/i,
  );
  // Hand-seal under the weak key in the stored format; reading it
  // back must keep working so existing secrets stay readable.
  const key = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, ['encrypt']);
  const iv = new Uint8Array(12).fill(7);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('user-1:totp_secret') },
    key,
    new TextEncoder().encode('totp-secret'),
  ));
  const stored = `aesgcm:v1:${b64(iv)}:${b64(ct)}`;
  assert.equal(await openAccountSecret(stored, weak, 'user-1', 'totp_secret'), 'totp-secret');
  // A normal random key seals and opens.
  const strong = b64(crypto.getRandomValues(new Uint8Array(32)));
  const sealed = await sealAccountSecret('totp-secret', strong, 'user-1', 'totp_secret');
  assert.equal(await openAccountSecret(sealed, strong, 'user-1', 'totp_secret'), 'totp-secret');
  // JWT low diversity warns only (router structure).
  const router = read('src/router.ts');
  assert.match(router, /jwtLowDiversityWarned/);
  assert.match(router, /console\.warn/);
});

test('H2 canonical base64 helpers reject alternate spellings', () => {
  assert.equal(isCanonicalBase64('QUJD'), true); // ABC
  assert.equal(isCanonicalBase64('QQ=='), true); // A
  assert.equal(isCanonicalBase64('QR=='), false); // nonzero trailing bits
  assert.equal(isCanonicalBase64('QUI='), true); // AB
  assert.equal(isCanonicalBase64('QUJ='), false); // nonzero trailing bits
  assert.equal(isCanonicalBase64('QQ'), false); // missing padding (strict form)
  assert.equal(isCanonicalBase64Segment('QQ'), true); // unpadded segment ok
  assert.equal(isCanonicalBase64Segment('-_8'), true); // url alphabet
  assert.equal(isCanonicalBase64Segment('+/8'), true); // standard alphabet
  assert.equal(isCanonicalBase64Segment('-/8'), false); // mixed alphabets
  assert.equal(isCanonicalBase64Segment('Q'), false); // impossible length
  assert.equal(isCanonicalEncString('2.aaaa|bbbb|cccc'), true);
  assert.equal(isCanonicalEncString('2.abc|def|ghi'), false);
  assert.equal(isCanonicalEncString('7.QUJD'), true);
  assert.equal(isCanonicalEncString('7.QR=='), false);
});

test('H2 cipher write validation rejects non-canonical EncStrings', () => {
  const base: any = {
    id: 'c1', type: 1, name: '2.aaaa|bbbb|cccc', notes: null, favorite: false,
    reprompt: 0, login: null, card: null, identity: null, secureNote: null,
    sshKey: null, fields: null, passwordHistory: null, attachments: null,
    folderId: null, organizationId: null, collectionIds: null, key: null,
    deletedAt: null, archivedAt: null, creationDate: null, revisionDate: null,
  };
  assert.equal(validateCipherEncryptedFieldsForCompatibility(base), null);
  const bad = { ...base, name: '2.abc|def|ghi' };
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(bad) || '',
    /canonical base64/,
  );
  // Write-path wiring for the other surfaces (structure).
  for (const file of [
    'src/handlers/accounts.ts',
    'src/handlers/account-passkeys.ts',
    'src/handlers/folders.ts',
    'src/handlers/sends-private.ts',
    'src/handlers/attachments.ts',
    'src/handlers/import.ts',
  ]) {
    assert.match(read(file), /isCanonical(EncString|Base64)/, file);
  }
});

test('H2 cipher update echo exemption keeps legacy items editable', () => {
  const legacy = '2.abc|def|ghi'; // non-canonical trailing bits
  const stored: any = {
    id: 'c1', type: 1, name: legacy, notes: null, favorite: false,
    reprompt: 0, login: { username: legacy, password: '2.aaaa|bbbb|cccc' },
    card: null, identity: null, secureNote: null, sshKey: null,
    fields: null, passwordHistory: null, attachments: null,
    folderId: null, key: null,
  };
  // Editing another field while echoing the legacy values verbatim
  // (name + username, two stored occurrences) passes.
  const edited = {
    ...stored, favorite: true,
    login: { username: legacy, password: '2.dddd|eeee|ffff' },
  };
  assert.equal(
    validateCipherEncryptedFieldsForCompatibility(edited, [stored, []]), null);
  // A changed field with a different non-canonical spelling is refused.
  const changed = { ...stored, name: '2.abd|def|ghi' };
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(changed, [stored, []]) || '',
    /canonical base64/);
  // Copying the legacy value into an extra field exceeds the stored
  // occurrence count and is refused.
  const copied = { ...stored, notes: legacy };
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(copied, [stored, []]) || '',
    /canonical base64/);
  // Without a stored source (create/import) there is no exemption.
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(stored) || '',
    /canonical base64/);
  // Stored attachment metadata echoed in a cipher update is exempt;
  // a changed attachment fileName is not.
  const withAttachment = {
    ...stored, name: '2.aaaa|bbbb|cccc',
    login: { username: '2.aaaa|bbbb|cccc', password: null },
    attachments: [{ id: 'a1', fileName: legacy, key: null }],
  };
  const storedAttachment = [{ id: 'a1', fileName: legacy, key: null }];
  assert.equal(validateCipherEncryptedFieldsForCompatibility(
    withAttachment, [stored, storedAttachment]), null);
  const changedAttachment = {
    ...withAttachment,
    attachments: [{ id: 'a1', fileName: '2.abd|def|ghi', key: null }],
  };
  assert.match(validateCipherEncryptedFieldsForCompatibility(
    changedAttachment, [stored, storedAttachment]) || '', /canonical base64/);
  // Update handler wires the stored echo source (structure).
  assert.match(read('src/handlers/ciphers.ts'),
    /validateCipherEncryptedFieldsForCompatibility\(\s*cipher, \[existingCipher, storedForEcho\]\)/);
});

test('H6 account signatures verify, tampered shapes are refused', async () => {
  const userKey = createXaesKey();
  const publicKey = crypto.getRandomValues(new Uint8Array(294));
  const signatures = await createAccountSignatures(publicKey, userKey);
  verifyAccountPublicKey(signatures, bytesToBase64(publicKey));

  const encoder = new Encoder({ useRecords: false, mapsAsObjects: false, tagUint8Array: false });
  const encode = (v: unknown) => bytesToBase64(new Uint8Array(encoder.encode(v)));

  // COSE_Key with signing key_ops instead of verify-only.
  const cose = new Map<number, unknown>([
    [1, 7], [2, new Uint8Array(16)], [3, -48], [4, [1]], [-1, new Uint8Array(1312)],
  ]);
  assert.throws(
    () => verifyAccountPublicKey({ ...signatures, verifyingKey: encode(cose) }, bytesToBase64(publicKey)),
    /Unsupported account signing key/,
  );
  // COSE_Key with an extra entry.
  cose.set(4, [2]);
  cose.set(99, 'extra');
  assert.throws(
    () => verifyAccountPublicKey({ ...signatures, verifyingKey: encode(cose) }, bytesToBase64(publicKey)),
    /Unsupported account signing key/,
  );
  // Non-empty unprotected header map.
  const sign1 = [new Uint8Array(4), new Map([[1, 'x']]), new Uint8Array(2), new Uint8Array(64)];
  assert.throws(
    () => verifyAccountPublicKey({ ...signatures, signedPublicKey: encode(sign1) }, bytesToBase64(publicKey)),
    /Invalid account signature/,
  );
});

test('H8 TOTP registration secret needs >= 8 distinct characters', () => {
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PXP'), true);
  assert.equal(isTotpSecretStrongEnough('AAAAAAAAAAAAAAAA'), false);
  assert.equal(isTotpSecretStrongEnough('ABABABABABABABAB'), false);
  // deep120240 L2: two repeats of one block are patterned too.
  assert.equal(isTotpSecretStrongEnough('ABCDEFGHABCDEFGH'), false);
});

test('H9 PRF entry points assert an exact 48-byte prfKey', async () => {
  const userKey = { symEncKey: b64(new Uint8Array(32)), symMacKey: b64(new Uint8Array(16)) };
  await assert.rejects(
    buildAccountPasskeyPrfKeySetFromPrfKey(new Uint8Array(47), userKey),
  );
  await assert.rejects(
    unlockVaultKeyWithAccountPasskeyPrf(new Uint8Array(49), {} as any),
  );
  // Oversized PRF output falls back to no-PRF (structure).
  const src = read('webapp/src/lib/account-passkeys.ts');
  assert.match(src, /MAX_PRF_OUTPUT_BYTES = 128/);
  assert.match(read('webapp/src/lib/hybrid-kem-passkey.ts'), /length !== 48/);
});

test('H10 key-material wipes are wired in finally blocks', () => {
  const auth = read('webapp/src/lib/api/auth.ts');
  assert.match(auth, /encKey\?\.fill\(0\)/);
  assert.match(auth, /for \(const bytes of owned\) bytes\?\.fill\(0\)/);
  const offline = read('webapp/src/lib/offline-auth.ts');
  assert.match(offline, /withProfileCipher/);
  assert.match(offline, /material\?\.fill\(0\)/);
  assert.match(offline, /derived\.masterKey\.fill\(0\)/);
  const blob = read('webapp/src/lib/cipher-blob.ts');
  assert.match(blob, /bytes\?\.fill\(0\)/);
  assert.match(blob, /item\?\.enc\.fill\(0\)/);
  const exp = read('webapp/src/lib/export-formats.ts');
  assert.match(exp, /keyMaterial\?\.fill\(0\)/);
  assert.match(exp, /saltTextBytes\.fill\(0\)/);
});

test('H11 docs carry the double-layer restore wording and Bitkey RP name', () => {
  for (const file of [
    'README.md', 'README_ZH.md', 'Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md',
  ]) {
    const src = read(file);
    assert.match(src, /db\.inner/, file);
    assert.match(src, /ML-KEM-1024\s*\+?\s*P-384|ML-KEM-1024\+P-384/, file);
  }
  const readme = read('README.md');
  assert.match(readme, /allowed origins are the union/);
  assert.doesNotMatch(readme, /mutually exclusive with `WEBAUTHN/);
  assert.match(read('src/utils/account-passkeys.ts'), /DEFAULT_RP_NAME = 'Bitkey'/);
  assert.match(read('webapp/src/lib/crypto.ts'), /Open Bitkey over HTTPS/);
  assert.match(read('Bitkey-Beginners-Guide.md'), /default `Bitkey`\)/);
  assert.match(read('Bitkey-新手部署教程.md'), /默认 `Bitkey`/);
});

test('H12 importPublicKey bounds input, exact keys, no duplicates', async () => {
  const pair = await generateHybridKeyPair();
  const { json } = await exportPublicKey({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
  });
  const imported = await importPublicKey(json);
  assert.equal(imported.publicKey.length, pair.mlkemPublicKey.length);

  await assert.rejects(importPublicKey(json + ' '.repeat(70 * 1024)));
  const parsed = JSON.parse(json);
  await assert.rejects(importPublicKey(JSON.stringify({ ...parsed, extra: 1 })));
  const { kem: _kem, ...missing } = parsed;
  await assert.rejects(importPublicKey(JSON.stringify(missing)));
  const duplicated = json.replace('"format":', '"format": "bitkey-backup-public", "format":');
  assert.notEqual(duplicated, json);
  await assert.rejects(importPublicKey(duplicated));
});
