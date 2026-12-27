import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { readAccountSignatures } from '../shared/account-signatures';
import { handleUpdateAccountPasskeyEncryption } from '../src/handlers/account-passkeys';
import { handleRegister } from '../src/handlers/accounts';
import { parseRecoveryFile } from '../src/crypto/backup-v4/private-key-file';
import { StorageService } from '../src/services/storage';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const b64 = (bytes: number, fill = 7) => Buffer.alloc(bytes, fill).toString('base64');
const enc7 = `7.${b64(96)}`;

// ---- G1: ML-KEM trio all-or-none + mlkemPublicKey === blob mlkemPk ----
function mlkemBlob(mlkemPk: string): string {
  return JSON.stringify({
    v: 3,
    kem: 'ML-KEM-1024+P-384-ECDH',
    mlkemCt: b64(1568, 1),
    ecdhCt: b64(120, 2),
    mlkemPk,
    ecdhPk: b64(120, 3),
    userKey: enc7,
    userKeyLabel: 'bitkey-passkey-userkey',
    ecdhEncryptedPrivateKey: enc7,
  });
}

async function updateKeySet(body: Record<string, unknown>) {
  const request = new Request('https://vault.example.test/api/webauthn', {
    method: 'PUT',
    body: JSON.stringify(body),
  });
  return handleUpdateAccountPasskeyEncryption(request, {} as Env, 'user');
}

test('deep25440 G1: partial ML-KEM trio and pk mismatch rejected, full matching trio passes key-set gate', async () => {
  const pk = b64(1568, 9);
  const trio = {
    mlkemPublicKey: pk,
    mlkemEncryptedPrivateKey: enc7,
    mlkemEncryptedUserKey: mlkemBlob(pk),
  };
  // Each partial subset is refused at the key-set gate.
  for (const partial of [
    { mlkemPublicKey: pk },
    { mlkemEncryptedPrivateKey: enc7 },
    { mlkemEncryptedUserKey: trio.mlkemEncryptedUserKey },
    { mlkemPublicKey: pk, mlkemEncryptedPrivateKey: enc7 },
    { mlkemPublicKey: pk, mlkemEncryptedUserKey: trio.mlkemEncryptedUserKey },
    { mlkemEncryptedPrivateKey: enc7, mlkemEncryptedUserKey: trio.mlkemEncryptedUserKey },
  ]) {
    const res = await updateKeySet({ encryptedDirectUserKey: enc7, ...partial });
    assert.equal(res.status, 400);
    assert.match(await res.text(), /Invalid encrypted passkey key set/);
  }
  // Full trio but standalone pk != blob mlkemPk.
  const mismatch = await updateKeySet({
    encryptedDirectUserKey: enc7,
    ...trio,
    mlkemPublicKey: b64(1568, 10),
  });
  assert.equal(mismatch.status, 400);
  assert.match(await mismatch.text(), /Invalid encrypted passkey key set/);
  // Full matching trio passes the key-set gate (fails later at the
  // passkey assertion, which has no valid token here).
  const ok = await updateKeySet({ encryptedDirectUserKey: enc7, ...trio });
  assert.equal(ok.status, 400);
  assert.doesNotMatch(await ok.text(), /Invalid encrypted passkey key set/);
});

// ---- G2: canonical base64 in account signatures ----
test('deep25440 G2: non-canonical base64 signatures rejected, canonical accepted', () => {
  const canonical = b64(1276, 5); // 1704 chars, ends with ==
  assert.ok(canonical.endsWith('=='));
  const good = {
    wrappedSigningKey: `7.${canonical}`,
    verifyingKey: canonical,
    signedPublicKey: canonical,
    securityState: canonical,
  };
  assert.deepEqual(readAccountSignatures(good), good);
  // Flip a padding bit: same decoded bytes, non-canonical spelling.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const at = canonical.length - 3;
  const flipped = canonical.slice(0, at)
    + alphabet[alphabet.indexOf(canonical[at]) + 1] + '==';
  assert.equal(Buffer.from(flipped, 'base64').equals(Buffer.from(canonical, 'base64')), true);
  for (const field of Object.keys(good) as Array<keyof typeof good>) {
    const bad = { ...good, [field]: field === 'wrappedSigningKey' ? `7.${flipped}` : flipped };
    assert.equal(readAccountSignatures(bad), null, field);
  }
});

// ---- G3: exact key sets in recovery file ----
test('deep25440 G3: recovery file header/kdf/aead/top-level exact key sets', () => {
  const file = {
    header: {
      format: 'bitkey-recovery-private',
      formatVersion: 4,
      kem: 'ML-KEM-1024',
      classical: 'P-384',
      ecdhPublicKey: 'AA',
      privateKeyEncoding: 'x',
      keyId: 'k',
      kdf: { name: 'argon2id', profile: 'p', salt: 'AA' },
      aead: { name: 'XAES-256-GCM', nonce: 'AA' },
    },
    ciphertext: 'AA',
  };
  assert.deepEqual(parseRecoveryFile(JSON.stringify(file)).header.keyId, 'k');
  const variants: Array<Record<string, any>> = [
    { ...file, extra: 1 },
    { ...file, header: { ...file.header, extra: 1 } },
    { ...file, header: { ...file.header, kdf: { ...file.header.kdf, extra: 1 } } },
    { ...file, header: { ...file.header, aead: { ...file.header.aead, extra: 1 } } },
    { header: file.header },
    { ...file, header: { ...file.header, kdf: { name: 'argon2id', profile: 'p' } } },
  ];
  for (const variant of variants) {
    assert.throws(() => parseRecoveryFile(JSON.stringify(variant)), /Invalid recovery file structure/);
  }
});

// ---- G4: RSA SPKI probe + modulus at registration ----
test('deep25440 G4: registration rejects shape-only RSA key, accepts real 2048/4096', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'getUserCount', async () => 0);
  const wrappedKey = `2.${b64(16, 1)}|${b64(80, 2)}|${b64(32, 3)}`;
  const register = (publicKey: string) => handleRegister(new Request(
    'https://vault.example.test/api/accounts/register',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'owner@example.test',
        masterPasswordHash: `${'A'.repeat(43)}=`,
        key: wrappedKey,
        keys: { publicKey, encryptedPrivateKey: enc7 },
      }),
    },
  ), {
    DB: {},
    JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
  } as unknown as Env);

  // Right shape, garbage bytes.
  const garbage = await register('A'.repeat(392));
  assert.equal(garbage.status, 400);
  assert.match(await garbage.text(), /publicKey is not a valid base64 public key/);

  for (const modulusLength of [2048, 4096]) {
    const pair = await crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true, ['encrypt', 'decrypt']);
    const spki = Buffer.from(await crypto.subtle.exportKey('spki', pair.publicKey)).toString('base64');
    const res = await register(spki);
    // Passes the key gate; fails later (no ADMIN_SETUP_KEY / no DB).
    assert.doesNotMatch(await res.text(), /publicKey is not a valid base64 public key/);
  }
  // Probe wired at all three write sites.
  const accounts = read('src/handlers/accounts.ts');
  assert.equal((accounts.match(/isValidRsaPublicKeySpki\(/g) || []).length, 4); // def + 3 sites
  assert.match(accounts, /modulusBits === 2048 \|\| modulusBits === 4096/);
});

// ---- F6: engines/.node-version binding ----
test('deep25440 F6: .node-version bound to engines.node, lock root engines bound', async () => {
  const supply = await import('./validate-supply-chain.mjs' as string);
  const pkg = JSON.parse(read('package.json'));
  assert.deepEqual(supply.validateNodeVersionBinding(pkg, read('.node-version')), []);
  assert.equal(supply.validateNodeVersionBinding(pkg, '20.0.0\n').length, 1);
  assert.equal(supply.validateNodeVersionBinding(pkg, '22\n').length, 1);
  assert.equal(supply.validateNodeVersionBinding({}, '22.23.4').length, 1);
  const lock = JSON.parse(read('package-lock.json'));
  assert.deepEqual(lock.packages[''].engines, pkg.engines);
  const drifted = { ...lock.packages[''], engines: { node: '>=18' } };
  assert.ok(supply.validateLockfileRoot(drifted, pkg)
    .some((p: string) => p.includes('engines')));
});

// ---- F8: ensure-kv maxBuffer / parse fallback / mode preserve ----
test('deep25440 F8: ensure-kv maxBuffer, JSON parse fallback, mode preserved', () => {
  const ensureKv = read('scripts/ensure-kv.cjs');
  assert.match(ensureKv, /maxBuffer: 16 \* 1024 \* 1024/);
  assert.match(ensureKv, /function parseNamespaceList\(out\)/);
  assert.equal((ensureKv.match(/parseNamespaceList\(wrangler\(/g) || []).length, 2);
  assert.doesNotMatch(ensureKv, /JSON\.parse\(wrangler\(/);
  assert.match(ensureKv, /fstatSync\(configFd\)\.mode & 0o777/);
  assert.match(ensureKv, /fchmodSync\(tmpFd, configMode\)/);
});

// ---- F4: deploy copy divergence warning ----
test('deep25440 F4: deploy:kv warns on diverged deploy copy, silent on pinned-id-only diff', () => {
  const pkg = JSON.parse(read('package.json'));
  const script: string = pkg.scripts['deploy:kv'];
  const snippet = script.match(/node -e "([^"]+)"/)?.[1];
  assert.ok(snippet, script);
  const dir = mkdtempSync(path.join(tmpdir(), 'bitkey-deep25440-4c-'));
  try {
    const template = 'name = "bitkey"\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\n';
    writeFileSync(path.join(dir, 'wrangler.kv.toml'), template);
    const run = () => execFileSync(process.execPath, ['-e', snippet], {
      cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    // No existing copy: silent, copy created.
    assert.equal(run(), '');
    assert.equal(readFileSync(path.join(dir, 'wrangler.deploy.toml'), 'utf8'), template);
    // Pinned-id-only difference: silent.
    writeFileSync(path.join(dir, 'wrangler.deploy.toml'),
      template.replace('binding = "ATTACHMENTS_KV"',
        `binding = "ATTACHMENTS_KV"\nid = "${'a'.repeat(32)}"`));
    assert.equal(run(), '');
    // Real manual edit: warns on stderr, still overwritten.
    writeFileSync(path.join(dir, 'wrangler.deploy.toml'), `${template}workers_dev = true\n`);
    const warned = spawnSync(process.execPath, ['-e', snippet], { cwd: dir, encoding: 'utf8' });
    assert.equal(warned.status, 0);
    assert.match(warned.stderr, /wrangler\.deploy\.toml differs from wrangler\.kv\.toml/);
    assert.equal(readFileSync(path.join(dir, 'wrangler.deploy.toml'), 'utf8'), template);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---- F7: CI dry-run deploy-copy leg ----
test('deep25440 F7: worker dry-run matrix includes deploy copy leg', () => {
  const ci = read('.github/workflows/security-extra.yml');
  assert.match(ci, /- config: wrangler\.deploy\.toml/);
  assert.match(ci, /if: matrix\.config == 'wrangler\.deploy\.toml'/);
  assert.match(ci, /cp wrangler\.kv\.toml wrangler\.deploy\.toml/);
});
