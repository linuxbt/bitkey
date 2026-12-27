import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { countDroppedAttachmentsInValue } from '../webapp/src/lib/import-format-shared';
import {
  chunkImportPayload,
  estimateImportWireBytes,
  importCipherFingerprint,
  parseImportPayloadBySource,
} from '../webapp/src/lib/import-formats';
import { buildBitwardenCsvString } from '../webapp/src/lib/export-formats';
import {
  defaultGeneratorSettings,
  generatorSettingsForStorage,
  normalizeGeneratorSettings,
} from '../webapp/src/lib/password-generator';

// deep117840 batch3 (webapp):
// D1 deep-nested JSON must not overflow the stack in wire-size
//    estimation / dedupe fingerprinting (whole import failed).
// D2 dropped attachment/passkey/history counting past depth 12.
// D3 import summary folder count by source index, not name.
// D4 CSV warning: passkeys/history ride only in the Bitkey
//    extension column; attachments + empty folders not exported.
// B1 dec-field stripping covers Dec*/dec_*/dec-* spellings.
// E1 wheel counts as auto-lock activity (not mousemove).
// E2 generator customWords never persist to localStorage.
// E3 connectors pass no extensions (appid passthrough removed;
//    the server never issues appid).
// E4 lock/logout terminates the decrypt worker; the rejection is
//    silent (no fallback decrypt, no toast).
// G2 2FA passkey ceremonies strip server extensions like the
//    account-passkey path.

const read = (path: string) =>
  readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

function nest(depth: number, leaf: unknown): any {
  let value: any = leaf;
  for (let i = 0; i < depth; i++) value = { x: value };
  return value;
}

test('D1: wire estimate and fingerprint survive deep nesting, exact on small values', () => {
  assert.equal(estimateImportWireBytes([]), 2);
  assert.equal(estimateImportWireBytes([1, 2]), 6);
  assert.equal(estimateImportWireBytes({ a: 1 }), 8);
  assert.equal(estimateImportWireBytes(null), 4);

  const deep = nest(20_000, { leaf: 'value' });
  const bytes = estimateImportWireBytes(deep);
  assert.ok(Number.isFinite(bytes) && bytes > 20_000, `deep estimate ${bytes}`);

  // Sorted keys, undefined object entries omitted, undefined array
  // entries null — same output as the old recursive stable copy.
  assert.equal(
    importCipherFingerprint({ b: 1, a: { d: 2, c: [3, undefined, null] }, gone: undefined } as any),
    '{"a":{"c":[3,null,null],"d":2},"b":1}');

  const deepCipher = (leaf: string) => ({
    name: 'Site', type: 1, login: { username: 'alice', deep: nest(20_000, leaf) },
  }) as any;
  assert.equal(importCipherFingerprint(deepCipher('same')),
    importCipherFingerprint(deepCipher('same')));
  assert.notEqual(importCipherFingerprint(deepCipher('one')),
    importCipherFingerprint(deepCipher('two')),
    'a difference at the bottom still changes the fingerprint');

  // Chunking a payload carrying the deep cipher does not throw.
  const chunks = chunkImportPayload({
    ciphers: [deepCipher('x')], folders: [], folderRelationships: [],
  } as any);
  assert.equal(chunks.length, 1);
  assert.equal(chunks[0].cipherCount, 1);
});

test('D2: dropped attachments/passkeys/history counted past depth 12', () => {
  const deepAttachments = nest(50, {
    attachments: [{ id: 1 }, { id: 2 }],
    documentAttributes: { fileName: 'a.pdf' },
  });
  assert.equal(countDroppedAttachmentsInValue(deepAttachments), 3);
  assert.equal(countDroppedAttachmentsInValue(nest(5_000, { attachments: [{ id: 1 }] })), 1);

  const payload = parseImportPayloadBySource('protonpass_json', JSON.stringify({
    vaults: {
      v1: {
        name: 'Personal',
        items: [{
          state: 1,
          data: {
            type: 'login',
            metadata: { name: 'Site', note: '' },
            content: {
              itemUsername: 'alice', password: 'pw', urls: ['https://x.test'],
              deep: nest(40, {
                passkeys: [{ credentialId: 'a' }],
                passwordHistory: [{ password: 'old1' }, { password: 'old2' }],
                attachments: [{ name: 'a.txt' }],
              }),
            },
            extraFields: [],
          },
        }],
      },
    },
  }));
  assert.equal(payload.ciphers.length, 1);
  assert.equal(payload.droppedPasskeyCount, 1, 'passkey nested at depth 40 counted');
  assert.equal(payload.droppedHistoryCount, 2, 'history nested at depth 40 counted');
  assert.equal(payload.droppedAttachmentCount, 1, 'attachment nested at depth 40 counted');
});

test('D3: summary folder count is by source index, not id/name', () => {
  const page = read('webapp/src/components/ImportPage.tsx');
  // deep120240 batchC L4 shape: plaintext route counts distinct
  // folder names, encrypted-raw keeps per-entry count; skipped
  // stays index-based either way.
  assert.match(page,
    /result\.folderCount = options\.folderMode === 'original'\s*\n\s*\? Math\.max\(0, \(plaintextDraftConversion\s*\n\s*\? distinctFolderNames\.size\s*\n\s*: \(working\.folders \|\| \[\]\)\.length\) - skippedSourceFolders\.size\)/);
  assert.doesNotMatch(page, /new Set\(\(working\.folders \|\| \[\]\)\.map\(\(folder: any\) => String\(folder\?\./);
});

test('D4: CSV carries passkeys/history only in the extension column; empty folders absent; warning says so in every locale', () => {
  const csv = buildBitwardenCsvString({
    folders: [
      { id: 'f1', name: 'UsedFolder' },
      { id: 'f2', name: 'EmptyFolderXYZ' },
    ],
    items: [{
      type: 1, name: 'Site', folderId: 'f1',
      login: {
        username: 'alice', password: 'pw',
        fido2Credentials: [{ credentialId: 'cred-xyz' }],
      },
      passwordHistory: [{ password: 'old-pw-xyz', lastUsedDate: '2026-01-01T00:00:00Z' }],
    }],
  } as any);
  assert.ok(csv.includes('UsedFolder'));
  assert.ok(csv.includes('cred-xyz'), 'passkey rides in the extension column');
  assert.ok(csv.includes('old-pw-xyz'), 'history rides in the extension column');
  assert.ok(!csv.includes('EmptyFolderXYZ'), 'empty folder is not exported');

  const dir = new URL('../webapp/src/lib/i18n/locales/', import.meta.url);
  const files = readdirSync(dir).filter((name) => name.endsWith('.ts')).sort();
  assert.equal(files.length, 11);
  for (const file of files) {
    const text = readFileSync(new URL(file, dir), 'utf8');
    const line = text.split('\n').find((l) => l.includes('"txt_csv_formula_warning"')) || '';
    assert.ok(line.includes('Bitkey'), `${file} names the Bitkey extension column`);
    assert.ok(line.length > 200, `${file} keeps the full warning`);
  }
  const en = read('webapp/src/lib/i18n/locales/en.ts');
  assert.match(en, /Passkeys and password history are carried only in Bitkey's extension column/);
  assert.match(en, /attachments and empty folders are not exported/);
  assert.doesNotMatch(en, /CSV cannot carry passkeys/);
  const zh = read('webapp/src/lib/i18n/locales/zh-CN.ts');
  assert.match(zh, /Passkey 和密码历史只保存在 Bitkey 扩展列中/);
  assert.match(zh, /附件和空文件夹不会导出/);
  assert.doesNotMatch(zh, /CSV 无法携带 Passkey/);
  const zhTw = read('webapp/src/lib/i18n/locales/zh-TW.ts');
  assert.match(zhTw, /附件和空資料夾不會匯出/);
});

test('B1: dec stripping covers Dec*/dec_*/dec-* in cache, vault api and export', () => {
  const pattern = /^[Dd]ec(?:[A-Z]|[_-])/;
  for (const key of ['decName', 'DecName', 'dec_name', 'dec-name', 'Dec_name', 'Dec-name']) {
    assert.ok(pattern.test(key), key);
  }
  for (const key of ['decision', 'december', 'description', 'name', 'December']) {
    assert.ok(!pattern.test(key), key);
  }
  for (const file of [
    'webapp/src/lib/vault-cache.ts',
    'webapp/src/lib/api/vault.ts',
    'webapp/src/lib/export-formats.ts',
  ]) {
    assert.ok(read(file).includes('/^[Dd]ec(?:[A-Z]|[_-])/'), file);
    assert.ok(!read(file).includes('/^dec[A-Z]/'), `${file} old narrow pattern gone`);
  }
});

test('E1: wheel is auto-lock activity, mousemove is not', () => {
  const app = read('webapp/src/App.tsx');
  assert.match(app, /window\.addEventListener\('wheel', markActivity, \{ passive: true \}\);/);
  assert.match(app, /window\.removeEventListener\('wheel', markActivity\);/);
  assert.doesNotMatch(app, /addEventListener\('mousemove', markActivity/);
});

test('E2: generator storage strips customWords, keeps the rest, reads legacy/missing', () => {
  const settings = {
    ...defaultGeneratorSettings,
    mode: 'passphrase' as const,
    passphrase: {
      ...defaultGeneratorSettings.passphrase,
      wordList: 'custom' as const, customWords: 'alpha bravo charlie', words: 8,
    },
    username: {
      ...defaultGeneratorSettings.username,
      wordList: 'custom' as const, customWords: 'delta echo', customWord: 'foxtrot',
    },
  };
  const stored = generatorSettingsForStorage(settings);
  assert.equal(stored.passphrase.customWords, '');
  assert.equal(stored.username.customWords, '');
  assert.equal(stored.passphrase.words, 8, 'other passphrase settings persist');
  assert.equal(stored.passphrase.wordList, 'custom');
  assert.equal(stored.username.customWord, '', 'deep127440: single custom word also cleared on storage');
  assert.equal(settings.passphrase.customWords, 'alpha bravo charlie',
    'in-session settings are not mutated');

  // Read-back: stored shape without customWords, and legacy shape
  // with it, both normalize.
  const roundTripped = normalizeGeneratorSettings(JSON.parse(JSON.stringify(stored)));
  assert.equal(roundTripped.passphrase.customWords, '');
  assert.equal(roundTripped.passphrase.words, 8);
  const legacy = normalizeGeneratorSettings(JSON.parse(JSON.stringify(settings)));
  assert.equal(legacy.passphrase.customWords, 'alpha bravo charlie');

  const page = read('webapp/src/components/PasswordGeneratorPage.tsx');
  assert.match(page, /localStorage\.setItem\(SETTINGS_KEY, JSON\.stringify\(generatorSettingsForStorage\(settings\)\)\)/);
  assert.doesNotMatch(page, /JSON\.stringify\(settings\)/);
});

test('E3: connectors pass no extensions in or out', async () => {
  const main: any = await import('../webapp/public/webauthn-connector.js');
  const mobile: any = await import('../webapp/public/webauthn-mobile-connector.js');
  const options = JSON.stringify({
    challenge: 'AQID',
    rpId: 'vault.example.test',
    extensions: {
      appid: 'https://vault.example.test',
      prf: { eval: { first: 'AA' } },
      largeBlob: { read: true },
    },
  });
  for (const connector of [main, mobile]) {
    const normalized = connector.normalizePublicKeyOptions(options, 'vault.example.test');
    assert.deepEqual(normalized.extensions, {}, 'no extension reaches the authenticator');
    const data = JSON.parse(connector.buildCredentialData({
      id: 'cred',
      rawId: Uint8Array.from([1, 2, 3]).buffer,
      type: 'public-key',
      getClientExtensionResults: () => ({ appid: true, prf: { results: { first: 'secret' } } }),
      response: {
        authenticatorData: Uint8Array.from([4]).buffer,
        clientDataJSON: Uint8Array.from([5]).buffer,
        signature: Uint8Array.from([6]).buffer,
      },
    }));
    assert.deepEqual(data.extensions, {}, 'no extension result returns to the parent');
  }
  // Fallback connector is an IIFE: pin both sites statically.
  const fallback = read('webapp/public/webauthn-fallback-connector.js');
  assert.match(fallback, /copy\.extensions = \{\};/);
  assert.match(fallback, /var extensions = \{\};/);
  for (const file of [
    'webapp/public/webauthn-connector.js',
    'webapp/public/webauthn-mobile-connector.js',
    'webapp/public/webauthn-fallback-connector.js',
  ]) {
    assert.doesNotMatch(read(file), /['"]appid['"] in/, `${file} appid passthrough gone`);
  }
  // The server never issues an appid extension (only the account
  // passkey prf probe), so removing the passthrough loses nothing.
  assert.doesNotMatch(read('src/handlers/account-passkeys.ts'), /appid/);
});

test('E4: terminateVaultWorker rejects in-flight jobs as terminated and respawns', async (t) => {
  class FakeWorker {
    static instances: FakeWorker[] = [];
    listeners = new Map<string, Array<(event: any) => void>>();
    posted: any[] = [];
    terminated = false;
    constructor() { FakeWorker.instances.push(this); }
    addEventListener(type: string, fn: (event: any) => void) {
      this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
    }
    postMessage(message: any) { this.posted.push(message); }
    terminate() { this.terminated = true; }
    emit(type: string, event: any = {}) {
      for (const fn of this.listeners.get(type) ?? []) fn(event);
    }
  }
  (globalThis as any).Worker = FakeWorker;
  t.after(() => { delete (globalThis as any).Worker; });

  const {
    decryptSendsInWorker, decryptVaultCoreInWorker,
    isVaultWorkerTerminatedError, terminateVaultWorker,
  } = await import('../webapp/src/lib/vault-worker');

  const first = decryptVaultCoreInWorker({} as any);
  const second = decryptSendsInWorker({} as any);
  const firstRejects = assert.rejects(first,
    (error: unknown) => isVaultWorkerTerminatedError(error));
  const secondRejects = assert.rejects(second,
    (error: unknown) => isVaultWorkerTerminatedError(error));
  assert.equal(FakeWorker.instances.length, 1);

  terminateVaultWorker();
  await firstRejects;
  await secondRejects;
  assert.equal(FakeWorker.instances[0].terminated, true);

  // Terminating with nothing in flight is a no-op, and the next
  // job (next unlock) spawns a fresh worker that still resolves.
  terminateVaultWorker();
  const third = decryptSendsInWorker({} as any);
  assert.equal(FakeWorker.instances.length, 2);
  const posted = FakeWorker.instances[1].posted[0];
  FakeWorker.instances[1].emit('message', { data: { id: posted.id, ok: true, result: [] } });
  assert.deepEqual(await third, []);

  // App wiring: lock and logout terminate; the terminated
  // rejection neither falls back to main-thread decrypt nor toasts.
  const app = read('webapp/src/App.tsx');
  assert.match(app, /function lockCurrentSession\(options: \{ broadcast\?: boolean \} = \{\}\) \{\s*\n\s*\/\/ deep117840 E4[^\n]*\n\s*\/\/[^\n]*\n\s*terminateVaultWorker\(\);/);
  assert.match(app, /function logoutNow\(options: \{ broadcast\?: boolean; revoke\?: boolean \} = \{\}\) \{\s*\n\s*terminateVaultWorker\(\);/);
  assert.equal(app.match(/if \(isVaultWorkerTerminatedError\(workerError\)\) throw workerError;/g)?.length, 2,
    'both worker call sites skip the main-thread fallback on termination');
  assert.equal(app.match(/if \(!active \|\| isVaultWorkerTerminatedError\(error\)\) return;/g)?.length, 2,
    'both outer catches stay silent on termination');
});

test('G2: 2FA passkey ceremonies strip server-supplied extensions', async () => {
  class FakePublicKeyCredential {}
  class FakeAttestationResponse {}
  class FakeAssertionResponse {}
  const captured: any[] = [];
  const makeCredential = (response: any) => Object.assign(new FakePublicKeyCredential(), {
    id: 'cred', rawId: Uint8Array.from([1, 2, 3]).buffer, type: 'public-key', response,
  });
  const g = globalThis as any;
  const saved = {
    window: g.window, navigator: g.navigator,
    PublicKeyCredential: g.PublicKeyCredential,
    AuthenticatorAttestationResponse: g.AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse: g.AuthenticatorAssertionResponse,
  };
  g.PublicKeyCredential = FakePublicKeyCredential;
  g.AuthenticatorAttestationResponse = FakeAttestationResponse;
  g.AuthenticatorAssertionResponse = FakeAssertionResponse;
  const setGlobal = (key: string, value: unknown) =>
    Object.defineProperty(g, key, { value, configurable: true, writable: true });
  setGlobal('window', { PublicKeyCredential: FakePublicKeyCredential });
  setGlobal('navigator', {
    credentials: {
      create: async ({ publicKey }: any) => {
        captured.push(publicKey);
        return makeCredential(Object.assign(new FakeAttestationResponse(), {
          attestationObject: Uint8Array.from([4]).buffer,
          clientDataJSON: Uint8Array.from([5]).buffer,
        }));
      },
      get: async ({ publicKey }: any) => {
        captured.push(publicKey);
        return makeCredential(Object.assign(new FakeAssertionResponse(), {
          authenticatorData: Uint8Array.from([4]).buffer,
          signature: Uint8Array.from([6]).buffer,
          clientDataJSON: Uint8Array.from([5]).buffer,
          userHandle: null,
        }));
      },
    },
  });
  try {
    const { assertTwoFactorPasskey, createTwoFactorPasskeyCredential } =
      await import('../webapp/src/lib/account-passkeys');

    await createTwoFactorPasskeyCredential({
      challenge: 'AQID',
      rp: { id: 'vault.example.test', name: 'Bitkey' },
      user: { id: 'AQID', name: 'alice', displayName: 'Alice' },
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }],
      extensions: { prf: { eval: { first: 'AA' } }, largeBlob: { write: 'x' }, credBlob: 'AA' },
    });
    assert.equal(captured[0].extensions, undefined, 'create: server extensions stripped');
    assert.ok(captured[0].challenge instanceof ArrayBuffer);

    const assertion = JSON.parse(await assertTwoFactorPasskey({
      challenge: 'AQID',
      rpId: 'vault.example.test',
      extensions: { appid: 'https://vault.example.test', prf: { eval: { first: 'AA' } } },
    }));
    assert.equal(captured[1].extensions, undefined, 'assert: server extensions stripped');
    assert.deepEqual(assertion.extensions, {});
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      Object.defineProperty(g, key, { value, configurable: true, writable: true });
    }
  }
});
