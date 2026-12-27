import assert from 'node:assert/strict';
import test from 'node:test';
import {
  defaultGeneratorSettings,
  generatorSettingsForStorage,
  normalizeGeneratorSettings,
} from '../webapp/src/lib/password-generator';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
import { parsePsonoJson } from '../webapp/src/lib/import-formats-advanced';

// CodeQL #167: generator settings persisted to localStorage are
// rebuilt from constants; session-only free text never persists
// and unknown extra fields cannot ride along.
// CodeQL #168-#170: inconvertible-type comparisons removed with
// identical counting/import behaviour.

test('#167: storage record drops free text and unknown fields, keeps preferences', () => {
  const settings = normalizeGeneratorSettings({
    mode: 'passphrase',
    passphrase: {
      words: 8, separator: '_', capitalize: true, includeNumber: true,
      wordList: 'custom', customWords: 'alpha beta gamma',
    },
    username: { customWord: 'alice', customWords: 'one two', delimiter: '.' },
    email: { type: 'catchAll', email: 'alice@example.com', domain: 'example.com' },
    sshKey: { type: 'rsa', rsaLength: 3072, comment: 'alice@host' },
  });
  const stored = generatorSettingsForStorage(
    { ...settings, injected: 'secret' } as typeof settings);
  assert.equal(stored.mode, 'passphrase');
  assert.equal(stored.passphrase.words, 8);
  assert.equal(stored.passphrase.separator, '_');
  assert.equal(stored.passphrase.capitalize, true);
  assert.equal(stored.passphrase.customWords, '');
  assert.equal(stored.username.customWord, '');
  assert.equal(stored.username.customWords, '');
  assert.equal(stored.username.delimiter, '.');
  assert.equal(stored.email.email, '');
  assert.equal(stored.email.domain, 'example.com');
  assert.equal(stored.sshKey.comment, '');
  assert.equal(stored.sshKey.rsaLength, 3072);
  assert.equal('injected' in stored, false);
  const json = JSON.stringify(stored);
  for (const leak of ['alpha', 'alice', 'secret']) {
    assert.equal(json.includes(leak), false, `leaked ${leak}`);
  }
  // Round trip through the reader keeps the preferences.
  const reread = normalizeGeneratorSettings(JSON.parse(json));
  assert.equal(reread.passphrase.words, 8);
  assert.equal(reread.email.domain, 'example.com');
});

test('#167: out-of-alphabet separator/domain fall back, defaults intact', () => {
  const settings = normalizeGeneratorSettings({
    passphrase: { separator: 'é' },
    email: { domain: 'exämple.com' },
  });
  const stored = generatorSettingsForStorage(settings);
  assert.equal(stored.passphrase.separator, defaultGeneratorSettings.passphrase.separator);
  assert.equal(stored.email.domain, defaultGeneratorSettings.email.domain);
});

test('#167: literal fallbacks match defaults for invalid values', () => {
  const stored = generatorSettingsForStorage({
    ...defaultGeneratorSettings,
    mode: 'bogus',
    password: { ...defaultGeneratorSettings.password, length: Number.NaN, minUppercase: Number.NaN },
    passphrase: { ...defaultGeneratorSettings.passphrase, words: Number.NaN, separator: 'é' },
    email: { ...defaultGeneratorSettings.email, type: 'bogus', domain: 'exämple.com' },
    sshKey: { ...defaultGeneratorSettings.sshKey, rsaLength: 1024 },
  } as any);
  assert.equal(stored.mode, defaultGeneratorSettings.mode);
  assert.equal(stored.password.length, defaultGeneratorSettings.password.length);
  assert.equal(stored.password.minUppercase, defaultGeneratorSettings.password.minUppercase);
  assert.equal(stored.passphrase.words, defaultGeneratorSettings.passphrase.words);
  assert.equal(stored.passphrase.separator, defaultGeneratorSettings.passphrase.separator);
  assert.equal(stored.email.type, defaultGeneratorSettings.email.type);
  assert.equal(stored.email.domain, defaultGeneratorSettings.email.domain);
  assert.equal(stored.sshKey.rsaLength, defaultGeneratorSettings.sshKey.rsaLength);
});

test('#168/#169: malformed attachment metadata and URI entries still counted', () => {
  const result = normalizeBitwardenImport({
    items: [{
      type: 1, name: 'x',
      login: { username: 'u', password: 'p', uris: [0, false, '', null, { uri: 'https://example.com' }] },
      attachments: 42,
    }],
  } as any) as any;
  const text = JSON.stringify(result);
  assert.ok(text.includes('uris'), text.slice(0, 600));
  // codeql #171: exact-value match, not a URL substring check.
  const values: unknown[] = [];
  const collect = (node: unknown): void => {
    if (Array.isArray(node)) { node.forEach(collect); return; }
    if (node && typeof node === 'object') { Object.values(node).forEach(collect); return; }
    values.push(node);
  };
  collect(result);
  assert.ok(values.some((value) => value === 'https://example.com'), text.slice(0, 600));
});

test('#170: non-string Psono environment entries are kept, not dropped', () => {
  const result = parsePsonoJson(JSON.stringify({
    items: [{
      type: 'environment_variables',
      environment_variables_title: 'Env',
      environment_variables_variables: [42, 'KEY=value', null],
    }],
  })) as any;
  const text = JSON.stringify(result.ciphers);
  assert.ok(text.includes('42'), text.slice(0, 400));
  assert.ok(text.includes('value'), text.slice(0, 400));
});
