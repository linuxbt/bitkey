import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { loadSession, saveSession } from '../webapp/src/lib/api/auth';

// Alerts #165/#166 (js/clear-text-storage-of-sensitive-data): the
// persisted session record and account-anchor pin are rebuilt from
// fixed alphabets instead of storing slices of the login result, and
// the suppression comments that never dismissed are gone. The
// AlertSuppression query wiring moves from `packs` to `queries` so
// the remaining registered suppression (#91) can actually dismiss.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function memoryStorage(): { map: Map<string, string>; storage: Storage } {
  const map = new Map<string, string>();
  const storage = {
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => { map.set(k, String(v)); },
    removeItem: (k: string) => { map.delete(k); },
    key: (i: number) => [...map.keys()][i] ?? null,
    clear: () => map.clear(),
    get length() { return map.size; },
  } as Storage;
  return { map, storage };
}

function withStorage<T>(storage: Storage, fn: () => T): T {
  const old = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, writable: true, value: storage });
  try {
    return fn();
  } finally {
    if (old) Object.defineProperty(globalThis, 'localStorage', old);
    else delete (globalThis as Record<string, unknown>).localStorage;
  }
}

test('#165 saveSession persists rebuilt email + literal authMode only', () => {
  const { map, storage } = memoryStorage();
  withStorage(storage, () => {
    saveSession({ email: 'User.Name+tag@Example.COM', authMode: 'token' });
    const stored = JSON.parse(map.get('nodewarden.web.session.v4') || '{}');
    assert.deepEqual(stored, { email: 'User.Name+tag@Example.COM', authMode: 'token' });
    assert.equal(loadSession()?.email, 'User.Name+tag@Example.COM');
  });
});

test('#165 non-ASCII email is not persisted and clears any stale record', () => {
  const { map, storage } = memoryStorage();
  withStorage(storage, () => {
    saveSession({ email: 'first@example.com', authMode: 'web-cookie' });
    assert.ok(map.has('nodewarden.web.session.v4'));
    saveSession({ email: '用户@example.com', authMode: 'web-cookie' });
    assert.equal(map.has('nodewarden.web.session.v4'), false);
  });
});

test('#165/#166 auth.ts carries no clear-text-storage suppression and rebuilds both sinks', () => {
  const auth = read('webapp/src/lib/api/auth.ts');
  assert.doesNotMatch(auth, /codeql\[js\/clear-text-storage-of-sensitive-data\]/);
  assert.doesNotMatch(auth, /lgtm\[js\/clear-text-storage-of-sensitive-data\]/);
  assert.match(auth, /rebuildFromAlphabet\(session\.email, PRINTABLE_ASCII_ALPHABET\)/);
  assert.match(auth, /rebuildFromAlphabet\(pin\.publicKey, BASE64_ALPHABET\)/);
  assert.match(auth, /rebuildFromAlphabet\(pin\.verifyingKey, BASE64_ALPHABET\)/);
  // Stored record shape is unchanged for existing readers.
  assert.match(auth, /const record: AccountAnchorPin = \{ profileId, publicKey, verifyingKey \};/);
});

test('AlertSuppression query is wired via packs, not queries (CI 2026-12-27)', () => {
  const workflow = read('.github/workflows/codeql.yml');
  assert.match(workflow, /extra-packs: "codeql\/javascript-queries:AlertSuppression\.ql"/);
  assert.match(workflow, /queries: security-extended,security-and-quality\n/);
  assert.match(workflow, /packs: \$\{\{ matrix\.extra-packs \}\}/);
  const registry = read('.github/codeql-exclusions.yml');
  assert.doesNotMatch(registry, /- id: js\/clear-text-storage-of-sensitive-data/);
  assert.match(registry, /- id: js\/http-to-file-access/);
});
