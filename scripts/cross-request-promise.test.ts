import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';

// Regression: module-level cached promises (db init, password
// migration, rate-limit table ensure, maintenance indexes, JWT HMAC
// key import) strand under handle_cross_request_promise_resolution:
// a promise created by a request that has since ended (e.g. an
// aborted bootstrap probe) can never settle, so later requests
// awaiting it hang or throw "This promise was created by a request
// that has since ended" — observed as login 500s and 18s logins.
// Cache only settled state (booleans / WeakSets / values); each
// request runs the idempotent work itself.
test('no module-level promise caches in src', () => {
  const walk = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
      entry.isDirectory() ? walk(`${dir}/${entry.name}`) : [`${dir}/${entry.name}`]);
  const patterns = [
    /WeakMap<[^>]*Promise/,
    /Map<[^>]*,\s*Promise</,
    /let\s+\w+:\s*Promise<[^>]+>\s*\|\s*null/,
    /static\s+\w+\s*=\s*new\s+(WeakMap|Map)<[^>]*Promise/,
  ];
  for (const file of walk('src')) {
    if (!file.endsWith('.ts')) continue;
    const source = readFileSync(file, 'utf8');
    for (const pattern of patterns) {
      assert.ok(!pattern.test(source), `${file} caches a promise at module level (${pattern})`);
    }
  }
});
