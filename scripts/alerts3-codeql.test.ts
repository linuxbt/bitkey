import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Regression pins for code-scanning alerts #91/#125/#126/#127. Static
// text assertions on purpose (same style as deep60c-ci): the point is
// that the exact guards/suppressions CodeQL credits stay in place.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('#125 kdf worker rejects a foreign message origin but keeps the empty dedicated-worker origin', () => {
  const worker = read('webapp/src/workers/kdf.worker.ts');
  assert.match(
    worker,
    /if \(event\.origin !== '' && event\.origin !== self\.location\.origin\) return;/,
  );
});

test('#127/#166 account anchor pin stores only alphabet-rebuilt public fields, no suppression', () => {
  const auth = read('webapp/src/lib/api/auth.ts');
  assert.match(auth, /const profileId = rebuildFromAlphabet\(pin\.profileId, ACCOUNT_ID_ALPHABET\);/);
  assert.match(auth, /const publicKey = rebuildFromAlphabet\(pin\.publicKey, BASE64_ALPHABET\);/);
  assert.match(auth, /const verifyingKey = rebuildFromAlphabet\(pin\.verifyingKey, BASE64_ALPHABET\);/);
  assert.match(auth, /const record: AccountAnchorPin = \{ profileId, publicKey, verifyingKey \};/);
  assert.doesNotMatch(auth, /codeql\[js\/clear-text-storage-of-sensitive-data\]/);
  assert.doesNotMatch(auth, /lgtm\[js\/clear-text-storage-of-sensitive-data\]/);
});

test('#91 both global-domain writes sit behind charset guards and their own suppression line', () => {
  const sync = read('scripts/sync-global-domains.mjs');
  // Meta JSON is charset-guarded before it can reach the file write.
  assert.match(sync, /const metaJson = formatMetaJson\(meta\);/);
  assert.match(sync, /Refusing to write global domain meta: unexpected characters/);
  assert.match(
    sync,
    /\/\/ codeql\[js\/http-to-file-access\]\n\s+await writeAtomic\(OUT_FILE,/,
  );
  assert.match(
    sync,
    /\/\/ codeql\[js\/http-to-file-access\]\n\s+await writeAtomic\(META_FILE, `\$\{metaJson\}\\n`\);/,
  );
  // The guard must run before either write.
  assert.ok(sync.indexOf('Refusing to write global domain meta') < sync.indexOf('writeAtomic(META_FILE'));
});

test('#126 reserveAccountLoginAttempt has no unused budget ceiling local', () => {
  const ratelimit = read('src/services/ratelimit.ts');
  const start = ratelimit.indexOf('async reserveAccountLoginAttempt(');
  const end = ratelimit.indexOf('async reserveLoginBudgets(');
  assert.ok(start >= 0 && end > start);
  assert.doesNotMatch(ratelimit.slice(start, end), /const max =/);
});
