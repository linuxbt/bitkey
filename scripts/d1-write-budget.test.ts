import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { LIMITS } from '../src/config/limits';

// D1 free plan: 100,000 rows written/day, and D1 counts every index row
// as a row written. The instanceDaily budgets in src/config/limits.ts
// are sized so consuming all of them stays inside that allowance with
// headroom for rate-limit buckets, cron sweeps and audit logs. These
// tests pin the arithmetic, the cipher index count it derives from,
// and the numbers quoted in the user-facing docs, so the budgets cannot
// silently drift back to values (10,000 vault writes / 20,000 import
// items per day) that convert to several times the free allowance.

const read = (relative: string) =>
  readFileSync(new URL(`../${relative}`, import.meta.url), 'utf8');

const withCommas = (value: number) => value.toLocaleString('en-US');

test('instanceDaily budgets fit the D1 free-plan rows-written allowance', () => {
  const daily = LIMITS.instanceDaily;
  // Per-unit rows-written costs (see the derivation in limits.ts):
  // - one imported cipher: 1 table row + 9 cipher indexes + 1
  //   usage-counter trigger write = 11
  // - one regular single-item create: the cipher insert plus revision
  //   bump, rate-limit bucket and audit rows = ~18
  // - one file upload / one registration: ~6 / ~25 rows written
  const rowsWritten =
    daily.importItems * 11 +
    daily.vaultWrites * 18 +
    daily.fileUploads * 6 +
    daily.registrations * 25;
  assert.ok(
    rowsWritten <= 80_000,
    `daily budgets convert to ${rowsWritten} rows written/day, over the ` +
      '80,000 ceiling that leaves headroom under the 100,000 free-plan cap',
  );
});

test('decided daily budgets and unchanged capacities stay pinned', () => {
  assert.equal(LIMITS.instanceDaily.vaultWrites, 1000);
  assert.equal(LIMITS.instanceDaily.importItems, 5000);
  assert.equal(LIMITS.instanceDaily.imports, 100);
  assert.equal(LIMITS.instanceDaily.fileUploads, 800);
  assert.equal(LIMITS.instanceDaily.registrations, 20);
  assert.equal(LIMITS.instanceDaily.restores, 10);
  // Only how much may land per day shrank: the per-request import cap
  // and the vault capacity are unchanged.
  assert.equal(LIMITS.performance.importItemLimit, 20000);
  assert.equal(LIMITS.storage.maxUserCipherRows, 20000);
});

test('ciphers still carry exactly 9 indexes (the 11-rows-per-insert basis)', () => {
  const schema =
    read('src/services/storage-schema.ts') +
    read('src/services/storage-quota.ts');
  const cipherIndexes = schema.match(
    /CREATE (?:UNIQUE )?INDEX(?: IF NOT EXISTS)? \w+ ON ciphers\(/g,
  );
  assert.equal(
    cipherIndexes?.length,
    9,
    'cipher index count changed: re-derive the rows-written cost per ' +
      'insert and re-size instanceDaily in src/config/limits.ts',
  );
});

test('docs quote the same daily quota numbers as LIMITS', () => {
  const vaultWrites = withCommas(LIMITS.instanceDaily.vaultWrites);
  const importItems = withCommas(LIMITS.instanceDaily.importItems);

  const readme = read('README.md');
  assert.ok(readme.includes(`${vaultWrites} requests per day`));
  assert.ok(
    readme.includes(`${importItems} folders and items combined per day`),
  );

  const readmeZh = read('README_ZH.md');
  assert.ok(readmeZh.includes(`每天 ${vaultWrites} 次请求`));
  assert.ok(readmeZh.includes(`合计最多 ${importItems} 项`));

  const guide = read('Bitkey-Beginners-Guide.md');
  assert.ok(guide.includes(`${vaultWrites} requests per day`));
  assert.ok(
    guide.includes(`${importItems} folders and items combined per day`),
  );

  const guideZh = read('Bitkey-新手部署教程.md');
  assert.ok(guideZh.includes(`常规写入每天至多 ${vaultWrites} 次`));
  assert.ok(guideZh.includes(`合计至多 ${importItems} 项`));

  // The old daily-quota figures must not survive anywhere in the docs.
  // (20,000 as vault capacity / per-request cap is legitimate and is
  // deliberately not matched by these quota-specific patterns.)
  for (const [name, doc] of [
    ['README.md', readme],
    ['README_ZH.md', readmeZh],
    ['Bitkey-Beginners-Guide.md', guide],
    ['Bitkey-新手部署教程.md', guideZh],
  ] as const) {
    assert.doesNotMatch(doc, /10,000 requests per day/, name);
    assert.doesNotMatch(doc, /20,000 folders and items/, name);
    assert.doesNotMatch(doc, /每天 10,000 次请求/, name);
    assert.doesNotMatch(doc, /合计最多 20,000 项/, name);
    assert.doesNotMatch(doc, /常规写入每天至多 10,000/, name);
    assert.doesNotMatch(doc, /合计至多 20,000 项/, name);
  }
});
