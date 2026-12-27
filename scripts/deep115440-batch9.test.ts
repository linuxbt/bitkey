import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isTrashPurgeSlot } from '../src/index';
import { bytesToBase64, encodeXaesKey, encryptBw, encryptStr } from '../webapp/src/lib/crypto';
import {
  clearRepairScanCache,
  repairCipherKeyMismatches,
  repairCipherUriChecksums,
} from '../webapp/src/lib/api/vault';

// deep115440 batch9 (performance):
// 1) The trash purge's due predicate cannot use an index, so the
//    scheduled chain now runs it only on the hourly (heavy) slot
//    decided from controller.scheduledTime, like the maintenance
//    sweep's heavy/daily tiers. The 30-day retention is unchanged.
// 2) The background repair scans cache already-scanned ciphers
//    module-side (vaultCacheKey + id:revisionDate, per repair kind),
//    so only new/changed ciphers are re-scanned; App clears the
//    cache on lock/logout.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const indexSrc = read('src/index.ts');
const ciphersSrc = read('src/handlers/ciphers.ts');
const appSrc = read('webapp/src/App.tsx');
const vaultSrc = read('webapp/src/lib/api/vault.ts');

test('trash purge runs only on the hourly slot', () => {
  const hour = 60 * 60 * 1000;
  const base = Math.floor(Date.UTC(2026, 11, 27, 10, 0, 0) / hour) * hour;
  // First tick of the hour (cron is */5): the whole first 5 minutes
  // is the slot, matching the maintenance heavy tier.
  assert.equal(isTrashPurgeSlot(base), true);
  assert.equal(isTrashPurgeSlot(base + 4 * 60 * 1000 + 59 * 1000), true);
  // Every later tick in the hour skips the purge.
  for (const minute of [5, 10, 25, 30, 55]) {
    assert.equal(isTrashPurgeSlot(base + minute * 60 * 1000), false, `minute ${minute}`);
  }
  // Next hour is a slot again; exactly 24 of the 288 daily ticks run.
  assert.equal(isTrashPurgeSlot(base + hour), true);
  let slots = 0;
  for (let tick = 0; tick < 288; tick++) {
    if (isTrashPurgeSlot(base + tick * 5 * 60 * 1000)) slots += 1;
  }
  assert.equal(slots, 24);
  // A non-finite scheduled time falls back to the real clock
  // (maintenance-sweep parity) instead of disabling the purge.
  assert.equal(typeof isTrashPurgeSlot(Number.NaN), 'boolean');
});

test('scheduled chain gates the trash purge; 30-day retention untouched', () => {
  assert.match(
    indexSrc,
    /\.\.\.\(isTrashPurgeSlot\(scheduledTimeMs\)\s*\n\s*\? \[\['trash purge', \(\) => purgeExpiredTrash\(env\)\]/,
  );
  // The other purge groups still run every tick.
  assert.match(indexSrc, /\['expired-send purge', \(\) => purgeAllExpiredSends\(env\)\]/);
  assert.match(indexSrc, /\['maintenance sweep', \(\) => runMaintenanceSweep\(env, Date\.now\(\), \{ scheduledTimeMs \}\)\]/);
  // Retention semantics live in ciphers.ts and are not changed here.
  assert.match(ciphersSrc, /export const TRASH_RETENTION_DAYS = 30;/);
});

const enc = new Uint8Array(32).fill(7);
const mac = new Uint8Array(16).fill(9);
const session = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) } as never;

async function uriCipher(id: string, revisionDate: string) {
  const uri = await encryptStr('https://example.com', enc, mac);
  return {
    id, type: 1, deletedDate: null, key: null, name: null, notes: null,
    folderId: null, favorite: false, reprompt: 0, fields: [], revisionDate,
    login: { uris: [{ uri, uriChecksum: null, match: null }] },
  } as never;
}

function putRecorder() {
  const calls: string[] = [];
  const authedFetch = async (url: string) => {
    calls.push(url);
    return new Response('{}', { status: 200 });
  };
  return { calls, authedFetch: authedFetch as never };
}

test('uri-checksum repair scans only new/changed ciphers per vault', async () => {
  clearRepairScanCache();
  const a1 = await uriCipher('a', '2026-12-01T00:00:00.000Z');
  const b1 = await uriCipher('b', '2026-12-01T00:00:00.000Z');
  const first = putRecorder();
  assert.equal(await repairCipherUriChecksums(first.authedFetch, session, [a1, b1], 'vault-1'), 2);
  assert.deepEqual(first.calls, ['/api/ciphers/a', '/api/ciphers/b']);

  // Same vault, same id:revisionDate: nothing is re-scanned.
  const second = putRecorder();
  assert.equal(await repairCipherUriChecksums(second.authedFetch, session, [a1, b1], 'vault-1'), 0);
  assert.deepEqual(second.calls, []);

  // One cipher changed: only it is scanned again.
  const a2 = await uriCipher('a', '2026-12-02T00:00:00.000Z');
  const third = putRecorder();
  assert.equal(await repairCipherUriChecksums(third.authedFetch, session, [a2, b1], 'vault-1'), 1);
  assert.deepEqual(third.calls, ['/api/ciphers/a']);

  // A different vaultCacheKey has its own scan history.
  const otherVault = putRecorder();
  assert.equal(await repairCipherUriChecksums(otherVault.authedFetch, session, [a1, b1], 'vault-2'), 2);

  // Lock/logout clears the cache: the next unlock re-scans.
  clearRepairScanCache();
  const afterLock = putRecorder();
  assert.equal(await repairCipherUriChecksums(afterLock.authedFetch, session, [a1, b1], 'vault-1'), 2);

  // No vaultCacheKey (legacy/test callers): never cached.
  const legacy = putRecorder();
  assert.equal(await repairCipherUriChecksums(legacy.authedFetch, session, [a1]), 1);
  assert.equal(await repairCipherUriChecksums(legacy.authedFetch, session, [a1]), 1);
});

test('key-mismatch and uri-checksum scan caches are independent', async () => {
  clearRepairScanCache();
  // Item key wrapped under the user key, but the name is encrypted
  // with the user key instead of the item key: a repairable mismatch.
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(16).fill(4);
  const cipher = {
    id: 'mixed-1', type: 1, deletedDate: null,
    key: await encryptBw(encodeXaesKey(itemEnc, itemMac, false), enc, mac, 'coseKey'),
    name: await encryptStr('Title', enc, mac), decName: 'Title',
    notes: null, folderId: null, favorite: false, reprompt: 0, fields: [],
    revisionDate: '2026-12-01T00:00:00.000Z',
    login: { uris: [{ uri: await encryptStr('https://example.com', itemEnc, itemMac), decUri: 'https://example.com', uriChecksum: null, match: null }] },
  } as never;

  // Scanning for URI checksums first must not skip the key scan.
  const uriRun = putRecorder();
  assert.equal(await repairCipherUriChecksums(uriRun.authedFetch, session, [cipher], 'vault-1'), 1);
  const keyRun = putRecorder();
  assert.equal(await repairCipherKeyMismatches(keyRun.authedFetch, session, [cipher], 'vault-1'), 1);
  assert.deepEqual(keyRun.calls, ['/api/ciphers/mixed-1']);

  // Both kinds are now cached for this id:revisionDate.
  const again = putRecorder();
  assert.equal(await repairCipherKeyMismatches(again.authedFetch, session, [cipher], 'vault-1'), 0);
  assert.equal(await repairCipherUriChecksums(again.authedFetch, session, [cipher], 'vault-1'), 0);
  assert.deepEqual(again.calls, []);

  clearRepairScanCache();
  const afterLock = putRecorder();
  assert.equal(await repairCipherKeyMismatches(afterLock.authedFetch, session, [cipher], 'vault-1'), 1);
});

test('App wires the cache: vaultCacheKey in, cleared on lock and logout', () => {
  assert.match(appSrc, /repairCipherKeyMismatches\(authedFetch, session, result\.ciphers, vaultCacheKey\)/);
  assert.match(appSrc, /repairCipherUriChecksums\(authedFetch, session, result\.ciphers, vaultCacheKey\)/);
  // The old whole-vault attempt key (access token + every
  // id:revisionDate joined) is gone.
  assert.doesNotMatch(appSrc, /uriChecksumRepairAttemptRef/);
  // lockCurrentSession and logoutNow both clear it.
  const clears = appSrc.match(/clearRepairScanCache\(\)/g) || [];
  assert.equal(clears.length, 2);
  assert.match(appSrc, /function lockCurrentSession[\s\S]{0,2000}clearRepairScanCache\(\)/);
  assert.match(appSrc, /function logoutNow[\s\S]{0,2000}clearRepairScanCache\(\)/);
  // Cache key shape: kind + vaultCacheKey + id:revisionDate.
  assert.match(vaultSrc, /`\$\{kind\}\\0\$\{cacheKey\}\\0\$\{cipher\.id\}:\$\{cipher\.revisionDate \|\| ''\}`/);
});
