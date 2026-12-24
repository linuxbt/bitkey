import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { buildAuditLog } from '../src/services/audit-events';
import { parseDate } from '../src/handlers/sends-shared';
import { bulkRestoreCiphers } from '../src/services/storage-cipher-repo';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep5520: Send dates are ISO-only, free-form strings rejected', () => {
  assert.ok(parseDate('2030-01-02T03:04:05.000Z'));
  assert.ok(parseDate('2030-01-02 03:04:05'));
  assert.ok(parseDate('2030-01-02'));
  assert.equal(parseDate('Jan 2 2030'), null);
  assert.equal(parseDate('2030/01/02'), null);
  assert.equal(parseDate('01/02/2030'), null);
  assert.equal(parseDate('2030-02-30T00:00:00Z'), null);
});

test('deep5520: audit metadata keys actually emitted are kept', () => {
  const row = buildAuditLog({
    action: 'admin.backup.import',
    category: 'data',
    metadata: {
      updatedName: true,
      updatedMasterPasswordHint: false,
      name: 'Pixel',
      restoreWarnings: ['a', 'b'],
      userKeyPreserved: true,
      runtimeAuthStateCleared: true,
      // Non-boolean under a boolean key is still dropped.
      updatedNameString: 'x',
    } as Record<string, unknown>,
  });
  const metadata = JSON.parse(row.metadata || '{}');
  assert.equal(metadata.updatedName, true);
  assert.equal(metadata.updatedMasterPasswordHint, false);
  assert.equal(metadata.name, 'Pixel');
  assert.equal(metadata.restoreWarnings, 2);
  assert.equal(metadata.userKeyPreserved, true);
  assert.equal(metadata.runtimeAuthStateCleared, true);
  const bad = buildAuditLog({
    action: 'account.profile.update',
    category: 'security',
    metadata: { updatedName: 'false', userKeyPreserved: 1 },
  });
  const badMetadata = JSON.parse(bad.metadata || '{}');
  assert.equal('updatedName' in badMetadata, false);
  assert.equal('userKeyPreserved' in badMetadata, false);
});

test('deep5520: bulk chunk partial failure bumps revision for landed chunks', async () => {
  let runs = 0;
  let bumps = 0;
  const db: any = {
    prepare: () => ({
      bind: () => ({
        run: async () => {
          runs++;
          if (runs === 2) throw new Error('chunk failed');
          return { meta: { changes: 1 } };
        },
      }),
    }),
  };
  await assert.rejects(
    bulkRestoreCiphers(db, () => 1, async () => { bumps++; return 'rev'; }, ['a', 'b', 'c'], 'user-1'),
    /chunk failed/
  );
  assert.equal(bumps, 1);

  // No landed chunk -> no bump.
  let bumps2 = 0;
  const db2: any = {
    prepare: () => ({ bind: () => ({ run: async () => { throw new Error('first failed'); } }) }),
  };
  await assert.rejects(
    bulkRestoreCiphers(db2, () => 1, async () => { bumps2++; return 'rev'; }, ['a'], 'user-1'),
    /first failed/
  );
  assert.equal(bumps2, 0);
});

test('deep5520: wiring — backup warnings, trust residue, clipboard, autolock', () => {
  const backup = read('src/handlers/backup.ts');
  assert.match(backup, /pruneError: outcome\.result\.pruneError \?\? null/);
  assert.match(backup, /sizeWarnings: outcome\.result\.sizeWarnings \|\| \[\]/);
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(page, /for \(const warning of result\.warnings \|\| \[\]\)/);
  const devices = read('src/handlers/devices.ts');
  assert.match(devices, /hasRemainingTrustedTokens\(env, userId\)/);
  assert.match(devices, /hasRemainingTrustedTokens\(env, userId, \[normalized\]\)/);
  assert.match(devices, /changedWriteFailed/);
  const clipboard = read('webapp/src/lib/clipboard.ts');
  assert.match(clipboard, /lockGeneration: options\.lockGeneration \?\? getLockGeneration\(\)/);
  const app = read('webapp/src/App.tsx');
  assert.match(app, /Math\.min\(lastActivityAtRef\.current, Date\.now\(\)\)/);
});
