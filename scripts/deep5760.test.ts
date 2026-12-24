import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { bulkDeleteSends } from '../src/services/storage-send-repo';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep5760: wildcard-DNS tenants are never equivalent', () => {
  assert.equal(normalizeEquivalentDomain('127.0.0.1.nip.io'), '127.0.0.1.nip.io');
  assert.notEqual(normalizeEquivalentDomain('127.0.0.1.nip.io'), normalizeEquivalentDomain('10.0.0.1.nip.io'));
  assert.equal(normalizeEquivalentDomain('nip.io'), '');
  assert.equal(normalizeEquivalentDomain('127-0-0-1.sslip.io'), '127-0-0-1.sslip.io');
  assert.equal(normalizeEquivalentDomain('tenant.localtest.me'), 'tenant.localtest.me');
});

test('deep5760: bulk delete Sends bumps revision on partial failure', async () => {
  let calls = 0;
  let bumps = 0;
  const db = {
    prepare: () => ({
      bind: () => ({
        all: async () => {
          calls += 1;
          if (calls > 1) throw new Error('chunk failed');
          return { results: [{ id: 'a' }] };
        },
      }),
    }),
  } as never;
  await assert.rejects(
    bulkDeleteSends(db, () => 1, async () => { bumps += 1; return 'rev'; }, ['a', 'b'], 'u1'),
    /chunk failed/);
  assert.equal(bumps, 1);
});

test('deep5760: wiring — shrinkwrap gate, index read-back, orphan stat, rebind, residue', () => {
  assert.match(read('scripts/validate-supply-chain.mjs'), /rejectShrinkwrap/);
  assert.match(read('src/handlers/backup.ts'), /read-back verification failed/);
  assert.match(read('src/services/backup-uploader.ts'), /attachment blob still exists after delete/);
  assert.match(read('src/handlers/identity.ts'), /const rebound = await storage\.rebindRefreshTokenDeviceStamp/);
  assert.equal((read('src/handlers/devices.ts').match(/hasDeviceDeleteTargets\(userId, normalized\)/g) || []).length >= 4, true);
  assert.match(read('src/durable/backup-transfer-runner.ts'), /download failed: 404/);
  assert.match(read('webapp/src/App.tsx'), /lastActivityMonoRef/);
  assert.match(read('webapp/src/components/SettingsPage.tsx'), /setStepUpCode\(''\)/);
});
