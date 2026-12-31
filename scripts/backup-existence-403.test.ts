import assert from 'node:assert/strict';
import test from 'node:test';
import { remoteArchivePreExisted } from '../src/handlers/backup';

// Regression (2026-12-31, Tigris S3 destination): manual remote backup
// aborted with "Remote backup existence check failed: S3 existence
// check failed: 403". The new archive name is timestamped, so HEAD
// targets a missing key; S3-compatible stores may answer 403 instead
// of 404 for a missing key while listing works fine. The check must
// confirm via the root listing instead of aborting the backup, and
// must still surface the error when the listing fails too (real
// credential/permission failure).

const FILE = 'bitkey_backup_20261231_235800_abc12.zip';

function fakeSession(over: Record<string, unknown>): any {
  return {
    exists: async () => false,
    list: async () => ({ provider: 's3', currentPath: '', parentPath: null, items: [] }),
    ...over,
  };
}

const item = (name: string, isDirectory = false) => ({
  path: name, name, isDirectory, size: 123, modifiedAt: null,
});

test('HEAD 200/404 answers pass through without listing', async () => {
  let listed = false;
  const list = async () => { listed = true; throw new Error('must not list'); };
  assert.equal(await remoteArchivePreExisted(fakeSession({
    exists: async () => true, list,
  }), FILE), true);
  assert.equal(await remoteArchivePreExisted(fakeSession({
    exists: async () => false, list,
  }), FILE), false);
  assert.equal(listed, false);
});

test('HEAD 403 with listing proving absence: backup proceeds', async () => {
  const preExisted = await remoteArchivePreExisted(fakeSession({
    exists: async () => { throw new Error('S3 existence check failed: 403'); },
    list: async () => ({
      provider: 's3', currentPath: '', parentPath: null,
      items: [item('bitkey_backup_20261225_111324_5b9e7.zip'), item('attachments', true)],
    }),
  }), FILE);
  assert.equal(preExisted, false);
});

test('HEAD 403 with listing showing the archive: pre-existed', async () => {
  const preExisted = await remoteArchivePreExisted(fakeSession({
    exists: async () => { throw new Error('S3 existence check failed: 403'); },
    list: async () => ({
      provider: 's3', currentPath: '', parentPath: null,
      items: [item(FILE)],
    }),
  }), FILE);
  assert.equal(preExisted, true);
});

test('HEAD 403 and listing 403: real credential error still surfaces', async () => {
  await assert.rejects(
    remoteArchivePreExisted(fakeSession({
      exists: async () => { throw new Error('S3 existence check failed: 403'); },
      list: async () => { throw new Error('S3 listing failed: 403'); },
    }), FILE),
    /Remote backup existence check failed: S3 existence check failed: 403/
  );
});
