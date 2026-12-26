import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { chunkImportPayload } from '../webapp/src/lib/import-formats';
import { parsePassmanJson } from '../webapp/src/lib/import-formats-advanced';
import { parseKeeperJson } from '../webapp/src/lib/import-formats-password-managers';
import {
  countMountableBundledAttachments,
  partitionOutOfRangeIndexAttachments,
} from '../webapp/src/components/ImportPage';

// deep480 group B: import regressions.
// 1) Chunked import: a folder spanning chunks only rode in the first
//    chunk, so later ciphers silently lost their folder.
// 2) NodeWarden attachments with an out-of-range cipherIndex matched
//    no chunk and vanished without counting as failed, while still
//    offsetting the dropped-attachment warning.
// 3) Keeper JSON extra folders / Passman extra tags were silently
//    dropped instead of preserved+counted like the deep360 formats.

const fieldsOf = (cipher: any): Array<{ name: string; value: string; type: number }> =>
  Array.isArray(cipher?.fields) ? cipher.fields : [];

test('1: folder spanning chunks rides in every chunk, no cipher loses it', () => {
  const ciphers = Array.from({ length: 12 }, (_, i) => ({ type: 1, name: `Item ${i}` }));
  const payload: any = {
    ciphers,
    folders: [{ name: 'A' }, { name: 'Empty' }],
    folderRelationships: ciphers.map((_, i) => ({ key: i, value: 0 })),
  };
  const chunks = chunkImportPayload(payload, 5);
  assert.ok(chunks.length >= 3);
  let related = 0;
  for (const chunk of chunks) {
    assert.ok(chunk.payload.ciphers.length + chunk.payload.folders.length <= 5,
      `chunk has ${chunk.payload.ciphers.length}+${chunk.payload.folders.length}`);
    assert.equal(chunk.payload.folderRelationships.length, chunk.cipherCount,
      'every cipher keeps a folder relationship in its own chunk');
    for (const rel of chunk.payload.folderRelationships) {
      assert.equal(chunk.payload.folders[rel.value].name, 'A');
      related += 1;
    }
    if (chunk.cipherCount > 0) {
      assert.ok(chunk.payload.folders.some((f) => f.name === 'A'),
        'folder A present in every chunk holding its ciphers');
    }
  }
  assert.equal(related, 12, 'all 12 ciphers keep folder A');
  const folderNames = chunks.flatMap((c) => c.payload.folders.map((f) => f.name));
  assert.equal(folderNames.filter((name) => name === 'Empty').length, 1,
    'unreferenced folder still exactly once');

  // Byte-driven splits behave the same.
  const note = 'x'.repeat(6 * 1024);
  const big: any = {
    ciphers: Array.from({ length: 6 }, (_, i) => ({ type: 2, name: `Note ${i}`, notes: note, fields: [] })),
    folders: [{ name: 'Notes' }],
    folderRelationships: Array.from({ length: 6 }, (_, i) => ({ key: i, value: 0 })),
  };
  const byteChunks = chunkImportPayload(big, 5000, 16 * 1024);
  assert.ok(byteChunks.length >= 2, 'byte limit splits');
  for (const chunk of byteChunks) {
    assert.equal(chunk.payload.folderRelationships.length, chunk.cipherCount);
    assert.ok(chunk.payload.folders.some((f) => f.name === 'Notes'));
  }

  // Two folders interleaved across chunk boundaries both survive.
  const mixed: any = {
    ciphers: Array.from({ length: 10 }, (_, i) => ({ type: 1, name: `M ${i}` })),
    folders: [{ name: 'Home' }, { name: 'Work' }],
    folderRelationships: Array.from({ length: 10 }, (_, i) => ({ key: i, value: i % 2 })),
  };
  for (const chunk of chunkImportPayload(mixed, 4)) {
    assert.equal(chunk.payload.folderRelationships.length, chunk.cipherCount);
    for (const rel of chunk.payload.folderRelationships) {
      const originalIndex = chunk.cipherStart + rel.key;
      assert.equal(chunk.payload.folders[rel.value].name, originalIndex % 2 ? 'Work' : 'Home');
    }
  }
});

test('2: out-of-range cipherIndex attachments are held back as failures', () => {
  const bytes = new Uint8Array([1, 2, 3]);
  const attachments: any[] = [
    { sourceCipherId: 'a', sourceCipherIndex: 0, fileName: 'ok.txt', bytes },
    { sourceCipherId: null, sourceCipherIndex: null, fileName: 'id-only.txt', bytes },
    { sourceCipherId: 'a', sourceCipherIndex: 5, fileName: 'out-of-range.txt', bytes },
    { sourceCipherId: null, sourceCipherIndex: -1, fileName: 'negative.txt', bytes },
    { sourceCipherId: null, sourceCipherIndex: 1.5, fileName: 'fractional.txt', bytes },
    { sourceCipherId: null, sourceCipherIndex: 2, fileName: 'at-end.txt', bytes },
  ];
  const { mountable, outOfRange } = partitionOutOfRangeIndexAttachments(attachments, 2);
  assert.deepEqual(mountable.map((a) => a.fileName), ['ok.txt', 'id-only.txt']);
  assert.deepEqual(
    outOfRange.map((a) => a.fileName),
    ['out-of-range.txt', 'negative.txt', 'fractional.txt', 'at-end.txt'],
    'a valid-looking source id does not rescue an out-of-range index'
  );

  // Only mountable bundled bytes offset the dropped-attachment count.
  assert.equal(countMountableBundledAttachments(attachments, 2), 2);
  assert.equal(
    Math.max(0, 2 - countMountableBundledAttachments([attachments[2]], 2)),
    2,
    'out-of-range bytes do not cancel the dropped warning'
  );
  assert.equal(
    Math.max(0, 2 - countMountableBundledAttachments([attachments[0], attachments[2]], 2)),
    1,
    'mountable bytes still offset it'
  );

  // The import page must partition before chunking, report the held
  // back files as failed, and deduct only mountable bundled bytes.
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /partitionOutOfRangeIndexAttachments\(workingAttachments, working\.ciphers\.length\)/);
  assert.match(page, /heldBackAttachments = \[\.\.\.ambiguousAttachments, \.\.\.outOfRangeAttachments\]/);
  assert.match(page, /result\.attachmentCount \+= heldBackAttachments\.length/);
  assert.match(page, /countMountableBundledAttachments\(attachments, encryptedPayload\.ciphers\.length, encryptedPayload\.ciphers\)/);
  assert.match(page, /countMountableBundledAttachments\(attachments, payload\.ciphers\.length, payload\.ciphers\)/);
  assert.doesNotMatch(page, /droppedAttachmentCount \|\| 0\) - attachments\.length/);
});

test('3: Keeper JSON extra folders preserved as custom fields and counted', () => {
  const payload = parseKeeperJson(JSON.stringify({
    records: [{
      title: 'Site',
      login: 'alice',
      password: 'pw',
      login_url: 'https://example.com',
      folders: [
        { folder: 'Home' },
        { shared_folder: 'Team' },
        { folder: 'Home' },
        { folder: 'Work' },
      ],
    }, {
      title: 'Single',
      login: 'bob',
      password: 'pw2',
      folders: [{ folder: 'Home' }],
    }, {
      title: 'No folders',
      login: 'carol',
      password: 'pw3',
    }],
  }));
  assert.equal(payload.ciphers.length, 3);
  assert.deepEqual(payload.folders, [{ name: 'Home' }], 'only the first folder becomes a folder');
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 0 }, { key: 1, value: 0 }]);
  const cipher = payload.ciphers[0] as any;
  assert.ok(fieldsOf(cipher).some((f) => f.name === 'Additional folders' && f.value === 'Team'));
  assert.ok(fieldsOf(cipher).some((f) => f.name === 'Additional folders' && f.value === 'Work'));
  assert.equal(payload.additionalGroupingCount, 2);
  assert.equal(payload.unsupportedSectionCount, 2, 'extra folders counted for the warning');
  assert.ok((payload.unsupportedSections || []).some((s) => s.includes('additional folders')));
});

test('3b: Passman extra tags preserved as custom fields and counted', () => {
  const payload = parsePassmanJson(JSON.stringify([{
    label: 'Site',
    username: 'alice',
    password: 'pw',
    url: 'https://example.com',
    tags: [{ text: 'Home' }, { text: 'Finance' }, { text: 'Urgent' }, { text: 'Home' }],
  }, {
    label: 'Single',
    username: 'bob',
    password: 'pw2',
    tags: [{ text: 'Home' }],
  }]));
  assert.equal(payload.ciphers.length, 2);
  assert.deepEqual(payload.folders, [{ name: 'Home' }], 'only the first tag becomes a folder');
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 0 }, { key: 1, value: 0 }]);
  const cipher = payload.ciphers[0] as any;
  assert.ok(fieldsOf(cipher).some((f) => f.name === 'Additional tags' && f.value === 'Finance'));
  assert.ok(fieldsOf(cipher).some((f) => f.name === 'Additional tags' && f.value === 'Urgent'));
  assert.equal(payload.additionalGroupingCount, 2);
  assert.equal(payload.unsupportedSectionCount, 2, 'extra tags counted for the warning');
  assert.ok((payload.unsupportedSections || []).some((s) => s.includes('additional tags')));
});
