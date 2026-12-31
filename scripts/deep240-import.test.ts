import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  chunkImportPayload,
  dedupeImportPayload,
  estimateImportWireBytes,
  findOversizedImportFields,
  IMPORT_CHUNK_BYTE_LIMIT,
  IMPORT_CHUNK_ITEM_LIMIT,
  IMPORT_FIELD_ENC_LIMITS,
  parseImportPayloadBySource,
} from '../webapp/src/lib/import-formats';
import {
  parseNodeWardenAttachmentArray,
  remapImportAttachmentsAfterDedupe,
  resolveImportAttachmentTarget,
} from '../webapp/src/lib/import-attachments';
import { parseSerializedUris } from '../webapp/src/lib/import-format-shared';
import {
  buildBitwardenCsvString,
  buildNodeWardenAttachmentRecords,
  buildNodeWardenPlainJsonDocument,
  NODEWARDEN_JSON_MAX_IMPORT_BYTES,
} from '../webapp/src/lib/export-formats';
import { LIMITS } from '../src/config/limits';

// deep240 import/export fidelity regressions (items 5-9).

test('5: attachments of a skipped duplicate land on the kept copy', () => {
  const cipher = (id: string) => ({
    id, type: 1, name: 'Site', notes: null,
    login: { username: 'alice', password: 'pw', uris: [{ uri: 'https://example.com' }] },
    fields: [],
  });
  const payload: any = {
    ciphers: [cipher('kept-id'), cipher('dup-id')],
    folders: [], folderRelationships: [],
  };
  const deduped = dedupeImportPayload(payload);
  assert.equal(deduped.duplicateCount, 1);
  assert.equal(deduped.payload.ciphers.length, 1);

  const bytes = new Uint8Array([1, 2, 3]);
  const attachments = [
    // ZIP bundle shape: source id only, pointing at the skipped copy.
    { sourceCipherId: 'dup-id', sourceCipherIndex: null, fileName: 'zip.txt', bytes },
    // NodeWarden shape: index + id of the skipped copy.
    { sourceCipherId: 'dup-id', sourceCipherIndex: 1, fileName: 'nw.txt', bytes },
    // Index/id already disagree in the source: must stay a loud failure.
    { sourceCipherId: 'someone-else', sourceCipherIndex: 1, fileName: 'bad.txt', bytes },
  ];
  const remapped = remapImportAttachmentsAfterDedupe(
    attachments, payload.ciphers, deduped.indexMap, deduped.payload.ciphers
  );
  const cipherMap = [{ index: 0, sourceId: 'kept-id', id: 'new-cipher-id' }];
  assert.deepEqual(resolveImportAttachmentTarget(remapped[0], cipherMap), { targetCipherId: 'new-cipher-id' });
  assert.deepEqual(resolveImportAttachmentTarget(remapped[1], cipherMap), { targetCipherId: 'new-cipher-id' });
  assert.equal(resolveImportAttachmentTarget(remapped[2], cipherMap).targetCipherId, null);

  // The import page must actually use the remap (both coordinates).
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /remapImportAttachmentsAfterDedupe\(/);
});

test('6: chunking bounds estimated wire bytes, not only item count', () => {
  const note = 'x'.repeat(6 * 1024);
  const payload: any = {
    ciphers: Array.from({ length: 5001 }, (_, i) => ({
      type: 2, name: `Note ${i}`, notes: note, fields: [],
    })),
    folders: [], folderRelationships: [],
  };
  const chunks = chunkImportPayload(payload);
  assert.ok(chunks.length >= 3, `expected byte-driven splits, got ${chunks.length} chunks`);
  assert.equal(chunks.reduce((sum, c) => sum + c.cipherCount, 0), 5001, 'no item lost or duplicated');
  for (const chunk of chunks) {
    assert.ok(chunk.payload.ciphers.length + chunk.payload.folders.length <= IMPORT_CHUNK_ITEM_LIMIT);
    const estimated = chunk.payload.ciphers.reduce(
      (sum: number, c: any) => sum + estimateImportWireBytes(c) + 512, 0
    );
    assert.ok(
      estimated <= IMPORT_CHUNK_BYTE_LIMIT || chunk.cipherCount === 1,
      `chunk estimated ${estimated} bytes over budget ${IMPORT_CHUNK_BYTE_LIMIT}`
    );
    assert.ok(estimated < LIMITS.request.maxBodyBytes, 'chunk must stay under the 25MiB body cap');
  }
  // Cipher coordinates stay contiguous for attachment remapping.
  let expectedStart = 0;
  for (const chunk of chunks) {
    assert.equal(chunk.cipherStart, expectedStart);
    expectedStart += chunk.cipherCount;
  }

  // Small items still chunk by count alone.
  const tiny: any = {
    ciphers: Array.from({ length: 5001 }, (_, i) => ({ type: 1, name: `I${i}` })),
    folders: [], folderRelationships: [],
  };
  assert.equal(chunkImportPayload(tiny).length, 6); // 1000/chunk (closeout P2)
});

test('7: NodeWarden JSON export with ~24MiB attachments fits the import cap', async () => {
  const attachmentBytes = new Uint8Array(24 * 1024 * 1024 + 1024).fill(7);
  const records = await buildNodeWardenAttachmentRecords(
    [{ cipherId: 'c1', attachmentId: 'a1', fileName: 'big.bin', bytes: attachmentBytes }],
    new Map([['c1', 0]])
  );
  const doc = buildNodeWardenPlainJsonDocument(
    { folders: [], items: [{ id: 'c1', type: 2, name: 'Note' }] },
    records
  );
  const text = JSON.stringify(doc);
  assert.ok(text.length > 32 * 1024 * 1024, 'export exceeds the generic 32MiB text cap');
  assert.ok(text.length <= NODEWARDEN_JSON_MAX_IMPORT_BYTES, 'export fits the NodeWarden import cap');

  const parsed = JSON.parse(text);
  const roundTripped = await parseNodeWardenAttachmentArray(parsed.nodewardenAttachments);
  assert.equal(roundTripped.skippedCount, 0);
  assert.equal(roundTripped.attachments.length, 1);
  assert.equal(roundTripped.attachments[0].bytes.byteLength, attachmentBytes.byteLength);
  assert.equal(roundTripped.attachments[0].sha256, records[0].sha256);

  // The import page applies the raised cap to this source only.
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /source === 'nodewarden_json' \? NODEWARDEN_JSON_MAX_IMPORT_BYTES/);
});

test('8: CSV login_uri with commas/quotes round-trips exactly', () => {
  const uris = [
    'https://example.com/?a=1,b=2',
    'https://example.com/"quoted"',
    'https://example.com/?next=https://other.example/x,y',
    'https://plain.example/',
  ];
  const csv = buildBitwardenCsvString({
    folders: [],
    items: [{
      type: 1, name: 'Site', notes: '',
      login: {
        username: 'alice', password: 'pw',
        uris: uris.map((uri) => ({ uri })),
      },
    }],
  });
  const payload = parseImportPayloadBySource('bitwarden_csv', csv);
  const login = payload.ciphers[0].login as any;
  assert.deepEqual(login.uris.map((u: any) => u.uri), uris);

  // Legacy unquoted lists from other exporters keep working, including
  // a comma inside one unquoted URI.
  assert.deepEqual(
    parseSerializedUris('https://a.example/?x=1,y=2,https://b.example/'),
    ['https://a.example/?x=1,y=2', 'https://b.example/']
  );
});

test('9: oversized-field precheck mirrors server caps, folder names included', () => {
  // Pin every precheck limit that has a LIMITS.request counterpart.
  assert.equal(IMPORT_FIELD_ENC_LIMITS.name, LIMITS.request.cipherNameMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.notes, LIMITS.request.cipherNotesMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.username, LIMITS.request.loginUsernameMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.password, LIMITS.request.loginPasswordMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.totp, LIMITS.request.loginTotpMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.fieldName, LIMITS.request.cipherFieldNameMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.fieldValue, LIMITS.request.cipherFieldValueMaxEncLength);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.folderName, LIMITS.request.folderNameMaxLength);
  // Hardcoded in validateCipherEncryptedFieldsForCompatibility.
  assert.equal(IMPORT_FIELD_ENC_LIMITS.uri, 10000);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.cardField, 1000);
  assert.equal(IMPORT_FIELD_ENC_LIMITS.typedField, 10000);
  // deep13440 B5: sshKey EncStrings cap at 100000 server-side, not
  // the 10000 typed-field cap.
  assert.equal(IMPORT_FIELD_ENC_LIMITS.sshKey, 100000);

  const payload: any = {
    ciphers: [
      // 8KB note / field value: imports fine, must not warn as skipped.
      { type: 2, name: 'Long note', notes: 'x'.repeat(8000), fields: [{ name: 'f', value: 'y'.repeat(8000) }] },
      // ~80KB note: EncString estimate passes the 100000 cap, must warn.
      { type: 2, name: 'Huge note', notes: 'x'.repeat(80000), fields: [] },
    ],
    folders: [
      { name: 'Short' },
      // 800 plaintext chars encrypt past the 1000-char folder cap and
      // would 400 the whole chunk; the precheck must name it.
      { name: 'f'.repeat(800) },
    ],
    folderRelationships: [],
  };
  const oversized = findOversizedImportFields(payload);
  assert.ok(!oversized.some((r) => r.index === 0 && r.field !== 'folder.name'), JSON.stringify(oversized));
  assert.ok(oversized.some((r) => r.index === 1 && r.field === 'notes' && r.limit === 100000));
  assert.ok(oversized.some((r) => r.field === 'folder.name' && r.limit === 1000));
  assert.equal(oversized.filter((r) => r.field === 'folder.name').length, 1);

  // deep13440 B5: a 20000-char SSH private key encrypts past the
  // 10000 typed-field cap but within the 100000 sshKey cap, so it
  // must not warn; an 80000-char one must warn at limit 100000.
  const sshPayload: any = {
    ciphers: [
      { type: 5, name: 'SSH ok', sshKey: { privateKey: 'k'.repeat(20000) }, fields: [] },
      { type: 5, name: 'SSH huge', sshKey: { privateKey: 'k'.repeat(80000) }, fields: [] },
    ],
    folders: [],
    folderRelationships: [],
  };
  const sshOversized = findOversizedImportFields(sshPayload);
  assert.ok(
    !sshOversized.some((r) => r.index === 0),
    `20000-char SSH field must not warn: ${JSON.stringify(sshOversized)}`);
  assert.ok(sshOversized.some(
    (r) => r.index === 1 && r.field === 'sshKey.privateKey' && r.limit === 100000),
  JSON.stringify(sshOversized));
});
