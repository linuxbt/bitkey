import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { bytesToBase64, encodeXaesKey, encryptBw } from '../webapp/src/lib/crypto';
import { buildAccountEncryptedBitwardenJsonString } from '../webapp/src/lib/export-formats';
import { setLocale, t } from '../webapp/src/lib/i18n';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';

// deep14640 batch 2 (frontend): sealed-blob export rebuild, Bitwarden
// import fields/uris truncation, i18n empty-string preservation,
// zh-TW recovery-key wording, Send auto-copy failure notice, and the
// ThemeSwitch accessible name on the input.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep14640 B5: account export rebuilds sealed blob with only its three fields', async () => {
  const userEnc = new Uint8Array(32).fill(1);
  const userMac = new Uint8Array(16).fill(2);
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(16).fill(4);
  const key = await encryptBw(encodeXaesKey(itemEnc, itemMac, false), userEnc, userMac, 'coseKey');
  const wrappedCek =
    '2.CyickrjPKoZ3gSJsvOeAvw==|ng1CQjZpRTHk5MSSE8qCJmp78+OiyYJaafHE7wwjnXrZ5NRKvofGltEx6KPU15D7P1kuEQ0j7JaxrUzHVh3KGJIO2Qw0IOsy4T9jcJKV7E8=|xdjXmdk3YtUVBWKULPyT9FOsXjLw/0oD0QOemcS9e6Y=';
  const envelope = 'QUJD'.repeat(16);
  const cipher: any = {
    id: 'c1', type: 1, key,
    data: JSON.stringify({
      format_version: 1,
      wrapped_cek: wrappedCek,
      envelope,
      extra: 'must not leak',
      nested: { also: 'dropped' },
    }),
    name: '2.enc', notes: null, folderId: null, favorite: false, reprompt: 0,
    login: null, fields: [], passwordHistory: [],
  };
  const account = JSON.parse(await buildAccountEncryptedBitwardenJsonString({
    ciphers: [cipher], folders: [],
    userEncB64: bytesToBase64(userEnc), userMacB64: bytesToBase64(userMac),
  }));
  const blob = JSON.parse(account.items[0].data);
  assert.deepEqual(Object.keys(blob).sort(), ['envelope', 'format_version', 'wrapped_cek']);
  assert.deepEqual(blob, { format_version: 1, wrapped_cek: wrappedCek, envelope });
});

const fields = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ name: `f${i}`, value: `v${i}`, type: 0, linkedId: null }));
const uris = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ uri: `https://example${i}.test`, uriChecksum: null, match: null }));

test('deep14640 B9: plaintext import truncates fields/uris to caps and counts the excess', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [{
      id: 'i1', type: 1, name: 'Item',
      login: { username: 'u', password: 'p', uris: uris(103) },
      fields: fields(205),
    }],
  });
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.fields.length, 200);
  assert.equal(cipher.fields[199].name, 'f199');
  assert.equal(cipher.login.uris.length, 100);
  assert.equal(cipher.login.uris[99].uri, 'https://example99.test');
  assert.equal(payload.unsupportedSectionCount, 8);
  assert.deepEqual(payload.unsupportedSections, [
    'custom fields over the 200 limit (truncated)',
    'login URIs over the 100 limit (truncated)',
  ]);
  assert.equal(payload.additionalGroupingCount, undefined);

  // Exactly at the caps: nothing truncated, no warning.
  const atCap = normalizeBitwardenImport({
    folders: [],
    items: [{ id: 'i2', type: 1, name: 'Item', login: { uris: uris(100) }, fields: fields(200) }],
  });
  assert.equal((atCap.ciphers[0] as any).fields.length, 200);
  assert.equal((atCap.ciphers[0] as any).login.uris.length, 100);
  assert.equal(atCap.unsupportedSectionCount, undefined);
  assert.equal(atCap.unsupportedSections, undefined);
});

test('deep14640 B9: extra collections cannot push plaintext fields back over the cap', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    collections: [
      { id: 'col1', name: 'One' },
      { id: 'col2', name: 'Two' },
      { id: 'col3', name: 'Three' },
    ],
    items: [{
      id: 'i1', type: 1, name: 'Item', collectionIds: ['col1', 'col2', 'col3'],
      login: null, fields: fields(199),
    }],
  });
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.fields.length, 200);
  assert.equal(cipher.fields[199].value, 'Two');
  // One grouping preserved as a field, the other counted as truncated.
  assert.equal(payload.additionalGroupingCount, 1);
  assert.equal(payload.unsupportedSectionCount, 2);
  assert.ok(payload.unsupportedSections?.some((s) => s.includes('additional collections')));
  assert.ok(payload.unsupportedSections?.some((s) => s.includes('custom fields over the 200 limit')));
});

test('deep14640 B9: account-encrypted import truncates fields/uris and counts the excess', () => {
  const item: any = {
    id: 'i1', type: 1, name: '2.enc',
    login: { username: '2.enc', uris: uris(101), fido2Credentials: [] },
    fields: fields(202),
  };
  const payload = normalizeBitwardenEncryptedAccountImport({ folders: [], items: [item] });
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.fields.length, 200);
  assert.equal(cipher.login.uris.length, 100);
  assert.equal(cipher.login.username, '2.enc', 'other login fields survive the patch');
  assert.equal(payload.unsupportedSectionCount, 3);
  assert.deepEqual(payload.unsupportedSections, [
    'custom fields over the 200 limit (truncated)',
    'login URIs over the 100 limit (truncated)',
  ]);
  // The source item is not mutated.
  assert.equal(item.fields.length, 202);
  assert.equal(item.login.uris.length, 101);
});

test('deep14640 D1: t() preserves intentionally empty translations', async () => {
  await setLocale('ja');
  try {
    // ja prefix is intentionally empty; English is "Open".
    assert.equal(t('txt_backup_recommend_infinicloud_step_2_prefix'), '');
    assert.equal(t('txt_backup_destination_detail_note'), '');
  } finally {
    await setLocale('en');
  }
  assert.equal(t('txt_backup_recommend_infinicloud_step_2_prefix'), 'Open');
  assert.equal(t('txt_backup_destination_detail_note'), '');
  assert.equal(t('txt_no_such_key_deep14640'), 'txt_no_such_key_deep14640');
});

test('deep14640 D2: zh-TW recovery-key import/readback keys are Traditional and on-terminology', () => {
  const zhTw = read('webapp/src/lib/i18n/locales/zh-TW.ts');
  const expected: Record<string, string> = {
    txt_backup_recovery_key_download_first:
      '請先下載私鑰復原檔案；未下載就註冊會讓備份加密給沒人持有的金鑰。',
    txt_backup_recovery_key_import_title: '註冊已有復原金鑰',
    txt_backup_recovery_key_import_help:
      '已有復原檔案（例如使用 Bitkey recovery CLI 產生的 backup-private.bitkey），或想重新啟用已停用的金鑰？選擇檔案並輸入通行短語在本機驗證，然後註冊其公鑰。私鑰不會離開瀏覽器。',
    txt_backup_recovery_key_import_file: '復原檔案（backup-private.bitkey / backup-private-*.json）',
    txt_backup_recovery_key_verify_file: '驗證復原檔案',
    txt_backup_recovery_key_verifying: '驗證中…',
    txt_backup_recovery_key_verified: '已驗證復原金鑰：{keyId}',
    txt_backup_recovery_key_readback_title: '驗證下載的副本',
    txt_backup_recovery_key_readback_help:
      '重新選擇剛下載的 backup-private 檔案並輸入通行短語。磁碟副本驗證通過前註冊保持停用，避免備份加密到一把唯一副本在下載中遺失的金鑰。',
    txt_backup_recovery_key_readback_file: '已下載的復原檔案（backup-private-*.json）',
    txt_backup_recovery_key_verify_downloaded: '驗證已下載的檔案',
  };
  for (const [key, value] of Object.entries(expected)) {
    assert.ok(zhTw.includes(`"${key}": "${value}"`), key);
  }
  // No Simplified-only wording left in this block.
  const block = zhTw.slice(
    zhTw.indexOf('txt_backup_recovery_key_download_first'),
    zhTw.indexOf('txt_backup_recovery_key_register_title')
  );
  assert.doesNotMatch(block, /登记|恢复|钥匙|验证|选择|输入|口令|本地|浏览器|私钥|公钥|启用|退役|磁盘|丢失|下载的文件|恢复文件/);
});

test('deep14640 D3: Send create/update report a failed auto-copy after success', () => {
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  const captures = hook.match(
    /autoCopyFailed = !\(await copyTextToClipboard\(shareUrl, \{ notify: false, lockGeneration \}\)\);/g
  );
  assert.equal(captures?.length, 2, 'both create and update capture the copy result');
  assert.match(
    hook,
    /onNotify\('success', t\('txt_send_created'\)\);\s*\n\s*if \(autoCopyFailed\) onNotify\('error', t\('txt_copy_failed'\)\);/
  );
  assert.match(
    hook,
    /onNotify\('success', t\('txt_send_updated'\)\);\s*\n\s*if \(autoCopyFailed\) onNotify\('error', t\('txt_copy_failed'\)\);/
  );
});

test('deep14640 D4: ThemeSwitch puts the accessible name on the input, not the label', () => {
  const src = read('webapp/src/components/ThemeSwitch.tsx');
  assert.doesNotMatch(src, /<label[^>]*aria-label/);
  assert.match(src, /<input[^>]*aria-label=\{props\.title\}/);
});
