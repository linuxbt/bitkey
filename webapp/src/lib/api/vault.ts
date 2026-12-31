import { base64ToBytes, createXaesKey, decryptBw, decryptBwFileData, decryptStr, encodeXaesKey, encryptBw, encryptBwFileData, encryptStr, parseXaesKey, sha256Base64, unwrapXaesKey } from '../crypto';
import { looksLikeCipherString } from '../app-support';
import { decryptSingleCipher } from '../decrypt-cipher';
import type {
  Cipher,
  CipherPasswordHistoryEntry,
  Folder,
  SessionState,
  VaultDraft,
  VaultDraftField,
} from '../types';
import {
  BULK_API_CHUNK_SIZE,
  chunkArray,
  createApiError,
  parseErrorMessage,
  parseJson,
  assertSameOriginUrl,
  uploadDirectEncryptedPayload,
  uploadWithProgress,
  type AuthedFetch,
  type SensitiveOperationProof,
} from './shared';
import { readResponseBytesWithProgress } from '../download';
import { loadVaultCoreSyncSnapshot } from './vault-sync';
import { cipherFieldMetadata } from '../cipher-fields';
import { uriDedupeKey } from '../import-format-shared';
import { t } from '../i18n';

type CipherLoginData = NonNullable<Cipher['login']>;

// deep37440: the editor carries the Passkey list as it looked when
// editing began, so a save can tell "the user deleted this" apart
// from "another client added this after the editor opened". It is
// client-side only and never sent to the server (the payload is
// built field by field below).
export type VaultDraftWithPasskeyBaseline = VaultDraft & {
  loginFido2BaselineCredentials?: Array<Record<string, unknown>>;
};
const NODEWARDEN_WEB_REPAIR_HEADER = 'X-NodeWarden-Web';

export async function getFolders(authedFetch: AuthedFetch, cacheKey: string): Promise<Folder[]> {
  const body = await loadVaultCoreSyncSnapshot(authedFetch, cacheKey);
  return body.folders || [];
}

export async function getFolderById(authedFetch: AuthedFetch, folderId: string): Promise<Folder> {
  const id = String(folderId || '').trim();
  if (!id) throw new Error('Folder id is required');
  const resp = await authedFetch(`/api/folders/${encodeURIComponent(id)}`);
  if (resp.status === 404) throw createApiError('Folder not found', 404);
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_load_failed')));
  const body = await parseJson<Folder>(resp);
  if (!body?.id) throw new Error('Load folder failed');
  return body;
}

export async function createFolder(
  authedFetch: AuthedFetch,
  session: SessionState,
  name: string
): Promise<Folder> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const enc = base64ToBytes(session.symEncKey);
  const mac = base64ToBytes(session.symMacKey);
  const encryptedName = await encryptStr(name, enc, mac);
  const resp = await authedFetch('/api/folders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: encryptedName }),
  });
  if (!resp.ok) throw new Error('Create folder failed');
  const body = await parseJson<Folder>(resp);
  if (!body?.id) throw new Error('Create folder failed');
  return body;
}

export async function encryptFolderImportName(session: SessionState, name: string): Promise<string> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const enc = base64ToBytes(session.symEncKey);
  const mac = base64ToBytes(session.symMacKey);
  return encryptStr(name, enc, mac);
}

export async function deleteFolder(
  authedFetch: AuthedFetch,
  folderId: string,
  proof: SensitiveOperationProof
): Promise<void> {
  const id = String(folderId || '').trim();
  if (!id) throw new Error('Folder id is required');
  const resp = await authedFetch(`/api/folders/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(proof),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_delete_folder_failed')));
}

export async function bulkDeleteFolders(
  authedFetch: AuthedFetch,
  ids: string[],
  proof: SensitiveOperationProof
): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return;
  // Single request: one proof covers the batch and step-up codes are
  // single-use, so chunking would fail on the second chunk.
  const resp = await authedFetch('/api/folders/delete', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: uniqueIds, ...proof }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_delete_folder_failed')));
}

export async function updateFolder(
  authedFetch: AuthedFetch,
  session: SessionState,
  folderId: string,
  name: string
): Promise<Folder> {
  const id = String(folderId || '').trim();
  if (!id) throw new Error('Folder id is required');
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const enc = base64ToBytes(session.symEncKey);
  const mac = base64ToBytes(session.symMacKey);
  const encryptedName = await encryptStr(name, enc, mac);
  const resp = await authedFetch(`/api/folders/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: encryptedName }),
  });
  if (!resp.ok) throw new Error('Update folder failed');
  const body = await parseJson<Folder>(resp);
  if (!body?.id) throw new Error('Update folder failed');
  return body;
}

export async function getCiphers(authedFetch: AuthedFetch, cacheKey: string): Promise<Cipher[]> {
  const body = await loadVaultCoreSyncSnapshot(authedFetch, cacheKey);
  return body.ciphers || [];
}

export async function getCipherById(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}`);
  if (resp.status === 404) throw createApiError('Cipher not found', 404);
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_load_failed')));
  const body = await parseJson<Cipher>(resp);
  if (!body?.id) throw new Error('Load cipher failed');
  return body;
}

export interface CiphersImportPayload {
  ciphers: Array<Record<string, unknown>>;
  folders: Array<{ name: string; sourceKey?: string }>;
  folderRelationships: Array<{ key: number; value: number }>;
  // Client-side only: source entries the import parser skipped (empty,
  // unsupported, trashed/archived or malformed). Reported in the import
  // summary as a warning; never sent to the server.
  skippedCount?: number;
  // Client-side only: attachments present in the source file that this
  // import format cannot carry (no file bytes). Reported in the import
  // summary as a warning so they are migrated manually instead of being
  // silently dropped; never sent to the server.
  droppedAttachmentCount?: number;
  // Client-side only: passkeys / password-history entries in the source
  // file that this import cannot carry (or that exceed vault caps).
  // Warned in the import summary; never sent to the server.
  droppedPasskeyCount?: number;
  droppedHistoryCount?: number;
  // Client-side only: entries in source sections this importer does not
  // support at all (e.g. Dashlane JSON sections other than
  // AUTHENTIFIANT). Counted and named in the import summary instead of
  // being silently discarded; never sent to the server.
  unsupportedSectionCount?: number;
  unsupportedSections?: string[];
  // Client-side only: additional tags/folders/collections beyond the
  // one folder an item can live in, preserved as custom fields and
  // counted for their own summary line (they were imported, unlike
  // unsupported sections). Also included in unsupportedSectionCount
  // for backward-compatible warning totals; never sent to the server.
  additionalGroupingCount?: number;
  // Client-side only: folder/collection references (or chunking
  // relationships) that could not be applied — unknown id, unnamed
  // folder, invalid/duplicate relationship. Added to the server's
  // skipped-relationship count in the summary; never sent.
  skippedRelationshipCount?: number;
  // Sent as the Idempotency-Key header, never in the body. The import
  // page mints one key per selected file + import options and reuses it
  // when the same import is retried after a failure, so the server can
  // deduplicate the retry instead of doubling folders and ciphers.
  idempotencyKey?: string;
  // Sent as the X-Import-Payload-Hmac header, never in the body:
  // stable HMAC over the plaintext chunk (before re-encryption with
  // fresh IVs), so the server binds its idempotency seed to the
  // plaintext instead of the ever-changing wire body.
  payloadHmac?: string;
}

export interface ImportedCipherMapEntry {
  index: number;
  sourceId: string | null;
  id: string;
}

export interface ImportCiphersResult {
  cipherMap: ImportedCipherMapEntry[] | null;
  // Items the server precheck skipped (oversized / unimportable)
  // while importing the rest of the batch. skippedIndexes are payload
  // cipher indexes, so the summary can exclude them from the imported
  // count and attachments targeting them fail explicitly.
  skippedCount: number;
  skippedIndexes: number[];
  // Per-item server skip reasons (payload index + reason), shown in the
  // import summary so the user knows what to fix instead of only a count.
  skippedItems: Array<{ index: number; reason: string }>;
  // deep5280: folders/relationships the server skipped (reported
  // via X-Import-Skipped-Folders/-Relationships headers and the
  // body's skippedFolders list). The summary must deduct skipped
  // folders from the folder count and warn, instead of reporting
  // every requested folder as imported.
  skippedFolderCount: number;
  skippedFolderIndexes: number[];
  skippedRelationshipCount: number;
  // deep13440: items that imported but lost nested entries
  // (non-object fields/history/uris, SSH without key material).
  // Count is affected items (one server row per item); the header
  // X-Import-Skipped-Nested-Entries is the fallback when the body
  // carries no per-item rows.
  skippedNestedCount: number;
  skippedNestedItems: Array<{ index: number; reason: string }>;
}

const IMPORT_ITEM_LIMIT = 20000;

export async function importCiphers(
  authedFetch: AuthedFetch,
  payload: CiphersImportPayload,
  options?: { returnCipherMap?: boolean }
): Promise<ImportCiphersResult> {
  const returnCipherMap = !!options?.returnCipherMap;
  const url = returnCipherMap ? '/api/ciphers/import?returnCipherMap=1' : '/api/ciphers/import';
  const totalItems = (payload.folders?.length || 0) + (payload.ciphers?.length || 0);
  if (totalItems > IMPORT_ITEM_LIMIT) {
    throw new Error(`Import exceeds maximum of ${IMPORT_ITEM_LIMIT} items`);
  }
  const {
    skippedCount: _skippedCount,
    droppedAttachmentCount: _droppedAttachmentCount,
    droppedPasskeyCount: _droppedPasskeyCount,
    droppedHistoryCount: _droppedHistoryCount,
    unsupportedSectionCount: _unsupportedSectionCount,
    unsupportedSections: _unsupportedSections,
    additionalGroupingCount: _additionalGroupingCount,
    skippedRelationshipCount: _skippedRelationshipCount,
    idempotencyKey,
    payloadHmac,
    ...wirePayload
  } = payload;
  const resp = await authedFetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}),
      ...(payloadHmac ? { 'X-Import-Payload-Hmac': payloadHmac } : {}),
    },
    body: JSON.stringify(wirePayload),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_import_failed')));
  const headerCount = (name: string): number => {
    const value = Number(resp.headers.get(name));
    return Number.isInteger(value) && value > 0 ? value : 0;
  };
  const skippedCount = headerCount('X-Import-Skipped-Items');
  const headerSkippedFolders = headerCount('X-Import-Skipped-Folders');
  const skippedRelationshipCount = headerCount('X-Import-Skipped-Relationships');
  const headerSkippedNested = headerCount('X-Import-Skipped-Nested-Entries');
  if (!returnCipherMap) {
    return {
      cipherMap: null, skippedCount, skippedIndexes: [], skippedItems: [],
      skippedFolderCount: headerSkippedFolders, skippedFolderIndexes: [],
      skippedRelationshipCount,
      skippedNestedCount: headerSkippedNested, skippedNestedItems: [],
    };
  }

  const body =
    (await parseJson<{
      cipherMap?: Array<{ index?: number; sourceId?: string | null; id?: string }>;
      skipped?: Array<{ index?: number; reason?: string }>;
      skippedFolders?: Array<{ index?: number; reason?: string }>;
      skippedNested?: Array<{ index?: number; reason?: string }>;
    }>(resp)) || {};
  const skippedFolderIndexes = (Array.isArray(body.skippedFolders) ? body.skippedFolders : [])
    .map((row) => Number(row?.index))
    .filter((index) => Number.isInteger(index) && index >= 0);
  const skippedFolderCount = Math.max(headerSkippedFolders, skippedFolderIndexes.length);
  const skippedItems = (Array.isArray(body.skipped) ? body.skipped : [])
    .map((row) => ({
      index: Number(row?.index),
      reason: String(row?.reason || '').trim(),
    }))
    .filter((row) => Number.isInteger(row.index) && row.index >= 0);
  const skippedIndexes = skippedItems.map((row) => row.index);
  const skippedNestedItems = (Array.isArray(body.skippedNested) ? body.skippedNested : [])
    .map((row) => ({
      index: Number(row?.index),
      reason: String(row?.reason || '').trim(),
    }))
    .filter((row) => Number.isInteger(row.index) && row.index >= 0);
  const skippedNestedCount = Math.max(headerSkippedNested, skippedNestedItems.length);
  if (!Array.isArray(body.cipherMap)) {
    return {
      cipherMap: [], skippedCount: Math.max(skippedCount, skippedIndexes.length),
      skippedIndexes, skippedItems,
      skippedFolderCount, skippedFolderIndexes, skippedRelationshipCount,
      skippedNestedCount, skippedNestedItems,
    };
  }

  const responses: ImportedCipherMapEntry[] = [];
  for (const row of body.cipherMap) {
    const index = Number(row?.index);
    const id = String(row?.id || '').trim();
    if (!Number.isFinite(index) || !id) continue;
    const sourceRaw = String(row?.sourceId || '').trim();
    responses.push({
      index,
      id,
      sourceId: sourceRaw || null,
    });
  }
  return {
    cipherMap: responses,
    skippedCount: Math.max(skippedCount, skippedIndexes.length),
    skippedIndexes,
    skippedItems,
    skippedFolderCount,
    skippedFolderIndexes,
    skippedRelationshipCount,
    skippedNestedCount,
    skippedNestedItems,
  };
}

export interface AttachmentDownloadInfo {
  id: string;
  url: string;
  fileName: string | null;
  key: string | null;
  size: string | null;
  sizeName: string | null;
}

export async function getAttachmentDownloadInfo(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentId: string
): Promise<AttachmentDownloadInfo> {
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`);
  if (!resp.ok) {
    // deep2040: carry the status so export can skip a 404 (blob gone)
    // without masking other failures as skippable.
    const error = new Error(await parseErrorMessage(resp, t('txt_load_failed'))) as Error & { status?: number };
    error.status = resp.status;
    throw error;
  }
  const body =
    (await parseJson<{
      id?: string;
      url?: string;
      fileName?: string | null;
      key?: string | null;
      size?: string | null;
      sizeName?: string | null;
    }>(resp)) || {};
  const id = String(body.id || attachmentId || '').trim();
  const url = String(body.url || '').trim();
  if (!id || !url) throw new Error('Invalid attachment download response');
  assertSameOriginUrl(url);
  return {
    id,
    url,
    fileName: body.fileName ?? null,
    key: body.key ?? null,
    size: body.size ?? null,
    sizeName: body.sizeName ?? null,
  };
}

export async function uploadCipherAttachment(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipherId: string,
  file: File,
  cipherForKey?: Cipher | null,
  onProgress?: (percent: number | null) => void
): Promise<void> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  if (!file) throw new Error('File is required');

  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  const itemKeys = await getCipherKeys(cipherForKey || null, userEnc, userMac);

  const encryptedFileName = await encryptTextValue(file.name, itemKeys.enc, itemKeys.mac);
  if (!encryptedFileName) throw new Error('Invalid attachment name');

  const attachmentRawKey = createXaesKey();
  const attachmentWrappedKey = await encryptBw(encodeXaesKey(attachmentRawKey.enc, attachmentRawKey.kid, false), itemKeys.enc, itemKeys.mac, 'coseKey');
  // deep1080: reject oversized files before reading into memory
  // (server attachment cap is 100 MiB).
  if (file.size > 100 * 1024 * 1024) {
    throw new Error('Attachment exceeds the 100 MiB limit');
  }
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const encryptedBytes = await encryptBwFileData(fileBytes, attachmentRawKey.enc, attachmentRawKey.kid);

  const metaResp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/attachment/v2`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fileName: encryptedFileName,
      key: attachmentWrappedKey,
      fileSize: encryptedBytes.byteLength,
    }),
  });
  if (!metaResp.ok) throw new Error(await parseErrorMessage(metaResp, 'Create attachment failed'));

  const meta =
    (await parseJson<{
      attachmentId?: string;
      url?: string;
      fileUploadType?: number;
    }>(metaResp)) || {};
  const attachmentId = String(meta.attachmentId || '').trim();
  const uploadUrl = String(meta.url || '').trim();
  if (!attachmentId || !uploadUrl) throw new Error('Create attachment failed');
  if (!session.accessToken) throw new Error('Unauthorized');

  const payload = new ArrayBuffer(encryptedBytes.byteLength);
  new Uint8Array(payload).set(encryptedBytes);
  const uploadResp = await uploadDirectEncryptedPayload({
    accessToken: session.accessToken,
    uploadUrl,
    payload,
    fileUploadType: meta.fileUploadType,
    unsupportedMessage: 'Unsupported attachment upload type',
    onProgress,
  });
  if (!uploadResp.ok) {
    try {
      await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/attachment/${encodeURIComponent(attachmentId)}`, { method: 'DELETE' });
    } catch {
      // ignore rollback failure
    }
    throw new Error(await parseErrorMessage(uploadResp, t('txt_upload_attachment_failed')));
  }
}

export async function deleteCipherAttachment(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentId: string,
  proof: SensitiveOperationProof
): Promise<void> {
  const cid = String(cipherId || '').trim();
  const aid = String(attachmentId || '').trim();
  if (!cid || !aid) throw new Error('Attachment id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cid)}/attachment/${encodeURIComponent(aid)}/delete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(proof),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Delete attachment failed'));
}

// One proof covers the whole batch (step-up codes are single-use).
export async function bulkDeleteCipherAttachments(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentIds: string[],
  proof: SensitiveOperationProof
): Promise<void> {
  const cid = String(cipherId || '').trim();
  const ids = Array.from(new Set(attachmentIds.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!cid || !ids.length) throw new Error('Attachment id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cid)}/attachments/delete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids, ...proof }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Delete attachment failed'));
}

export async function repairCipherAttachmentMetadata(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentId: string,
  metadata: { fileName?: string; key?: string | null },
  proof?: SensitiveOperationProof
): Promise<void> {
  const resp = await authedFetch(
    `/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}/metadata`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      // Rewriting an existing attachment's fileName/key is a
      // destructive-class change on the server and takes
      // master-password + step-up proof; echoing stored values does not.
      body: JSON.stringify({ ...metadata, ...(proof || {}) }),
    }
  );
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Update attachment metadata failed'));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

async function decryptCipherStringWithKey(
  value: string,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Uint8Array | null> {
  try {
    return await decryptBw(value, enc, mac, 'coseKey');
  } catch {
    return null;
  }
}

async function decryptAttachmentFileName(
  rawFileName: string,
  itemKeys: { enc: Uint8Array; mac: Uint8Array },
  userKeys: { enc: Uint8Array; mac: Uint8Array }
): Promise<{ fileName: string; source: 'plain' | 'item' | 'user' }> {
  // deep3600: an undecryptable EncString must never become the
  // download file name; fall back to a generic name instead. A plain
  // legacy name is returned as-is.
  if (!rawFileName) return { fileName: 'attachment.bin', source: 'plain' };
  if (!looksLikeCipherString(rawFileName)) return { fileName: rawFileName, source: 'plain' };

  try {
    const fileName = await decryptStr(rawFileName, itemKeys.enc, itemKeys.mac);
    if (fileName) return { fileName, source: 'item' };
  } catch {
    // 继续尝试旧 user key 文件名。
  }

  if (!sameBytes(itemKeys.enc, userKeys.enc) || !sameBytes(itemKeys.mac, userKeys.mac)) {
    try {
      const fileName = await decryptStr(rawFileName, userKeys.enc, userKeys.mac);
      if (fileName) return { fileName, source: 'user' };
    } catch {
      // 解密失败：用通用下载名，不回退到 EncString 原文。
    }
  }

  return { fileName: 'attachment.bin', source: 'plain' };
}

type AttachmentDecryptMode = 'attachment-item' | 'attachment-user' | 'legacy-item' | 'legacy-user';

interface AttachmentDecryptCandidate {
  mode: AttachmentDecryptMode;
  enc: Uint8Array;
  mac: Uint8Array;
  rawAttachmentKey: Uint8Array | null;
}

async function uploadRepairedAttachmentBlob(
  _authedFetch: AuthedFetch,
  session: SessionState,
  cipherId: string,
  attachmentId: string,
  encryptedBytes: Uint8Array
): Promise<void> {
  if (!session.accessToken) throw new Error('Unauthorized');
  const payload = new ArrayBuffer(encryptedBytes.byteLength);
  new Uint8Array(payload).set(encryptedBytes);
  const resp = await uploadWithProgress(`/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`, {
    accessToken: session.accessToken,
    method: 'PUT',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: payload,
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_upload_attachment_failed')));
}

export async function downloadCipherAttachmentDecrypted(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipher: Cipher,
  attachmentId: string,
  onProgress?: (percent: number | null) => void,
  // Legacy-format repair rewrites the attachment's encrypted
  // fileName/key, which the server only accepts with master-password
  // + step-up proof. The caller collects it (returning null defers the
  // repair); without a collector the repair is deferred, never sent
  // proof-less. The download itself succeeds either way.
  collectRepairProof?: () => Promise<SensitiveOperationProof | null>
): Promise<{ fileName: string; bytes: Uint8Array; repairDeferred: boolean }> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const cid = String(cipher?.id || '').trim();
  const aid = String(attachmentId || '').trim();
  if (!cid || !aid) throw new Error('Attachment id is required');

  const info = await getAttachmentDownloadInfo(authedFetch, cid, aid);
  const rawResp = await fetch(info.url, { cache: 'no-store' });
  if (!rawResp.ok) throw new Error('Download attachment failed');
  const encryptedBytes = await readResponseBytesWithProgress(rawResp, (progress) => onProgress?.(progress.percent));

  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  const itemKeys = await getCipherKeys(cipher, userEnc, userMac);
  const userKeys = { enc: userEnc, mac: userMac };

  const candidates: AttachmentDecryptCandidate[] = [];
  const keyCipher = String(info.key || '').trim();
  if (keyCipher && looksLikeCipherString(keyCipher)) {
    const itemWrappedKey = await decryptCipherStringWithKey(keyCipher, itemKeys.enc, itemKeys.mac);
    if (itemWrappedKey) {
      try {
        const key = parseXaesKey(itemWrappedKey, false);
        candidates.push({ mode: 'attachment-item', enc: key.enc, mac: key.kid, rawAttachmentKey: itemWrappedKey });
      } catch {
        // Invalid wrapped attachment key.
      }
    }

    if (!sameBytes(itemKeys.enc, userEnc) || !sameBytes(itemKeys.mac, userMac)) {
      const userWrappedKey = await decryptCipherStringWithKey(keyCipher, userEnc, userMac);
      if (userWrappedKey) {
        try {
          const key = parseXaesKey(userWrappedKey, false);
          candidates.push({ mode: 'attachment-user', enc: key.enc, mac: key.kid, rawAttachmentKey: userWrappedKey });
        } catch {
          // Invalid wrapped attachment key.
        }
      }
    }
  }
  candidates.push({ mode: 'legacy-item', enc: itemKeys.enc, mac: itemKeys.mac, rawAttachmentKey: null });
  if (!sameBytes(itemKeys.enc, userEnc) || !sameBytes(itemKeys.mac, userMac)) {
    candidates.push({ mode: 'legacy-user', enc: userEnc, mac: userMac, rawAttachmentKey: null });
  }

  let plainBytes: Uint8Array | null = null;
  let usedCandidate: AttachmentDecryptCandidate | null = null;
  for (const candidate of candidates) {
    try {
      plainBytes = await decryptBwFileData(encryptedBytes, candidate.enc, candidate.mac);
      usedCandidate = candidate;
      break;
    } catch {
      // 继续尝试下一种旧附件格式。
    }
  }
  if (!plainBytes || !usedCandidate) throw new Error('Attachment decryption failed');

  const fileNameRaw = String(info.fileName || '').trim();
  const nameResult = await decryptAttachmentFileName(fileNameRaw, itemKeys, userKeys);
  const fileName = nameResult.fileName || `attachment-${aid}`;

  let repairDeferred = false;
  try {
    const metadata: { fileName?: string; key?: string | null } = {};
    if (nameResult.source === 'user') {
      metadata.fileName = await encryptTextValue(fileName, itemKeys.enc, itemKeys.mac) || undefined;
    }

    let needsBlobRepair = false;
    if (usedCandidate.mode === 'attachment-user' && usedCandidate.rawAttachmentKey) {
      metadata.key = await encryptBw(usedCandidate.rawAttachmentKey, itemKeys.enc, itemKeys.mac, 'coseKey');
    } else if (usedCandidate.mode === 'legacy-item') {
      metadata.key = null;
    } else if (usedCandidate.mode === 'legacy-user') {
      needsBlobRepair = true;
      metadata.key = null;
    }

    // Drop fields that already match the stored metadata: echoing
    // them back is a no-op the server accepts session-only, and it
    // must not prompt for proof (e.g. a legacy-item attachment whose
    // key is already null).
    if (metadata.fileName !== undefined
      && metadata.fileName === String(info.fileName || '').trim()) {
      delete metadata.fileName;
    }
    if ('key' in metadata
      && (metadata.key || null) === (String(info.key || '').trim() || null)) {
      delete metadata.key;
    }

    if (needsBlobRepair || Object.keys(metadata).length > 0) {
      const proof = collectRepairProof ? await collectRepairProof() : null;
      if (!proof) {
        // Deferred, not dropped silently: the caller tells the user
        // the download happened without the legacy repair, and a
        // later download can collect proof and finish it. Nothing
        // was mutated, so the legacy format still decrypts as-is.
        repairDeferred = true;
      } else {
        if (needsBlobRepair) {
          const repairedBytes = await encryptBwFileData(plainBytes, itemKeys.enc, itemKeys.mac);
          await uploadRepairedAttachmentBlob(authedFetch, session, cid, aid, repairedBytes);
        }
        if (Object.keys(metadata).length > 0) {
          await repairCipherAttachmentMetadata(authedFetch, cid, aid, metadata, proof);
        }
      }
    }
  } catch {
    // 修复失败不影响本次下载，旧附件内容已经成功解密。
    repairDeferred = true;
  }

  return { fileName, bytes: plainBytes, repairDeferred };
}

function asNullable(v: string): string | null {
  const s = String(v || '').trim();
  return s ? s : null;
}

function parseFieldType(v: number | string): 0 | 1 | 2 | 3 {
  if (typeof v === 'number') {
    if (v === 1 || v === 2 || v === 3) return v;
    return 0;
  }
  const s = String(v).trim().toLowerCase();
  if (s === '1' || s === 'hidden') return 1;
  if (s === '2' || s === 'boolean' || s === 'checkbox') return 2;
  if (s === '3' || s === 'linked' || s === 'link') return 3;
  return 0;
}

async function encryptTextValue(value: string, enc: Uint8Array, mac: Uint8Array): Promise<string | null> {
  const s = String(value || '');
  // Never trim here: whitespace may be part of a password or secret field,
  // and a spaces-only value is a real value, not an empty one.
  if (!s) return null;
  return encryptStr(s, enc, mac);
}

function stripDecodedObjectFields(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    // deep117840 B1: variant spellings (DecName, dec_name,
    // dec-name) are decrypted-field markers too, not just decName.
    if (/^[Dd]ec(?:[A-Z]|[_-])/.test(key)) continue;
    out[key] = item;
  }
  return out;
}

async function encryptObjectFields(
  existing: unknown,
  entries: Array<[string, string]>,
  draft: VaultDraft,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Record<string, unknown>> {
  const out = stripDecodedObjectFields(existing);
  for (const [fieldName, draftKey] of entries) {
    out[fieldName] = await encryptTextValue(String((draft as unknown as Record<string, unknown>)[draftKey] || ''), enc, mac);
  }
  return out;
}

async function encryptPasswordHistory(
  entries: CipherPasswordHistoryEntry[] | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<CipherPasswordHistoryEntry[] | null> {
  if (!Array.isArray(entries) || entries.length === 0) return null;

  const out: CipherPasswordHistoryEntry[] = [];
  for (const entry of entries) {
    const rawPassword = String(entry?.password || '');
    const hasDecryptedPassword = typeof entry?.decPassword === 'string';
    const plainPassword = entry?.decPassword ?? rawPassword;
    const encryptedPassword = hasDecryptedPassword
      ? await encryptTextValue(plainPassword, enc, mac)
      : looksLikeCipherString(rawPassword)
      ? rawPassword
      : await encryptTextValue(plainPassword, enc, mac);
    if (!encryptedPassword) continue;
    out.push({
      password: encryptedPassword,
      lastUsedDate: toIsoDateOrNullIfMalformed(entry?.lastUsedDate),
    });
  }

  return out.length ? out : null;
}

function plainCipherValue(decrypted: unknown, raw: unknown = ''): string {
  if (typeof decrypted === 'string' && !looksLikeCipherString(decrypted)) return decrypted;
  const value = String(raw ?? '');
  return looksLikeCipherString(value) ? '' : value;
}

function draftFromDecryptedCipher(cipher: Cipher): VaultDraft {
  const type = Number(cipher.type || 1) || 1;
  const draft: VaultDraft = {
    id: cipher.id,
    revisionDate: cipher.revisionDate,
    type,
    name: plainCipherValue(cipher.decName, cipher.name).trim() || 'Untitled',
    notes: plainCipherValue(cipher.decNotes, cipher.notes),
    favorite: !!cipher.favorite,
    reprompt: Number(cipher.reprompt || 0) === 1,
    folderId: cipher.folderId || '',
    loginUsername: '',
    loginPassword: '',
    loginTotp: '',
    loginUris: [{ uri: '', match: null, originalUri: '', extra: {} }],
    loginFido2Credentials: [],
    cardholderName: '',
    cardNumber: '',
    cardBrand: '',
    cardExpMonth: '',
    cardExpYear: '',
    cardCode: '',
    identTitle: '',
    identFirstName: '',
    identMiddleName: '',
    identLastName: '',
    identUsername: '',
    identCompany: '',
    identSsn: '',
    identPassportNumber: '',
    identLicenseNumber: '',
    identEmail: '',
    identPhone: '',
    identAddress1: '',
    identAddress2: '',
    identAddress3: '',
    identCity: '',
    identState: '',
    identPostalCode: '',
    identCountry: '',
    sshPrivateKey: '',
    sshPublicKey: '',
    sshFingerprint: '',
    bankName: '',
    bankNameOnAccount: '',
    bankAccountType: '',
    bankAccountNumber: '',
    bankRoutingNumber: '',
    bankBranchNumber: '',
    bankPin: '',
    bankSwiftCode: '',
    bankIban: '',
    bankContactPhone: '',
    licenseFirstName: '',
    licenseMiddleName: '',
    licenseLastName: '',
    licenseDateOfBirth: '',
    licenseNumber: '',
    licenseIssuingCountry: '',
    licenseIssuingState: '',
    licenseIssueDate: '',
    licenseExpirationDate: '',
    licenseIssuingAuthority: '',
    licenseClass: '',
    passportSurname: '',
    passportGivenName: '',
    passportDateOfBirth: '',
    passportSex: '',
    passportBirthPlace: '',
    passportNationality: '',
    passportIssuingCountry: '',
    passportNumber: '',
    passportType: '',
    passportNationalIdentificationNumber: '',
    passportIssuingAuthority: '',
    passportIssueDate: '',
    passportExpirationDate: '',
    customFields: [],
  };

  draft.customFields = (cipher.fields || []).map((field) => ({
    ...cipherFieldMetadata(field),
    type: parseFieldType(field.type ?? 0),
    label: plainCipherValue(field.decName, field.name).trim(),
    value: plainCipherValue(field.decValue, field.value),
  }));

  if (type === 1 && cipher.login) {
    draft.loginUsername = plainCipherValue(cipher.login.decUsername, cipher.login.username);
    draft.loginPassword = plainCipherValue(cipher.login.decPassword, cipher.login.password);
    draft.loginTotp = plainCipherValue(cipher.login.decTotp, cipher.login.totp);
    draft.loginFido2Credentials = Array.isArray(cipher.login.fido2Credentials)
      ? cipher.login.fido2Credentials.filter((item): item is Record<string, unknown> => !!item && typeof item === 'object')
      : [];
    draft.loginAutofillOnPageLoad = typeof cipher.login.autofillOnPageLoad === 'boolean' ? cipher.login.autofillOnPageLoad : null;
    draft.loginHttpAuthenticationEnabled = typeof cipher.login.httpAuthenticationEnabled === 'boolean' ? cipher.login.httpAuthenticationEnabled : null;
    draft.loginPasswordRevisionDate = cipher.login.passwordRevisionDate ?? null;
    const seenUris = new Set<string>();
    const uris = (cipher.login.uris || [])
      .map((entry) => {
        const uri = plainCipherValue(entry.decUri, entry.uri).trim();
        const extra = { ...(entry as Record<string, unknown>) };
        delete extra.uri;
        delete extra.uriChecksum;
        delete extra.match;
        delete extra.decUri;
        return {
          uri,
          match: typeof entry.match === 'number' && Number.isFinite(entry.match) ? entry.match : null,
          originalUri: '',
          extra,
        };
      })
      .filter((entry) => {
        if (!entry.uri) return false;
        // Only scheme/host are case-insensitive, and the same URI
        // with a different match type is a distinct setting.
        const key = `${uriDedupeKey(entry.uri)}\n${entry.match ?? ''}`;
        if (seenUris.has(key)) return false;
        seenUris.add(key);
        return true;
      });
    draft.loginUris = uris.length ? uris : draft.loginUris;
  } else if (type === 3 && cipher.card) {
    draft.cardholderName = plainCipherValue(cipher.card.decCardholderName, cipher.card.cardholderName);
    draft.cardNumber = plainCipherValue(cipher.card.decNumber, cipher.card.number);
    draft.cardBrand = plainCipherValue(cipher.card.decBrand, cipher.card.brand);
    draft.cardExpMonth = plainCipherValue(cipher.card.decExpMonth, cipher.card.expMonth);
    draft.cardExpYear = plainCipherValue(cipher.card.decExpYear, cipher.card.expYear);
    draft.cardCode = plainCipherValue(cipher.card.decCode, cipher.card.code);
  } else if (type === 4 && cipher.identity) {
    draft.identTitle = plainCipherValue(cipher.identity.decTitle, cipher.identity.title);
    draft.identFirstName = plainCipherValue(cipher.identity.decFirstName, cipher.identity.firstName);
    draft.identMiddleName = plainCipherValue(cipher.identity.decMiddleName, cipher.identity.middleName);
    draft.identLastName = plainCipherValue(cipher.identity.decLastName, cipher.identity.lastName);
    draft.identUsername = plainCipherValue(cipher.identity.decUsername, cipher.identity.username);
    draft.identCompany = plainCipherValue(cipher.identity.decCompany, cipher.identity.company);
    draft.identSsn = plainCipherValue(cipher.identity.decSsn, cipher.identity.ssn);
    draft.identPassportNumber = plainCipherValue(cipher.identity.decPassportNumber, cipher.identity.passportNumber);
    draft.identLicenseNumber = plainCipherValue(cipher.identity.decLicenseNumber, cipher.identity.licenseNumber);
    draft.identEmail = plainCipherValue(cipher.identity.decEmail, cipher.identity.email);
    draft.identPhone = plainCipherValue(cipher.identity.decPhone, cipher.identity.phone);
    draft.identAddress1 = plainCipherValue(cipher.identity.decAddress1, cipher.identity.address1);
    draft.identAddress2 = plainCipherValue(cipher.identity.decAddress2, cipher.identity.address2);
    draft.identAddress3 = plainCipherValue(cipher.identity.decAddress3, cipher.identity.address3);
    draft.identCity = plainCipherValue(cipher.identity.decCity, cipher.identity.city);
    draft.identState = plainCipherValue(cipher.identity.decState, cipher.identity.state);
    draft.identPostalCode = plainCipherValue(cipher.identity.decPostalCode, cipher.identity.postalCode);
    draft.identCountry = plainCipherValue(cipher.identity.decCountry, cipher.identity.country);
  } else if (type === 5 && cipher.sshKey) {
    draft.sshPrivateKey = plainCipherValue(cipher.sshKey.decPrivateKey, cipher.sshKey.privateKey);
    draft.sshPublicKey = plainCipherValue(cipher.sshKey.decPublicKey, cipher.sshKey.publicKey);
    draft.sshFingerprint = plainCipherValue(
      cipher.sshKey.decFingerprint,
      cipher.sshKey.keyFingerprint || cipher.sshKey.fingerprint
    );
  } else if (type === 6 && cipher.bankAccount) {
    draft.bankName = plainCipherValue(cipher.bankAccount.decBankName, cipher.bankAccount.bankName);
    draft.bankNameOnAccount = plainCipherValue(cipher.bankAccount.decNameOnAccount, cipher.bankAccount.nameOnAccount);
    draft.bankAccountType = plainCipherValue(cipher.bankAccount.decAccountType, cipher.bankAccount.accountType);
    draft.bankAccountNumber = plainCipherValue(cipher.bankAccount.decAccountNumber, cipher.bankAccount.accountNumber);
    draft.bankRoutingNumber = plainCipherValue(cipher.bankAccount.decRoutingNumber, cipher.bankAccount.routingNumber);
    draft.bankBranchNumber = plainCipherValue(cipher.bankAccount.decBranchNumber, cipher.bankAccount.branchNumber);
    draft.bankPin = plainCipherValue(cipher.bankAccount.decPin, cipher.bankAccount.pin);
    draft.bankSwiftCode = plainCipherValue(cipher.bankAccount.decSwiftCode, cipher.bankAccount.swiftCode);
    draft.bankIban = plainCipherValue(cipher.bankAccount.decIban, cipher.bankAccount.iban);
    draft.bankContactPhone = plainCipherValue(cipher.bankAccount.decBankContactPhone, cipher.bankAccount.bankContactPhone);
  } else if (type === 7 && cipher.driversLicense) {
    draft.licenseFirstName = plainCipherValue(cipher.driversLicense.decFirstName, cipher.driversLicense.firstName);
    draft.licenseMiddleName = plainCipherValue(cipher.driversLicense.decMiddleName, cipher.driversLicense.middleName);
    draft.licenseLastName = plainCipherValue(cipher.driversLicense.decLastName, cipher.driversLicense.lastName);
    draft.licenseDateOfBirth = plainCipherValue(cipher.driversLicense.decDateOfBirth, cipher.driversLicense.dateOfBirth);
    draft.licenseNumber = plainCipherValue(cipher.driversLicense.decLicenseNumber, cipher.driversLicense.licenseNumber);
    draft.licenseIssuingCountry = plainCipherValue(cipher.driversLicense.decIssuingCountry, cipher.driversLicense.issuingCountry);
    draft.licenseIssuingState = plainCipherValue(cipher.driversLicense.decIssuingState, cipher.driversLicense.issuingState);
    draft.licenseIssueDate = plainCipherValue(cipher.driversLicense.decIssueDate, cipher.driversLicense.issueDate);
    draft.licenseExpirationDate = plainCipherValue(cipher.driversLicense.decExpirationDate, cipher.driversLicense.expirationDate);
    draft.licenseIssuingAuthority = plainCipherValue(cipher.driversLicense.decIssuingAuthority, cipher.driversLicense.issuingAuthority);
    draft.licenseClass = plainCipherValue(cipher.driversLicense.decLicenseClass, cipher.driversLicense.licenseClass);
  } else if (type === 8 && cipher.passport) {
    draft.passportSurname = plainCipherValue(cipher.passport.decSurname, cipher.passport.surname);
    draft.passportGivenName = plainCipherValue(cipher.passport.decGivenName, cipher.passport.givenName);
    draft.passportDateOfBirth = plainCipherValue(cipher.passport.decDateOfBirth, cipher.passport.dateOfBirth);
    draft.passportSex = plainCipherValue(cipher.passport.decSex, cipher.passport.sex);
    draft.passportBirthPlace = plainCipherValue(cipher.passport.decBirthPlace, cipher.passport.birthPlace);
    draft.passportNationality = plainCipherValue(cipher.passport.decNationality, cipher.passport.nationality);
    draft.passportIssuingCountry = plainCipherValue(cipher.passport.decIssuingCountry, cipher.passport.issuingCountry);
    draft.passportNumber = plainCipherValue(cipher.passport.decPassportNumber, cipher.passport.passportNumber);
    draft.passportType = plainCipherValue(cipher.passport.decPassportType, cipher.passport.passportType);
    draft.passportNationalIdentificationNumber = plainCipherValue(cipher.passport.decNationalIdentificationNumber, cipher.passport.nationalIdentificationNumber);
    draft.passportIssuingAuthority = plainCipherValue(cipher.passport.decIssuingAuthority, cipher.passport.issuingAuthority);
    draft.passportIssueDate = plainCipherValue(cipher.passport.decIssueDate, cipher.passport.issueDate);
    draft.passportExpirationDate = plainCipherValue(cipher.passport.decExpirationDate, cipher.passport.expirationDate);
  }

  return draft;
}

async function buildUpdatedPasswordHistory(
  cipher: Cipher | null,
  draft: VaultDraft,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<CipherPasswordHistoryEntry[] | null> {
  // Imports carry plaintext history on the draft (no stored cipher yet);
  // ordinary edits keep the stored cipher history.
  const existingHistory = Array.isArray(cipher?.passwordHistory)
    ? cipher.passwordHistory
    : Array.isArray(draft.passwordHistory)
      ? draft.passwordHistory
      : [];
  const currentPassword = String(cipher?.login?.decPassword || '');
  const nextPassword = String(draft.loginPassword || '');
  const passwordChanged = currentPassword !== nextPassword;
  const history = await encryptPasswordHistory(existingHistory, enc, mac);

  if (!passwordChanged || !currentPassword) {
    return history;
  }

  const encryptedCurrentPassword = await encryptTextValue(currentPassword, enc, mac);
  if (!encryptedCurrentPassword) {
    return history;
  }

  const nextEntries: CipherPasswordHistoryEntry[] = [
    {
      password: encryptedCurrentPassword,
      lastUsedDate: new Date().toISOString(),
    },
    ...(history || []),
  ];
  return nextEntries.slice(0, 5);
}

function hasUnlabelledFieldData(field: VaultDraftField): boolean {
  return !String(field.label || '').trim()
    && (!!field.value || field.linkedId != null || Object.keys(field.extra || {}).length > 0);
}

async function encryptCustomFields(
  fields: VaultDraftField[],
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Array<Record<string, unknown>>> {
  const out: Array<Record<string, unknown>> = [];
  for (const field of fields || []) {
    const label = String(field.label || '').trim();
    if (!label && !hasUnlabelledFieldData(field)) continue;
    // Unlabelled data (imported) encrypts with an empty name instead
    // of being dropped; the editor still requires a label on save.
    out.push({
      ...cipherFieldMetadata(field.extra || {}).extra,
      type: parseFieldType(field.type),
      name: await encryptTextValue(label, enc, mac),
      value: await encryptTextValue(String(field.value || ''), enc, mac),
      ...(parseFieldType(field.type) === 3 ? { linkedId: field.linkedId ?? null } : {}),
    });
  }
  return out;
}

async function encryptUris(
  uris: VaultDraft['loginUris'],
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Array<Record<string, unknown>>> {
  const out: Array<Record<string, unknown>> = [];
  const seen = new Set<string>();
  for (const entry of uris || []) {
    const trimmed = String(entry?.uri || '').trim();
    if (!trimmed) continue;
    const key = `${uriDedupeKey(trimmed)}\n${typeof entry?.match === 'number' && Number.isFinite(entry.match) ? entry.match : ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const preservedExtra =
      entry?.extra && typeof entry.extra === 'object'
        ? { ...entry.extra }
        : {};
    const canReuseChecksum = String(entry?.originalUri || '').trim() === trimmed;
    if (!canReuseChecksum) {
      delete preservedExtra.uriChecksum;
    }
    const preservedChecksum = typeof preservedExtra.uriChecksum === 'string' && looksLikeCipherString(preservedExtra.uriChecksum)
      ? preservedExtra.uriChecksum
      : null;
    const uriChecksum = preservedChecksum || await encryptTextValue(await sha256Base64(trimmed), enc, mac);
    out.push({
      ...preservedExtra,
      uri: await encryptTextValue(trimmed, enc, mac),
      uriChecksum,
      match: typeof entry?.match === 'number' && Number.isFinite(entry.match) ? entry.match : null,
    });
  }
  return out;
}

// deep115440 batch5: a present-but-malformed imported date must not
// silently become "now" (that rewrites history and looks like a
// fresh credential). It becomes null — the server falls back to
// the cipher's creation stamp for Passkeys — and the import
// parsers count it for the summary. An absent date keeps the
// existing now-default.
function toIsoDateOrNullIfMalformed(value: unknown): string | null {
  const raw = String(value ?? '').trim();
  if (!raw) return new Date().toISOString();
  const parsed = new Date(raw);
  return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : null;
}

async function encryptMaybeFidoValue(
  value: unknown,
  enc: Uint8Array,
  mac: Uint8Array,
  fallback = ''
): Promise<string> {
  const normalized = String(value ?? '').trim() || fallback;
  if (looksLikeCipherString(normalized)) return normalized;
  return encryptStr(normalized, enc, mac);
}

async function encryptMaybeNullableFidoValue(
  value: unknown,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<string | null> {
  const normalized = String(value ?? '').trim();
  if (!normalized) return null;
  if (looksLikeCipherString(normalized)) return normalized;
  return encryptStr(normalized, enc, mac);
}

async function normalizeFido2Credentials(
  credentials: Array<Record<string, unknown>> | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Array<Record<string, unknown>> | null> {
  if (!Array.isArray(credentials) || credentials.length === 0) return null;
  const out: Array<Record<string, unknown>> = [];
  for (const credential of credentials) {
    if (!credential || typeof credential !== 'object') continue;
    // deep115440 batch5: an incomplete Passkey (empty
    // credentialId/keyValue/rpId) is skipped, never stored as an
    // unusable shell; import parsers count it as dropped.
    if (!String(credential.credentialId ?? '').trim()
      || !String(credential.keyValue ?? '').trim()
      || !String(credential.rpId ?? '').trim()) continue;
    out.push({
      credentialId: await encryptMaybeFidoValue(credential.credentialId, enc, mac),
      keyType: await encryptMaybeFidoValue(credential.keyType, enc, mac, 'public-key'),
      keyAlgorithm: await encryptMaybeFidoValue(credential.keyAlgorithm, enc, mac, 'ECDSA'),
      keyCurve: await encryptMaybeFidoValue(credential.keyCurve, enc, mac, 'P-256'),
      keyValue: await encryptMaybeFidoValue(credential.keyValue, enc, mac),
      rpId: await encryptMaybeFidoValue(credential.rpId, enc, mac),
      rpName: await encryptMaybeNullableFidoValue(credential.rpName, enc, mac),
      userHandle: await encryptMaybeNullableFidoValue(credential.userHandle, enc, mac),
      userName: await encryptMaybeNullableFidoValue(credential.userName, enc, mac),
      userDisplayName: await encryptMaybeNullableFidoValue(credential.userDisplayName, enc, mac),
      counter: await encryptMaybeFidoValue(credential.counter, enc, mac, '0'),
      discoverable: await encryptMaybeFidoValue(credential.discoverable, enc, mac, 'false'),
      creationDate: toIsoDateOrNullIfMalformed(credential.creationDate),
    });
  }
  return out.length ? out : null;
}

// deep37440: three-way Passkey merge for item updates. The draft is
// authoritative for what the user did (a Passkey deleted in the
// editor stays deleted — previously the stored cipher's list won
// and the deletion silently resurrected on save), the baseline
// (list when editing began) identifies those deletions, and the
// current stored list contributes only what changed concurrently:
// additions by another client are kept, deletions by another
// client are not resurrected from the stale draft. Credentials are
// matched by decrypted credentialId, because a concurrent save
// re-encrypts every field and ciphertext bytes never match.
const FIDO2_MERGE_FIELDS = [
  'credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue',
  'rpId', 'rpName', 'userHandle', 'userName', 'userDisplayName',
  'counter', 'discoverable',
] as const;

interface Fido2MergeEntry {
  credential: Record<string, unknown>;
  identity: string;
  content: string;
}

async function describeFido2Credentials(
  credentials: Array<Record<string, unknown>>,
  keyPairs: Array<{ enc: Uint8Array; mac: Uint8Array }>
): Promise<Fido2MergeEntry[]> {
  const entries: Fido2MergeEntry[] = [];
  for (const credential of credentials || []) {
    if (!credential || typeof credential !== 'object') continue;
    const plain: Record<string, string | null> = {};
    for (const field of FIDO2_MERGE_FIELDS) {
      const raw = credential[field];
      if (raw == null) {
        plain[field] = null;
        continue;
      }
      const text = String(raw).trim();
      if (!looksLikeCipherString(text)) {
        plain[field] = text;
        continue;
      }
      let decrypted: string | null = null;
      for (const keys of keyPairs) {
        try {
          decrypted = await decryptStr(text, keys.enc, keys.mac);
          break;
        } catch {
          // Try the next key (item key vs legacy user key).
        }
      }
      // Undecryptable under either key: match on the raw ciphertext
      // so identical copies still merge instead of duplicating.
      plain[field] = decrypted ?? `enc:${text}`;
    }
    const content = JSON.stringify({
      ...plain,
      creationDate: typeof credential.creationDate === 'string' ? credential.creationDate : null,
    });
    const credentialId = String(plain.credentialId || '').trim();
    entries.push({
      credential,
      identity: credentialId ? `id:${credentialId}` : `content:${content}`,
      content,
    });
  }
  return entries;
}

async function mergeFido2Credentials(
  baseline: Array<Record<string, unknown>>,
  draft: Array<Record<string, unknown>>,
  current: Array<Record<string, unknown>>,
  keyPairs: Array<{ enc: Uint8Array; mac: Uint8Array }>
): Promise<Array<Record<string, unknown>>> {
  const [baseEntries, draftEntries, currentEntries] = await Promise.all([
    describeFido2Credentials(baseline, keyPairs),
    describeFido2Credentials(draft, keyPairs),
    describeFido2Credentials(current, keyPairs),
  ]);
  const groupByIdentity = (entries: Fido2MergeEntry[]): Map<string, Fido2MergeEntry[]> => {
    const groups = new Map<string, Fido2MergeEntry[]>();
    for (const entry of entries) {
      const group = groups.get(entry.identity);
      if (group) group.push(entry);
      else groups.set(entry.identity, [entry]);
    }
    return groups;
  };
  const baseGroups = groupByIdentity(baseEntries);
  const draftGroups = groupByIdentity(draftEntries);
  const currentGroups = groupByIdentity(currentEntries);
  const countOf = (groups: Map<string, Fido2MergeEntry[]>, identity: string): number =>
    groups.get(identity)?.length || 0;

  const merged: Array<Record<string, unknown>> = [];
  const draftOccurrence = new Map<string, number>();
  for (const entry of draftEntries) {
    const occurrence = (draftOccurrence.get(entry.identity) || 0) + 1;
    draftOccurrence.set(entry.identity, occurrence);
    const baseCount = countOf(baseGroups, entry.identity);
    const currentCount = countOf(currentGroups, entry.identity);
    const baseEntry = baseGroups.get(entry.identity)?.[occurrence - 1];
    // No baseline counterpart means the user added it; a changed
    // counterpart means the user modified it. Either way the draft
    // version wins. An untouched credential keeps the current
    // stored version, so a concurrent counter update survives.
    const userChanged = !baseEntry || baseEntry.content !== entry.content;
    if (occurrence <= baseCount && occurrence > currentCount && !userChanged) {
      continue; // deleted by another client: do not resurrect it
    }
    const currentEntry = currentGroups.get(entry.identity)?.[occurrence - 1];
    merged.push(!userChanged && currentEntry ? currentEntry.credential : entry.credential);
  }
  const currentOccurrence = new Map<string, number>();
  for (const entry of currentEntries) {
    const occurrence = (currentOccurrence.get(entry.identity) || 0) + 1;
    currentOccurrence.set(entry.identity, occurrence);
    // Present now, absent from the baseline and not already carried
    // by the draft: added concurrently, keep it. Anything the user
    // deleted was in the baseline, so it never re-enters here.
    if (occurrence > countOf(baseGroups, entry.identity)
      && occurrence > countOf(draftGroups, entry.identity)) {
      merged.push(entry.credential);
    }
  }
  return merged;
}

async function getCipherKeys(
  cipher: Cipher | null,
  userEnc: Uint8Array,
  userMac: Uint8Array
): Promise<{ enc: Uint8Array; mac: Uint8Array; key: string | null }> {
  if (cipher?.key) {
    const key = await unwrapXaesKey(cipher.key, userEnc, userMac);
    return { enc: key.enc, mac: key.kid, key: cipher.key };
  }
  return { enc: userEnc, mac: userMac, key: null };
}

async function repairCipherLoginUris(
  cipher: Cipher,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<{ login: Cipher['login']; changed: boolean }> {
  if (!cipher.login || !Array.isArray(cipher.login.uris)) {
    return { login: cipher.login ?? null, changed: false };
  }

  let changed = false;
  const uris: Array<Record<string, unknown>> = [];

  for (const entry of cipher.login.uris) {
    if (!entry || typeof entry !== 'object') continue;
    const { decUri: _decUri, ...encryptedEntry } = entry as Record<string, unknown>;
    const rawUri = typeof entry.uri === 'string' ? entry.uri.trim() : '';
    if (!looksLikeCipherString(rawUri)) {
      uris.push({ ...encryptedEntry });
      continue;
    }

    let clearUri = '';
    let rawUriUsesCurrentKey = false;
    try {
      clearUri = (await decryptStr(rawUri, enc, mac)).trim();
      rawUriUsesCurrentKey = !!clearUri;
    } catch {
      const fallbackUri = String(entry.decUri || '').trim();
      if (fallbackUri && !looksLikeCipherString(fallbackUri)) {
        clearUri = fallbackUri;
      }
    }

    if (!clearUri) {
      uris.push({ ...encryptedEntry });
      continue;
    }

    const expectedChecksum = await sha256Base64(clearUri);
    let currentChecksumOk = false;
    const rawChecksum = typeof entry.uriChecksum === 'string' ? entry.uriChecksum.trim() : '';
    if (looksLikeCipherString(rawChecksum)) {
      try {
        currentChecksumOk = (await decryptStr(rawChecksum, enc, mac)) === expectedChecksum;
      } catch {
        currentChecksumOk = false;
      }
    }

    if (currentChecksumOk && rawUriUsesCurrentKey) {
      uris.push({ ...encryptedEntry });
      continue;
    }

    const repairedUri = rawUriUsesCurrentKey ? rawUri : await encryptTextValue(clearUri, enc, mac);
    const repairedChecksum = currentChecksumOk
      ? rawChecksum
      : await encryptTextValue(expectedChecksum, enc, mac);

    uris.push({
      ...encryptedEntry,
      uri: repairedUri || rawUri,
      uriChecksum: repairedChecksum,
      match: typeof entry.match === 'number' && Number.isFinite(entry.match) ? entry.match : null,
    });
    changed = true;
  }

  const {
    decUsername: _decUsername,
    decPassword: _decPassword,
    decTotp: _decTotp,
    ...encryptedLogin
  } = cipher.login as Record<string, unknown>;

  return {
    login: {
      ...encryptedLogin,
      uris: uris as CipherLoginData['uris'],
    } as CipherLoginData,
    changed,
  };
}

// deep115440 batch9: background-repair scan cache. The repair scans
// below decrypt-probe every cipher they are handed, and App re-runs
// them after each vault decrypt; previously any single cipher change
// (or an access-token rotation) re-scanned the whole vault. This
// module-level set remembers which ciphers were already scanned, as
// `kind + vaultCacheKey + id:revisionDate`, so only new or changed
// ciphers are scanned again. The two repair kinds are tracked
// separately: being scanned for URI checksums must not skip the
// key-mismatch scan, or vice versa. Entries are marked before the
// scan runs (attempt-once per id:revisionDate, mirroring the old
// App-level attempt ref): a cipher whose repair write failed is not
// retried until its revisionDate changes, and marking up front also
// stops a concurrent second scan from double-repairing. The cache
// holds only ids and revision stamps; App clears it on lock/logout
// (clearRepairScanCache), so the next unlock re-scans from scratch.
// Without a vaultCacheKey (legacy/test callers) nothing is cached
// and every cipher is scanned, exactly as before.
type RepairScanKind = 'key-mismatch' | 'uri-checksum';
const repairScanCache = new Set<string>();

export function clearRepairScanCache(): void {
  repairScanCache.clear();
}

function filterUnscannedCiphers(
  kind: RepairScanKind,
  vaultCacheKey: string | undefined,
  ciphers: Cipher[]
): Cipher[] {
  const cacheKey = String(vaultCacheKey || '').trim();
  if (!cacheKey) return ciphers;
  const unscanned: Cipher[] = [];
  for (const cipher of ciphers) {
    if (!cipher?.id) {
      unscanned.push(cipher);
      continue;
    }
    const entry = `${kind}\0${cacheKey}\0${cipher.id}:${cipher.revisionDate || ''}`;
    if (repairScanCache.has(entry)) continue;
    repairScanCache.add(entry);
    unscanned.push(cipher);
  }
  return unscanned;
}

export async function repairCipherUriChecksums(
  authedFetch: AuthedFetch,
  session: SessionState,
  ciphers: Cipher[],
  vaultCacheKey?: string
): Promise<number> {
  if (!session.symEncKey || !session.symMacKey || !Array.isArray(ciphers) || ciphers.length === 0) {
    return 0;
  }

  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  let repaired = 0;

  for (const cipher of filterUnscannedCiphers('uri-checksum', vaultCacheKey, ciphers)) {
    // Trashed items are read-only server-side; attempting repair
    // on one throws and blocks repair of every later item.
    if (!cipher?.id || cipher.deletedDate || cipher.type !== 1 || !cipher.login || !Array.isArray(cipher.login.uris)) continue;
    let keys: { enc: Uint8Array; mac: Uint8Array; key: string | null } = {
      enc: userEnc,
      mac: userMac,
      key: null,
    };
    if (looksLikeCipherString(cipher.key)) {
      try {
        const key = await unwrapXaesKey(String(cipher.key).trim(), userEnc, userMac);
        keys = { enc: key.enc, mac: key.kid, key: String(cipher.key).trim() };
      } catch {
        continue;
      }
    }
    const repair = await repairCipherLoginUris(cipher, keys.enc, keys.mac);
    if (!repair.changed) continue;

    const payload: Record<string, unknown> = {
      type: cipher.type,
      folderId: cipher.folderId ?? null,
      favorite: !!cipher.favorite,
      reprompt: cipher.reprompt ?? 0,
      name: cipher.name ?? null,
      notes: cipher.notes ?? null,
      login: repair.login,
      fields: Array.isArray(cipher.fields)
        ? cipher.fields.map(({ decName: _decName, decValue: _decValue, ...field }) => field)
        : null,
      lastKnownRevisionDate: cipher.revisionDate ?? null,
      preserveRevisionDate: true,
    };
    if (keys.key) payload.key = keys.key;

    const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipher.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', [NODEWARDEN_WEB_REPAIR_HEADER]: '1' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) continue; // one item must not block the repair chain
    repaired += 1;
  }

  return repaired;
}

function getCipherKeyMismatchProbes(cipher: Cipher): string[] {
  const candidates = [
    cipher.name,
    cipher.notes,
    cipher.login?.username,
    cipher.login?.password,
    cipher.login?.totp,
    ...(cipher.login?.uris || []).map((uri) => uri.uri),
    cipher.card?.cardholderName,
    cipher.card?.number,
    cipher.identity?.title,
    cipher.identity?.firstName,
    cipher.sshKey?.privateKey,
    cipher.bankAccount?.bankName,
    cipher.bankAccount?.accountNumber,
    cipher.driversLicense?.licenseNumber,
    cipher.passport?.passportNumber,
    ...(cipher.fields || []).flatMap((field) => [field.name, field.value]),
  ];
  const probes: string[] = [];
  const seen = new Set<string>();
  for (const value of candidates) {
    const probe = String(value || '').trim();
    if (!looksLikeCipherString(probe) || seen.has(probe)) continue;
    seen.add(probe);
    probes.push(probe);
  }
  return probes;
}

function isResolvedEncryptedField(raw: unknown, decrypted: unknown): boolean {
  const encrypted = String(raw || '').trim();
  if (!looksLikeCipherString(encrypted)) return true;
  return typeof decrypted === 'string' && !looksLikeCipherString(decrypted);
}

export function hasUnresolvedEncryptedFields(cipher: Cipher): boolean {
  if (cipher.unresolved) return true;
  if (looksLikeCipherString(cipher.name || '') && !String(cipher.decName || '').trim()) return true;
  const checks: Array<[unknown, unknown]> = [
    [cipher.name, cipher.decName],
    [cipher.notes, cipher.decNotes],
    [cipher.login?.username, cipher.login?.decUsername],
    [cipher.login?.password, cipher.login?.decPassword],
    [cipher.login?.totp, cipher.login?.decTotp],
    ...(cipher.login?.uris || []).map((uri) => [uri.uri, uri.decUri] as [unknown, unknown]),
    [cipher.card?.cardholderName, cipher.card?.decCardholderName],
    [cipher.card?.number, cipher.card?.decNumber],
    [cipher.card?.brand, cipher.card?.decBrand],
    [cipher.card?.expMonth, cipher.card?.decExpMonth],
    [cipher.card?.expYear, cipher.card?.decExpYear],
    [cipher.card?.code, cipher.card?.decCode],
    [cipher.identity?.title, cipher.identity?.decTitle],
    [cipher.identity?.firstName, cipher.identity?.decFirstName],
    [cipher.identity?.middleName, cipher.identity?.decMiddleName],
    [cipher.identity?.lastName, cipher.identity?.decLastName],
    [cipher.identity?.username, cipher.identity?.decUsername],
    [cipher.identity?.company, cipher.identity?.decCompany],
    [cipher.identity?.ssn, cipher.identity?.decSsn],
    [cipher.identity?.passportNumber, cipher.identity?.decPassportNumber],
    [cipher.identity?.licenseNumber, cipher.identity?.decLicenseNumber],
    [cipher.identity?.email, cipher.identity?.decEmail],
    [cipher.identity?.phone, cipher.identity?.decPhone],
    [cipher.identity?.address1, cipher.identity?.decAddress1],
    [cipher.identity?.address2, cipher.identity?.decAddress2],
    [cipher.identity?.address3, cipher.identity?.decAddress3],
    [cipher.identity?.city, cipher.identity?.decCity],
    [cipher.identity?.state, cipher.identity?.decState],
    [cipher.identity?.postalCode, cipher.identity?.decPostalCode],
    [cipher.identity?.country, cipher.identity?.decCountry],
    [cipher.sshKey?.privateKey, cipher.sshKey?.decPrivateKey],
    [cipher.sshKey?.publicKey, cipher.sshKey?.decPublicKey],
    [cipher.sshKey?.keyFingerprint || cipher.sshKey?.fingerprint, cipher.sshKey?.decFingerprint],
    [cipher.bankAccount?.bankName, cipher.bankAccount?.decBankName],
    [cipher.bankAccount?.nameOnAccount, cipher.bankAccount?.decNameOnAccount],
    [cipher.bankAccount?.accountType, cipher.bankAccount?.decAccountType],
    [cipher.bankAccount?.accountNumber, cipher.bankAccount?.decAccountNumber],
    [cipher.bankAccount?.routingNumber, cipher.bankAccount?.decRoutingNumber],
    [cipher.bankAccount?.branchNumber, cipher.bankAccount?.decBranchNumber],
    [cipher.bankAccount?.pin, cipher.bankAccount?.decPin],
    [cipher.bankAccount?.swiftCode, cipher.bankAccount?.decSwiftCode],
    [cipher.bankAccount?.iban, cipher.bankAccount?.decIban],
    [cipher.bankAccount?.bankContactPhone, cipher.bankAccount?.decBankContactPhone],
    [cipher.driversLicense?.firstName, cipher.driversLicense?.decFirstName],
    [cipher.driversLicense?.middleName, cipher.driversLicense?.decMiddleName],
    [cipher.driversLicense?.lastName, cipher.driversLicense?.decLastName],
    [cipher.driversLicense?.dateOfBirth, cipher.driversLicense?.decDateOfBirth],
    [cipher.driversLicense?.licenseNumber, cipher.driversLicense?.decLicenseNumber],
    [cipher.driversLicense?.issuingCountry, cipher.driversLicense?.decIssuingCountry],
    [cipher.driversLicense?.issuingState, cipher.driversLicense?.decIssuingState],
    [cipher.driversLicense?.issueDate, cipher.driversLicense?.decIssueDate],
    [cipher.driversLicense?.expirationDate, cipher.driversLicense?.decExpirationDate],
    [cipher.driversLicense?.issuingAuthority, cipher.driversLicense?.decIssuingAuthority],
    [cipher.driversLicense?.licenseClass, cipher.driversLicense?.decLicenseClass],
    [cipher.passport?.surname, cipher.passport?.decSurname],
    [cipher.passport?.givenName, cipher.passport?.decGivenName],
    [cipher.passport?.dateOfBirth, cipher.passport?.decDateOfBirth],
    [cipher.passport?.sex, cipher.passport?.decSex],
    [cipher.passport?.birthPlace, cipher.passport?.decBirthPlace],
    [cipher.passport?.nationality, cipher.passport?.decNationality],
    [cipher.passport?.issuingCountry, cipher.passport?.decIssuingCountry],
    [cipher.passport?.passportNumber, cipher.passport?.decPassportNumber],
    [cipher.passport?.passportType, cipher.passport?.decPassportType],
    [cipher.passport?.nationalIdentificationNumber, cipher.passport?.decNationalIdentificationNumber],
    [cipher.passport?.issuingAuthority, cipher.passport?.decIssuingAuthority],
    [cipher.passport?.issueDate, cipher.passport?.decIssueDate],
    [cipher.passport?.expirationDate, cipher.passport?.decExpirationDate],
    ...(cipher.fields || []).flatMap((field) => [
      [field.name, field.decName] as [unknown, unknown],
      [field.value, field.decValue] as [unknown, unknown],
    ]),
    ...(cipher.passwordHistory || []).map((entry) => [entry.password, entry.decPassword] as [unknown, unknown]),
  ];

  return checks.some(([raw, decrypted]) => !isResolvedEncryptedField(raw, decrypted));
}

function hasEncryptedPasskeyFields(cipher: Cipher): boolean {
  const fido2EncryptedFields = (cipher.login?.fido2Credentials || []).flatMap((credential) => [
    credential?.credentialId,
    credential?.keyType,
    credential?.keyAlgorithm,
    credential?.keyCurve,
    credential?.keyValue,
    credential?.rpId,
    credential?.rpName,
    credential?.userHandle,
    credential?.userName,
    credential?.userDisplayName,
    credential?.counter,
    credential?.discoverable,
  ]);
  return fido2EncryptedFields.some((value) => looksLikeCipherString(String(value ?? '')));
}

async function hasItemKeyFieldMismatch(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array
): Promise<boolean> {
  if (!looksLikeCipherString(cipher.key)) return false;
  const probes = getCipherKeyMismatchProbes(cipher);
  if (probes.length === 0) return false;

  let itemEnc: Uint8Array;
  let itemMac: Uint8Array;
  try {
    const key = await unwrapXaesKey(String(cipher.key).trim(), userEnc, userMac);
    itemEnc = key.enc;
    itemMac = key.kid;
  } catch {
    return false;
  }
  for (const probe of probes) {
    try {
      await decryptStr(probe, itemEnc, itemMac);
      continue;
    } catch {
      // Try the legacy user-key field path below.
    }

    try {
      await decryptStr(probe, userEnc, userMac);
      return true;
    } catch {
      // Keep scanning in case another field reveals a repairable mismatch.
    }
  }

  return false;
}

export async function repairCipherKeyMismatches(
  authedFetch: AuthedFetch,
  session: SessionState,
  ciphers: Cipher[],
  vaultCacheKey?: string
): Promise<number> {
  if (!session.symEncKey || !session.symMacKey || !Array.isArray(ciphers) || ciphers.length === 0) {
    return 0;
  }

  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  let repaired = 0;

  for (const cipher of filterUnscannedCiphers('key-mismatch', vaultCacheKey, ciphers)) {
    if (!cipher?.id || cipher.deletedDate || !looksLikeCipherString(cipher.key)) continue;
    // itemfix2: expanding a legacy sealed item generated a fresh
    // per-item key that is not stored yet; an unattended repair
    // rewrite must not be the write that installs it (the editor
    // collects proof for that save). Leave it for a user edit.
    if (cipher.expandedKeyReplaced) continue;
    if (hasUnresolvedEncryptedFields(cipher) || hasEncryptedPasskeyFields(cipher)) continue;
    if (!(await hasItemKeyFieldMismatch(cipher, userEnc, userMac))) continue;
    const draft = draftFromDecryptedCipher(cipher);
    // Leave nameless fields with data for the user to label in the editor.
    if (draft.customFields.some(hasUnlabelledFieldData)) continue;
    try {
      await updateCipher(
        authedFetch,
        session,
        cipher,
        draft,
        { preserveRevisionDate: true },
        { webRepair: true }
      );
    } catch {
      continue; // one item must not block the repair chain
    }
    repaired += 1;
  }

  return repaired;
}

async function buildCipherPayload(
  session: SessionState,
  draft: VaultDraft,
  cipher: Cipher | null
): Promise<Record<string, unknown>> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  const keys = await getCipherKeys(cipher, userEnc, userMac);
  const type = Number(draft.type || cipher?.type || 1);
  const now = new Date().toISOString();

  const payload: Record<string, unknown> = {
    type,
    favorite: !!draft.favorite,
    folderId: asNullable(draft.folderId),
    reprompt: draft.reprompt ? 1 : 0,
    name: await encryptTextValue(draft.name, keys.enc, keys.mac),
    notes: await encryptTextValue(draft.notes, keys.enc, keys.mac),
    login: null,
    card: null,
    identity: null,
    secureNote: null,
    sshKey: null,
    bankAccount: null,
    driversLicense: null,
    passport: null,
    fields: await encryptCustomFields(draft.customFields || [], keys.enc, keys.mac),
    passwordHistory: await encryptPasswordHistory(cipher?.passwordHistory ?? draft.passwordHistory, keys.enc, keys.mac),
  };

  if (cipher?.id) {
    payload.id = cipher.id;
    payload.key = keys.key;
    // Use the version captured when editing began, even if sync refreshed cipher.
    payload.lastKnownRevisionDate = draft.revisionDate ?? cipher.revisionDate;
  }

  if (type === 1) {
    const passwordChanged = String(cipher?.login?.decPassword || '') !== String(draft.loginPassword || '');
    // deep37440: the draft's Passkey list is authoritative on
    // update (the stored list winning resurrected editor deletions).
    // With an editor baseline, merge three ways against the current
    // stored list so a concurrent addition is not erased and a
    // concurrent deletion is not resurrected. Without a baseline
    // (create/import, background repair whose draft mirrors the
    // cipher) the draft list is used as-is.
    const draftFido2 = Array.isArray(draft.loginFido2Credentials)
      ? draft.loginFido2Credentials
      : [];
    const baselineFido2 = (draft as VaultDraftWithPasskeyBaseline).loginFido2BaselineCredentials;
    const currentFido2 =
      cipher?.login && Array.isArray((cipher.login as any).fido2Credentials)
        ? (cipher.login as any).fido2Credentials
        : [];
    const mergedFido2 = cipher && Array.isArray(baselineFido2)
      ? await mergeFido2Credentials(
          baselineFido2,
          draftFido2,
          currentFido2,
          sameBytes(keys.enc, userEnc) && sameBytes(keys.mac, userMac)
            ? [keys]
            : [keys, { enc: userEnc, mac: userMac }]
        )
      : draftFido2;
    const existingLogin =
      cipher?.login && typeof cipher.login === 'object'
        ? { ...(cipher.login as Record<string, unknown>) }
        : {};
    delete existingLogin.decUsername;
    delete existingLogin.decPassword;
    delete existingLogin.decTotp;
    payload.login = {
      ...existingLogin,
      username: await encryptTextValue(draft.loginUsername, keys.enc, keys.mac),
      password: await encryptTextValue(draft.loginPassword, keys.enc, keys.mac),
      totp: await encryptTextValue(draft.loginTotp, keys.enc, keys.mac),
      // Login settings carried by the draft (import) win over the
      // defaults; an actual password change on an existing item
      // still stamps the revision date at edit time. Previously an
      // imported autofillOnPageLoad/passwordRevisionDate was reset
      // here even when the parser preserved it.
      autofillOnPageLoad: draft.loginAutofillOnPageLoad ?? existingLogin.autofillOnPageLoad ?? null,
      httpAuthenticationEnabled: draft.loginHttpAuthenticationEnabled ?? existingLogin.httpAuthenticationEnabled ?? null,
      passwordRevisionDate: cipher && passwordChanged
        ? now
        : draft.loginPasswordRevisionDate ?? existingLogin.passwordRevisionDate ?? (passwordChanged ? now : null),
      fido2Credentials: await normalizeFido2Credentials(mergedFido2, keys.enc, keys.mac),
      // deep37440: legacy login.uri from plaintext import is
      // encrypted and kept; an existing item's stored uri rides
      // through existingLogin when the draft carries none.
      ...(draft.loginLegacyUri
        ? { uri: await encryptTextValue(draft.loginLegacyUri, keys.enc, keys.mac) }
        : {}),
      uris: await encryptUris(draft.loginUris || [], keys.enc, keys.mac),
    };
    payload.passwordHistory = await buildUpdatedPasswordHistory(cipher, draft, keys.enc, keys.mac);
  } else if (type === 3) {
    payload.card = {
      ...stripDecodedObjectFields(cipher?.card),
      cardholderName: await encryptTextValue(draft.cardholderName, keys.enc, keys.mac),
      number: await encryptTextValue(draft.cardNumber, keys.enc, keys.mac),
      brand: await encryptTextValue(draft.cardBrand, keys.enc, keys.mac),
      expMonth: await encryptTextValue(draft.cardExpMonth, keys.enc, keys.mac),
      expYear: await encryptTextValue(draft.cardExpYear, keys.enc, keys.mac),
      code: await encryptTextValue(draft.cardCode, keys.enc, keys.mac),
    };
  } else if (type === 4) {
    payload.identity = {
      ...stripDecodedObjectFields(cipher?.identity),
      title: await encryptTextValue(draft.identTitle, keys.enc, keys.mac),
      firstName: await encryptTextValue(draft.identFirstName, keys.enc, keys.mac),
      middleName: await encryptTextValue(draft.identMiddleName, keys.enc, keys.mac),
      lastName: await encryptTextValue(draft.identLastName, keys.enc, keys.mac),
      username: await encryptTextValue(draft.identUsername, keys.enc, keys.mac),
      company: await encryptTextValue(draft.identCompany, keys.enc, keys.mac),
      ssn: await encryptTextValue(draft.identSsn, keys.enc, keys.mac),
      passportNumber: await encryptTextValue(draft.identPassportNumber, keys.enc, keys.mac),
      licenseNumber: await encryptTextValue(draft.identLicenseNumber, keys.enc, keys.mac),
      email: await encryptTextValue(draft.identEmail, keys.enc, keys.mac),
      phone: await encryptTextValue(draft.identPhone, keys.enc, keys.mac),
      address1: await encryptTextValue(draft.identAddress1, keys.enc, keys.mac),
      address2: await encryptTextValue(draft.identAddress2, keys.enc, keys.mac),
      address3: await encryptTextValue(draft.identAddress3, keys.enc, keys.mac),
      city: await encryptTextValue(draft.identCity, keys.enc, keys.mac),
      state: await encryptTextValue(draft.identState, keys.enc, keys.mac),
      postalCode: await encryptTextValue(draft.identPostalCode, keys.enc, keys.mac),
      country: await encryptTextValue(draft.identCountry, keys.enc, keys.mac),
    };
  } else if (type === 5) {
    const encryptedFingerprint = await encryptTextValue(draft.sshFingerprint, keys.enc, keys.mac);
    payload.sshKey = {
      ...stripDecodedObjectFields(cipher?.sshKey),
      privateKey: await encryptTextValue(draft.sshPrivateKey, keys.enc, keys.mac),
      publicKey: await encryptTextValue(draft.sshPublicKey, keys.enc, keys.mac),
      keyFingerprint: encryptedFingerprint,
      fingerprint: encryptedFingerprint,
    };
  } else if (type === 6) {
    payload.bankAccount = await encryptObjectFields(
      cipher?.bankAccount,
      [
        ['bankName', 'bankName'],
        ['nameOnAccount', 'bankNameOnAccount'],
        ['accountType', 'bankAccountType'],
        ['accountNumber', 'bankAccountNumber'],
        ['routingNumber', 'bankRoutingNumber'],
        ['branchNumber', 'bankBranchNumber'],
        ['pin', 'bankPin'],
        ['swiftCode', 'bankSwiftCode'],
        ['iban', 'bankIban'],
        ['bankContactPhone', 'bankContactPhone'],
      ],
      draft,
      keys.enc,
      keys.mac
    );
  } else if (type === 7) {
    payload.driversLicense = await encryptObjectFields(
      cipher?.driversLicense,
      [
        ['firstName', 'licenseFirstName'],
        ['middleName', 'licenseMiddleName'],
        ['lastName', 'licenseLastName'],
        ['dateOfBirth', 'licenseDateOfBirth'],
        ['licenseNumber', 'licenseNumber'],
        ['issuingCountry', 'licenseIssuingCountry'],
        ['issuingState', 'licenseIssuingState'],
        ['issueDate', 'licenseIssueDate'],
        ['expirationDate', 'licenseExpirationDate'],
        ['issuingAuthority', 'licenseIssuingAuthority'],
        ['licenseClass', 'licenseClass'],
      ],
      draft,
      keys.enc,
      keys.mac
    );
  } else if (type === 8) {
    payload.passport = await encryptObjectFields(
      cipher?.passport,
      [
        ['surname', 'passportSurname'],
        ['givenName', 'passportGivenName'],
        ['dateOfBirth', 'passportDateOfBirth'],
        ['sex', 'passportSex'],
        ['birthPlace', 'passportBirthPlace'],
        ['nationality', 'passportNationality'],
        ['issuingCountry', 'passportIssuingCountry'],
        ['passportNumber', 'passportNumber'],
        ['passportType', 'passportType'],
        ['nationalIdentificationNumber', 'passportNationalIdentificationNumber'],
        ['issuingAuthority', 'passportIssuingAuthority'],
        ['issueDate', 'passportIssueDate'],
        ['expirationDate', 'passportExpirationDate'],
      ],
      draft,
      keys.enc,
      keys.mac
    );
  } else if (type === 2) {
    // deep37440: preserve secureNote.type (draft from import,
    // else the existing item's) instead of resetting to 0.
    payload.secureNote = {
      ...stripDecodedObjectFields(cipher?.secureNote),
      type: typeof draft.secureNoteType === 'number' && Number.isInteger(draft.secureNoteType)
        ? draft.secureNoteType
        : typeof cipher?.secureNote?.type === 'number' && Number.isInteger(cipher.secureNote.type)
          ? cipher.secureNote.type
          : 0,
    };
  }

  return payload;
}

export async function buildCipherImportPayload(session: SessionState, draft: VaultDraft): Promise<Record<string, unknown>> {
  return buildCipherPayload(session, draft, null);
}

export async function createVaultCipher(
  authedFetch: AuthedFetch,
  session: SessionState,
  draft: VaultDraft
): Promise<Cipher> {
  const payload = await buildCipherPayload(session, draft, null);

  const resp = await authedFetch('/api/ciphers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw new Error('Create item failed');
  const body = await parseJson<Cipher>(resp);
  if (!body?.id) throw new Error('Create item failed');
  return body;
}

export async function updateCipher(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipher: Cipher,
  draft: VaultDraft,
  extraPayload?: Record<string, unknown>,
  options?: { webRepair?: boolean; proof?: SensitiveOperationProof; conflictRetryAttempted?: boolean }
): Promise<Cipher> {
  if (draft.id && draft.id !== cipher.id) {
    throw createApiError(t('txt_item_changed_elsewhere'), 400);
  }
  const payload = await buildCipherPayload(session, draft, cipher);
  if (extraPayload) {
    Object.assign(payload, extraPayload);
  }
  // Removing master-password reprompt (1 -> 0) takes fresh proof; the
  // editor collects it and the action layer derives the hash. The key
  // always echoes the stored value, so key-rewrite proof only binds
  // other clients.
  if (options?.proof) {
    Object.assign(payload, options.proof);
  }

  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipher.id)}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...(options?.webRepair ? { [NODEWARDEN_WEB_REPAIR_HEADER]: '1' } : {}),
    },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const message = await parseErrorMessage(resp, t('txt_update_item_failed'));
    // editfix: an out-of-date refusal whose fresh server copy still
    // decrypts to exactly the content this edit started from (own
    // background repair, key re-wrap, or a stale snapshot) is not a
    // real conflict: retry once against the fresh revision instead
    // of making the owner copy changes and reopen the item. If the
    // fresh content differs, surface the conflict as before.
    if (!options?.webRepair && !options?.conflictRetryAttempted && message === t('txt_item_changed_elsewhere')
      && session.symEncKey && session.symMacKey) {
      const healed = await retryUpdateAfterStaleCopy(authedFetch, session, cipher, draft, extraPayload, options)
        .catch(() => null);
      if (healed) return healed;
    }
    throw createApiError(message, resp.status);
  }
  return (await parseJson<Cipher>(resp))!;
}

// deep31440: the conflict-retry fingerprint must cover Passkey
// credentials and password history too — another client adding a
// passkey or rotating the password (history grows) is a real
// conflict, not a stale-copy heal. Both ride as ciphertext whose
// bytes change on every re-encrypt, so they are decrypted with the
// item keys and compared as plaintext; any decrypt failure returns
// null and the retry is abandoned.
async function decryptedContentFingerprint(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array
): Promise<{ rest: string; fido2: string; history: string } | null> {
  const draft = draftFromDecryptedCipher(cipher) as unknown as Record<string, unknown>;
  delete draft.revisionDate;
  delete draft.loginFido2Credentials;
  delete draft.passwordHistory;
  try {
    const keys = await getCipherKeys(cipher, userEnc, userMac);
    const decryptField = async (value: unknown): Promise<string | null> => {
      if (value == null) return null;
      const text = String(value);
      return looksLikeCipherString(text) ? decryptStr(text, keys.enc, keys.mac) : text;
    };
    const fido2 = [];
    for (const credential of cipher.login?.fido2Credentials || []) {
      if (!credential || typeof credential !== 'object') return null;
      const row = credential as Record<string, unknown>;
      fido2.push({
        credentialId: await decryptField(row.credentialId),
        keyType: await decryptField(row.keyType),
        keyAlgorithm: await decryptField(row.keyAlgorithm),
        keyCurve: await decryptField(row.keyCurve),
        keyValue: await decryptField(row.keyValue),
        rpId: await decryptField(row.rpId),
        rpName: await decryptField(row.rpName),
        userHandle: await decryptField(row.userHandle),
        userName: await decryptField(row.userName),
        userDisplayName: await decryptField(row.userDisplayName),
        counter: await decryptField(row.counter),
        discoverable: await decryptField(row.discoverable),
        creationDate: typeof row.creationDate === 'string' ? row.creationDate : null,
      });
    }
    const history = [];
    for (const entry of cipher.passwordHistory || []) {
      history.push({
        password: typeof entry?.decPassword === 'string'
          ? entry.decPassword
          : await decryptField(entry?.password),
        lastUsedDate: typeof entry?.lastUsedDate === 'string' ? entry.lastUsedDate : null,
      });
    }
    // Split so the retry can allow a Passkey-only difference (which
    // the three-way merge in buildCipherPayload resolves) while any
    // other content or history difference stays a real conflict.
    return {
      rest: JSON.stringify(draft),
      fido2: JSON.stringify(fido2),
      history: JSON.stringify(history),
    };
  } catch {
    return null;
  }
}

async function retryUpdateAfterStaleCopy(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipher: Cipher,
  draft: VaultDraft,
  extraPayload?: Record<string, unknown>,
  options?: { webRepair?: boolean; proof?: SensitiveOperationProof; conflictRetryAttempted?: boolean }
): Promise<Cipher | null> {
  // deep31440: the draft baseline and the cipher snapshot must agree
  // on the revision the edit started from. If they disagree (or the
  // baseline is missing), the fingerprint comparison below would be
  // against the wrong base and could heal over a real intervening
  // edit — abandon the retry and surface the conflict.
  const baselineRevision = draft.revisionDate ?? cipher.revisionDate;
  if (!baselineRevision
    || (draft.revisionDate && cipher.revisionDate && draft.revisionDate !== cipher.revisionDate)) {
    return null;
  }
  const fresh = await getCipherById(authedFetch, cipher.id);
  if (!fresh || fresh.id !== cipher.id || !fresh.revisionDate
    || fresh.revisionDate === baselineRevision) {
    return null;
  }
  const userEnc = base64ToBytes(session.symEncKey!);
  const userMac = base64ToBytes(session.symMacKey!);
  try {
    const freshDecrypted = await decryptSingleCipher(fresh, userEnc, userMac);
    if (freshDecrypted.unresolved || hasUnresolvedEncryptedFields(freshDecrypted)) return null;
    const freshFingerprint = await decryptedContentFingerprint(freshDecrypted, userEnc, userMac);
    const baseFingerprint = await decryptedContentFingerprint(cipher, userEnc, userMac);
    if (!freshFingerprint || !baseFingerprint
      || freshFingerprint.rest !== baseFingerprint.rest
      || freshFingerprint.history !== baseFingerprint.history) {
      return null;
    }
    // deep37440: a Passkey-only difference (another client added or
    // removed a credential, or its counter moved) is merged, not
    // treated as a conflict and not overwritten: the retry carries
    // the editor baseline, so buildCipherPayload applies the user's
    // deletions to the fresh list without resurrecting them and
    // without erasing the concurrent addition. Without a baseline,
    // the base cipher's list is the baseline only when it is known
    // to be the revision editing started from; otherwise a differing
    // Passkey list stays a surfaced conflict.
    let baselineFido2 = (draft as VaultDraftWithPasskeyBaseline).loginFido2BaselineCredentials;
    if (!Array.isArray(baselineFido2)) {
      if (freshFingerprint.fido2 !== baseFingerprint.fido2
        && !(draft.revisionDate && draft.revisionDate === cipher.revisionDate)) {
        return null;
      }
      baselineFido2 = Array.isArray(cipher.login?.fido2Credentials)
        ? cipher.login.fido2Credentials.map((credential) => ({ ...credential }))
        : [];
    }
    return await updateCipher(
      authedFetch,
      session,
      freshDecrypted,
      {
        ...draft,
        revisionDate: fresh.revisionDate,
        loginFido2BaselineCredentials: baselineFido2,
      } as VaultDraft,
      extraPayload,
      { ...options, conflictRetryAttempted: true }
    );
  } finally {
    userEnc.fill(0);
    userMac.fill(0);
  }
}

export async function deleteCipher(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipherId)}`, { method: 'DELETE' });
  if (!resp.ok) throw new Error('Delete item failed');
  return (await parseJson<Cipher>(resp))!;
}

export async function permanentDeleteCipher(
  authedFetch: AuthedFetch,
  cipherId: string,
  proof: SensitiveOperationProof
): Promise<void> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/delete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(proof),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_permanent_delete_item_failed')));
}

export async function archiveCipher(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/archive`, { method: 'PUT' });
  if (!resp.ok) throw new Error('Archive item failed');
  return (await parseJson<Cipher>(resp))!;
}

export async function unarchiveCipher(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/unarchive`, { method: 'PUT' });
  if (!resp.ok) throw new Error('Unarchive item failed');
  return (await parseJson<Cipher>(resp))!;
}

// Bulk move/archive/soft-delete share a server volume budget (20 affected
// items/hour); past it the server demands master-password + step-up proof
// for the whole batch. Single request (server cap 20000, like bulk
// permanent delete): chunking would burn the single-use proof on the
// first chunk and fail the rest. The server refusal message is surfaced
// verbatim so the action layer can recognize the budget gate, collect
// proof, and retry once.
export async function bulkDeleteCiphers(
  authedFetch: AuthedFetch,
  ids: string[],
  proof?: SensitiveOperationProof
): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return;
  const resp = await authedFetch('/api/ciphers/delete', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: uniqueIds, ...(proof || {}) }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_bulk_delete_failed')));
}

export async function bulkArchiveCiphers(
  authedFetch: AuthedFetch,
  ids: string[],
  proof?: SensitiveOperationProof
): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return;
  const resp = await authedFetch('/api/ciphers/archive', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: uniqueIds, ...(proof || {}) }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_bulk_archive_failed')));
}

export async function bulkPermanentDeleteCiphers(
  authedFetch: AuthedFetch,
  ids: string[],
  proof: SensitiveOperationProof
): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return;
  // Single request: one proof covers the batch and step-up codes are
  // single-use, so chunking would fail on the second chunk.
  const resp = await authedFetch('/api/ciphers/delete-permanent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: uniqueIds, ...proof }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_bulk_permanent_delete_failed')));
}

export async function bulkRestoreCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk restore failed');
  }
}

export async function bulkUnarchiveCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/unarchive', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk unarchive failed');
  }
}

export async function bulkMoveCiphers(
  authedFetch: AuthedFetch,
  ids: string[],
  folderId: string | null,
  proof?: SensitiveOperationProof
): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return;
  const resp = await authedFetch('/api/ciphers/move', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: uniqueIds, folderId, ...(proof || {}) }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_bulk_move_failed')));
}
