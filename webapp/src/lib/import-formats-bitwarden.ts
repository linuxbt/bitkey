import type { CiphersImportPayload } from '@/lib/api/vault';

export interface BitwardenFolderInput {
  id?: string | null;
  name?: string | null;
}

export interface BitwardenUriInput {
  uri?: string | null;
  uriChecksum?: string | null;
  match?: number | null;
}

export interface BitwardenFieldInput {
  name?: string | null;
  value?: string | null;
  type?: number | null;
  linkedId?: number | null;
}

export interface BitwardenCipherInput {
  id?: string | null;
  type?: number | null;
  name?: string | null;
  notes?: string | null;
  favorite?: boolean | null;
  reprompt?: number | null;
  key?: string | null;
  folderId?: string | null;
  organizationId?: string | null;
  collectionIds?: string[] | null;
  login?: {
    uris?: BitwardenUriInput[] | null;
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    fido2Credentials?: Array<Record<string, unknown>> | null;
    autofillOnPageLoad?: boolean | null;
    passwordRevisionDate?: string | null;
    httpAuthenticationEnabled?: boolean | null;
    [key: string]: unknown;
  } | null;
  card?: Record<string, unknown> | null;
  identity?: Record<string, unknown> | null;
  secureNote?: { type?: number | null } | null;
  fields?: BitwardenFieldInput[] | null;
  passwordHistory?: Array<{ password?: string | null; lastUsedDate?: string | null }> | null;
  sshKey?: Record<string, unknown> | null;
  bankAccount?: Record<string, unknown> | null;
  driversLicense?: Record<string, unknown> | null;
  passport?: Record<string, unknown> | null;
  attachments?: Array<Record<string, unknown>> | null;
  deletedDate?: string | null;
  archivedDate?: string | null;
  [key: string]: unknown;
}

// Attachment metadata in a plain/encrypted JSON export carries no file
// bytes. Unless the same import also bundles the bytes (Bitwarden ZIP /
// NodeWarden attachments, subtracted by the caller), these attachments
// are not imported and must be counted so the summary can warn instead
// of silently dropping them.
function countAttachmentMetadata(items: BitwardenCipherInput[]): number {
  let count = 0;
  for (const item of items) {
    if (Array.isArray(item?.attachments)) {
      count += item.attachments.filter((entry) => entry && typeof entry === 'object').length;
    }
  }
  return count;
}

// Vault caps (cipherMaxFields / cipherMaxUris): the server skips a
// whole item whose fields/uris exceed them, so import truncates to
// the cap and counts the excess for the summary warning (reusing
// unsupportedSections) instead of losing the entire item.
const MAX_IMPORT_FIELDS = 200;
const MAX_IMPORT_URIS = 100;

function truncatedSections(droppedFieldCount: number, droppedUriCount: number): string[] {
  const sections: string[] = [];
  if (droppedFieldCount > 0) sections.push(`custom fields over the ${MAX_IMPORT_FIELDS} limit (truncated)`);
  if (droppedUriCount > 0) sections.push(`login URIs over the ${MAX_IMPORT_URIS} limit (truncated)`);
  return sections;
}

export interface BitwardenJsonInput {
  encrypted?: boolean;
  passwordProtected?: boolean;
  encKeyValidation_DO_NOT_EDIT?: string;
  collections?: Array<{ id?: string | null; name?: string | null }> | null;
  folders?: BitwardenFolderInput[] | null;
  items?: BitwardenCipherInput[] | null;
}

function txt(v: unknown): string {
  if (v === null || v === undefined) return '';
  return String(v).trim();
}


// Organization exports group items by collection instead of folder.
// This vault is single-user with no organizations: collections are
// converted to folders so the grouping survives, and the organization
// markers are stripped from items. Keeping organizationId on an
// imported item used to make later exports silently exclude it
// (export filtered organization items out), so an item could import
// "successfully" and then vanish from every backup/export.
function collectionFolderIndexes(
  collectionsRaw: Array<{ id?: string | null; name?: string | null }> | null | undefined,
  folders: Array<{ name: string }>,
  folderIndexById: Map<string, number>,
  countUnnamed: () => void
): Map<string, number> {
  const indexByCollectionId = new Map<string, number>();
  if (!Array.isArray(collectionsRaw)) return indexByCollectionId;
  for (const collection of collectionsRaw) {
    const name = txt(collection?.name);
    const id = txt(collection?.id);
    if (!name) { countUnnamed(); continue; }
    // Reuse an identical folder/collection name instead of creating a
    // duplicate folder for the same grouping.
    let idx = folders.findIndex((f) => f.name === name);
    if (idx < 0) {
      idx = folders.length;
      folders.push({ name });
    }
    if (id) {
      indexByCollectionId.set(id, idx);
      if (!folderIndexById.has(id)) folderIndexById.set(id, idx);
    }
  }
  return indexByCollectionId;
}

export function normalizeBitwardenImport(raw: unknown): CiphersImportPayload {
  const parsed = raw as BitwardenJsonInput | null;
  if (!parsed || typeof parsed !== 'object') throw new Error('Invalid Bitwarden JSON');
  if (parsed.encrypted === true) throw new Error('Encrypted export requires encrypted import flow.');

  const foldersRaw = Array.isArray(parsed.folders) ? parsed.folders : [];
  const itemsRaw = Array.isArray(parsed.items) ? parsed.items : [];
  const folders: Array<{ name: string }> = [];
  const folderIndexById = new Map<string, number>();
  let skippedCount = 0;
  for (const folder of foldersRaw) {
    const name = txt(folder?.name);
    if (!name) { skippedCount += 1; continue; }
    const idx = folders.length;
    folders.push({ name });
    const id = txt(folder?.id);
    if (id) folderIndexById.set(id, idx);
  }

  const collectionIndexById = collectionFolderIndexes(
    parsed.collections, folders, folderIndexById, () => { skippedCount += 1; }
  );
  const ciphers: Array<Record<string, unknown>> = [];
  const folderRelationships: Array<{ key: number; value: number }> = [];
  let droppedPasskeyCount = 0;
  let droppedHistoryCount = 0;
  let droppedFieldCount = 0;
  let droppedUriCount = 0;
  let extraCollectionCount = 0;
  for (const item of itemsRaw) {
    // deep1320: non-object entries are skipped and counted, never
    // imported as an empty 'Untitled' cipher.
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      skippedCount += 1;
      continue;
    }
    // Vault caps (cipherMaxFido2Credentials / cipherMaxPasswordHistory):
    // excess entries are counted for the summary warning instead of
    // being silently truncated downstream or failing the whole import.
    const fidoRaw = Array.isArray(item?.login?.fido2Credentials) ? item.login.fido2Credentials : null;
    if (fidoRaw && fidoRaw.length > 50) droppedPasskeyCount += fidoRaw.length - 50;
    const historyRaw = Array.isArray(item?.passwordHistory)
      ? item.passwordHistory.filter((x) => !!x?.password)
      : null;
    if (historyRaw && historyRaw.length > 100) droppedHistoryCount += historyRaw.length - 100;
    const fieldsRaw = Array.isArray(item?.fields) ? item.fields : null;
    if (fieldsRaw && fieldsRaw.length > MAX_IMPORT_FIELDS) {
      droppedFieldCount += fieldsRaw.length - MAX_IMPORT_FIELDS;
    }
    const urisRaw = Array.isArray(item?.login?.uris) ? item.login.uris : null;
    if (urisRaw && urisRaw.length > MAX_IMPORT_URIS) {
      droppedUriCount += urisRaw.length - MAX_IMPORT_URIS;
    }
    ciphers.push({
      ...(item && typeof item === 'object' ? item as Record<string, unknown> : {}),
      id: item?.id ?? null,
      type: Number(item?.type || 1) || 1,
      name: item?.name ?? 'Untitled',
      notes: item?.notes ?? null,
      // Only true/1 count: "false" must not import as favorite.
      favorite: item?.favorite === true || (item?.favorite as unknown) === 1,
      reprompt: Number(item?.reprompt ?? 0) || 0,
      key: item?.key ?? null,
      login: item?.login
        ? {
            // Spread first so login settings (autofillOnPageLoad,
            // passwordRevisionDate, httpAuthenticationEnabled, and
            // future non-credential settings) survive import instead
            // of being silently reset; known fields override below.
            ...item.login,
            autofillOnPageLoad: typeof item.login.autofillOnPageLoad === 'boolean' ? item.login.autofillOnPageLoad : null,
            passwordRevisionDate: txt(item.login.passwordRevisionDate) || null,
            httpAuthenticationEnabled: typeof item.login.httpAuthenticationEnabled === 'boolean' ? item.login.httpAuthenticationEnabled : null,
            username: item.login.username ?? null,
            password: item.login.password ?? null,
            totp: item.login.totp ?? null,
            fido2Credentials: fidoRaw ? fidoRaw.slice(0, 50) : null,
            uris: urisRaw
              ? urisRaw.slice(0, MAX_IMPORT_URIS).map((u) => ({ ...u, uri: u?.uri ?? null, uriChecksum: u?.uriChecksum ?? null, match: u?.match ?? null }))
              : null,
          }
        : null,
      card: item?.card ?? null,
      identity: item?.identity ?? null,
      secureNote: item?.secureNote ?? null,
      fields: fieldsRaw
        ? fieldsRaw.slice(0, MAX_IMPORT_FIELDS).map((f) => ({
            name: f?.name ?? null,
            value: f?.value ?? null,
            type: Number(f?.type ?? 0) || 0,
            linkedId: f?.linkedId ?? null,
          }))
        : null,
      passwordHistory: historyRaw
        ? historyRaw
            .slice(0, 100)
            .map((x) => ({ password: x?.password ?? null, lastUsedDate: x?.lastUsedDate ?? null }))
        : null,
      // Preserve trash/archive state: the import pipeline carries these
      // to the server, which stores the item deleted/archived instead
      // of resurrecting it as a normal item.
      deletedDate: txt(item?.deletedDate) || null,
      archivedDate: txt(item?.archivedDate) || null,
      sshKey: item?.sshKey ?? null,
      bankAccount: item?.bankAccount ?? null,
      driversLicense: item?.driversLicense ?? null,
      passport: item?.passport ?? null,
      // Organization markers never carry over (see
      // collectionFolderIndexes): collections became folders above.
      organizationId: null,
      collectionIds: null,
    });
    // Explicit folderId wins; otherwise the first collection becomes
    // the folder. Additional collections cannot be expressed as
    // folders (one folder per item), so their names are preserved as
    // a custom field instead of being silently dropped. Items with
    // neither stay unfiled: a lone folder in the file is NOT assumed
    // to contain every item (that heuristic filed unarchived items
    // into an unrelated empty folder).
    const folderId = txt(item?.folderId);
    let folderIndex = folderId ? folderIndexById.get(folderId) : undefined;
    const collectionIds = Array.isArray(item?.collectionIds)
      ? item.collectionIds.map((id) => txt(id)).filter(Boolean)
      : [];
    const extraCollectionNames: string[] = [];
    for (const collectionId of collectionIds) {
      const idx = collectionIndexById.get(collectionId);
      if (idx === undefined) continue;
      if (folderIndex === undefined) folderIndex = idx;
      else if (idx !== folderIndex) extraCollectionNames.push(folders[idx].name);
    }
    if (folderIndex !== undefined) {
      folderRelationships.push({ key: ciphers.length - 1, value: folderIndex });
    }
    if (extraCollectionNames.length) {
      const cipher = ciphers[ciphers.length - 1];
      const uniqueExtra = [...new Set(extraCollectionNames)];
      const fields = Array.isArray(cipher.fields) ? [...(cipher.fields as Array<Record<string, unknown>>)] : [];
      // Preserving the grouping must not push fields back over the
      // cap (the server would skip the whole item); names that do
      // not fit count as truncated fields instead.
      const preservedExtra = uniqueExtra.slice(0, Math.max(0, MAX_IMPORT_FIELDS - fields.length));
      droppedFieldCount += uniqueExtra.length - preservedExtra.length;
      for (const name of preservedExtra) {
        fields.push({ name: 'Additional collections', value: name, type: 0, linkedId: null });
      }
      cipher.fields = fields;
      // Counted so the summary warns, same as the encrypted path.
      extraCollectionCount += preservedExtra.length;
    }
  }

  return {
    ciphers,
    folders,
    folderRelationships,
    skippedCount,
    droppedAttachmentCount: countAttachmentMetadata(itemsRaw),
    droppedPasskeyCount,
    droppedHistoryCount,
    ...(extraCollectionCount + droppedFieldCount + droppedUriCount > 0
      ? {
          unsupportedSectionCount: extraCollectionCount + droppedFieldCount + droppedUriCount,
          ...(extraCollectionCount > 0 ? { additionalGroupingCount: extraCollectionCount } : {}),
          unsupportedSections: [
            ...(extraCollectionCount > 0
              ? ['additional collections (preserved as custom fields; only the first grouping became a folder)']
              : []),
            ...truncatedSections(droppedFieldCount, droppedUriCount),
          ],
        }
      : {}),
  };
}

export function normalizeBitwardenEncryptedAccountImport(raw: BitwardenJsonInput): CiphersImportPayload {
  const itemsRaw = Array.isArray(raw.items) ? raw.items : [];
  const foldersRaw = Array.isArray(raw.folders) ? raw.folders : [];

  const folders = foldersRaw.map((f) => ({ name: String(f?.name ?? '') }));
  // Unnamed folders cannot be recreated on import; count them so the
  // summary warns instead of silently dropping them.
  let skippedCount = folders.filter((f) => !txt(f.name)).length;
  const folderIndexByLegacyId = new Map<string, number>();
  for (let i = 0; i < foldersRaw.length; i++) {
    const folderId = txt(foldersRaw[i]?.id);
    if (folderId) folderIndexByLegacyId.set(folderId, i);
  }
  // Collections (organization exports, with or without folders) become
  // folders, same as the plaintext path. Names stay as-is: in an
  // account-encrypted export they are EncStrings under the account
  // key, exactly like folder names. Previously a collections-only
  // file was rejected outright and a folders+collections file
  // silently lost every collection grouping while its items kept
  // organizationId, which later exports then excluded.
  const collectionIndexById = collectionFolderIndexes(
    raw.collections, folders, folderIndexByLegacyId, () => { skippedCount += 1; }
  );
  let droppedPasskeyCount = 0;
  let droppedHistoryCount = 0;
  let droppedFieldCount = 0;
  let droppedUriCount = 0;
  // deep1320: non-object entries are skipped and counted; folder
  // relationships below remap through keptIndexByRawIndex.
  const keptIndexByRawIndex = new Map<number, number>();
  const keptItemsRaw = itemsRaw.filter((x, index) => {
    if (!x || typeof x !== 'object' || Array.isArray(x)) {
      skippedCount += 1;
      return false;
    }
    keptIndexByRawIndex.set(index, keptIndexByRawIndex.size);
    return true;
  });
  const ciphers = keptItemsRaw.map((x) => {
    const cipher = { ...(x as Record<string, unknown>) };
    const login = cipher.login as Record<string, unknown> | null;
    if (Array.isArray(cipher.fields) && cipher.fields.length > MAX_IMPORT_FIELDS) {
      droppedFieldCount += cipher.fields.length - MAX_IMPORT_FIELDS;
      cipher.fields = cipher.fields.slice(0, MAX_IMPORT_FIELDS);
    }
    const loginPatch: Record<string, unknown> = {};
    if (login && Array.isArray(login.uris) && login.uris.length > MAX_IMPORT_URIS) {
      droppedUriCount += login.uris.length - MAX_IMPORT_URIS;
      loginPatch.uris = login.uris.slice(0, MAX_IMPORT_URIS);
    }
    if (login && Array.isArray(login.fido2Credentials) && login.fido2Credentials.length > 50) {
      droppedPasskeyCount += login.fido2Credentials.length - 50;
      loginPatch.fido2Credentials = login.fido2Credentials.slice(0, 50);
    }
    if (login && Object.keys(loginPatch).length) cipher.login = { ...login, ...loginPatch };
    if (Array.isArray(cipher.passwordHistory) && cipher.passwordHistory.length > 100) {
      droppedHistoryCount += cipher.passwordHistory.length - 100;
      cipher.passwordHistory = cipher.passwordHistory.slice(0, 100);
    }
    cipher.organizationId = null;
    cipher.collectionIds = null;
    return cipher;
  });
  const folderRelationships: Array<{ key: number; value: number }> = [];
  // Extra collections beyond the one folder an item can live in cannot
  // be preserved here (field names/values are EncStrings, so no
  // plaintext marker field can be added); count them for the summary
  // warning instead of dropping them silently.
  let extraCollectionCount = 0;
  for (let i = 0; i < itemsRaw.length; i++) {
    const folderId = txt(itemsRaw[i]?.folderId);
    let folderIndex = folderId ? folderIndexByLegacyId.get(folderId) : undefined;
    const collectionIds = Array.isArray(itemsRaw[i]?.collectionIds)
      ? (itemsRaw[i].collectionIds as string[]).map((id) => txt(id)).filter(Boolean)
      : [];
    for (const collectionId of collectionIds) {
      const idx = collectionIndexById.get(collectionId);
      if (idx === undefined) continue;
      if (folderIndex === undefined) folderIndex = idx;
      else if (idx !== folderIndex) extraCollectionCount += 1;
    }
    const keptIndex = keptIndexByRawIndex.get(i);
    if (folderIndex !== undefined && keptIndex !== undefined) {
      folderRelationships.push({ key: keptIndex, value: folderIndex });
    }
  }
  return {
    ciphers,
    folders,
    folderRelationships,
    skippedCount,
    droppedAttachmentCount: countAttachmentMetadata(itemsRaw),
    droppedPasskeyCount,
    droppedHistoryCount,
    ...(extraCollectionCount + droppedFieldCount + droppedUriCount > 0
      ? {
          unsupportedSectionCount: extraCollectionCount + droppedFieldCount + droppedUriCount,
          unsupportedSections: [
            ...(extraCollectionCount > 0 ? ['additional collections'] : []),
            ...truncatedSections(droppedFieldCount, droppedUriCount),
          ],
        }
      : {}),
  };
}
