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
  creationDate?: string | null;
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
    // deep37440: attachments2 is the same metadata under its
    // alias and counts as dropped too.
    for (const key of ['attachments', 'attachments2'] as const) {
      const list = (item as Record<string, unknown> | null)?.[key];
      // deep43440 E8: a non-array metadata value, and non-object
      // (e.g. string) entries inside the array, are dropped
      // attachments too — count them instead of only objects.
      if (Array.isArray(list)) {
        count += list.filter((entry) => entry != null && entry !== '').length;
      } else if (typeof list === 'string') {
        // deep125040 D4: a bare filename string is one dropped
        // attachment.
        if (list.trim()) count += 1;
      } else if (list && typeof list === 'object') {
        // deep125040 D4: mapping form ({id: {...}, ...}) counts
        // one per entry; a single attachment object (it carries
        // fileName/size/...) counts once, not once per key.
        const record = list as Record<string, unknown>;
        const keys = Object.keys(record);
        if (!keys.length) continue;
        const single = ['fileName', 'filename', 'name', 'size', 'key', 'url']
          .some((k) => k in record);
        count += single
          ? 1
          : Object.values(record).filter((entry) => entry != null && entry !== '').length;
      } else if (list != null) {
        // CodeQL #168: the string case is handled above, so a
        // remaining non-null value is one dropped attachment.
        count += 1;
      }
    }
  }
  return count;
}

// deep125040 D4: non-empty entries that are not objects (strings,
// numbers, arrays) inside fields/fido2Credentials/passwordHistory
// were filtered out as "empty shells" with no warning. Count them
// so the caller can name them as an issue.
function countNonObjectEntries(list: unknown): number {
  if (!Array.isArray(list)) return 0;
  return list.filter((entry) => entry != null && entry !== ''
    && (typeof entry !== 'object' || Array.isArray(entry))).length;
}

// deep125040 D4/D5: a bare-string URI entry is adopted as
// {uri}; an entry whose uri value is not a string (object /
// number) cannot become a login URI and is counted, never
// String()-ed into "[object Object]".
function adoptUriEntries(
  list: unknown, note: (label: string, count: number) => void
): Array<Record<string, unknown>> | null {
  if (!Array.isArray(list)) return null;
  const out: Array<Record<string, unknown>> = [];
  let malformed = 0;
  for (const entry of list) {
    if (typeof entry === 'string') {
      if (entry.trim()) out.push({ uri: entry, match: null });
      continue;
    }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      // CodeQL #169: string entries returned above; any other
      // non-null non-object here (0, false, ...) is malformed.
      if (entry != null) malformed += 1;
      continue;
    }
    const record = entry as Record<string, unknown>;
    if (record.uri != null && typeof record.uri !== 'string') {
      malformed += 1;
      continue;
    }
    if (!txt(record.uri)) continue;
    out.push(record);
  }
  if (malformed) note('login.uris entries (not an object with a string uri; URIs not imported)', malformed);
  return out;
}

// deep125040 D2: deletedDate/archivedDate/creationDate also
// arrive as numeric epoch (seconds or milliseconds, or a
// digits-only string); txt() passed the raw digits through and
// the server rejected/ignored them, resurrecting trashed items
// or losing the creation time. Convert to ISO; 0/negative means
// "not set".
function importDateValue(value: unknown): string | null {
  if (typeof value === 'number' || (typeof value === 'string' && /^\d{10,13}$/.test(value.trim()))) {
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return null;
    const ms = n >= 1_000_000_000_000 ? n : n * 1000;
    const date = new Date(ms);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  }
  return txt(value) || null;
}

// deep37440: empty entries are filtered BEFORE cap truncation, so
// leading blanks cannot push real entries past the cap.
function isEmptyImportField(field: unknown): boolean {
  if (!field || typeof field !== 'object' || Array.isArray(field)) return true;
  const row = field as Record<string, unknown>;
  return !txt(row.name) && !txt(row.value) && row.linkedId == null;
}
function isEmptyImportFido2(credential: unknown): boolean {
  if (!credential || typeof credential !== 'object' || Array.isArray(credential)) return true;
  return Object.values(credential as Record<string, unknown>)
    .every((value) => value == null || (typeof value === 'string' && !value.trim()));
}

// deep115440 batch5: a Passkey missing credentialId/keyValue/rpId is
// an unusable shell (the server skips the whole item for it on the
// raw route, and Web import used to store the shell). Drop just
// that credential and count it as a dropped Passkey.
function isIncompleteImportFido2(credential: unknown): boolean {
  if (!credential || typeof credential !== 'object' || Array.isArray(credential)) return true;
  const row = credential as Record<string, unknown>;
  return !txt(row.credentialId) || !txt(row.keyValue) || !txt(row.rpId);
}

const IMPORT_FIDO2_KNOWN_KEYS = new Set([
  'credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId',
  'counter', 'discoverable', 'userHandle', 'userName', 'rpName',
  'userDisplayName', 'creationDate',
]);

function isMalformedImportDate(value: unknown): boolean {
  if (value == null || value === '') return false;
  return typeof value !== 'string' || Number.isNaN(Date.parse(value));
}

// Unknown credential keys and malformed FIDO2/history dates are
// dropped/nulled downstream; count and name them instead of
// silently turning a bad date into "now" or losing the key.
function countFido2AndHistoryIssues(
  fidoRaw: Array<Record<string, unknown>> | null,
  historyRaw: Array<{ password?: string | null; lastUsedDate?: string | null }> | null,
  note: (label: string, count: number) => void
): void {
  let unknownKeys = 0;
  let malformedDates = 0;
  for (const credential of fidoRaw || []) {
    for (const [key, value] of Object.entries(credential)) {
      if (!IMPORT_FIDO2_KNOWN_KEYS.has(key)
        && value != null && value !== '' && value !== false) unknownKeys += 1;
    }
    if (isMalformedImportDate(credential.creationDate)) malformedDates += 1;
  }
  for (const entry of historyRaw || []) {
    if (isMalformedImportDate(entry?.lastUsedDate)) malformedDates += 1;
  }
  if (unknownKeys) note('unknown Passkey credential fields (not imported)', unknownKeys);
  if (malformedDates) note('malformed Passkey/password-history dates (ignored)', malformedDates);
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
  // deep125040 D5: structured values are not text (see shared txt).
  if (typeof v === 'object') return '';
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
    // deep43440 E5: duplicate collection id keeps the first
    // grouping; later ones are counted, not silently overwriting
    // the id -> folder mapping.
    if (id && indexByCollectionId.has(id)) { countUnnamed(); continue; }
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


// deep55440 E1: a non-empty top-level section this importer does
// not read (sends, policies, a future export section, ...) used to
// vanish while the summary reported a clean import. Count and
// name each such section. NodeWarden attachment records are known
// here because the import page extracts and mounts them even when
// the file was fed to the plain Bitwarden source.
const BITWARDEN_KNOWN_TOP_KEYS = new Set([
  'encrypted', 'passwordProtected', 'encKeyValidation_DO_NOT_EDIT',
  'collections', 'folders', 'items', 'salt', 'kdfType',
  'kdfIterations', 'kdfMemory', 'kdfParallelism', 'data',
  'nodewardenFormat', 'nodewardenVersion',
  'nodewardenAttachments', 'nodewardenAttachmentsEnc',
]);

function unknownTopSections(raw: unknown): Array<{ name: string; count: number }> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return [];
  const out: Array<{ name: string; count: number }> = [];
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (BITWARDEN_KNOWN_TOP_KEYS.has(key)) continue;
    let count = 0;
    if (Array.isArray(value)) {
      count = value.filter((entry) => entry != null
        && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)
        && (typeof entry !== 'string' || entry.trim() !== '')).length;
    } else if (value && typeof value === 'object') {
      count = Object.keys(value).length > 0 ? 1 : 0;
    } else if (typeof value === 'string') {
      count = value.trim() ? 1 : 0;
    } else if (typeof value === 'number' || value === true) {
      count = 1;
    }
    if (count > 0) out.push({ name: key, count });
  }
  return out;
}

export function normalizeBitwardenImport(raw: unknown): CiphersImportPayload {
  const parsed = raw as BitwardenJsonInput | null;
  // deep37440: a top-level array is not a Bitwarden export object;
  // name the actual shape instead of reporting an empty import.
  if (Array.isArray(raw)) {
    throw new Error('Invalid Bitwarden JSON: expected an export object with folders/items, got a top-level array');
  }
  if (!parsed || typeof parsed !== 'object') throw new Error('Invalid Bitwarden JSON');
  if (parsed.encrypted === true) throw new Error('Encrypted export requires encrypted import flow.');
  for (const key of ['folders', 'items', 'collections'] as const) {
    if (parsed[key] != null && !Array.isArray(parsed[key])) {
      throw new Error(`Invalid Bitwarden JSON: ${key} must be an array`);
    }
  }

  const foldersRaw = Array.isArray(parsed.folders) ? parsed.folders : [];
  const itemsRaw = Array.isArray(parsed.items) ? parsed.items : [];
  const folders: Array<{ name: string }> = [];
  const folderIndexById = new Map<string, number>();
  let skippedCount = 0;
  for (const folder of foldersRaw) {
    const name = txt(folder?.name);
    if (!name) { skippedCount += 1; continue; }
    const id = txt(folder?.id);
    // deep43440 E5: duplicate folder id keeps the first folder.
    if (id && folderIndexById.has(id)) { skippedCount += 1; continue; }
    const idx = folders.length;
    folders.push({ name });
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
  let skippedRelationshipCount = 0;
  const issueSections = new Map<string, number>();
  const noteIssue = (label: string, count = 1) => {
    if (count > 0) issueSections.set(label, (issueSections.get(label) || 0) + count);
  };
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
    // deep115440 batch5: a non-array nested collection used to
    // become null silently; count and name each one.
    if (item?.login?.fido2Credentials != null && !Array.isArray(item.login.fido2Credentials)) {
      noteIssue('login.fido2Credentials (not a list; Passkeys not imported)');
    }
    if (item?.passwordHistory != null && !Array.isArray(item.passwordHistory)) {
      noteIssue('passwordHistory (not a list; history not imported)');
    }
    if (item?.fields != null && !Array.isArray(item.fields)) {
      noteIssue('fields (not a list; custom fields not imported)');
    }
    if (item?.login?.uris != null && !Array.isArray(item.login.uris)) {
      noteIssue('login.uris (not a list; URIs not imported)');
    }
    if (item?.collectionIds != null && !Array.isArray(item.collectionIds)) {
      noteIssue('collectionIds (not a list; collections not imported)');
    }
    // deep125040 D4: non-object entries inside these lists are
    // counted as issues instead of being filtered as empty.
    noteIssue('fields entries (not an object; custom fields not imported)',
      countNonObjectEntries(item?.fields));
    noteIssue('login.fido2Credentials entries (not an object; Passkeys not imported)',
      countNonObjectEntries(item?.login?.fido2Credentials));
    noteIssue('passwordHistory entries (not an object; history not imported)',
      countNonObjectEntries(item?.passwordHistory));
    // Organization ownership with no collection to convert into a
    // folder is stripped below; count it instead of silently
    // making the item personal.
    if (txt(item?.organizationId)
      && !(Array.isArray(item?.collectionIds) && item.collectionIds.some((id) => txt(id)))) {
      noteIssue('organization assignment without collections (item imported as personal)');
    }
    const fidoAll = Array.isArray(item?.login?.fido2Credentials)
      ? item.login.fido2Credentials.filter((x) => !isEmptyImportFido2(x))
      : null;
    const fidoRaw = fidoAll
      ? fidoAll.filter((x) => !isIncompleteImportFido2(x))
      : null;
    if (fidoAll && fidoRaw) droppedPasskeyCount += fidoAll.length - fidoRaw.length;
    if (fidoRaw && fidoRaw.length > 50) droppedPasskeyCount += fidoRaw.length - 50;
    const historyRaw = Array.isArray(item?.passwordHistory)
      ? item.passwordHistory.filter((x) => !!x?.password)
      : null;
    if (historyRaw && historyRaw.length > 100) droppedHistoryCount += historyRaw.length - 100;
    countFido2AndHistoryIssues(fidoRaw, historyRaw, noteIssue);
    const fieldsRaw = Array.isArray(item?.fields)
      ? item.fields.filter((x) => !isEmptyImportField(x))
      : null;
    if (fieldsRaw && fieldsRaw.length > MAX_IMPORT_FIELDS) {
      droppedFieldCount += fieldsRaw.length - MAX_IMPORT_FIELDS;
    }
    const urisRaw = adoptUriEntries(item?.login?.uris, noteIssue);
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
      // deep125040 D2: numeric-epoch dates convert to ISO.
      deletedDate: importDateValue(item?.deletedDate),
      archivedDate: importDateValue(item?.archivedDate),
      // deep49440 C6: keep the source creation time (server
      // validates/clamps).
      creationDate: importDateValue(item?.creationDate),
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
    // deep37440: an unknown folder/collection reference (including
    // one naming an unnamed, unimportable folder) is counted, not
    // silently unfiled.
    if (folderId && folderIndex === undefined) skippedRelationshipCount += 1;
    const collectionIds = Array.isArray(item?.collectionIds)
      ? [...new Set(item.collectionIds.map((id) => txt(id)).filter(Boolean))]
      : [];
    const extraCollectionNames: string[] = [];
    for (const collectionId of collectionIds) {
      const idx = collectionIndexById.get(collectionId);
      if (idx === undefined) { skippedRelationshipCount += 1; continue; }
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

  const unknownSections = unknownTopSections(parsed);
  const unknownSectionCount = unknownSections.reduce((sum, section) => sum + section.count, 0);
  const issueCount = [...issueSections.values()].reduce((sum, count) => sum + count, 0);
  return {
    ciphers,
    folders,
    folderRelationships,
    skippedCount,
    droppedAttachmentCount: countAttachmentMetadata(itemsRaw),
    droppedPasskeyCount,
    droppedHistoryCount,
    skippedRelationshipCount,
    ...(extraCollectionCount + droppedFieldCount + droppedUriCount + unknownSectionCount + issueCount > 0
      ? {
          unsupportedSectionCount: extraCollectionCount + droppedFieldCount + droppedUriCount
            + unknownSectionCount + issueCount,
          ...(extraCollectionCount > 0 ? { additionalGroupingCount: extraCollectionCount } : {}),
          unsupportedSections: [
            ...(extraCollectionCount > 0
              ? ['additional collections (preserved as custom fields; only the first grouping became a folder)']
              : []),
            ...truncatedSections(droppedFieldCount, droppedUriCount),
            ...unknownSections.map((section) => section.name),
            ...issueSections.keys(),
          ],
        }
      : {}),
  };
}

export function normalizeBitwardenEncryptedAccountImport(raw: BitwardenJsonInput): CiphersImportPayload {
  if (Array.isArray(raw)) {
    throw new Error('Invalid Bitwarden JSON: expected an export object with folders/items, got a top-level array');
  }
  const itemsRaw = Array.isArray(raw.items) ? raw.items : [];
  const foldersRaw = Array.isArray(raw.folders) ? raw.folders : [];

  // deep37440: unnamed folders cannot be recreated and must not
  // participate in relationships — they leave the payload entirely
  // (counted as skipped), and references to them count as skipped
  // relationships below, instead of riding to the server as a
  // folder it skips plus a relationship it cannot apply.
  const folders: Array<{ name: string }> = [];
  let skippedCount = 0;
  const folderIndexByLegacyId = new Map<string, number>();
  for (const folder of foldersRaw) {
    const name = String(folder?.name ?? '');
    if (!txt(name)) { skippedCount += 1; continue; }
    const folderId = txt(folder?.id);
    // deep43440 E5: duplicate folder id keeps the first folder.
    if (folderId && folderIndexByLegacyId.has(folderId)) { skippedCount += 1; continue; }
    if (folderId) folderIndexByLegacyId.set(folderId, folders.length);
    folders.push({ name });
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
  const issueSections = new Map<string, number>();
  const noteIssue = (label: string, count = 1) => {
    if (count > 0) issueSections.set(label, (issueSections.get(label) || 0) + count);
  };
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
    // deep43440 E4: filter empty shells BEFORE cap truncation,
    // exactly like the plaintext path — leading blanks must not
    // push real entries past the cap (EncString values are
    // non-empty strings, so the same emptiness checks apply).
    // deep115440 batch5: non-array nested collections are nulled
    // and counted here instead of riding to the server, which
    // would skip the whole item for them.
    if (cipher.fields != null && !Array.isArray(cipher.fields)) {
      noteIssue('fields (not a list; custom fields not imported)');
      cipher.fields = null;
    }
    // deep125040 D4: non-object entries counted, string URIs adopted.
    noteIssue('fields entries (not an object; custom fields not imported)',
      countNonObjectEntries(cipher.fields));
    noteIssue('login.fido2Credentials entries (not an object; Passkeys not imported)',
      countNonObjectEntries(login?.fido2Credentials));
    noteIssue('passwordHistory entries (not an object; history not imported)',
      countNonObjectEntries(cipher.passwordHistory));
    if (Array.isArray(cipher.fields)) {
      const kept = cipher.fields.filter((field) => !isEmptyImportField(field));
      if (kept.length > MAX_IMPORT_FIELDS) {
        droppedFieldCount += kept.length - MAX_IMPORT_FIELDS;
      }
      cipher.fields = kept.slice(0, MAX_IMPORT_FIELDS);
    }
    const loginPatch: Record<string, unknown> = {};
    if (login && login.uris != null && !Array.isArray(login.uris)) {
      noteIssue('login.uris (not a list; URIs not imported)');
      loginPatch.uris = null;
    }
    if (login && Array.isArray(login.uris)) {
      const kept = adoptUriEntries(login.uris, noteIssue) || [];
      if (kept.length > MAX_IMPORT_URIS) {
        droppedUriCount += kept.length - MAX_IMPORT_URIS;
      }
      loginPatch.uris = kept.slice(0, MAX_IMPORT_URIS);
    }
    if (login && login.fido2Credentials != null && !Array.isArray(login.fido2Credentials)) {
      noteIssue('login.fido2Credentials (not a list; Passkeys not imported)');
      loginPatch.fido2Credentials = null;
    }
    let keptFido: Array<Record<string, unknown>> | null = null;
    if (login && Array.isArray(login.fido2Credentials)) {
      const nonEmpty = login.fido2Credentials.filter((cred) => !isEmptyImportFido2(cred));
      const kept = nonEmpty.filter((cred) => !isIncompleteImportFido2(cred));
      droppedPasskeyCount += nonEmpty.length - kept.length;
      if (kept.length > 50) {
        droppedPasskeyCount += kept.length - 50;
      }
      keptFido = kept.slice(0, 50) as Array<Record<string, unknown>>;
      loginPatch.fido2Credentials = keptFido;
    }
    if (login && Object.keys(loginPatch).length) cipher.login = { ...login, ...loginPatch };
    if (cipher.passwordHistory != null && !Array.isArray(cipher.passwordHistory)) {
      noteIssue('passwordHistory (not a list; history not imported)');
      cipher.passwordHistory = null;
    }
    let keptHistory: Array<{ password?: string | null; lastUsedDate?: string | null }> | null = null;
    if (Array.isArray(cipher.passwordHistory)) {
      const kept = cipher.passwordHistory.filter(
        (entry) => !!(entry as { password?: unknown } | null)?.password);
      if (kept.length > 100) {
        droppedHistoryCount += kept.length - 100;
      }
      keptHistory = kept.slice(0, 100) as Array<{ password?: string | null; lastUsedDate?: string | null }>;
      cipher.passwordHistory = keptHistory;
    }
    countFido2AndHistoryIssues(keptFido, keptHistory, noteIssue);
    if (cipher.collectionIds != null && !Array.isArray(cipher.collectionIds)) {
      noteIssue('collectionIds (not a list; collections not imported)');
    }
    if (txt(cipher.organizationId)
      && !(Array.isArray(cipher.collectionIds)
        && cipher.collectionIds.some((id) => txt(id)))) {
      noteIssue('organization assignment without collections (item imported as personal)');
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
  let skippedRelationshipCount = 0;
  for (let i = 0; i < itemsRaw.length; i++) {
    if (!keptIndexByRawIndex.has(i)) continue;
    const folderId = txt(itemsRaw[i]?.folderId);
    let folderIndex = folderId ? folderIndexByLegacyId.get(folderId) : undefined;
    if (folderId && folderIndex === undefined) skippedRelationshipCount += 1;
    const collectionIds = Array.isArray(itemsRaw[i]?.collectionIds)
      ? [...new Set((itemsRaw[i].collectionIds as string[]).map((id) => txt(id)).filter(Boolean))]
      : [];
    for (const collectionId of collectionIds) {
      const idx = collectionIndexById.get(collectionId);
      if (idx === undefined) { skippedRelationshipCount += 1; continue; }
      if (folderIndex === undefined) folderIndex = idx;
      else if (idx !== folderIndex) extraCollectionCount += 1;
    }
    const keptIndex = keptIndexByRawIndex.get(i);
    if (folderIndex !== undefined && keptIndex !== undefined) {
      folderRelationships.push({ key: keptIndex, value: folderIndex });
    }
  }
  const unknownSections = unknownTopSections(raw);
  const unknownSectionCount = unknownSections.reduce((sum, section) => sum + section.count, 0);
  const issueCount = [...issueSections.values()].reduce((sum, count) => sum + count, 0);
  return {
    ciphers,
    folders,
    folderRelationships,
    skippedCount,
    droppedAttachmentCount: countAttachmentMetadata(itemsRaw),
    droppedPasskeyCount,
    droppedHistoryCount,
    skippedRelationshipCount,
    ...(extraCollectionCount + droppedFieldCount + droppedUriCount + unknownSectionCount + issueCount > 0
      ? {
          unsupportedSectionCount: extraCollectionCount + droppedFieldCount + droppedUriCount
            + unknownSectionCount + issueCount,
          unsupportedSections: [
            ...(extraCollectionCount > 0 ? ['additional collections'] : []),
            ...truncatedSections(droppedFieldCount, droppedUriCount),
            ...unknownSections.map((section) => section.name),
            ...issueSections.keys(),
          ],
        }
      : {}),
  };
}
