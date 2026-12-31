import type { CiphersImportPayload } from '@/lib/api/vault';
import type { ImportSourceId } from '@/lib/import-format-sources';
import { countDroppedAttachmentsInValue, noteDroppedAttachments, noteDroppedHistory, noteDroppedPasskeys, parseCsv, parseCsvRows, skipImportItem } from '@/lib/import-format-shared';
import { IMPORT_SOURCES } from '@/lib/import-format-sources';
import { t } from '@/lib/i18n';
import {
  parseArcCsv,
  parseAscendoCsv,
  parseBlackberryCsv,
  parseBlurCsv,
  parseButtercupCsv,
  parseCodebookCsv,
  parseDashlaneCsv,
  parseDashlaneJson,
  parseEncryptrCsv,
  parseKeePassCsv,
  parseKeePassXCsv,
  parseKeePassXml,
  parseLastPassCsv,
} from '@/lib/import-formats-csv-misc';
import {
  parseAvastCsv,
  parseAvastJson,
  parseAviraCsv,
  parseBitwardenCsv,
  parseChromeCsv,
  parseFirefoxCsv,
  parseSafariCsv,
} from '@/lib/import-formats-browser';
import {
  parseMSecureCsv,
  parseMykiCsv,
  parseNetwrixCsv,
  parseNordpassCsv,
  parsePasskyJson,
  parsePassmanJson,
  parsePasswordBossJson,
  parsePsonoJson,
  parseRoboFormCsv,
  parseZohoVaultCsv,
} from '@/lib/import-formats-advanced';
import { parseOnePassword1Pif, parseOnePassword1PuxJson, parseOnePasswordCsv } from '@/lib/import-formats-onepassword';
import {
  parseEnpassCsv,
  parseEnpassJson,
  parseKeeperCsv,
  parseKeeperJson,
  parseLogMeOnceCsv,
  parseMeldiumCsv,
  parseProtonPassJson,
} from '@/lib/import-formats-password-managers';

const IMPORT_SOURCE_PARSERS: Record<ImportSourceId, (textRaw: string) => CiphersImportPayload> = {
  bitwarden_json: () => {
    throw new Error('bitwarden_json is handled by dedicated JSON flow');
  },
  bitwarden_zip: () => {
    throw new Error('bitwarden_zip is handled by dedicated zip flow');
  },
  nodewarden_json: () => {
    throw new Error('nodewarden_json is handled by dedicated JSON flow');
  },
  bitwarden_csv: parseBitwardenCsv,
  onepassword_1pux: parseOnePassword1PuxJson,
  onepassword_1pif: parseOnePassword1Pif,
  onepassword_mac_csv: (textRaw) => parseOnePasswordCsv(textRaw, true),
  onepassword_win_csv: (textRaw) => parseOnePasswordCsv(textRaw, false),
  protonpass_json: parseProtonPassJson,
  avira_csv: parseAviraCsv,
  avast_csv: parseAvastCsv,
  avast_json: parseAvastJson,
  chrome: parseChromeCsv,
  edge: parseChromeCsv,
  brave: parseChromeCsv,
  opera: parseChromeCsv,
  vivaldi: parseChromeCsv,
  firefox_csv: parseFirefoxCsv,
  safari_csv: parseSafariCsv,
  lastpass: parseLastPassCsv,
  dashlane_csv: parseDashlaneCsv,
  dashlane_json: parseDashlaneJson,
  keepass_csv: parseKeePassCsv,
  keepass_xml: parseKeePassXml,
  keepassx_csv: parseKeePassXCsv,
  arc_csv: parseArcCsv,
  ascendo_csv: parseAscendoCsv,
  blackberry_csv: parseBlackberryCsv,
  blur_csv: parseBlurCsv,
  buttercup_csv: parseButtercupCsv,
  codebook_csv: parseCodebookCsv,
  encryptr_csv: parseEncryptrCsv,
  enpass_csv: parseEnpassCsv,
  enpass_json: parseEnpassJson,
  keeper_csv: parseKeeperCsv,
  keeper_json: parseKeeperJson,
  logmeonce_csv: parseLogMeOnceCsv,
  meldium_csv: parseMeldiumCsv,
  msecure_csv: parseMSecureCsv,
  myki_csv: parseMykiCsv,
  netwrix_csv: parseNetwrixCsv,
  nordpass_csv: parseNordpassCsv,
  roboform_csv: parseRoboFormCsv,
  zohovault_csv: parseZohoVaultCsv,
  passman_json: parsePassmanJson,
  passky_json: parsePasskyJson,
  psono_json: parsePsonoJson,
  passwordboss_json: parsePasswordBossJson,
};

// Count attachment references in the raw source that the parser cannot
// carry over, so the import summary can warn instead of silently
// dropping them. JSON sources are scanned structurally; 1Password 1pif
// is one JSON object per line. KeePass XML entry binaries are
// counted by their parser as a named unsupported section instead
// (deep55440 E9), so they are not counted here.
function countSourceDroppedAttachments(source: ImportSourceId, textRaw: string): number {
  if (source === 'keepass_xml') {
    // deep55440 E9: entry binaries are already counted and named
    // by the KeePass parser as an unsupported section; counting
    // them here too double-warned the same files.
    return 0;
  }
  if (source === 'onepassword_1pif') {
    let count = 0;
    for (const line of textRaw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        count += countDroppedAttachmentsInValue(JSON.parse(trimmed));
      } catch {
        // Malformed lines are already counted as skipped by the parser.
      }
    }
    return count;
  }
  const trimmed = textRaw.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return 0;
  try {
    return countDroppedAttachmentsInValue(JSON.parse(trimmed));
  } catch {
    return 0;
  }
}

// Passkeys and password-history entries in third-party sources cannot
// be carried over by these parsers (only Bitwarden formats carry
// fido2Credentials, and only Bitwarden/1Password carry history). Count
// them structurally with narrow key names so the import summary warns
// instead of silently dropping them. 1Password history is carried by
// its parser (truncation counted there), so it is excluded here.
const DROPPED_PASSKEY_KEYS = new Set([
  'passkeys', 'passkey', 'passkeycredentials', 'fido2credentials',
  'fidocredentials', 'webauthncredentials', 'webauthncredential',
]);
const DROPPED_HISTORY_KEYS = new Set([
  'passwordhistory', 'passwordhistories', 'previouspasswords', 'oldpasswords',
]);

function countDroppedEntries(value: unknown): number {
  if (Array.isArray(value)) {
    return value.filter((entry) => entry && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length;
  }
  if (value && typeof value === 'object') return Object.keys(value).length ? 1 : 0;
  if (typeof value === 'string') return value.trim() ? 1 : 0;
  return 0;
}

function countDroppedPasskeysAndHistoryInValue(
  value: unknown,
  includeHistory: boolean
): { passkeys: number; history: number } {
  // deep117840 D2: iterative walk — the old recursion stopped at
  // depth 12, silently undercounting passkeys/history nested
  // deeper than that.
  let passkeys = 0;
  let history = 0;
  const stack: unknown[] = [value];
  while (stack.length) {
    const current = stack.pop();
    if (!current || typeof current !== 'object') continue;
    if (Array.isArray(current)) {
      for (const entry of current) stack.push(entry);
      continue;
    }
    for (const [key, entry] of Object.entries(current as Record<string, unknown>)) {
      const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (DROPPED_PASSKEY_KEYS.has(normalizedKey)) {
        passkeys += countDroppedEntries(entry);
        continue;
      }
      if (includeHistory && DROPPED_HISTORY_KEYS.has(normalizedKey)) {
        history += countDroppedEntries(entry);
        continue;
      }
      stack.push(entry);
    }
  }
  return { passkeys, history };
}

function countSourceDroppedPasskeysAndHistory(
  source: ImportSourceId,
  textRaw: string
): { passkeys: number; history: number; deletedObjects: number } {
  if (source === 'keepass_xml') {
    // Entry history versions and DeletedObjects tombstones are not
    // imported; count both so neither disappears silently.
    // deep115440 batch8: count on the parsed DOM, not by regex on
    // the raw text — the regex counted tag-shaped text inside
    // CDATA/comments/notes as history/tombstones, and missed
    // self-closing <DeletedObject/> and attributed <History ...>
    // elements entirely. The parser already ran on this text, so
    // a parsererror here only means "count nothing" defensively.
    const doc = new DOMParser().parseFromString(textRaw, 'application/xml');
    if (doc.querySelector('parsererror')) {
      return { passkeys: 0, history: 0, deletedObjects: 0 };
    }
    const history = doc.querySelectorAll('History > Entry').length;
    const deletedObjects = doc.querySelectorAll('DeletedObject').length;
    return { passkeys: 0, history, deletedObjects };
  }
  const includeHistory = source !== 'onepassword_1pux' && source !== 'onepassword_1pif';
  if (source === 'onepassword_1pif') {
    let passkeys = 0;
    for (const line of textRaw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        passkeys += countDroppedPasskeysAndHistoryInValue(JSON.parse(trimmed), false).passkeys;
      } catch {
        // Malformed lines are already counted as skipped by the parser.
      }
    }
    return { passkeys, history: 0, deletedObjects: 0 };
  }
  const trimmed = textRaw.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return { ...countDroppedPasskeysAndHistoryInValue(JSON.parse(trimmed), includeHistory), deletedObjects: 0 };
    } catch {
      return { passkeys: 0, history: 0, deletedObjects: 0 };
    }
  }
  // CSV sources: a passkey/history column with values cannot be
  // carried natively, except parsers that import unmapped columns
  // as custom fields, where the value is preserved and counting
  // it as dropped would double-report. deep122640 batch2: that
  // exemption now covers every CSV parser with an unmapped-column
  // preservation path (preserveUnmappedColumns or an equivalent
  // loop), not only the original four.
  if ([
    'bitwarden_csv', 'onepassword_mac_csv', 'onepassword_win_csv',
    'avira_csv', 'avast_csv', 'chrome', 'edge', 'brave', 'opera',
    'vivaldi', 'firefox_csv', 'safari_csv', 'lastpass',
    'dashlane_csv', 'keepass_csv', 'keepassx_csv', 'arc_csv',
    'blackberry_csv', 'blur_csv', 'buttercup_csv', 'codebook_csv',
    'encryptr_csv', 'meldium_csv', 'myki_csv', 'netwrix_csv',
    'nordpass_csv', 'roboform_csv', 'zohovault_csv',
  ].includes(source)) {
    return { passkeys: 0, history: 0, deletedObjects: 0 };
  }
  // deep43440 E6/E7: positional CSV sources (Keeper et al.) have no
  // header row; the first data row repeats label cells (TFC:Keeper
  // pairs), which the header duplicate check would wrongly refuse.
  if (POSITIONAL_CSV_SOURCES.has(source)) {
    return { passkeys: 0, history: 0, deletedObjects: 0 };
  }
  let passkeys = 0;
  let history = 0;
  for (const row of parseCsv(textRaw)) {
    for (const [key, entry] of Object.entries(row)) {
      if (!entry.trim()) continue;
      const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (DROPPED_PASSKEY_KEYS.has(normalizedKey)) passkeys += 1;
      else if (DROPPED_HISTORY_KEYS.has(normalizedKey)) history += 1;
    }
  }
  return { passkeys, history, deletedObjects: 0 };
}

// CSV header signatures per source: groups of alternative column
// names in their exact official spelling (the spelling each parser
// actually reads); every group must have at least one column
// present. deep55440 E8: matching used to normalize case and
// punctuation away, so a variant header (Login_Username,
// login-username, NAME, ...) passed the signature while the parser
// read none of its columns and imported empty shells as success.
// Variants now reject loudly with the mismatch message. Without
// any signature, selecting the wrong format silently imported
// garbage rows. Positional formats with no header row (Ascendo,
// Enpass, Keeper, LogMeOnce, mSecure) are exempt from the
// signature check and only rejected when the file plainly carries
// a different format's header row.
const CSV_HEADER_SIGNATURES: Partial<Record<ImportSourceId, string[][]>> = {
  bitwarden_csv: [['name'], ['login_username'], ['login_password']],
  chrome: [['name'], ['url'], ['username'], ['password']],
  edge: [['name'], ['url'], ['username'], ['password']],
  brave: [['name'], ['url'], ['username'], ['password']],
  opera: [['name'], ['url'], ['username'], ['password']],
  vivaldi: [['name'], ['url'], ['username'], ['password']],
  arc_csv: [['url'], ['username'], ['password']],
  firefox_csv: [['url'], ['username'], ['password'], ['httpRealm', 'formActionOrigin', 'guid', 'timeCreated', 'timeLastUsed', 'timePasswordChanged']],
  safari_csv: [['Title'], ['URL', 'Url'], ['Username'], ['Password']],
  lastpass: [['url'], ['username'], ['password'], ['name'], ['extra'], ['grouping'], ['fav']],
  keepass_csv: [['Account'], ['Login Name'], ['Password']],
  keepassx_csv: [['Title'], ['Username'], ['Password'], ['URL']],
  onepassword_mac_csv: [['title', 'Title'], ['uuid', 'type', 'notesPlain', 'ainfo']],
  onepassword_win_csv: [['title', 'Title'], ['uuid', 'type', 'notesPlain', 'ainfo', 'tags', 'Tags']],
  avira_csv: [['name'], ['website'], ['username', 'secondary_username'], ['password']],
  avast_csv: [['name'], ['web'], ['login'], ['password']],
  blackberry_csv: [['name'], ['username'], ['password'], ['grouping', 'fav', 'extra']],
  blur_csv: [['label', 'domain'], ['password'], ['email', 'username']],
  buttercup_csv: [['title'], ['username'], ['password'], ['!group_name'], ['!type']],
  codebook_csv: [['Entry'], ['Username', 'Email'], ['Password'], ['Category', 'Website']],
  encryptr_csv: [['Label'], ['Entry Type']],
  myki_csv: [['nickname'], ['additionalInfo']],
  netwrix_csv: [['Beschreibung'], ['Benutzername'], ['Passwort']],
  roboform_csv: [['Name'], ['Login'], ['Pwd', 'Password'], ['Url', 'URL']],
  zohovault_csv: [['Password Name', 'Secret Name']],
  nordpass_csv: [['type'], ['name'], ['password']],
  meldium_csv: [['DisplayName'], ['UserName'], ['Password'], ['Url']],
};

const POSITIONAL_CSV_SOURCES: ReadonlySet<ImportSourceId> = new Set([
  'ascendo_csv', 'enpass_csv', 'keeper_csv', 'logmeonce_csv', 'msecure_csv',
]);

function normalizeCsvHeader(cell: string): string {
  return cell.replace(/^\uFEFF/, '').trim().toLowerCase().replace(/[^a-z0-9]/g, '');
}

function assertCsvHeaderMatchesSource(source: ImportSourceId, textRaw: string): void {
  const signature = CSV_HEADER_SIGNATURES[source];
  const isDashlane = source === 'dashlane_csv';
  if (!signature && !isDashlane && !POSITIONAL_CSV_SOURCES.has(source)) return;
  const firstRow = parseCsvRows(textRaw)[0] || [];
  // Exact header spellings (trimmed, BOM stripped) for the
  // acceptance signatures above; normalized forms only for the
  // positional foreign-header rejection, where catching more
  // variants is the safe direction.
  const exactHeaders = firstRow
    .map((cell, index) => (index === 0 ? cell.replace(/^\uFEFF/, '') : cell).trim())
    .filter(Boolean);
  const exactHeaderSet = new Set(exactHeaders);
  const headers = firstRow.map(normalizeCsvHeader).filter(Boolean);
  const headerSet = new Set(headers);
  const formatLabel = IMPORT_SOURCES.find((item) => item.id === source)?.label || source;
  const mismatch = (expected: string) => {
    throw new Error(t('txt_import_csv_header_mismatch', {
      format: formatLabel,
      expected,
      found: exactHeaders.slice(0, 8).join(', ') || '-',
    }));
  };

  if (isDashlane) {
    // Dashlane CSV is two shapes distinguished by the leading columns:
    // credentials (username,title,password,...) or notes (title,note).
    const credentials = exactHeaders[0] === 'username'
      && exactHeaderSet.has('title') && exactHeaderSet.has('password');
    const notes = exactHeaders[0] === 'title' && exactHeaders[1] === 'note';
    if (!credentials && !notes) mismatch('username, title, password / title, note');
    return;
  }
  if (signature) {
    const missing = signature.filter((group) => !group.some((name) => exactHeaderSet.has(name)));
    if (missing.length) {
      mismatch(signature.map((group) => group[0]).join(', '));
    }
    return;
  }
  // Positional format: reject only a plainly foreign header row (e.g. a
  // Chrome/Bitwarden export fed to the Keeper parser would otherwise
  // become garbage items named after the header cells).
  const foreignHeader =
    headerSet.has('loginusername') || headerSet.has('loginpassword') ||
    (headers[0] === 'name' && headers[1] === 'url' && headerSet.has('username') && headerSet.has('password')) ||
    (headerSet.has('account') && headerSet.has('loginname'));
  if (foreignHeader) mismatch(formatLabel);
}

export function parseImportPayloadBySource(source: ImportSourceId, textRaw: string): CiphersImportPayload {
  assertCsvHeaderMatchesSource(source, textRaw);
  const payload = IMPORT_SOURCE_PARSERS[source](textRaw);
  noteDroppedAttachments(payload, countSourceDroppedAttachments(source, textRaw));
  const dropped = countSourceDroppedPasskeysAndHistory(source, textRaw);
  noteDroppedPasskeys(payload, dropped.passkeys);
  noteDroppedHistory(payload, dropped.history);
  for (let i = 0; i < dropped.deletedObjects; i++) skipImportItem(payload);
  // deep43440 E14: parsers preserving unmapped columns as custom
  // fields can exceed the vault's 200-field cap, which would make
  // the server skip the whole item. Truncate centrally and count
  // the excess (Bitwarden parsers already truncated + counted
  // their own, so only remaining excess lands here).
  let truncatedFieldCount = 0;
  let truncatedUriCount = 0;
  for (const cipher of payload.ciphers || []) {
    if (Array.isArray(cipher.fields) && cipher.fields.length > 200) {
      truncatedFieldCount += cipher.fields.length - 200;
      cipher.fields = cipher.fields.slice(0, 200);
    }
    // deep115440 batch5: same recheck for login URIs — the 101st
    // URI used to make the server skip the whole item; drop and
    // count only the excess.
    const login = cipher.login as Record<string, unknown> | null;
    if (login && Array.isArray(login.uris) && login.uris.length > 100) {
      truncatedUriCount += login.uris.length - 100;
      login.uris = login.uris.slice(0, 100);
    }
  }
  if (truncatedFieldCount + truncatedUriCount > 0) {
    payload.unsupportedSectionCount =
      (payload.unsupportedSectionCount || 0) + truncatedFieldCount + truncatedUriCount;
    payload.unsupportedSections = [...new Set([
      ...(payload.unsupportedSections || []),
      ...(truncatedFieldCount > 0 ? ['custom fields over the 200 limit (truncated)'] : []),
      ...(truncatedUriCount > 0 ? ['login URIs over the 100 limit (truncated)'] : []),
    ])];
  }
  return payload;
}

// ---------------------------------------------------------------------------
// Chunked import (#15), within-file duplicate detection (#14) and
// oversized-field precheck (#16). The server accepts at most
// LIMITS.performance.importItemLimit (20000) folders+ciphers per import
// request; previously a larger file simply failed. The client now
// splits the payload into sequential chunks under that limit. Item
// count alone is not enough: 1000 items (the chunk cap below) with ~30 KB notes serialize
// past the server's 25 MiB JSON body cap (LIMITS.request.maxBodyBytes)
// and the whole chunk is rejected with 413, importing nothing. Chunks
// are therefore also bounded by estimated wire bytes: plaintext string
// fields are encrypted before sending (base64 expands them by 4/3
// plus per-field overhead), already-encrypted values are measured
// as-is. The estimated budget below is far under the 25 MiB cap: the
// binding constraint is the Workers free-plan per-request CPU budget
// (validation/canonical checks over every field), not the body cap,
// so chunks stay at 4 MiB estimated and large files simply take more
// sequential chunks.
// ---------------------------------------------------------------------------

// closeout P2: 1000 items per request keeps one import chunk
// inside the Workers free-plan per-request CPU budget; larger
// files simply take more sequential chunks.
export const IMPORT_CHUNK_ITEM_LIMIT = 1000;
export const IMPORT_CHUNK_BYTE_LIMIT = 4 * 1024 * 1024;

// Estimated size of one payload value in the import request body.
// Strings are costed at their EncString length (or their own length
// when they already are EncStrings); structure, keys and scalars are
// costed at their JSON length. Strings the client sends unencrypted
// (ids, dates) are overestimated, which only makes chunks smaller.
export function estimateImportWireBytes(value: unknown): number {
  // deep117840 D1: iterative walk — a deeply nested import value
  // (adversarial or just pathological JSON) used to overflow the
  // call stack here and fail the whole import before chunking.
  // The explicit stack is heap-bound and the arithmetic is
  // unchanged, so chunk boundaries for ordinary payloads are too.
  let total = 0;
  const stack: unknown[] = [value];
  while (stack.length) {
    const current = stack.pop();
    if (typeof current === 'string') {
      total += (ENC_STRING_PATTERN.test(current.trim())
        ? current.trim().length
        : estimateEncStringLength(current)) + 2;
    } else if (current === null || current === undefined) {
      total += 4;
    } else if (typeof current === 'number' || typeof current === 'boolean') {
      total += String(current).length;
    } else if (Array.isArray(current)) {
      total += 2;
      for (const entry of current) {
        total += 1;
        stack.push(entry);
      }
    } else if (typeof current === 'object') {
      total += 2;
      for (const [key, entry] of Object.entries(current as Record<string, unknown>)) {
        total += key.length + 3 + 1;
        stack.push(entry);
      }
    } else {
      total += 8;
    }
  }
  return total;
}

export interface ImportPayloadChunk {
  payload: CiphersImportPayload;
  // Index of this chunk's first cipher in the original payload, so
  // attachment sourceCipherIndex values and server skipped-item
  // indexes can be remapped between chunk and original coordinates.
  cipherStart: number;
  cipherCount: number;
  // Source-folder indexes riding in this chunk, in chunk-local
  // order (deep5280: maps server skipped-folder indexes back to
  // distinct source folders across chunks).
  folderIndexes: number[];
}

export function chunkImportPayload(
  payload: CiphersImportPayload,
  limit: number = IMPORT_CHUNK_ITEM_LIMIT,
  byteLimit: number = IMPORT_CHUNK_BYTE_LIMIT
): ImportPayloadChunk[] {
  const cap = Math.max(2, Math.floor(limit) || IMPORT_CHUNK_ITEM_LIMIT);
  const byteCap = Math.max(1024, Math.floor(byteLimit) || IMPORT_CHUNK_BYTE_LIMIT);
  const folders = payload.folders || [];
  const ciphers = payload.ciphers || [];
  const folderOfCipher = new Map<number, number>();
  // deep37440: invalid (out-of-range/non-integer) and duplicate
  // relationships are counted for the summary instead of being
  // silently dropped by chunking. An exact repeat of the kept
  // relationship is a duplicate too — it applied nothing extra.
  let skippedRelationshipCount = payload.skippedRelationshipCount || 0;
  for (const rel of payload.folderRelationships || []) {
    if (Number.isInteger(rel?.key) && Number.isInteger(rel?.value) &&
        rel.key >= 0 && rel.key < ciphers.length && rel.value >= 0 && rel.value < folders.length &&
        !folderOfCipher.has(rel.key)) {
      folderOfCipher.set(rel.key, rel.value);
    } else {
      skippedRelationshipCount += 1;
    }
  }
  const referencedFolders = new Set(folderOfCipher.values());
  const unreferencedFolders = folders.map((_, i) => i).filter((i) => !referencedFolders.has(i));

  interface Draft { cipherIndexes: number[]; folderIndexes: number[]; bytes: number }
  const drafts: Draft[] = [];
  // A referenced folder must ride in EVERY chunk that contains one of
  // its ciphers: folderRelationships are chunk-local, so placing the
  // folder only in the first chunk silently stripped the folder from
  // every later cipher in it. The server creates the folder per
  // request, so a folder spanning chunks lands as same-name folders
  // (one per chunk) instead of its later items losing their folder.
  let currentFolders = new Set<number>();
  let current: Draft = { cipherIndexes: [], folderIndexes: [], bytes: 0 };
  const flush = () => {
    if (current.cipherIndexes.length || current.folderIndexes.length) drafts.push(current);
    current = { cipherIndexes: [], folderIndexes: [], bytes: 0 };
    currentFolders = new Set<number>();
  };
  const cipherBytes = ciphers.map((cipher) => estimateImportWireBytes(cipher) + 512);
  const folderBytes = folders.map((folder) => estimateImportWireBytes(folder) + 64);
  for (let i = 0; i < ciphers.length; i++) {
    const folderIndex = folderOfCipher.get(i);
    let needsFolder = folderIndex !== undefined && !currentFolders.has(folderIndex);
    const cost = 1 + (needsFolder ? 1 : 0);
    let byteCost = cipherBytes[i] + (needsFolder && folderIndex !== undefined ? folderBytes[folderIndex] : 0);
    // A single item larger than the byte budget still gets its own
    // chunk (the server then skips or accepts it on its own merits);
    // it must not wedge chunking or drag neighbours into a 413.
    if ((current.cipherIndexes.length + current.folderIndexes.length + cost > cap ||
        current.bytes + byteCost > byteCap) &&
        (current.cipherIndexes.length || current.folderIndexes.length)) {
      flush();
      // The fresh chunk does not carry the folder yet, even when the
      // flushed one did; the folder+cipher pair is the minimum chunk
      // (cap is at least 2), so this cannot overflow the item cap.
      needsFolder = folderIndex !== undefined;
      byteCost = cipherBytes[i] + (needsFolder && folderIndex !== undefined ? folderBytes[folderIndex] : 0);
    }
    if (needsFolder && folderIndex !== undefined) {
      current.folderIndexes.push(folderIndex);
      currentFolders.add(folderIndex);
    }
    current.cipherIndexes.push(i);
    current.bytes += byteCost;
  }
  // Unreferenced (empty) folders ride in the last chunk when they fit,
  // otherwise in folder-only chunks, so they are preserved exactly
  // once and never duplicated across chunks.
  for (const folderIndex of unreferencedFolders) {
    if (current.cipherIndexes.length + current.folderIndexes.length + 1 > cap ||
        (current.bytes + folderBytes[folderIndex] > byteCap &&
          (current.cipherIndexes.length || current.folderIndexes.length))) flush();
    current.folderIndexes.push(folderIndex);
    current.bytes += folderBytes[folderIndex];
  }
  flush();
  if (!drafts.length) drafts.push({ cipherIndexes: [], folderIndexes: [], bytes: 0 });

  return drafts.map((draft, chunkIndex) => {
    const localFolderIndex = new Map(draft.folderIndexes.map((folderIndex, i) => [folderIndex, i]));
    const chunkPayload: CiphersImportPayload = {
      ciphers: draft.cipherIndexes.map((i) => ciphers[i]),
      folders: draft.folderIndexes.map((i) => folders[i]),
      folderRelationships: draft.cipherIndexes.flatMap((cipherIndex, localIndex) => {
        const folderIndex = folderOfCipher.get(cipherIndex);
        const local = folderIndex === undefined ? undefined : localFolderIndex.get(folderIndex);
        return local === undefined ? [] : [{ key: localIndex, value: local }];
      }),
    };
    // Warning counts belong to the whole file: attach them to the
    // first chunk only so aggregated summaries do not multiply them.
    if (chunkIndex === 0) {
      chunkPayload.skippedCount = payload.skippedCount;
      chunkPayload.droppedAttachmentCount = payload.droppedAttachmentCount;
      chunkPayload.droppedPasskeyCount = payload.droppedPasskeyCount;
      chunkPayload.droppedHistoryCount = payload.droppedHistoryCount;
      chunkPayload.unsupportedSectionCount = payload.unsupportedSectionCount;
      chunkPayload.unsupportedSections = payload.unsupportedSections;
      chunkPayload.additionalGroupingCount = payload.additionalGroupingCount;
      chunkPayload.skippedRelationshipCount = skippedRelationshipCount;
    }
    return {
      payload: chunkPayload,
      cipherStart: draft.cipherIndexes.length ? draft.cipherIndexes[0] : ciphers.length,
      cipherCount: draft.cipherIndexes.length,
      folderIndexes: [...draft.folderIndexes],
    };
  });
}

// Exact-duplicate fingerprint of one import cipher. Identity/metadata
// that differs between exports of the same item (source id, folder,
// dates, organization markers) is excluded; everything that carries
// user data is included, so only truly identical items collide. For
// account-encrypted payloads the values are EncStrings, so this only
// catches byte-identical repeats there (re-encryption changes the
// ciphertext); plaintext formats are fully covered.
// deep117840 D1: serialize the stable (sorted-key) form
// iteratively. Building a sorted copy recursively and handing it
// to JSON.stringify overflowed the call stack twice over on
// deeply nested values, failing the whole import during dedupe;
// the explicit stack here is heap-bound. Output matches
// JSON.stringify(stableCopy) for JSON-shaped values: sorted keys,
// undefined object entries omitted, undefined array entries null.
// Exported for the import idempotency HMAC: the plaintext chunk is
// bound by its stable (sorted-key) serialization, so a retry that
// re-encrypts with fresh IVs still presents the same binding.
export function stableImportStringify(value: unknown): string {
  const parts: string[] = [];
  type Frame =
    | { kind: 'value'; value: unknown }
    | { kind: 'raw'; text: string };
  const stack: Frame[] = [{ kind: 'value', value }];
  while (stack.length) {
    const frame = stack.pop()!;
    if (frame.kind === 'raw') {
      parts.push(frame.text);
      continue;
    }
    const current = frame.value;
    if (Array.isArray(current)) {
      parts.push('[');
      stack.push({ kind: 'raw', text: ']' });
      for (let i = current.length - 1; i >= 0; i--) {
        const entry = current[i];
        stack.push({
          kind: 'value',
          value: entry === undefined || typeof entry === 'function' || typeof entry === 'symbol'
            ? null
            : entry,
        });
        if (i > 0) stack.push({ kind: 'raw', text: ',' });
      }
      continue;
    }
    if (current && typeof current === 'object') {
      const record = current as Record<string, unknown>;
      const keys = Object.keys(record).sort()
        .filter((key) => record[key] !== undefined
          && typeof record[key] !== 'function'
          && typeof record[key] !== 'symbol');
      parts.push('{');
      stack.push({ kind: 'raw', text: '}' });
      for (let i = keys.length - 1; i >= 0; i--) {
        stack.push({ kind: 'value', value: record[keys[i]] });
        stack.push({ kind: 'raw', text: `${JSON.stringify(keys[i])}:` });
        if (i > 0) stack.push({ kind: 'raw', text: ',' });
      }
      continue;
    }
    parts.push(JSON.stringify(current) ?? 'null');
  }
  return parts.join('');
}

export function importCipherFingerprint(cipher: Record<string, unknown>): string {
  const {
    id: _id, folderId: _folderId, folder: _folder,
    organizationId: _organizationId, collectionIds: _collectionIds,
    creationDate: _creationDate, revisionDate: _revisionDate,
    attachments: _attachments,
    ...rest
  } = cipher || {};
  return stableImportStringify(rest);
}

export interface ImportDedupeResult {
  payload: CiphersImportPayload;
  duplicateCount: number;
  // Original cipher index -> kept cipher index (itself when kept), so
  // attachments aimed at a skipped duplicate land on the kept copy.
  indexMap: Map<number, number>;
}

export interface ImportDedupeOptions {
  // When true (default), identical content filed in different
  // folders is NOT a duplicate: each folder attribution is kept.
  // The import page turns this off when folders are dropped or
  // replaced by a single target folder, where every copy would land
  // in the same place anyway.
  folderDistinction?: boolean;
}

// Folder attribution of one cipher, for dedupe distinction: the
// folder relationship(s) resolved to folder names, falling back to
// raw folderId/folder/collectionIds markers when no relationship
// exists. Null means unfiled.
function importCipherFolderKey(
  relationshipNames: Map<number, string[]>,
  cipher: Record<string, unknown>,
  index: number
): string | null {
  const names = relationshipNames.get(index) || [];
  if (names.length) return [...new Set(names)].sort().join('\n');
  const folderId = String(cipher?.folderId || '').trim();
  if (folderId) return `folderId:${folderId}`;
  const folder = String(cipher?.folder || '').trim();
  if (folder) return `folder:${folder}`;
  const collectionIds = Array.isArray(cipher?.collectionIds)
    ? cipher.collectionIds.map((id) => String(id || '').trim()).filter(Boolean)
    : [];
  if (collectionIds.length) return `collections:${[...new Set(collectionIds)].sort().join('\n')}`;
  return null;
}

export function dedupeImportPayload(
  payload: CiphersImportPayload,
  options: ImportDedupeOptions = {}
): ImportDedupeResult {
  const folderDistinction = options.folderDistinction !== false;
  // Per content fingerprint, the kept copies and the folder each one
  // carries. A repeat is a duplicate only when its folder attribution
  // is already represented by a kept copy, or can be merged onto one
  // without conflict (unfiled copy + filed copy merge, and the kept
  // copy inherits the folder via the relationship remap below).
  // Identical content in two different folders keeps both copies:
  // previously the second folder attribution was silently swallowed.
  const relationshipNames = new Map<number, string[]>();
  if (folderDistinction) {
    for (const rel of payload.folderRelationships || []) {
      if (!Number.isInteger(rel?.key)) continue;
      const folder = (payload.folders || [])[rel.value];
      const name = folder?.name ? `folder:${folder.name}` : `folder-index:${rel.value}`;
      relationshipNames.set(rel.key, [...(relationshipNames.get(rel.key) || []), name]);
    }
  }
  const seen = new Map<string, Array<{ keptIndex: number; folderKey: string | null }>>();
  const indexMap = new Map<number, number>();
  const keptIndexes: number[] = [];
  let duplicateCount = 0;
  (payload.ciphers || []).forEach((cipher, index) => {
    const fingerprint = importCipherFingerprint(cipher);
    const folderKey = folderDistinction ? importCipherFolderKey(relationshipNames, cipher, index) : null;
    const entries = seen.get(fingerprint) || [];
    let mergeTarget: { keptIndex: number; folderKey: string | null } | undefined;
    if (entries.length) {
      if (!folderDistinction) mergeTarget = entries[0];
      else if (folderKey === null) mergeTarget = entries[0];
      else {
        mergeTarget = entries.find((entry) => entry.folderKey === folderKey)
          || entries.find((entry) => entry.folderKey === null);
        if (mergeTarget && mergeTarget.folderKey === null) mergeTarget.folderKey = folderKey;
      }
    }
    if (mergeTarget) {
      duplicateCount += 1;
      indexMap.set(index, mergeTarget.keptIndex);
    } else {
      entries.push({ keptIndex: keptIndexes.length, folderKey });
      seen.set(fingerprint, entries);
      indexMap.set(index, keptIndexes.length);
      keptIndexes.push(index);
    }
  });
  if (!duplicateCount) return { payload, duplicateCount: 0, indexMap };
  const relationships: Array<{ key: number; value: number }> = [];
  const relationshipKeys = new Set<number>();
  // deep55440 E9: relationships discarded by dedupe (an invalid
  // key, or a second folder attribution for a kept cipher whose
  // duplicate carried a different folder) are counted for the
  // summary instead of vanishing.
  let discardedRelationshipCount = 0;
  for (const rel of payload.folderRelationships || []) {
    const mapped = indexMap.get(rel.key);
    if (mapped === undefined || relationshipKeys.has(mapped)) {
      discardedRelationshipCount += 1;
      continue;
    }
    relationshipKeys.add(mapped);
    relationships.push({ key: mapped, value: rel.value });
  }
  return {
    payload: {
      ...payload,
      ciphers: keptIndexes.map((i) => payload.ciphers[i]),
      folderRelationships: relationships,
      ...(discardedRelationshipCount > 0
        ? {
            skippedRelationshipCount:
              (payload.skippedRelationshipCount || 0) + discardedRelationshipCount,
          }
        : {}),
    },
    duplicateCount,
    indexMap,
  };
}

export function countImportDuplicates(
  payload: CiphersImportPayload,
  options: ImportDedupeOptions = {}
): number {
  return dedupeImportPayload(payload, options).duplicateCount;
}

// Server per-field caps are on EncString length (src/handlers/ciphers.ts
// validateCipherEncryptedFieldsForCompatibility, caps in
// LIMITS.request). These constants must mirror the server caps
// exactly: when notes/fieldValue stayed at the old 10000 here after
// the server raised them to 100000, an 8 KB note imported fine yet
// was warned as oversized-and-skipped. The precheck estimates the
// EncString length of plaintext values (base64 expands by 4/3 plus
// IV/MAC overhead) and measures EncString values directly, so
// oversized items are named before import instead of only showing up
// as server-skipped rows afterwards. Folder names are prechecked
// too: the server rejects the whole chunk with 400 when a folder
// name EncString exceeds LIMITS.request.folderNameMaxLength (1000),
// so a long folder name must be named before import, not discovered
// as a failed chunk. A regression test pins every value below to
// its LIMITS.request counterpart.
export const IMPORT_FIELD_ENC_LIMITS = {
  name: 1000,
  notes: 100000,
  username: 1000,
  password: 5000,
  totp: 1000,
  uri: 10000,
  fieldName: 1000,
  fieldValue: 100000,
  cardField: 1000,
  typedField: 10000,
  // deep13440: server caps every sshKey EncString at 100000
  // (validateCipherEncryptedFieldsForCompatibility), not the
  // 10000 typed-field cap; a long private key must not warn.
  sshKey: 100000,
  folderName: 1000,
} as const;

export function estimateEncStringLength(plaintext: string): number {
  const bytes = new TextEncoder().encode(plaintext).length;
  // "2." + base64(16-byte IV) + "|" + base64(ciphertext+tag) + "|" +
  // base64(32-byte MAC), rounded up.
  return 2 + 24 + 1 + Math.ceil((bytes + 16) / 3) * 4 + 1 + 44;
}

const ENC_STRING_PATTERN = /^[0-9]+\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+(\|[A-Za-z0-9+/=]+)?$/;

export interface OversizedImportField {
  index: number;
  name: string;
  field: string;
  estimatedEncLength: number;
  limit: number;
}

export function findOversizedImportFields(payload: CiphersImportPayload): OversizedImportField[] {
  const out: OversizedImportField[] = [];
  const check = (index: number, name: string, field: string, value: unknown, limit: number) => {
    if (typeof value !== 'string' || !value) return;
    const estimated = ENC_STRING_PATTERN.test(value.trim())
      ? value.trim().length
      : estimateEncStringLength(value);
    if (estimated > limit) out.push({ index, name, field, estimatedEncLength: estimated, limit });
  };
  (payload.ciphers || []).forEach((cipher, index) => {
    const rawName = typeof cipher?.name === 'string' && !ENC_STRING_PATTERN.test(cipher.name.trim())
      ? cipher.name
      : '';
    const name = rawName || `#${index + 1}`;
    const L = IMPORT_FIELD_ENC_LIMITS;
    check(index, name, 'name', cipher?.name, L.name);
    check(index, name, 'notes', cipher?.notes, L.notes);
    const login = cipher?.login as Record<string, unknown> | null;
    if (login && typeof login === 'object') {
      check(index, name, 'login.username', login.username, L.username);
      check(index, name, 'login.password', login.password, L.password);
      check(index, name, 'login.totp', login.totp, L.totp);
      // deep37440: legacy single-URI field, URI checksums, FIDO2
      // credential fields, password history and secureNote were
      // missing from the precheck, so oversized values there only
      // surfaced as server-skipped items after import.
      check(index, name, 'login.uri', login.uri, L.uri);
      if (Array.isArray(login.uris)) {
        login.uris.forEach((uri, i) => {
          const row = uri as Record<string, unknown>;
          check(index, name, `login.uris[${i}]`, row?.uri, L.uri);
          check(index, name, `login.uris[${i}].uriChecksum`, row?.uriChecksum, L.uri);
        });
      }
      if (Array.isArray(login.fido2Credentials)) {
        login.fido2Credentials.forEach((credential, i) => {
          if (!credential || typeof credential !== 'object') return;
          for (const [key, value] of Object.entries(credential as Record<string, unknown>)) {
            if (key === 'creationDate') continue;
            check(index, name, `login.fido2Credentials[${i}].${key}`, value, L.typedField);
          }
        });
      }
    }
    if (Array.isArray(cipher?.passwordHistory)) {
      cipher.passwordHistory.forEach((entry, i) => {
        check(index, name, `passwordHistory[${i}].password`,
          (entry as Record<string, unknown>)?.password, L.typedField);
      });
    }
    const secureNote = cipher?.secureNote as Record<string, unknown> | null;
    if (secureNote && typeof secureNote === 'object') {
      for (const [key, value] of Object.entries(secureNote)) {
        check(index, name, `secureNote.${key}`, value, L.typedField);
      }
    }
    if (Array.isArray(cipher?.fields)) {
      cipher.fields.forEach((field, i) => {
        const row = field as Record<string, unknown>;
        check(index, name, `fields[${i}].name`, row?.name, L.fieldName);
        check(index, name, `fields[${i}].value`, row?.value, L.fieldValue);
      });
    }
    const card = cipher?.card as Record<string, unknown> | null;
    if (card && typeof card === 'object') {
      for (const [key, value] of Object.entries(card)) check(index, name, `card.${key}`, value, L.cardField);
    }
    for (const section of ['identity', 'sshKey', 'bankAccount', 'driversLicense', 'passport'] as const) {
      const obj = cipher?.[section] as Record<string, unknown> | null;
      if (obj && typeof obj === 'object') {
        const limit = section === 'sshKey' ? L.sshKey : L.typedField;
        for (const [key, value] of Object.entries(obj)) check(index, name, `${section}.${key}`, value, limit);
      }
    }
  });
  (payload.folders || []).forEach((folder, index) => {
    const rawName = typeof folder?.name === 'string' && !ENC_STRING_PATTERN.test(folder.name.trim())
      ? folder.name
      : '';
    check(index, rawName || `folder #${index + 1}`, 'folder.name', folder?.name, IMPORT_FIELD_ENC_LIMITS.folderName);
  });
  return out;
}
