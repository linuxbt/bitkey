import type { CiphersImportPayload } from '@/lib/api/vault';

export type CsvRow = Record<string, string>;

export function txt(v: unknown): string {
  if (v === null || v === undefined) return '';
  // deep125040 D5: a structured value (object/array) in a scalar
  // slot is not text — String() turned it into "[object Object]"
  // (or a comma-joined array) and that garbage imported as a
  // name/username/URI. Callers that can preserve the structured
  // value do so explicitly; txt itself yields nothing.
  if (typeof v === 'object') return '';
  return String(v).trim();
}

export function val(v: unknown, fallback: string | null = null): string | null {
  const s = txt(v);
  return s ? s : fallback;
}

// Passwords (and other secrets) are never trimmed on import: leading or
// trailing whitespace may be part of the credential, and silently stripping
// it imports a different password than the source file contains. Only a
// truly empty value counts as absent; a password of spaces is kept as-is.
export function secretVal(v: unknown, fallback: string | null = null): string | null {
  if (typeof v === 'string') return v.length ? v : fallback;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return fallback;
}

export function hasSecretValue(v: unknown): boolean {
  return typeof v === 'string' && v.length > 0;
}

// deep55440 E10: api/access keys, recovery/backup codes, seed
// phrases and card codes are secrets too, in English and Chinese
// spellings. Word-boundary shapes (pin/cvv/cvc) stay bounded so a
// field like "author" or "shipping" is not masked by accident;
// no bare "auth" alternative for the same reason.
const SECRET_FIELD_NAME_PATTERN =
  /password|passphrase|passwd|passwort|pwd|secret|token|private[\s_-]?key|totp|otp|credential|api[\s_-]?key|access[\s_-]?key|recovery[\s_-]?code|backup[\s_-]?code|seed[\s_-]?phrase|mnemonic|密码|密钥|令牌|恢复码|私钥/i;

export function isSecretFieldName(raw: unknown): boolean {
  const name = txt(raw);
  return SECRET_FIELD_NAME_PATTERN.test(name)
    || /(^|[\s_-])pin([\s_-]|$)/i.test(name)
    || /(^|[\s_-])cv[vc]\d?([\s_-]|$)/i.test(name);
}

export function isPlainImportRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

// deep55440: preserved-but-degraded / unsupported source content is
// counted and named so the import summary warns instead of
// reporting a clean migration.
export function noteUnsupportedSection(
  result: CiphersImportPayload, label: string, count = 1
): void {
  if (count <= 0) return;
  result.unsupportedSectionCount = (result.unsupportedSectionCount || 0) + count;
  result.unsupportedSections = [...new Set([...(result.unsupportedSections || []), label])];
}

// deep120240 batchC L3: folder spellings that differ only by
// backslash vs slash ('a\b' vs 'a/b') normalize to one folder
// here; that merge used to be silent. Track the raw spellings
// seen per normalized name (per payload, off-payload so nothing
// extra reaches the wire) and count each new colliding spelling
// once in additionalGroupingCount. A '(none)' grouping is
// discarded (items import unfiled); count it in
// skippedRelationshipCount instead of dropping it silently —
// once per declaration in ensureImportFolder, once per item
// relationship in addFolder.
interface FolderSpellingState {
  spellings: Map<string, Set<string>>;
  noneDeclarationCounted: boolean;
}
const folderSpellingStates = new WeakMap<CiphersImportPayload, FolderSpellingState>();

function folderSpellingState(result: CiphersImportPayload): FolderSpellingState {
  let state = folderSpellingStates.get(result);
  if (!state) {
    state = { spellings: new Map(), noneDeclarationCounted: false };
    folderSpellingStates.set(result, state);
  }
  return state;
}

function noteFolderSpelling(result: CiphersImportPayload, rawName: string, normalized: string): void {
  const state = folderSpellingState(result);
  const seen = state.spellings.get(normalized) || new Set<string>();
  if (!seen.has(rawName)) {
    if (seen.size > 0) {
      result.additionalGroupingCount = (result.additionalGroupingCount || 0) + 1;
      noteUnsupportedSection(
        result,
        'folder names differing only by backslash/slash (merged into one folder)');
    }
    seen.add(rawName);
    state.spellings.set(normalized, seen);
  }
}

function noteNoneFolderDeclaration(result: CiphersImportPayload): void {
  const state = folderSpellingState(result);
  if (state.noneDeclarationCounted) return;
  state.noneDeclarationCounted = true;
  result.skippedRelationshipCount = (result.skippedRelationshipCount || 0) + 1;
}

// deep55440 E3: an explicitly declared folder/vault with no items
// (or none referencing it) still exists in the source and must be
// recreated empty instead of vanishing. Same-name folders merge
// into one here (addFolder does the same); that merge is a known
// list-only limitation, not changed in this batch.
export function ensureImportFolder(result: CiphersImportPayload, folderName: unknown): void {
  const raw = txt(folderName);
  const name = raw.replace(/\\/g, '/');
  if (!name) return;
  if (name === '(none)') { noteNoneFolderDeclaration(result); return; }
  noteFolderSpelling(result, raw, name);
  if (!result.folders.some((folder) => folder.name === name)) {
    result.folders.push({ name });
  }
}

// Count a source entry the parser could not import (empty, unsupported,
// trashed/archived or malformed) so the import summary can warn instead of
// silently reporting success for a partially dropped file.
export function skipImportItem(result: CiphersImportPayload): void {
  result.skippedCount = (result.skippedCount || 0) + 1;
}

// Third-party import formats carry attachment references (and sometimes
// the file bytes) that this importer cannot upload: only Bitwarden /
// NodeWarden bundles have a byte-carrying attachment path. Count those
// references so the import summary warns that the attachments were not
// imported and must be migrated manually, instead of silently dropping
// them. Keys are matched narrowly (attachment/file collections and
// 1Password document/file field values) to avoid counting ordinary
// custom fields that merely mention files.
const DROPPED_ATTACHMENT_ARRAY_KEYS = new Set([
  'attachments',
  // deep37440: the attachments2 alias carries the same metadata
  // and must count as dropped too, not vanish uncounted.
  'attachments2',
  'fileattachments',
  'file_attachments',
  'attachedfiles',
  'attached_files',
]);

export function countDroppedAttachmentsInValue(value: unknown): number {
  // deep117840 D2: iterative walk — the old recursion stopped at
  // depth 12, silently undercounting dropped attachments nested
  // deeper than that (and a raised cap would risk the call stack
  // on adversarial nesting). The explicit stack is heap-bound.
  let count = 0;
  const stack: unknown[] = [value];
  while (stack.length) {
    const current = stack.pop();
    if (!current || typeof current !== 'object') continue;
    if (Array.isArray(current)) {
      for (const entry of current) stack.push(entry);
      continue;
    }
    for (const [key, entry] of Object.entries(current as Record<string, unknown>)) {
      const normalizedKey = key.toLowerCase();
      if (DROPPED_ATTACHMENT_ARRAY_KEYS.has(normalizedKey) && Array.isArray(entry)) {
        count += entry.filter((item) => item && typeof item === 'object').length;
        continue;
      }
      // 1Password document items / file fields: { documentAttributes: {...} }
      // and section field values shaped { file: { fileName, ... } }.
      if (normalizedKey === 'documentattributes' && entry && typeof entry === 'object') {
        count += 1;
        continue;
      }
      if (
        normalizedKey === 'file' &&
        entry &&
        typeof entry === 'object' &&
        ('fileName' in (entry as Record<string, unknown>) || 'filename' in (entry as Record<string, unknown>))
      ) {
        count += 1;
        continue;
      }
      stack.push(entry);
    }
  }
  return count;
}

export function noteDroppedAttachments(result: CiphersImportPayload, count: number): void {
  if (count > 0) result.droppedAttachmentCount = (result.droppedAttachmentCount || 0) + count;
}

// Passkeys / password-history entries present in a source file that the
// parser cannot carry over (or that exceed the vault caps) are counted
// the same way as dropped attachments, so the import summary warns
// instead of silently reporting a complete migration.
export function noteDroppedPasskeys(result: CiphersImportPayload, count: number): void {
  if (count > 0) result.droppedPasskeyCount = (result.droppedPasskeyCount || 0) + count;
}

export function noteDroppedHistory(result: CiphersImportPayload, count: number): void {
  if (count > 0) result.droppedHistoryCount = (result.droppedHistoryCount || 0) + count;
}

function importFlagIsSet(value: unknown): boolean {
  if (value === true) return true;
  if (typeof value === 'number') return value === 1;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    return normalized === 'true' || normalized === 'yes' || normalized === '1';
  }
  return false;
}

function importDateIsSet(value: unknown): boolean {
  if (typeof value === 'number') return Number.isFinite(value) && value > 0;
  if (typeof value !== 'string') return false;
  const normalized = value.trim().toLowerCase();
  return !!normalized && normalized !== 'null' && normalized !== 'false' && normalized !== '0';
}

// True when a source entry is marked deleted/trashed/archived in any of
// the shapes third-party exports use (Bitwarden deletedDate/archivedDate,
// boolean trashed/archived flags, state/status strings, CSV columns).
// Such entries must never be resurrected as normal vault items: parsers
// either preserve the state (Bitwarden formats) or skip the entry and
// count it in skippedCount so the summary warns.
export function isDeletedOrArchivedImportItem(item: unknown): boolean {
  if (!item || typeof item !== 'object') return false;
  const record = item as Record<string, unknown>;
  for (const key of ['deletedDate', 'archivedDate', 'deletedAt', 'archivedAt', 'deleted_date', 'archived_date']) {
    if (importDateIsSet(record[key])) return true;
  }
  for (const key of ['deleted', 'trashed', 'archived', 'isDeleted', 'isTrashed', 'isArchived', 'inTrash', 'in_trash']) {
    if (importFlagIsSet(record[key])) return true;
  }
  for (const key of ['state', 'status']) {
    const normalized = txt(record[key]).toLowerCase();
    if (['archived', 'trashed', 'deleted', 'trash'].includes(normalized)) return true;
  }
  return false;
}

// Decode an import file's bytes as text. Windows/Excel-era exporters
// (and some password managers) write CSV/JSON as UTF-16LE/BE, with or
// without a BOM; decoding those bytes as UTF-8 (File.text() /
// TextDecoder default) yields NUL-riddled garbage that parsers turned
// into junk items with every password lost, reported as success.
// Detect UTF-16 by BOM, else by the NUL-byte pattern of ASCII-heavy
// text, and decode it properly. Anything that is not valid UTF-8 or
// UTF-16 (e.g. a legacy single-byte encoding) fails loudly instead of
// silently replacing bytes inside credentials with U+FFFD.
export function decodeImportTextBytes(bytes: Uint8Array): string {
  const fail = (): never => {
    throw new Error(
      'Import file is not valid UTF-8 or UTF-16 text. Re-export it as UTF-8 (or UTF-16) and try again; ' +
      'no items were imported from this file.'
    );
  };
  if (bytes.length >= 4) {
    // UTF-32 BOMs: TextDecoder has no UTF-32, and reading them as
    // UTF-16 would silently produce NUL-riddled garbage.
    const isUtf32Le = bytes[0] === 0xff && bytes[1] === 0xfe && bytes[2] === 0x00 && bytes[3] === 0x00;
    const isUtf32Be = bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0xfe && bytes[3] === 0xff;
    if (isUtf32Le || isUtf32Be) fail();
  }
  let encoding: 'utf-8' | 'utf-16le' | 'utf-16be' = 'utf-8';
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) encoding = 'utf-16le';
  else if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) encoding = 'utf-16be';
  else if (bytes.length >= 4) {
    // No BOM: UTF-16 text of mostly-ASCII content (CSV headers, JSON
    // keys) has a NUL in every second byte, on a consistent side.
    const samplePairs = Math.min(Math.floor(bytes.length / 2), 2048);
    let lePairs = 0;
    let bePairs = 0;
    for (let i = 0; i < samplePairs; i++) {
      const even = bytes[i * 2];
      const odd = bytes[i * 2 + 1];
      if (odd === 0 && even !== 0) lePairs += 1;
      else if (even === 0 && odd !== 0) bePairs += 1;
    }
    // Any consistent NUL pattern is decisive: valid UTF-8 text has
    // no NUL bytes at all, while UTF-16 with mostly non-ASCII
    // content (e.g. Chinese names) only has NULs at ASCII structure
    // characters (commas, quotes, newlines), far below half the pairs.
    if (lePairs > 3 && lePairs > bePairs * 4) encoding = 'utf-16le';
    else if (bePairs > 3 && bePairs > lePairs * 4) encoding = 'utf-16be';
  }
  let text: string;
  try {
    text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
  } catch {
    return fail();
  }
  // A decoded text still carrying NULs is not a CSV/JSON export this
  // importer can read (binary file, UTF-32 without BOM, ...); reject
  // it instead of importing garbage rows.
  if (text.includes('\0')) fail();
  return text.replace(/^\uFEFF/, '');
}

export function normalizeUri(raw: unknown): string | null {
  // deep125040 D5: a non-string URL value (object/array/number)
  // is not a URI; never String() it into "[object Object]".
  // Callers preserve/count it via preserveNonStringUrlValue.
  if (typeof raw !== 'string') return null;
  const s = txt(raw);
  if (!s) return null;
  // deep125040 D5: bare host:port (localhost:8080, [::1]:8080,
  // myhost:8080/path) is a web address missing its scheme, not a
  // "localhost:" scheme. Known non-web schemes with a numeric
  // remainder (tel:123) keep their scheme.
  const hostPort = s.match(/^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*):\d+(?:[/?#]|$)/);
  if (hostPort && !['tel', 'sms', 'callto', 'fax'].includes(hostPort[1].toLowerCase())) {
    return `http://${s}`;
  }
  // Never truncate: a URI cut at 1000 chars silently points at a
  // different resource (signed URLs, deep links). Overlong URIs are
  // named by the oversized-field precheck and skipped by the server
  // with a reason, instead of importing a mangled URI as success.
  // deep37440: a non-HTTP scheme (mailto:, tel:, androidapp:, ...)
  // is already a complete URI — never rewrite it to
  // http://mailto:... just because it contains a dot. A dotted
  // prefix followed by a port is host:port, not a scheme.
  const scheme = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):([\s\S]*)$/);
  if (scheme && !(scheme[1].includes('.') && /^\d/.test(scheme[2]))) return s;
  if (!s.includes('://') && s.includes('.')) return `http://${s}`;
  return s;
}

// Dedupe key for URIs: only the scheme and host are case-insensitive.
// Path, query, fragment and userinfo are case-sensitive, so
// https://example.com/TokenA and https://example.com/tokena are two
// different URIs and both must survive. The authority is parsed by
// hand (not via URL) so percent-encoding and dot-segments are not
// normalized away for the comparison either.
export function uriDedupeKey(uri: string): string {
  const s = txt(uri);
  const authorityMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([\s\S]*)$/);
  if (authorityMatch) {
    const [, scheme, authority, rest] = authorityMatch;
    const atIndex = authority.lastIndexOf('@');
    const userinfo = atIndex >= 0 ? authority.slice(0, atIndex + 1) : '';
    const hostPort = atIndex >= 0 ? authority.slice(atIndex + 1) : authority;
    return `${scheme.toLowerCase()}://${userinfo}${hostPort.toLowerCase()}${rest}`;
  }
  const schemeMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):([\s\S]*)$/);
  if (schemeMatch) return `${schemeMatch[1].toLowerCase()}:${schemeMatch[2]}`;
  return s;
}

export function normalizeUriList(rawUris: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of rawUris) {
    const uri = normalizeUri(raw);
    if (!uri) continue;
    const key = uriDedupeKey(uri);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(uri);
  }
  return out;
}

export function setLoginUris(login: Record<string, unknown>, rawUris: string[]): void {
  const uris = normalizeUriList(rawUris);
  login.uris = uris.length ? uris.map((uri) => ({ uri, match: null })) : null;
}

export function addLoginUri(login: Record<string, unknown>, rawUri: string): void {
  const existing = Array.isArray(login.uris)
    ? login.uris.map((entry) => txt((entry as Record<string, unknown>)?.uri)).filter(Boolean)
    : [];
  setLoginUris(login, [...existing, rawUri]);
}

export function isTotpFieldName(raw: unknown): boolean {
  const name = txt(raw).toLowerCase().replace(/[\s_-]+/g, '');
  if (!name) return false;
  return [
    'totp',
    'totpuri',
    'otp',
    'otpuri',
    'otpurl',
    'otpauth',
    'onetimepassword',
    'onetimepasscode',
    '2fa',
    'twofactor',
    'twofactorauthentication',
    'authenticator',
    'verificationcode',
  ].includes(name);
}

export function extractTotpValue(raw: unknown): string {
  // deep125040 D1: iterative DFS (same visit order as the old
  // recursion: array entries in order, object keys in the
  // priority order below) so adversarial nesting cannot overflow
  // the call stack; a seen-set also breaks cycles.
  const seen = new Set<object>();
  const stack: unknown[] = [raw];
  while (stack.length) {
    const current = stack.pop();
    if (current === null || current === undefined) continue;
    if (typeof current === 'string' || typeof current === 'number' || typeof current === 'boolean') {
      const value = txt(current);
      if (value) return value;
      continue;
    }
    if (typeof current !== 'object' || seen.has(current)) continue;
    seen.add(current);
    if (Array.isArray(current)) {
      for (let i = current.length - 1; i >= 0; i--) stack.push(current[i]);
      continue;
    }
    const obj = current as Record<string, unknown>;
    const keys = ['totpUri', 'otpAuth', 'otpauth', 'uri', 'url', 'secret', 'totp', 'otp', 'value', 'code'];
    for (let i = keys.length - 1; i >= 0; i--) stack.push(obj[keys[i]]);
  }
  return '';
}

// Parse a one-row CSV list (the nested login_uri cell our exporter
// writes): quoted fields keep commas, doubled quotes and newlines
// verbatim. A quote only opens a quoted field at a field start;
// mid-field quotes stay literal.
function parseCsvRowCells(source: string): string[] {
  const cells: string[] = [];
  let cell = '';
  let inQuotes = false;
  let fieldStart = true;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (inQuotes) {
      if (ch === '"') {
        if (source[i + 1] === '"') { cell += '"'; i += 1; }
        else inQuotes = false;
      } else {
        cell += ch;
      }
      continue;
    }
    if (ch === '"' && fieldStart) { inQuotes = true; fieldStart = false; continue; }
    if (ch === ',') { cells.push(cell); cell = ''; fieldStart = true; continue; }
    if (ch !== ' ' && ch !== '\t') fieldStart = false;
    cell += ch;
  }
  // deep115440 batch8: EOF inside a quoted field means the file
  // (or nested URI cell) was truncated mid-value; accepting the
  // partial cell silently imported a cut-off credential/URI and
  // swallowed every following row into it. Refuse loudly.
  if (inQuotes) {
    throw new Error('CSV file has an unclosed quoted field; no items were imported from this file.');
  }
  cells.push(cell);
  return cells;
}

export function parseSerializedUris(raw: string): string[] {
  return parseSerializedUriList(raw, false);
}

// deep37440: duplicate-preserving variant. The Bitwarden CSV
// uriMatches extension aligns by position with the exported URI
// list; deduping here first shifted every later match onto the
// wrong URI when the list contained a repeat. Callers that pair
// per-URI metadata parse with duplicates kept, then dedupe the
// pairs.
export function parseSerializedUriList(raw: string, keepDuplicates: boolean): string[] {
  const source = txt(raw);
  if (!source) return [];
  const finish = (parts: string[]): string[] => {
    if (!keepDuplicates) return normalizeUriList(parts);
    return parts.map((part) => normalizeUri(part)).filter((uri): uri is string => !!uri);
  };

  // Nested-CSV shape: a quoted field at the start or right after a
  // comma. This is how a URI containing a comma/quote round-trips;
  // the heuristic split below would keep the quoting characters as
  // part of the URI (or split inside it). Unquoted lists from other
  // exporters keep the heuristic, which protects commas inside a
  // single unquoted URI.
  if (/(^|,)\s*"/.test(source)) {
    return finish(parseCsvRowCells(source).map((part) => txt(part)).filter(Boolean));
  }

  const newlineParts = source
    .split(/\r\n|\r|\n/)
    .map((part) => txt(part))
    .filter(Boolean);

  const parts =
    newlineParts.length > 1
      ? newlineParts
      : source.includes(',')
        ? source
            .split(/,(?=\s*(?:[a-z][a-z0-9+.-]*:\/\/|(?:mailto|tel|sms|androidapp|iosapp|otpauth):|www\.|[a-z0-9.-]+\.[a-z]{2,}(?:[/:?#]|$)))/i)
            .map((part) => txt(part))
            .filter(Boolean)
        : [source];

  return finish(parts);
}

export function nameFromUrl(raw: string): string | null {
  const uri = normalizeUri(raw);
  if (!uri) return null;
  try {
    const host = new URL(uri).hostname || '';
    if (!host) return null;
    return host.startsWith('www.') ? host.slice(4) : host;
  } catch {
    return null;
  }
}

export function convertToNoteIfNeeded(cipher: Record<string, unknown>): void {
  if (Number(cipher.type || 1) !== 1) return;
  const login = cipher.login as Record<string, unknown> | null;
  const hasLoginData =
    !!txt(login?.username) ||
    hasSecretValue(login?.password) ||
    !!txt(login?.totp) ||
    (Array.isArray(login?.uris) && login!.uris.length > 0);
  if (hasLoginData) return;
  cipher.type = 2;
  cipher.login = null;
  cipher.secureNote = { type: 0 };
}

export function splitFullName(
  fullName: string | null
): { firstName: string | null; middleName: string | null; lastName: string | null } {
  const parts = txt(fullName).split(/\s+/).filter(Boolean);
  return {
    firstName: parts[0] || null,
    middleName: parts.length > 2 ? parts.slice(1, -1).join(' ') : null,
    lastName: parts.length > 1 ? parts[parts.length - 1] : null,
  };
}

export function parseEpochMaybe(epoch: unknown): string | null {
  const n = Number(epoch);
  if (!Number.isFinite(n) || n <= 0) return null;
  const ms = n >= 1_000_000_000_000 ? n : n * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}

// deep43440 E12: card month must be 1-12; anything else is not a
// month and returns null so callers take their preserve-as-field
// path instead of storing month 13/00 in the native slot.
export function validCardMonth(value: unknown): string | null {
  const text = txt(value);
  if (!/^\d{1,2}$/.test(text)) return null;
  const month = Number(text);
  return month >= 1 && month <= 12 ? String(month) : null;
}

export function parseCardExpiry(raw: string): { month: string | null; year: string | null } {
  const s = txt(raw);
  if (!s) return { month: null, year: null };
  const yyyymm = s.match(/^(\d{4})(\d{2})$/);
  if (yyyymm) {
    const month = validCardMonth(yyyymm[2]);
    return month ? { month, year: yyyymm[1] } : { month: null, year: null };
  }
  const mmYYYY = s.match(/^(\d{1,2})\/(\d{4})$/);
  if (mmYYYY) {
    const month = validCardMonth(mmYYYY[1]);
    return month ? { month, year: mmYYYY[2] } : { month: null, year: null };
  }
  const mmYY = s.match(/^(\d{1,2})\/(\d{2})$/);
  if (mmYY) {
    const month = validCardMonth(mmYY[1]);
    return month ? { month, year: `20${mmYY[2]}` } : { month: null, year: null };
  }
  const dashed = s.match(/^(\d{4})-(\d{2})/);
  if (dashed) {
    const month = validCardMonth(dashed[2]);
    return month ? { month, year: dashed[1] } : { month: null, year: null };
  }
  return { month: null, year: null };
}

function parseCsvCellRows(raw: string): string[][] {
  const rows: string[][] = [];
  let cell = '';
  let row: string[] = [];
  let inQuotes = false;
  // deep1320: a quote only opens a quoted field at a field start;
  // mid-field quotes (e.g. in a password) stay literal.
  let fieldStart = true;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inQuotes) {
      if (ch === '"') {
        if (raw[i + 1] === '"') {
          cell += '"';
          i++;
        } else inQuotes = false;
      } else cell += ch;
      continue;
    }
    if (ch === '"' && fieldStart) {
      inQuotes = true;
      fieldStart = false;
      continue;
    }
    if (ch === ',') {
      row.push(cell);
      cell = '';
      fieldStart = true;
      continue;
    }
    // deep37440: CR, LF and CRLF all terminate a row — a
    // CR-only file (classic Mac / some exporters) used to parse
    // as one giant row and import nothing/garbage.
    if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && raw[i + 1] === '\n') i++;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      fieldStart = true;
      continue;
    }
    if (ch !== ' ' && ch !== '\t') fieldStart = false;
    cell += ch;
  }
  // deep115440 batch8: same unclosed-quote refusal as the nested
  // row parser above — a truncated final quoted field must not
  // import as a partial value with the rest of the file folded in.
  if (inQuotes) {
    throw new Error('CSV file has an unclosed quoted field; no items were imported from this file.');
  }
  row.push(cell);
  rows.push(row);
  return rows;
}

export function parseCsv(raw: string): CsvRow[] {
  const rows = parseCsvCellRows(raw);
  const headerIndex = rows.findIndex((r) => r.some((c) => txt(c)));
  if (headerIndex < 0) return [];
  const nonEmpty = rows.slice(headerIndex).filter((r) => r.some((c) => c.length > 0));
  const headers = nonEmpty[0].map((h, index) => txt(index === 0 ? h.replace(/^\uFEFF/, '') : h));
  // deep37440: a duplicated header silently overwrote the first
  // column with the second; a row wider than the header silently
  // dropped its extra cells. Both are refused loudly instead of
  // importing a shifted/partial credential set as success.
  // Trailing empty cells (a trailing comma) stay harmless.
  const seenHeaders = new Set<string>();
  for (const header of headers) {
    if (!header) continue;
    // deep43440 E7: headers differing only by case are the same
    // column to every parser here; keeping both silently shadowed
    // one of them.
    const key = header.toLowerCase();
    if (seenHeaders.has(key)) {
      throw new Error(`CSV file has a duplicate column header: ${header}`);
    }
    seenHeaders.add(key);
  }
  const out: CsvRow[] = [];
  for (let i = 1; i < nonEmpty.length; i++) {
    const values = nonEmpty[i];
    if (values.length > headers.length
      && values.slice(headers.length).some((c) => c.length > 0)) {
      throw new Error(
        `CSV row ${i + 1} has more columns than the header row`);
    }
    const obj: CsvRow = {};
    for (let c = 0; c < headers.length; c++) {
      if (headers[c]) obj[headers[c]] = values[c] ?? '';
      else if ((values[c] ?? '').length > 0) {
        // deep43440 E7: a value under an empty header has no column
        // to land in; dropping it silently lost data.
        throw new Error(
          `CSV row ${i + 1} has a value in a column with an empty header`);
      }
    }
    out.push(obj);
  }
  return out;
}

export function parseCsvRows(raw: string): string[][] {
  return parseCsvCellRows(raw).filter((r) => r.some((c) => txt(c)));
}

// deep122640 batch2: returns whether a field was actually added,
// so preserved-counts do not charge for an exact duplicate that
// dedupe swallowed (the value is already on the item).
export function processKvp(cipher: Record<string, unknown>, key: string, value: string, hidden = false): boolean {
  const k = txt(key) || 'field';
  const secret = hidden || isSecretFieldName(k);
  const v = secret ? String(value ?? '') : txt(value);
  if (!v) return false;
  const fields = Array.isArray(cipher.fields) ? (cipher.fields as Array<Record<string, unknown>>) : [];
  const duplicates = fields.filter((field) => txt(field.name) === k && field.value === v);
  if (duplicates.length) {
    // deep125040 D6: the same name+value first landed as a plain
    // field and now arrives again as a secret (e.g. a second
    // alias spelling flagged hidden); dedupe must not leave the
    // secret copy rendered in plaintext — upgrade it to hidden.
    if (secret) for (const field of duplicates) field.type = 1;
    return false;
  }
  // Long or multiline values stay custom fields, keeping their hidden
  // type. Downgrading them into the (plaintext-rendered) notes exposed
  // secrets such as private keys and recovery codes outside the masked
  // field UI, and notes have no larger server cap than field values.
  fields.push({ type: secret ? 1 : 0, name: k, value: v, linkedId: null });
  cipher.fields = fields;
  return true;
}

// deep122640 batch2: scalar false/0 (and empty string/null) in an
// unknown section is bookkeeping, not dropped user content;
// section counters must not charge for it. Non-empty strings,
// non-zero numbers, true, and non-empty arrays/objects count.
export function isCountableImportValue(value: unknown): boolean {
  // deep125040 D1: iterative walk so deeply nested arrays cannot
  // overflow the call stack; a seen-set breaks cycles. Object
  // semantics unchanged: a non-empty object counts as-is.
  const seen = new Set<object>();
  const stack: unknown[] = [value];
  while (stack.length) {
    const current = stack.pop();
    if (current === null || current === undefined || current === false || current === 0) continue;
    if (typeof current === 'string') {
      if (txt(current) !== '') return true;
      continue;
    }
    if (Array.isArray(current)) {
      if (seen.has(current)) continue;
      seen.add(current);
      for (const entry of current) stack.push(entry);
      continue;
    }
    if (typeof current === 'object') {
      if (Object.keys(current as object).length > 0) return true;
      continue;
    }
    return true;
  }
  return false;
}

// deep125040 D1/D5: JSON.stringify throws (RangeError) on
// adversarially deep nesting and TypeError on cycles; a value
// that cannot be encoded must be counted as unsupported by the
// caller, never crash the whole import.
export function safeImportStringify(value: unknown): string | null {
  try {
    const text = JSON.stringify(value);
    return typeof text === 'string' ? text : null;
  } catch {
    return null;
  }
}

// deep125040 D5: a URL slot carrying a non-string value (object,
// array, number, boolean) cannot become a login URI and must not
// String() into "[object Object]". Preserve it as a custom field
// (JSON for structured values); returns false when there was
// nothing to preserve or it could not be encoded, so the caller
// can count it as unsupported instead. String/empty values are
// the caller's normal path and return false here.
export function preserveNonStringUrlValue(
  cipher: Record<string, unknown>, label: string, value: unknown
): boolean {
  if (value === null || value === undefined || typeof value === 'string') return false;
  if (typeof value === 'object') {
    if (Array.isArray(value) ? !value.length : !Object.keys(value).length) return false;
    const text = safeImportStringify(value);
    if (!text) return false;
    return processKvp(cipher, label, text, false);
  }
  return processKvp(cipher, label, String(value), false);
}

// deep125040 D5: preserveNonStringUrlValue plus the unsupported
// count for a non-empty value that could not be encoded.
export function noteNonStringUrlValue(
  result: CiphersImportPayload,
  cipher: Record<string, unknown>, label: string, value: unknown
): void {
  if (value === null || value === undefined || typeof value === 'string') return;
  if (typeof value === 'object'
    && (Array.isArray(value) ? !value.length : !Object.keys(value).length)) return;
  if (!preserveNonStringUrlValue(cipher, label, value)) {
    noteUnsupportedSection(result, `${label} (not a string; not imported)`);
  }
}

// deep120240 batchC L2: columns a CSV parser does not map are
// preserved as custom fields instead of being silently dropped
// (promoted from import-formats-csv-misc so every CSV parser
// shares the one implementation).
export function preserveUnmappedColumns(
  cipher: Record<string, unknown>,
  row: Record<string, string>,
  mapped: ReadonlySet<string>
): number {
  let preserved = 0;
  for (const [key, value] of Object.entries(row)) {
    if (!mapped.has(key) && processKvp(cipher, key, value, false)) preserved += 1;
  }
  return preserved;
}

// Keys that are bookkeeping, not user data: preserving them as
// custom fields would bloat every item, and attachment/passkey/
// history collections are already counted as dropped by the
// dispatcher, so re-preserving them here would double-report.
const UNKNOWN_JSON_METADATA_KEYS = new Set([
  'id', 'uuid', 'guid', 'created', 'createdat', 'creationdate',
  'modified', 'modifiedat', 'lastmodified', 'lastmodifiedat',
  'updated', 'updatedat', 'revisiondate', 'deleted', 'trashed',
  'archived', 'deleteddate', 'archiveddate', 'deletedat',
  'archivedat', 'state', 'status', 'icon', 'favicon',
  'attachments', 'attachments2', 'fileattachments',
  'file_attachments', 'attachedfiles', 'attached_files',
  'passkeys', 'passkey', 'fido2credentials', 'passwordhistory',
  'passwordhistories', 'previouspasswords', 'oldpasswords',
  // deep122640 batch2: the dispatcher's dropped-passkey counter
  // also matches these alias spellings; preserving them here as
  // custom fields would double-report the same credentials.
  'passkeycredentials', 'fidocredentials', 'webauthncredentials',
  'webauthncredential',
]);

// deep120240 batchC L2: JSON keys a parser does not map are
// preserved as custom fields (structured values as JSON, secret-
// shaped keys/values hidden) instead of vanishing. Empty values
// and bookkeeping keys above are skipped. Returns how many keys
// were preserved.
export function preserveUnknownJsonKeys(
  cipher: Record<string, unknown>,
  record: Record<string, unknown> | null | undefined,
  mapped: ReadonlySet<string>,
  prefix = '',
  result?: CiphersImportPayload
): number {
  if (!record || typeof record !== 'object') return 0;
  let preserved = 0;
  for (const [key, value] of Object.entries(record)) {
    if (mapped.has(key)) continue;
    if (UNKNOWN_JSON_METADATA_KEYS.has(key.toLowerCase().replace(/[^a-z0-9_]/g, ''))) continue;
    if (value === null || value === undefined) continue;
    if (typeof value === 'string' && !value) continue;
    if (Array.isArray(value) && !value.length) continue;
    if (isPlainImportRecord(value) && !Object.keys(value).length) continue;
    const text = typeof value === 'string'
      ? value
      : typeof value === 'number' || typeof value === 'boolean'
        ? String(value)
        : safeImportStringify(value);
    if (!text) {
      // deep125040 D1: an unencodable (too deeply nested /
      // cyclic) unknown value is counted as unsupported instead
      // of crashing the import or vanishing silently.
      if (result) {
        noteUnsupportedSection(result,
          `deeply nested "${prefix ? `${prefix}.${key}` : key}" value (not imported)`);
      }
      continue;
    }
    const hidden = isSecretFieldName(key)
      || (typeof value === 'object' && /password|secret|token|private[\s_-]?key/i.test(text));
    if (processKvp(cipher, prefix ? `${prefix}.${key}` : key, text, hidden)) {
      preserved += 1;
    }
  }
  return preserved;
}

// Set the login password, preserving any additional distinct password
// field as a hidden custom field instead of silently dropping it (many
// exports carry a second password/passphrase field). An identical repeat
// is deduplicated by processKvp. Works for non-login ciphers too, where
// the password is kept as a hidden field.
export function setLoginPassword(cipher: Record<string, unknown>, label: string, value: unknown): void {
  const password = secretVal(value);
  if (!password) return;
  const login = cipher.login as Record<string, unknown> | null;
  if (login && typeof login === 'object' && !hasSecretValue(login.password)) {
    login.password = password;
    return;
  }
  if (login && typeof login === 'object' && login.password === password) return;
  processKvp(cipher, txt(label) || 'Additional password', password, true);
}

export function makeLoginCipher(): Record<string, unknown> {
  return {
    type: 1,
    name: '--',
    notes: null,
    favorite: false,
    reprompt: 0,
    key: null,
    login: { username: null, password: null, totp: null, uris: null },
    card: null,
    identity: null,
    secureNote: null,
    fields: [],
    passwordHistory: null,
    sshKey: null,
  };
}

export function addFolder(result: CiphersImportPayload, folderName: string, cipherIndex: number): void {
  const raw = txt(folderName);
  const name = raw.replace(/\\/g, '/');
  if (!name) return;
  if (name === '(none)') {
    // deep120240 batchC L3: the '(none)' grouping is discarded;
    // count the lost relationship for the summary.
    result.skippedRelationshipCount = (result.skippedRelationshipCount || 0) + 1;
    return;
  }
  noteFolderSpelling(result, raw, name);
  let i = result.folders.findIndex((f) => f.name === name);
  if (i < 0) {
    i = result.folders.length;
    result.folders.push({ name });
  }
  result.folderRelationships.push({ key: cipherIndex, value: i });
}

// An item can live in exactly one folder here, but source formats let
// it carry several tags/folders/collections. The first grouping
// becomes the folder (addFolder); every additional one is preserved
// as a custom field (one field per name, so names containing commas
// stay unambiguous) and counted in unsupportedSectionCount so the
// import summary warns instead of silently dropping the extra
// groupings. `label` is the field name, e.g. 'Additional tags'.
export function preserveAdditionalGroupings(
  result: CiphersImportPayload,
  cipher: Record<string, unknown>,
  label: string,
  names: string[]
): number {
  const unique = [...new Set(names.map((name) => txt(name)).filter(Boolean))];
  for (const name of unique) processKvp(cipher, label, name, false);
  if (unique.length) {
    result.additionalGroupingCount = (result.additionalGroupingCount || 0) + unique.length;
    result.unsupportedSectionCount = (result.unsupportedSectionCount || 0) + unique.length;
    const section = `${label.toLowerCase()} (preserved as custom fields; only the first grouping became a folder)`;
    result.unsupportedSections = [...new Set([...(result.unsupportedSections || []), section])];
  }
  return unique.length;
}

export function cardBrand(number: string | null): string | null {
  const n = txt(number).replace(/\s+/g, '');
  if (!n) return null;
  if (/^4/.test(n)) return 'Visa';
  if (/^(5[1-5]|2[2-7])/.test(n)) return 'Mastercard';
  if (/^3[47]/.test(n)) return 'Amex';
  if (/^6(?:011|5)/.test(n)) return 'Discover';
  return null;
}
