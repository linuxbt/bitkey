import type { CiphersImportPayload } from '@/lib/api/vault';
import { addFolder, cardBrand, validCardMonth, isDeletedOrArchivedImportItem, makeLoginCipher, nameFromUrl, normalizeUri, noteNonStringUrlValue, parseCsv, parseCsvRows, parseSerializedUriList, parseSerializedUris, isPlainImportRecord, isSecretFieldName, isCountableImportValue, noteUnsupportedSection, preserveUnmappedColumns, preserveUnknownJsonKeys, processKvp, safeImportStringify, secretVal, setLoginPassword, skipImportItem, txt, uriDedupeKey, val } from '@/lib/import-format-shared';

type BitwardenCsvFieldLine = {
  key: string;
  value: string;
};

const NODEWARDEN_CSV_TYPE_FIELD = 'nodewardenType';
const NODEWARDEN_CSV_PREFIX_TYPES: Record<string, number> = {
  card: 3,
  identity: 4,
  sshkey: 5,
  bankaccount: 6,
  driverslicense: 7,
  passport: 8,
};
type NodeWardenCsvObjectPrefix = 'card' | 'identity' | 'sshKey' | 'bankAccount' | 'driversLicense' | 'passport';
const NODEWARDEN_CSV_TYPE_PREFIXES: Record<number, NodeWardenCsvObjectPrefix> = {
  3: 'card',
  4: 'identity',
  5: 'sshKey',
  6: 'bankAccount',
  7: 'driversLicense',
  8: 'passport',
};
const NODEWARDEN_CSV_OBJECT_FIELDS: Record<NodeWardenCsvObjectPrefix, readonly string[]> = {
  card: ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code'],
  identity: [
    'title',
    'firstName',
    'middleName',
    'lastName',
    'username',
    'company',
    'ssn',
    'passportNumber',
    'licenseNumber',
    'email',
    'phone',
    'address1',
    'address2',
    'address3',
    'city',
    'state',
    'postalCode',
    'country',
  ],
  sshKey: ['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint'],
  bankAccount: ['bankName', 'nameOnAccount', 'accountType', 'accountNumber', 'routingNumber', 'branchNumber', 'pin', 'swiftCode', 'iban', 'bankContactPhone'],
  driversLicense: ['firstName', 'middleName', 'lastName', 'dateOfBirth', 'licenseNumber', 'issuingCountry', 'issuingState', 'issueDate', 'expirationDate', 'issuingAuthority', 'licenseClass'],
  passport: ['surname', 'givenName', 'dateOfBirth', 'sex', 'birthPlace', 'nationality', 'issuingCountry', 'passportNumber', 'passportType', 'nationalIdentificationNumber', 'issuingAuthority', 'issueDate', 'expirationDate'],
};

// Parse the legacy `fields` CSV column into key-value pairs (exports
// without the nodewarden_data_json column). The FIRST ': ' is the
// delimiter: values commonly contain ': ' themselves and splitting on
// the last one mangled both key and value. Lines without a ': '
// delimiter are continuations of the previous line's value, preserving
// multiline content such as SSH private keys. This encoding is
// inherently ambiguous (a value line containing ': ' still splits);
// current exports carry exact JSON in nodewarden_data_json instead.
function parseBitwardenCsvFieldLines(rawFields: unknown): BitwardenCsvFieldLine[] {
  return String(rawFields || '')
    .split(/\r\n|\r|\n/)
    .filter((line) => line.length > 0)
    .reduce<BitwardenCsvFieldLine[]>((acc, line) => {
      const delim = line.indexOf(': ');
      if (delim < 0) {
        // Continuation line — append to the previous entry's value verbatim
        // (multiline secrets such as SSH keys keep their exact whitespace).
        if (acc.length > 0) {
          acc[acc.length - 1].value += '\n' + line;
        }
        return acc;
      }
      // New key-value line. The value is kept verbatim: whitespace may be
      // part of a password/secret custom field. Non-secret consumers trim.
      const key = txt(line.slice(0, delim));
      const value = line.slice(delim + 2);
      if (key && value) {
        acc.push({ key, value });
      }
      return acc;
    }, []);
}

const NODEWARDEN_CSV_ALL_PREFIXES = Object.values(NODEWARDEN_CSV_TYPE_PREFIXES);

// Legacy exports appended the type metadata as a trailing block:
// custom fields first, then one `nodewardenType: <label>` line, then
// the typed-object lines. Only that exact trailing shape is honored.
// A custom field that merely happens to be named nodewardenType (or
// card.number etc.) anywhere else stays a custom field and cannot
// hijack the item type; if metadata-like lines also appear among the
// custom fields the block is ambiguous, so nothing is restored and
// every line is preserved as a custom field instead.
function getLegacyNodeWardenCsvType(
  lines: BitwardenCsvFieldLine[]
): { type: number; metadataStart: number } | null {
  const typeIndexes = lines
    .map((line, index) => (line.key === NODEWARDEN_CSV_TYPE_FIELD ? index : -1))
    .filter((index) => index >= 0);
  if (typeIndexes.length !== 1) return null;
  const metadataStart = typeIndexes[0];
  const normalized = txt(lines[metadataStart].value).toLowerCase().replace(/[\s_-]+/g, '');
  const type = NODEWARDEN_CSV_PREFIX_TYPES[normalized] ?? null;
  if (!type) return null;
  const prefix = NODEWARDEN_CSV_TYPE_PREFIXES[type];
  const objectLines = lines.slice(metadataStart + 1);
  if (!objectLines.length) return null;
  if (!objectLines.every((line) => line.key.startsWith(`${prefix}.`))) return null;
  const customLines = lines.slice(0, metadataStart);
  if (customLines.some((line) => NODEWARDEN_CSV_ALL_PREFIXES.some((p) => line.key.startsWith(`${p}.`)))) {
    return null;
  }
  return { type, metadataStart };
}

function applyBitwardenCustomFields(cipher: Record<string, unknown>, lines: BitwardenCsvFieldLine[]): void {
  for (const line of lines) {
    processKvp(cipher, line.key, line.value, isSecretFieldName(line.key));
  }
}

function restoreNodeWardenObject(lines: BitwardenCsvFieldLine[], prefix: NodeWardenCsvObjectPrefix): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const fieldPrefix = `${prefix}.`;
  const allowedKeys = new Set(NODEWARDEN_CSV_OBJECT_FIELDS[prefix]);
  for (const line of lines) {
    if (!line.key.startsWith(fieldPrefix)) continue;
    const key = line.key.slice(fieldPrefix.length);
    if (!allowedKeys.has(key)) continue;
    out[key] = line.value;
  }
  return out;
}

function filterNodeWardenObject(raw: unknown, prefix: NodeWardenCsvObjectPrefix): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!raw || typeof raw !== 'object') return out;
  const record = raw as Record<string, unknown>;
  for (const key of NODEWARDEN_CSV_OBJECT_FIELDS[prefix]) {
    const value = record[key];
    out[key] = value == null ? null : String(value);
  }
  return out;
}

const NODEWARDEN_CSV_FIDO2_FIELDS = [
  'credentialId', 'keyValue', 'rpId', 'keyType', 'keyAlgorithm',
  'keyCurve', 'counter', 'discoverable', 'userHandle', 'userName',
  'rpName', 'userDisplayName', 'creationDate',
] as const;

interface NodeWardenCsvData {
  fields: Array<{ name: string | null; value: string | null; type: number; linkedId: number | null }>;
  object: Record<string, unknown> | null;
  // deep43440 E2: extension-JSON passkeys/history (absent in older
  // exports; unknown keys were always ignored by this parser).
  fido2Credentials: Array<Record<string, unknown>>;
  passwordHistory: Array<{ password: string | null; lastUsedDate: string | null }>;
  login: {
    autofillOnPageLoad: boolean | null;
    passwordRevisionDate: string | null;
    httpAuthenticationEnabled: boolean | null;
    uriMatches: Array<number | null>;
  } | null;
  // deep49440 C8: extension-JSON secureNote.type / creationDate
  // (absent in older exports).
  secureNoteType: number | null;
  creationDate: string | null;
  // deep120240 batchC L7: exact name/notes from the extension
  // JSON (undefined in older exports, which fall back to the
  // name/notes columns). The columns are formula-escaped and
  // trimmed on read, so a name/notes starting with '=' or
  // carrying edge whitespace did not round-trip.
  exactName: string | null | undefined;
  exactNotes: string | null | undefined;
  // deep115440 batch5: incomplete Passkeys dropped from the
  // extension JSON, plus named issues (unknown credential keys,
  // malformed dates, non-list sections) for the summary.
  droppedPasskeyCount: number;
  issues: Array<[string, number]>;
}

// Parse the nodewarden_data_json column written by current exports.
// Returns null when the column is absent/empty (legacy CSV) and
// 'invalid' when it is present but unreadable: a corrupt extension
// column must be skipped and counted, never silently reinterpreted
// through the ambiguous legacy encoding.
function parseNodeWardenCsvData(row: Record<string, string>): NodeWardenCsvData | null | 'invalid' {
  const raw = typeof row.nodewarden_data_json === 'string' ? row.nodewarden_data_json.trim() : '';
  const rawType = typeof row.nodewarden_type === 'string' ? row.nodewarden_type.trim() : '';
  if (!raw && !rawType) return null;
  if (!raw) return 'invalid';
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || parsed.v !== 1 || !Array.isArray(parsed.fields)) {
      return 'invalid';
    }
    const fields = parsed.fields
      .filter((field) => !!field && typeof field === 'object')
      .map((field) => {
        const record = field as Record<string, unknown>;
        const typeRaw = Number(record.type ?? 0);
        const linkedRaw = record.linkedId == null ? null : Number(record.linkedId);
        return {
          name: record.name == null ? null : String(record.name),
          value: record.value == null ? null : String(record.value),
          type: Number.isFinite(typeRaw) ? typeRaw : 0,
          linkedId: linkedRaw != null && Number.isFinite(linkedRaw) ? linkedRaw : null,
        };
      });
    const object = parsed.object && typeof parsed.object === 'object'
      ? (parsed.object as Record<string, unknown>)
      : null;
    const rawLogin = parsed.login && typeof parsed.login === 'object'
      ? (parsed.login as Record<string, unknown>)
      : null;
    const login = rawLogin
      ? {
          autofillOnPageLoad: typeof rawLogin.autofillOnPageLoad === 'boolean' ? rawLogin.autofillOnPageLoad : null,
          passwordRevisionDate: txt(rawLogin.passwordRevisionDate) || null,
          httpAuthenticationEnabled: typeof rawLogin.httpAuthenticationEnabled === 'boolean' ? rawLogin.httpAuthenticationEnabled : null,
          uriMatches: Array.isArray(rawLogin.uriMatches)
            ? rawLogin.uriMatches.map((match) => (typeof match === 'number' && Number.isFinite(match) ? match : null))
            : [],
        }
      : null;
    const issues: Array<[string, number]> = [];
    const noteIssue = (label: string, count = 1) => {
      if (count > 0) issues.push([label, count]);
    };
    if (parsed.fido2Credentials != null && !Array.isArray(parsed.fido2Credentials)) {
      noteIssue('login.fido2Credentials (not a list; Passkeys not imported)');
    }
    if (parsed.passwordHistory != null && !Array.isArray(parsed.passwordHistory)) {
      noteIssue('passwordHistory (not a list; history not imported)');
    }
    let unknownCredentialKeys = 0;
    let malformedDates = 0;
    const isMalformedDate = (value: unknown): boolean =>
      value != null && value !== ''
      && (typeof value !== 'string' || Number.isNaN(Date.parse(value)));
    const fidoNonEmpty = (Array.isArray(parsed.fido2Credentials) ? parsed.fido2Credentials : [])
      .filter((credential) => !!credential && typeof credential === 'object' && !Array.isArray(credential))
      .map((credential) => {
        const record = credential as Record<string, unknown>;
        for (const [key, value] of Object.entries(record)) {
          if (!(NODEWARDEN_CSV_FIDO2_FIELDS as readonly string[]).includes(key)
            && value != null && value !== '' && value !== false) unknownCredentialKeys += 1;
        }
        if (isMalformedDate(record.creationDate)) malformedDates += 1;
        const out: Record<string, unknown> = {};
        for (const key of NODEWARDEN_CSV_FIDO2_FIELDS) {
          const value = record[key];
          out[key] = value == null || typeof value === 'string'
            || typeof value === 'number' || typeof value === 'boolean' ? (value ?? null) : null;
        }
        return out;
      })
      .filter((credential) => Object.values(credential)
        .some((value) => value != null && !(typeof value === 'string' && !value.trim())));
    // Incomplete Passkeys are dropped and counted, never stored
    // as shells (same rule as the JSON import path).
    const fido2Credentials = fidoNonEmpty.filter((credential) =>
      txt(credential.credentialId) && txt(credential.keyValue) && txt(credential.rpId));
    const droppedPasskeyCount = fidoNonEmpty.length - fido2Credentials.length;
    if (unknownCredentialKeys) {
      noteIssue('unknown Passkey credential fields (not imported)', unknownCredentialKeys);
    }
    const passwordHistory = (Array.isArray(parsed.passwordHistory) ? parsed.passwordHistory : [])
      .filter((entry) => !!entry && typeof entry === 'object' && !Array.isArray(entry))
      .map((entry) => {
        const record = entry as Record<string, unknown>;
        return {
          password: record.password == null ? null : String(record.password),
          lastUsedDate: record.lastUsedDate == null ? null : String(record.lastUsedDate),
        };
      })
      .filter((entry) => !!entry.password);
    for (const entry of passwordHistory) {
      if (isMalformedDate(entry.lastUsedDate)) malformedDates += 1;
    }
    if (malformedDates) {
      noteIssue('malformed Passkey/password-history dates (ignored)', malformedDates);
    }
    const rawSecureNote = parsed.secureNote && typeof parsed.secureNote === 'object'
      ? (parsed.secureNote as Record<string, unknown>) : null;
    const secureNoteType = rawSecureNote
      && typeof rawSecureNote.type === 'number' && Number.isInteger(rawSecureNote.type)
      ? rawSecureNote.type : null;
    const creationDate = typeof parsed.creationDate === 'string' && parsed.creationDate.trim()
      ? parsed.creationDate.trim() : null;
    const exactName = 'name' in parsed
      ? (typeof parsed.name === 'string' ? parsed.name : null) : undefined;
    const exactNotes = 'notes' in parsed
      ? (typeof parsed.notes === 'string' ? parsed.notes : null) : undefined;
    return { fields, object, login, fido2Credentials, passwordHistory, secureNoteType, creationDate, exactName, exactNotes, droppedPasskeyCount, issues };
  } catch {
    return 'invalid';
  }
}

// archived_date/deleted_date from our own export: empty means live, a
// parseable date restores that state, anything else is invalid (the
// row is skipped and counted rather than resurrected as a live item
// when the server cannot parse the state date).
function parseCsvStateDate(raw: unknown): string | null | 'invalid' {
  const text = txt(raw);
  if (!text) return null;
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? 'invalid' : date.toISOString();
}

function typedCsvCipher(
  row: Record<string, string>,
  type: number,
  object: Record<string, unknown> | null,
  fields: Array<Record<string, unknown>>
): Record<string, unknown> {
  const prefix = NODEWARDEN_CSV_TYPE_PREFIXES[type];
  return {
    type,
    name: val(row.name, '--'),
    notes: val(row.notes),
    favorite: txt(row.favorite) === '1',
    reprompt: Number(row.reprompt ?? 0) || 0,
    key: null,
    login: null,
    card: prefix === 'card' ? object : null,
    identity: prefix === 'identity' ? object : null,
    secureNote: null,
    fields,
    passwordHistory: null,
    sshKey: prefix === 'sshKey' ? object : null,
    bankAccount: prefix === 'bankAccount' ? object : null,
    driversLicense: prefix === 'driversLicense' ? object : null,
    passport: prefix === 'passport' ? object : null,
  };
}

// deep37440: login columns on a typed/note CSV row used to be
// silently dropped. Preserve any present value as a custom field
// (secret-typed for password/TOTP) instead of losing it.
function preserveCsvLoginColumns(cipher: Record<string, unknown>, row: Record<string, string>): void {
  // deep122640 batch2 D-M1: both alias spellings are preserved
  // under their own column names; the old `a || b` pick silently
  // dropped the次选 value when both columns were filled.
  const columns: Array<[string, string | undefined, boolean]> = [
    ['login_uri', row.login_uri, false],
    ['uri', row.uri, false],
    ['login_username', row.login_username, false],
    ['username', row.username, false],
    ['login_password', row.login_password, true],
    ['password', row.password, true],
    ['login_totp', row.login_totp, true],
    ['totp', row.totp, true],
  ];
  for (const [label, value, secret] of columns) {
    if (value && (secret ? value.length > 0 : txt(value))) {
      processKvp(cipher, label, value, secret);
    }
  }
}

// deep122640 batch2 D-M1: columns parseBitwardenCsv consumes in
// every branch. Anything else (collections, organization, a
// hand-added column, ...) is preserved as a custom field instead
// of being silently dropped.
const BITWARDEN_CSV_MAPPED_COLUMNS = new Set([
  'folder', 'favorite', 'type', 'name', 'notes', 'fields', 'reprompt',
  'login_uri', 'uri', 'login_username', 'username',
  'login_password', 'password', 'login_totp', 'totp',
  'archived_date', 'deleted_date', 'nodewarden_type',
  'nodewarden_data_json',
]);

// deep122640 batch2 D-M1: the次选 alias value (username beside a
// different login_username, totp beside login_totp, uri beside
// login_uri) is preserved as a custom field under its own column
// name instead of losing to the primary spelling.
function preserveBitwardenCsvAliasSeconds(
  cipher: Record<string, unknown>, row: Record<string, string>
): void {
  if (txt(row.username) && txt(row.username) !== txt(row.login_username)) {
    processKvp(cipher, 'username', row.username, false);
  }
  if (txt(row.totp) && txt(row.totp) !== txt(row.login_totp)) {
    processKvp(cipher, 'totp', row.totp, true);
  }
  if (txt(row.uri) && txt(row.login_uri)) {
    // Both columns filled: URIs only in the次选 column survive as
    // fields. (With login_uri empty the uri column already landed
    // in login.uris natively.)
    const primary = new Set(parseSerializedUris(row.login_uri));
    for (const uri of parseSerializedUris(row.uri)) {
      if (!primary.has(uri)) processKvp(cipher, 'uri', uri, false);
    }
  }
}

// deep37440: an empty-shell browser row (no credential, no note,
// and no usable name+URL pair) imports as a '--' cipher with
// nothing in it; skip and count it instead.
function isEmptyShellBrowserRow(parts: {
  name?: string; url?: string; username?: string;
  password?: string; note?: string; totp?: string;
}): boolean {
  if (txt(parts.username) || (parts.password && parts.password.length > 0)
    || txt(parts.note) || txt(parts.totp)) return false;
  return !(txt(parts.name) && txt(parts.name) !== '--' && txt(parts.url));
}

export function parseChromeCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    if (isEmptyShellBrowserRow({
      name: row.name, url: row.url, username: row.username,
      password: row.password, note: row.note,
    })) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    const m = txt(row.url).match(/^android:\/\/.*@([^/]+)\//);
    const uri = m ? `androidapp://${m[1]}` : normalizeUri(row.url || '');
    cipher.name = val(row.name, m?.[1] || '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.username);
    login.password = secretVal(row.password);
    login.uris = uri ? [{ uri, match: null }] : null;
    cipher.notes = val(row.note);
    // deep120240 batchC L2: unmapped columns ride as custom fields.
    preserveUnmappedColumns(cipher, row, new Set(['name', 'url', 'username', 'password', 'note']));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseFirefoxCsv(textRaw: string): CiphersImportPayload {
  const allRows = parseCsv(textRaw);
  const rows = allRows.filter((r) => txt(r.url) !== 'chrome://FirefoxAccounts'
    && !isDeletedOrArchivedImportItem(r)
    && !isEmptyShellBrowserRow({
      name: r.url || r.hostname, url: r.url || r.hostname,
      username: r.username, password: r.password,
    }));
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  result.skippedCount = allRows.length - rows.length;
  for (const row of rows) {
    const cipher = makeLoginCipher();
    const raw = val(row.url, val(row.hostname, '') || '') || '';
    let name: string | null = null;
    try {
      const host = new URL(normalizeUri(raw) || '').hostname || '';
      name = host.startsWith('www.') ? host.slice(4) : host || null;
    } catch {}
    cipher.name = val(name, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.username);
    login.password = secretVal(row.password);
    const uri = normalizeUri(raw);
    login.uris = uri ? [{ uri, match: null }] : null;
    // deep125040 D3: hostname beside a different url was
    // shadowed (both columns are mapped); preserve the second
    // distinct value as a custom field.
    if (txt(row.url) && txt(row.hostname)
      && normalizeUri(row.hostname) !== normalizeUri(row.url)) {
      processKvp(cipher, 'hostname', row.hostname, false);
    }
    preserveUnmappedColumns(cipher, row, new Set(['url', 'hostname', 'username', 'password']));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseSafariCsv(textRaw: string): CiphersImportPayload {
  // deep125040 D3: Url and URL are both Safari spellings; a file
  // carrying both columns was refused wholesale by parseCsv's
  // case-insensitive duplicate-header check. Map headers by
  // exact spelling here so both survive (the second distinct
  // URL is preserved below); exact-duplicate columns keep their
  // extra values as fields too.
  const cellRows = parseCsvRows(textRaw);
  const headers = (cellRows[0] || []).map((h, index) =>
    txt(index === 0 ? h.replace(/^\uFEFF/, '') : h));
  const rows: Array<{ row: Record<string, string>; extras: Array<[string, string]> }> = [];
  for (let i = 1; i < cellRows.length; i++) {
    const values = cellRows[i];
    if (values.length > headers.length
      && values.slice(headers.length).some((c) => c.length > 0)) {
      throw new Error(`CSV row ${i + 1} has more columns than the header row`);
    }
    const row: Record<string, string> = {};
    const extras: Array<[string, string]> = [];
    for (let c = 0; c < headers.length; c++) {
      const header = headers[c];
      const value = values[c] ?? '';
      if (!header) {
        if (value.length > 0) {
          throw new Error(`CSV row ${i + 1} has a value in a column with an empty header`);
        }
        continue;
      }
      if (header in row) extras.push([header, value]);
      else row[header] = value;
    }
    rows.push({ row, extras });
  }
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const { row, extras } of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    if (isEmptyShellBrowserRow({
      name: row.Title, url: row.Url || row.URL, username: row.Username,
      password: row.Password, note: row.Notes, totp: row.OTPAuth,
    })) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.Title, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.Username);
    login.password = secretVal(row.Password);
    const uri = normalizeUri(row.Url || row.URL || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    // deep125040 D3: URL beside a different Url was shadowed
    // (both columns are mapped); preserve the second distinct
    // value as a custom field.
    if (txt(row.Url) && txt(row.URL) && normalizeUri(row.URL) !== uri) {
      processKvp(cipher, 'URL', row.URL, false);
    }
    login.totp = val(row.OTPAuth);
    cipher.notes = val(row.Notes);
    preserveUnmappedColumns(cipher, row,
      new Set(['Title', 'Url', 'URL', 'Username', 'Password', 'Notes', 'OTPAuth']));
    for (const [header, value] of extras) {
      if (txt(value) && txt(value) !== txt(row[header])) {
        processKvp(cipher, header, value, isSecretFieldName(header));
      }
    }
    result.ciphers.push(cipher);
  }
  return result;
}

function applyCsvPasswordHistory(
  result: CiphersImportPayload,
  cipher: Record<string, unknown>,
  data: NodeWardenCsvData
): void {
  if (!data.passwordHistory.length) return;
  if (data.passwordHistory.length > 100) {
    result.droppedHistoryCount = (result.droppedHistoryCount || 0)
      + data.passwordHistory.length - 100;
  }
  cipher.passwordHistory = data.passwordHistory.slice(0, 100);
}

// deep120240 batchC L7: extension-JSON name/notes win over the
// (formula-escaped, trimmed) columns when present; older files
// without them keep the column values.
function applyExactCsvNameNotes(
  cipher: Record<string, unknown>, data: NodeWardenCsvData
): void {
  if (data.exactName !== undefined) cipher.name = data.exactName ? data.exactName : '--';
  if (data.exactNotes !== undefined) cipher.notes = data.exactNotes;
}

export function parseBitwardenCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    const nodeWardenData = parseNodeWardenCsvData(row);
    if (nodeWardenData === 'invalid') { skipImportItem(result); continue; }
    // Rows carrying our extension columns restore archived/deleted
    // state instead of being skipped; rows without them keep the
    // third-party rule (deleted/archived entries are skipped and
    // counted, never resurrected as live items).
    let archivedDate: string | null = null;
    let deletedDate: string | null = null;
    if (nodeWardenData) {
      const archived = parseCsvStateDate(row.archived_date);
      const deleted = parseCsvStateDate(row.deleted_date);
      if (archived === 'invalid' || deleted === 'invalid') { skipImportItem(result); continue; }
      archivedDate = archived;
      deletedDate = deleted;
    } else if (isDeletedOrArchivedImportItem(row)) {
      skipImportItem(result);
      continue;
    }
    const attachState = (cipher: Record<string, unknown>): Record<string, unknown> => {
      // Independent: an item archived then trashed carries both
      // dates; the else-if dropped archivedDate on restore.
      if (deletedDate) cipher.deletedDate = deletedDate;
      if (archivedDate) cipher.archivedDate = archivedDate;
      // deep49440 C8: creation time from the extension JSON; the
      // plaintext import pipeline passes it to the server, which
      // validates/clamps it like the JSON import path.
      if (nodeWardenData && nodeWardenData.creationDate) {
        cipher.creationDate = nodeWardenData.creationDate;
      }
      return cipher;
    };
    const type = txt(row.type).toLowerCase() || 'login';

    if (nodeWardenData) {
      if (nodeWardenData.droppedPasskeyCount > 0) {
        result.droppedPasskeyCount = (result.droppedPasskeyCount || 0)
          + nodeWardenData.droppedPasskeyCount;
      }
      for (const [label, count] of nodeWardenData.issues) {
        noteUnsupportedSection(result, label, count);
      }
      // Current export: nodewarden_type + JSON fields/object are
      // authoritative; the legacy `fields` column is ignored so its
      // ambiguous lines cannot split values or hijack the type.
      const numericType = Number(txt(row.nodewarden_type));
      if (!Number.isInteger(numericType) || numericType < 1 || numericType > 8) {
        // A type this vault cannot represent is skipped and counted,
        // not silently downgraded to a note.
        skipImportItem(result);
        noteUnsupportedSection(result,
          `Bitwarden CSV nodewarden_type "${txt(row.nodewarden_type) || '(blank)'}" (not imported)`);
        continue;
      }
      const exactFields = nodeWardenData.fields.map((field) => ({ ...field }));
      if (numericType >= 3) {
        const prefix = NODEWARDEN_CSV_TYPE_PREFIXES[numericType];
        const cipher = attachState(typedCsvCipher(
          row, numericType, filterNodeWardenObject(nodeWardenData.object, prefix), exactFields
        ));
        applyExactCsvNameNotes(cipher, nodeWardenData);
        applyCsvPasswordHistory(result, cipher, nodeWardenData);
        if (nodeWardenData.fido2Credentials.length) {
          result.droppedPasskeyCount = (result.droppedPasskeyCount || 0)
            + nodeWardenData.fido2Credentials.length;
        }
        preserveCsvLoginColumns(cipher, row);
        preserveUnmappedColumns(cipher, row, BITWARDEN_CSV_MAPPED_COLUMNS);
        const idx = result.ciphers.push(cipher) - 1;
        addFolder(result, row.folder, idx);
        continue;
      }
      if (numericType === 2) {
        const cipher = attachState({
          type: 2,
          name: val(row.name, '--'),
          notes: val(row.notes),
          favorite: txt(row.favorite) === '1',
          reprompt: Number(row.reprompt ?? 0) || 0,
          key: null,
          login: null,
          card: null,
          identity: null,
          secureNote: { type: nodeWardenData.secureNoteType ?? 0 },
          fields: exactFields,
          passwordHistory: null,
          sshKey: null,
          bankAccount: null,
          driversLicense: null,
          passport: null,
        });
        applyExactCsvNameNotes(cipher, nodeWardenData);
        applyCsvPasswordHistory(result, cipher, nodeWardenData);
        if (nodeWardenData.fido2Credentials.length) {
          result.droppedPasskeyCount = (result.droppedPasskeyCount || 0)
            + nodeWardenData.fido2Credentials.length;
        }
        preserveCsvLoginColumns(cipher, row);
        preserveUnmappedColumns(cipher, row, BITWARDEN_CSV_MAPPED_COLUMNS);
        const idx = result.ciphers.push(cipher) - 1;
        addFolder(result, row.folder, idx);
        continue;
      }
      const cipher = makeLoginCipher();
      cipher.name = val(row.name, '--');
      cipher.notes = val(row.notes);
      applyExactCsvNameNotes(cipher, nodeWardenData);
      cipher.favorite = txt(row.favorite) === '1';
      cipher.reprompt = Number(row.reprompt ?? 0) || 0;
      cipher.fields = exactFields;
      const login = cipher.login as Record<string, unknown>;
      login.username = val(row.login_username, val(row.username));
      setLoginPassword(cipher, 'login_password', row.login_password);
      setLoginPassword(cipher, 'password', row.password);
      login.totp = val(row.login_totp, val(row.totp));
      // deep37440: pair uriMatches by ORIGINAL position (duplicates
      // kept), then dedupe the pairs — deduping the URI list first
      // shifted later matches onto the wrong URI.
      const uris = parseSerializedUriList(txt(row.login_uri) ? row.login_uri : row.uri || '', true);
      // Login settings + per-URI match types ride in the extension
      // JSON (no CSV columns exist for them); restore both.
      const csvLogin = nodeWardenData.login;
      if (csvLogin) {
        login.autofillOnPageLoad = csvLogin.autofillOnPageLoad;
        login.passwordRevisionDate = csvLogin.passwordRevisionDate;
        login.httpAuthenticationEnabled = csvLogin.httpAuthenticationEnabled;
      }
      const seenUriKeys = new Set<string>();
      const uriPairs = uris
        .map((uri, i) => ({ uri, match: csvLogin?.uriMatches[i] ?? null }))
        .filter((pair) => {
          // deep115440 batch5: the same URI with a different
          // match type is a distinct setting, not a duplicate.
          const key = `${uriDedupeKey(pair.uri)}\n${pair.match ?? ''}`;
          if (seenUriKeys.has(key)) return false;
          seenUriKeys.add(key);
          return true;
        });
      login.uris = uriPairs.length ? uriPairs : null;
      // deep43440 E2: restore passkeys/history from the extension
      // JSON, truncating to the vault caps with dropped counts.
      if (nodeWardenData.fido2Credentials.length > 50) {
        result.droppedPasskeyCount = (result.droppedPasskeyCount || 0)
          + nodeWardenData.fido2Credentials.length - 50;
      }
      login.fido2Credentials = nodeWardenData.fido2Credentials.length
        ? nodeWardenData.fido2Credentials.slice(0, 50) : null;
      applyCsvPasswordHistory(result, cipher, nodeWardenData);
      preserveBitwardenCsvAliasSeconds(cipher, row);
      preserveUnmappedColumns(cipher, row, BITWARDEN_CSV_MAPPED_COLUMNS);
      const idx = result.ciphers.push(attachState(cipher)) - 1;
      addFolder(result, row.folder, idx);
      continue;
    }

    // Legacy CSV (no extension columns): typed items 3-8 restore from
    // the trailing metadata block only.
    const fieldLines = parseBitwardenCsvFieldLines(row.fields);
    const legacy = type === 'note' ? getLegacyNodeWardenCsvType(fieldLines) : null;
    if (legacy) {
      const prefix = NODEWARDEN_CSV_TYPE_PREFIXES[legacy.type];
      const cipher = typedCsvCipher(
        row, legacy.type, restoreNodeWardenObject(fieldLines.slice(legacy.metadataStart + 1), prefix), []
      );
      applyBitwardenCustomFields(cipher, fieldLines.slice(0, legacy.metadataStart));
      preserveCsvLoginColumns(cipher, row);
      preserveUnmappedColumns(cipher, row, BITWARDEN_CSV_MAPPED_COLUMNS);
      const idx = result.ciphers.push(cipher) - 1;
      addFolder(result, row.folder, idx);
      continue;
    }
    if (type === 'note' || type === 'secure note' || type === 'securenote') {
      const cipher = {
        type: 2,
        name: val(row.name, '--'),
        notes: val(row.notes),
        favorite: txt(row.favorite) === '1',
        reprompt: Number(row.reprompt ?? 0) || 0,
        key: null,
        login: null,
        card: null,
        identity: null,
        secureNote: { type: 0 },
        fields: [],
        passwordHistory: null,
        sshKey: null,
      };
      applyBitwardenCustomFields(cipher, fieldLines);
      preserveCsvLoginColumns(cipher, row);
      preserveUnmappedColumns(cipher, row, BITWARDEN_CSV_MAPPED_COLUMNS);
      const idx = result.ciphers.push(cipher) - 1;
      addFolder(result, row.folder, idx);
      continue;
    }
    const cipher = makeLoginCipher();
    cipher.name = val(row.name, '--');
    cipher.notes = val(row.notes);
    cipher.favorite = txt(row.favorite) === '1';
    cipher.reprompt = Number(row.reprompt ?? 0) || 0;
    applyBitwardenCustomFields(cipher, fieldLines);
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.login_username, val(row.username));
    setLoginPassword(cipher, 'login_password', row.login_password);
    setLoginPassword(cipher, 'password', row.password);
    login.totp = val(row.login_totp, val(row.totp));
    const uris = parseSerializedUris(txt(row.login_uri) ? row.login_uri : row.uri || '');
    login.uris = uris.length ? uris.map((uri) => ({ uri, match: null })) : null;
    if (type !== 'login') {
      // deep122640 batch2 D-M1: an unrecognized type value used to
      // import as a plain login with the type silently discarded.
      // Keep the login data, preserve the type, and count+name it.
      processKvp(cipher, 'type', txt(row.type), false);
      noteUnsupportedSection(result,
        `Bitwarden CSV type "${txt(row.type)}" (imported as a login, type preserved as a custom field)`);
    }
    preserveBitwardenCsvAliasSeconds(cipher, row);
    preserveUnmappedColumns(cipher, row, BITWARDEN_CSV_MAPPED_COLUMNS);
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row.folder, idx);
  }
  return result;
}

export function parseAviraCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.name, val(nameFromUrl(row.website), '--'));
    const login = cipher.login as Record<string, unknown>;
    login.uris = normalizeUri(row.website || '') ? [{ uri: normalizeUri(row.website || ''), match: null }] : null;
    login.password = secretVal(row.password);
    if (!txt(row.username) && txt(row.secondary_username)) {
      login.username = val(row.secondary_username);
    } else {
      login.username = val(row.username);
      cipher.notes = val(row.secondary_username);
    }
    preserveUnmappedColumns(cipher, row,
      new Set(['name', 'website', 'username', 'secondary_username', 'password']));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseAvastCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    // deep122640 batch2: alias columns (title/url/username/note/
    // totp) fill an empty primary slot; a distinct次选 value is
    // preserved as a custom field instead of only riding unmapped
    // while the native slot stayed empty.
    cipher.name = val(row.name, val(row.title, '--'));
    if (txt(row.name) && txt(row.title) && txt(row.title) !== txt(row.name)) {
      processKvp(cipher, 'title', row.title, false);
    }
    const login = cipher.login as Record<string, unknown>;
    const uri = normalizeUri(row.web || row.url || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    if (txt(row.web) && txt(row.url) && normalizeUri(row.url) !== uri) {
      processKvp(cipher, 'url', row.url, false);
    }
    login.password = secretVal(row.password);
    login.username = val(row.login, val(row.username));
    if (txt(row.login) && txt(row.username) && txt(row.username) !== txt(row.login)) {
      processKvp(cipher, 'username', row.username, false);
    }
    cipher.notes = val(row.note, val(row.notes));
    if (txt(row.note) && txt(row.notes) && txt(row.notes) !== txt(row.note)) {
      processKvp(cipher, 'notes', row.notes, false);
    }
    login.totp = val(row.totp, val(row.otp));
    if (txt(row.totp) && txt(row.otp) && txt(row.otp) !== txt(row.totp)) {
      processKvp(cipher, 'otp', row.otp, true);
    }
    preserveUnmappedColumns(cipher, row, new Set([
      'name', 'title', 'web', 'url', 'login', 'username', 'password',
      'note', 'notes', 'totp', 'otp',
    ]));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseAvastJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep55440 E7: non-object document, non-array sections,
  // non-object entries and unknown non-empty sections (identities,
  // ...) are counted and named instead of vanishing or importing
  // as empty '--' shells.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupportedSection(result, 'Avast document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { logins?: unknown; notes?: unknown; cards?: unknown };
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (['logins', 'notes', 'cards'].includes(section)) continue;
    let count = 0;
    if (Array.isArray(value)) {
      count = value.filter((entry) => entry != null
        && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length;
    } else if (value && typeof value === 'object') {
      count = Object.keys(value).length > 0 ? 1 : 0;
    } else if (isCountableImportValue(value)) count = 1;
    if (count > 0) noteUnsupportedSection(result, section, count);
  }
  const sectionList = (name: 'logins' | 'notes' | 'cards'): any[] => {
    const value = parsed[name];
    if (value == null) return [];
    if (!Array.isArray(value)) {
      skipImportItem(result);
      noteUnsupportedSection(result, `Avast ${name} (not a list; entries not imported)`);
      return [];
    }
    return value;
  };
  for (const value of sectionList('logins')) {
    if (!isPlainImportRecord(value)) { skipImportItem(result); continue; }
    const entry = value as Record<string, any>;
    if (isDeletedOrArchivedImportItem(value)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(entry?.custName, '--');
    cipher.notes = val(entry?.note);
    const login = cipher.login as Record<string, unknown>;
    const uri = normalizeUri(entry?.url);
    login.uris = uri ? [{ uri, match: null }] : null;
    noteNonStringUrlValue(result, cipher, 'url', entry?.url);
    login.password = secretVal(entry?.pwd);
    login.username = val(entry?.loginName);
    preserveUnknownJsonKeys(cipher, entry,
      new Set(['custName', 'note', 'url', 'pwd', 'loginName']), '', result);
    result.ciphers.push(cipher);
  }
  for (const value of sectionList('notes')) {
    if (!isPlainImportRecord(value)) { skipImportItem(result); continue; }
    const entry = value as Record<string, any>;
    if (isDeletedOrArchivedImportItem(value)) { skipImportItem(result); continue; }
    const noteCipher: Record<string, unknown> = {
      type: 2,
      name: val(entry?.label, '--'),
      notes: val(entry?.text),
      favorite: false,
      reprompt: 0,
      key: null,
      login: null,
      card: null,
      identity: null,
      secureNote: { type: 0 },
      fields: null,
      passwordHistory: null,
      sshKey: null,
    };
    preserveUnknownJsonKeys(noteCipher, entry, new Set(['label', 'text']), '', result);
    result.ciphers.push(noteCipher);
  }
  for (const value of sectionList('cards')) {
    if (!isPlainImportRecord(value)) { skipImportItem(result); continue; }
    const entry = value as Record<string, any>;
    if (isDeletedOrArchivedImportItem(value)) { skipImportItem(result); continue; }
    const cardCipher: Record<string, unknown> = {
      type: 3,
      name: val(entry?.custName, '--'),
      notes: val(entry?.note),
      favorite: false,
      reprompt: 0,
      key: null,
      login: null,
      card: {
        cardholderName: val(entry?.holderName),
        number: val(entry?.cardNumber),
        code: val(entry?.cvv),
        brand: cardBrand(val(entry?.cardNumber)),
        expMonth: validCardMonth(entry?.expirationDate?.month),
        expYear: val(entry?.expirationDate?.year),
      },
      identity: null,
      secureNote: null,
      fields: null,
      passwordHistory: null,
      sshKey: null,
    };
    // deep122640 batch2: an expirationDate that does not parse
    // into month/year (or carries extra keys) keeps its original
    // value as a custom field instead of vanishing behind the
    // mapped-key exclusion.
    const expiry = entry?.expirationDate;
    if (expiry != null && expiry !== '') {
      const expiryRecord = isPlainImportRecord(expiry) ? expiry : null;
      const monthOk = !!validCardMonth(expiryRecord?.month);
      const yearOk = !!txt(expiryRecord?.year);
      const extraKeys = expiryRecord
        ? Object.keys(expiryRecord).filter((key) => !['month', 'year'].includes(key)
            && isCountableImportValue(expiryRecord[key]))
        : [];
      if (!expiryRecord || !monthOk || !yearOk || extraKeys.length) {
        processKvp(cardCipher, 'expirationDate',
          typeof expiry === 'string' ? expiry : (safeImportStringify(expiry) || ''), false);
      }
    }
    preserveUnknownJsonKeys(cardCipher, entry,
      new Set(['custName', 'note', 'holderName', 'cardNumber', 'cvv', 'expirationDate']), '', result);
    result.ciphers.push(cardCipher);
  }
  return result;
}
