import type { CiphersImportPayload } from '@/lib/api/vault';
import {
  addFolder,
  ensureImportFolder,
  isPlainImportRecord,
  isSecretFieldName,
  cardBrand,
  type CsvRow,
  convertToNoteIfNeeded,
  isCountableImportValue,
  isDeletedOrArchivedImportItem,
  makeLoginCipher,
  normalizeUri,
  parseCsv,
  parseCsvRows,
  noteNonStringUrlValue,
  preserveAdditionalGroupings,
  preserveUnknownJsonKeys,
  processKvp,
  safeImportStringify,
  secretVal,
  setLoginPassword,
  skipImportItem,
  txt,
  uriDedupeKey,
  val,
  validCardMonth,
} from '@/lib/import-format-shared';

// deep37440: preserved-but-degraded data is counted and named so the
// import summary warns instead of reporting a clean migration.
function noteUnsupported(result: CiphersImportPayload, label: string, count = 1): void {
  if (count <= 0) return;
  result.unsupportedSectionCount = (result.unsupportedSectionCount || 0) + count;
  result.unsupportedSections = [...new Set([...(result.unsupportedSections || []), label])];
}

function splitPipedField(raw: string, preserveExact = false): string {
  const s = preserveExact ? String(raw ?? '') : txt(raw);
  if (!s) return '';
  const p = s.split('|');
  if (p.length <= 2) return s;
  return [...p.slice(0, 2), p.slice(2).join('|')].pop() || '';
}

export function parseMSecureCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsvRows(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (row.length < 3) { skipImportItem(result); continue; }
    const folderName = txt(row[2]) && txt(row[2]) !== 'Unassigned' ? row[2] : '';
    const type = txt(row[1]);
    const cipher = makeLoginCipher();
    // deep122640 batch2: the name cell is not a piped field; a
    // name containing '|' was truncated at the first pipe.
    cipher.name = val(row[0], '--');

    if (type === 'Web Logins' || type === 'Login') {
      const login = cipher.login as Record<string, unknown>;
      login.username = val(splitPipedField(row[5] || ''));
      login.password = secretVal(splitPipedField(row[6] || '', true));
      const uri = normalizeUri(splitPipedField(row[4] || '') || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      cipher.notes = val((row[3] || '').split('\\n').join('\n'));
      // deep120240 batchC L6: columns past the positional login
      // layout were dropped; preserve piped label|index|value
      // entries (and bare values) as custom fields.
      for (let i = 7; i < row.length; i++) {
        const entry = row[i] ?? '';
        if (!txt(entry)) continue;
        const parts = entry.split('|');
        if (parts.length >= 3 && /^\d*$/.test(txt(parts[1]))) {
          const value = parts.slice(2).join('|');
          if (value) processKvp(cipher, txt(parts[0]) || `column ${i + 1}`, value, false);
        } else {
          processKvp(cipher, `column ${i + 1}`, entry, false);
        }
      }
    } else if (type === 'Credit Card') {
      cipher.type = 3;
      cipher.login = null;
      const cardNumber = val(splitPipedField(row[4] || ''));
      let expMonth: string | null = null;
      let expYear: string | null = null;
      const exp = splitPipedField(row[5] || '');
      const m = exp.match(/^(\d{1,2})\s*\/\s*(\d{2,4})$/);
      if (m && validCardMonth(m[1])) {
        expMonth = validCardMonth(m[1]);
        expYear = m[2].length === 2 ? `20${m[2]}` : m[2];
      } else if (exp) {
        processKvp(cipher, 'Expiry', exp, false);
      }
      let code: string | null = null;
      let holder: string | null = null;
      for (const entry of row) {
        // deep122640 batch2: a repeated Security Code / Name on
        // Card slot used to overwrite the first value; the first
        // takes the native slot and distinct repeats are preserved.
        if (/^Security Code\|\d*\|/.test(entry)) {
          const value = val(splitPipedField(entry));
          if (!code) code = value;
          else if (value && value !== code) processKvp(cipher, 'Security Code', value, true);
        }
        if (/^Name on Card\|\d*\|/.test(entry)) {
          const value = val(splitPipedField(entry));
          if (!holder) holder = value;
          else if (value && value !== holder) processKvp(cipher, 'Name on Card', value, false);
        }
      }
      const noteRegex = /\|\d*\|/;
      const rawNotes = row.slice(2).filter((entry) => txt(entry) && !noteRegex.test(entry));
      const indexedNotes = [8, 10, 11]
        .filter((idx) => row[idx] && noteRegex.test(row[idx]))
        .map((idx) => `${txt(row[idx]).split('|')[0]}: ${splitPipedField(row[idx])}`);
      cipher.notes = [...rawNotes, ...indexedNotes].join('\n') || null;
      // deep120240 batchC L6: piped entries the card mapping did
      // not consume (other than the indexed note slots above)
      // are preserved as custom fields instead of vanishing.
      for (let i = 3; i < row.length; i++) {
        const entry = row[i] ?? '';
        if (!noteRegex.test(entry) || [4, 5, 8, 10, 11].includes(i)) continue;
        if (/^(Security Code|Name on Card)\|\d*\|/.test(entry)) continue;
        const parts = entry.split('|');
        const value = parts.slice(2).join('|');
        if (value) processKvp(cipher, txt(parts[0]) || `column ${i + 1}`, value, false);
      }
      cipher.card = {
        number: cardNumber,
        cardholderName: holder,
        code,
        expMonth,
        expYear,
        brand: cardBrand(cardNumber),
      };
    } else {
      // deep37440: unknown/unmapped mSecure types were flattened into
      // a note of raw "Label|index|value" lines, losing field
      // structure (and secret masking). Parse piped fields into
      // custom fields, keep non-piped lines as notes, and count the
      // unmapped type.
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
      const noteLines: string[] = [];
      for (let i = 3; i < row.length; i++) {
        const entry = row[i] ?? '';
        if (!txt(entry)) continue;
        const parts = entry.split('|');
        if (parts.length >= 3 && /^\d*$/.test(txt(parts[1]))) {
          const label = txt(parts[0]) || 'field';
          const value = parts.slice(2).join('|');
          if (value) processKvp(cipher, label, value, false);
        } else if (parts.length === 2 && txt(parts[0]) && txt(parts[1])) {
          processKvp(cipher, txt(parts[0]), parts[1], false);
        } else {
          noteLines.push(entry.split('\\n').join('\n'));
        }
      }
      cipher.notes = noteLines.join('\n') || null;
      if (type && !['secure note', 'note'].includes(type.toLowerCase())) {
        noteUnsupported(result, `mSecure type "${type}" (fields preserved as custom fields)`);
      }
    }

    if (txt(type) && Number(cipher.type) !== 1 && Number(cipher.type) !== 3) {
      cipher.name = `${type}: ${txt(cipher.name)}`;
    }
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, folderName, idx);
  }
  return result;
}

export function parseMykiCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const mappedBase = new Set(['nickname', 'additionalInfo']);

  function unmapped(cipher: Record<string, unknown>, row: CsvRow, mapped: Set<string>): void {
    for (const key of Object.keys(row)) {
      if (mapped.has(key)) continue;
      processKvp(cipher, key, row[key], false);
    }
  }

  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.nickname, '--');
    cipher.notes = val(txt(row.additionalInfo).trimEnd());

    // deep37440: type was decided by which columns exist in the
    // header, so every row in a mixed/union-header file got the
    // first matching type and empty rows became empty logins.
    // Decide per row from the values actually present; columns of
    // the other types still survive via unmapped().
    const has = (...keys: string[]) => keys.some((k) => txt(row[k]) !== '');
    if (has('url', 'username', 'password', 'twofaSecret')) {
      const mapped = new Set([...mappedBase, 'url', 'username', 'password', 'twofaSecret']);
      const login = cipher.login as Record<string, unknown>;
      const uri = normalizeUri(row.url || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      login.username = val(row.username);
      login.password = secretVal(row.password);
      login.totp = val(row.twofaSecret);
      unmapped(cipher, row, mapped);
    } else if (has('authToken')) {
      const mapped = new Set([...mappedBase, 'authToken']);
      (cipher.login as Record<string, unknown>).totp = val(row.authToken);
      unmapped(cipher, row, mapped);
    } else if (has('cardNumber', 'cardName', 'cvv')) {
      const mapped = new Set([...mappedBase, 'cardNumber', 'cardName', 'exp_month', 'exp_year', 'cvv']);
      cipher.type = 3;
      cipher.login = null;
      cipher.card = {
        cardholderName: val(row.cardName),
        number: val(row.cardNumber),
        brand: cardBrand(val(row.cardNumber)),
        expMonth: validCardMonth(row.exp_month),
        expYear: val(row.exp_year),
        code: val(row.cvv),
      };
      if (txt(row.exp_month) && !validCardMonth(row.exp_month)) {
        processKvp(cipher, 'exp_month', row.exp_month, false);
      }
      unmapped(cipher, row, mapped);
    } else if (has('firstName', 'lastName', 'email', 'firstAddressLine', 'city')) {
      const mapped = new Set([
        ...mappedBase,
        'title',
        'firstName',
        'middleName',
        'lastName',
        'email',
        'firstAddressLine',
        'secondAddressLine',
        'city',
        'country',
        'zipCode',
        'number',
      ]);
      cipher.type = 4;
      cipher.login = null;
      cipher.identity = {
        title: val(row.title),
        firstName: val(row.firstName),
        middleName: val(row.middleName),
        lastName: val(row.lastName),
        phone: val((row as Record<string, string>).number),
        email: val(row.email),
        address1: val(row.firstAddressLine),
        address2: val(row.secondAddressLine),
        city: val(row.city),
        country: val(row.country),
        postalCode: val(row.zipCode),
      };
      unmapped(cipher, row, mapped);
    } else if (has('idType', 'idNumber')) {
      const mapped = new Set([...mappedBase, 'idName', 'idNumber', 'idCountry']);
      const fullName = txt((row as Record<string, string>).idName);
      const parts = fullName.split(/\s+/).filter(Boolean);
      const idType = txt((row as Record<string, string>).idType);
      const idNumber = val((row as Record<string, string>).idNumber);
      cipher.type = 4;
      cipher.login = null;
      cipher.identity = {
        firstName: parts[0] || null,
        middleName: parts.length >= 3 ? parts[1] : null,
        lastName: parts.length >= 2 ? parts.slice(parts.length >= 3 ? 2 : 1).join(' ') : null,
        country: val((row as Record<string, string>).idCountry),
        passportNumber: idType === 'Passport' ? idNumber : null,
        ssn: idType === 'Social Security' ? idNumber : null,
        licenseNumber: idType !== 'Passport' && idType !== 'Social Security' ? idNumber : null,
      };
      unmapped(cipher, row, mapped);
    } else if (has('content')) {
      const mapped = new Set([...mappedBase, 'content']);
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
      cipher.notes = val(txt(row.content).trimEnd());
      // deep43440 E14: content took the notes slot; additionalInfo
      // is preserved as a custom field instead of being overwritten.
      if (txt(row.additionalInfo) && txt(row.additionalInfo) !== txt(row.content)) {
        processKvp(cipher, 'additionalInfo', row.additionalInfo, false);
      }
      unmapped(cipher, row, mapped);
    } else if (txt(row.additionalInfo)) {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
      unmapped(cipher, row, mappedBase);
    } else {
      skipImportItem(result);
      continue;
    }
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseNetwrixCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const mapped = new Set(['Organisationseinheit', 'Informationen', 'Beschreibung', 'Benutzername', 'Passwort', 'Internetseite', 'One-Time Passwort']);
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.notes = val(txt(row.Informationen).trimEnd());
    cipher.name = val(row.Beschreibung, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.Benutzername);
    login.password = secretVal(row.Passwort);
    login.totp = val((row as Record<string, string>)['One-Time Passwort']);
    const uri = normalizeUri(row.Internetseite || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    for (const key of Object.keys(row)) {
      if (mapped.has(key)) continue;
      processKvp(cipher, key, row[key], false);
    }
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row.Organisationseinheit, idx);
  }
  return result;
}

export function parseRoboFormCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    const folder = txt(row.Folder).startsWith('/') ? txt(row.Folder).slice(1) : txt(row.Folder);
    cipher.notes = val(row.Note);
    cipher.name = val(row.Name, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.Login);
    setLoginPassword(cipher, 'Pwd', row.Pwd);
    setLoginPassword(cipher, 'Password', row.Password);
    const uri = normalizeUri(row.Url || row.URL || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    if (txt(row.Url) && txt(row.URL) && normalizeUri(row.URL) !== uri) {
      processKvp(cipher, 'URL', row.URL, false);
    }
    if (row.Rf_fields) processKvp(cipher, 'Rf_fields', row.Rf_fields, true);
    if (row.RfFieldsV2) processKvp(cipher, 'RfFieldsV2', row.RfFieldsV2, true);
    // deep115440 batch5: unmapped columns ride as custom fields.
    for (const [key, value] of Object.entries(row)) {
      if (['Folder', 'Note', 'Name', 'Login', 'Pwd', 'Password', 'Url', 'URL',
        'Rf_fields', 'RfFieldsV2'].includes(key)) continue;
      processKvp(cipher, key, value, false);
    }

    convertToNoteIfNeeded(cipher);
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, folder, idx);
  }
  return result;
}

export function parseZohoVaultCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    if (!txt(row['Password Name']) && !txt(row['Secret Name'])) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.favorite = txt(row.Favorite) === '1';
    cipher.notes = val(row.Notes);
    cipher.name = val(row['Password Name'], val(row['Secret Name'], '--'));
    const login = cipher.login as Record<string, unknown>;
    const primaryUrl = txt(row['Password URL']);
    const secondaryUrl = txt(row['Secret URL']);
    const uri = normalizeUri(primaryUrl || secondaryUrl);
    login.uris = uri ? [{ uri, match: null }] : null;
    // deep43440 E14: the次选 URL is preserved, not dropped.
    if (primaryUrl && secondaryUrl && primaryUrl !== secondaryUrl) {
      processKvp(cipher, 'Secret URL', row['Secret URL'], false);
    }
    login.totp = val(row.login_totp);

    const parseData = (data: string, label: string) => {
      if (!txt(data)) return;
      for (const line of data.split(/\r?\n/)) {
        const pos = line.indexOf(':');
        if (pos < 0) {
          // deep120240 batchC L6: a line with no key delimiter
          // was dropped silently; preserve it (masked, its
          // content is unlabelled) and count it.
          if (txt(line)) {
            processKvp(cipher, `${label} line`, line, true);
            noteUnsupported(result, `Zoho ${label} lines without a key (preserved as custom fields)`);
          }
          continue;
        }
        const key = txt(line.slice(0, pos));
        // Strip at most one delimiter space; any further whitespace is part
        // of the value and must survive for password fields.
        const rawValue = line.slice(pos + 1).replace(/^ /, '');
        const value = txt(rawValue);
        if (!key || key === 'SecretType') continue;
        const low = key.toLowerCase();
        if (['password', 'pass', 'passwd'].includes(low)) {
          setLoginPassword(cipher, key, rawValue);
        } else if (!value) continue;
        else if (!txt(login.username) && ['username', 'user', 'email', 'login', 'id'].includes(low)) login.username = value;
        else processKvp(cipher, key, rawValue, false);
      }
    };
    parseData(row.SecretData || '', 'SecretData');
    parseData(row.CustomData || '', 'CustomData');
    // deep43440 E14: unmapped columns ride as custom fields.
    const mappedZoho = new Set(['Password Name', 'Secret Name', 'Favorite',
      'Notes', 'Password URL', 'Secret URL', 'login_totp', 'SecretData',
      'CustomData', 'Folder Name']);
    for (const [key, value] of Object.entries(row)) {
      if (!mappedZoho.has(key)) processKvp(cipher, key, value, false);
    }
    if (txt(row['Password Name']) && txt(row['Secret Name'])
      && txt(row['Password Name']) !== txt(row['Secret Name'])) {
      processKvp(cipher, 'Secret Name', row['Secret Name'], false);
    }

    convertToNoteIfNeeded(cipher);
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row['Folder Name'], idx);
  }
  return result;
}

// Real NordPass CSV export header:
// name,url,additional_urls,username,password,note,cardholdername,
// cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,
// email,address1,address2,city,country,state,type,custom_fields
// with type in password|note|credit_card|identity|folder. The previous
// parser expected invented columns (expiry_month/expiry_year,
// first_name/..., type "personal_info"), so identity rows were skipped
// whole and card expiry/PIN were silently dropped.
function parseNordpassExpiry(raw: string): { expMonth: string | null; expYear: string | null } {
  const value = txt(raw);
  if (!value) return { expMonth: null, expYear: null };
  const expandYear = (y: string) => (y.length === 2 ? `20${y}` : y);
  let m = value.match(/^(\d{1,2})\s*[/\-]\s*(\d{2}|\d{4})$/); // MM/YY, MM/YYYY
  if (m && validCardMonth(m[1])) return { expMonth: validCardMonth(m[1]), expYear: expandYear(m[2]) };
  m = value.match(/^(\d{4})\s*[/\-]\s*(\d{1,2})$/); // YYYY-MM
  if (m && validCardMonth(m[2])) return { expMonth: validCardMonth(m[2]), expYear: m[1] };
  m = value.match(/^(\d{2})(\d{2})$/); // MMYY
  if (m && validCardMonth(m[1])) return { expMonth: validCardMonth(m[1]), expYear: expandYear(m[2]) };
  return { expMonth: null, expYear: null };
}

function applyNordpassCustomFields(cipher: Record<string, unknown>, raw: string): void {
  if (!txt(raw)) return;
  try {
    const parsed = JSON.parse(raw) as unknown;
    // deep122640 batch2: accept the object-map shape too, and
    // JSON-encode structured values instead of String()-ing them
    // into "[object Object]".
    const entries: Array<[string, unknown, boolean]> = [];
    if (Array.isArray(parsed)) {
      for (const cf of parsed) {
        if (cf && typeof cf === 'object' && !Array.isArray(cf)) {
          const record = cf as Record<string, unknown>;
          entries.push([
            txt(record.label ?? record.name),
            record.value,
            record.type === 'hidden' || record.hidden === true,
          ]);
          // Keys past label/value/type ride along as fields.
          for (const [key, value] of Object.entries(record)) {
            if (['label', 'name', 'value', 'type', 'hidden'].includes(key)) continue;
            if (isCountableImportValue(value)) {
              entries.push([`${txt(record.label ?? record.name) || 'custom field'}.${key}`, value, false]);
            }
          }
        } else if (isCountableImportValue(cf)) {
          entries.push(['custom field', cf, false]);
        }
      }
    } else if (parsed && typeof parsed === 'object') {
      for (const [label, value] of Object.entries(parsed as Record<string, unknown>)) {
        entries.push([label, value, false]);
      }
    } else {
      throw new Error('custom_fields is not a list or map');
    }
    for (const [label, value, hidden] of entries) {
      if (value === null || value === undefined || value === '') continue;
      const text = typeof value === 'string' ? value
        : typeof value === 'number' || typeof value === 'boolean' ? String(value)
          : JSON.stringify(value);
      processKvp(cipher, label, text, hidden);
    }
  } catch {
    // Unparseable custom_fields are preserved verbatim as a field
    // instead of being silently discarded.
    processKvp(cipher, 'custom_fields', raw, false);
  }
}


// deep55440 E4: NordPass rows carry every type's columns in one
// header; a value sitting in another type's column (a password on
// a note row, card columns on a login row, identity columns on a
// card row, ...) used to be silently dropped. Preserve every
// non-empty column the row's own type did not consume as a custom
// field, hidden for password/TOTP/card-code shaped columns.
const NORDPASS_COLUMNS = [
  'name', 'url', 'additional_urls', 'username', 'password', 'note',
  'cardholdername', 'cardnumber', 'cvc', 'pin', 'expirydate',
  'expiry_month', 'expiry_year', 'zipcode', 'folder', 'full_name',
  'first_name', 'middle_name', 'last_name', 'phone_number', 'email',
  'address1', 'address2', 'city', 'country', 'state', 'title',
  'postal_code', 'company', 'type', 'custom_fields', 'totp',
];

function preserveNordpassMisplacedColumns(
  cipher: Record<string, unknown>, row: CsvRow, consumed: string[]
): void {
  const used = new Set(consumed);
  for (const column of NORDPASS_COLUMNS) {
    if (used.has(column)) continue;
    const value = row[column];
    if (value === undefined || !txt(value)) continue;
    processKvp(cipher, column, value,
      isSecretFieldName(column) || ['cardnumber', 'cvc', 'pin'].includes(column));
  }
  for (const [column, value] of Object.entries(row)) {
    if (used.has(column) || NORDPASS_COLUMNS.includes(column)) continue;
    if (!txt(value)) continue;
    processKvp(cipher, column, value, isSecretFieldName(column));
  }
}

export function parseNordpassCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const r of rows) {
    if (isDeletedOrArchivedImportItem(r)) { skipImportItem(result); continue; }
    const t = txt(r.type).toLowerCase();
    if (!t) { skipImportItem(result); continue; }
    if (t === 'folder') {
      // Folder rows define (possibly empty) folders; keep them so an
      // empty folder is not lost. No cipher is created.
      const name = txt(r.name || r.folder).replace(/\\/g, '/');
      if (name && !result.folders.some((f) => f.name === name)) result.folders.push({ name });
      // deep55440 E4: credential columns on a folder row have no
      // item to land on; count them instead of dropping silently.
      const stray = NORDPASS_COLUMNS.filter((column) =>
        !['name', 'folder', 'type'].includes(column) && txt(r[column])).length;
      if (stray > 0) {
        noteUnsupported(result,
          'NordPass folder rows carrying item columns (values not imported)', stray);
      }
      continue;
    }
    if (t === 'password') {
      const cipher = makeLoginCipher();
      cipher.name = val(r.name, '--');
      cipher.notes = val(r.note);
      const login = cipher.login as Record<string, unknown>;
      login.username = val(r.username);
      login.password = secretVal(r.password);
      const uris: string[] = [];
      const seenUris = new Set<string>();
      const pushUri = (raw: unknown) => {
        const n = normalizeUri(txt(raw));
        if (!n) return;
        // deep37440: additional_urls repeats of the main URL (or of
        // each other) imported as duplicate URIs.
        const key = uriDedupeKey(n);
        if (seenUris.has(key)) return;
        seenUris.add(key);
        uris.push(n);
      };
      pushUri(r.url);
      if (txt(r.additional_urls)) {
        // deep37440: additional_urls is not always a JSON string
        // array — variant exports carry a JSON array of {url}
        // objects or a delimited string, both of which used to be
        // dumped raw into a custom field (URLs unusable for
        // autofill). Parse all three shapes; only a value with no
        // recognizable URL at all is preserved raw.
        let parsedList: unknown[] | null = null;
        try {
          const parsed = JSON.parse(r.additional_urls) as unknown;
          if (Array.isArray(parsed)) parsedList = parsed;
          else if (typeof parsed === 'string') parsedList = [parsed];
        } catch {
          parsedList = null;
        }
        const candidates = parsedList
          ? parsedList.map((entry) =>
              entry && typeof entry === 'object'
                ? txt((entry as Record<string, unknown>).url ?? (entry as Record<string, unknown>).uri)
                : txt(entry))
          : r.additional_urls
              .split(/[\r\n;]+|,\s*(?=[a-z][a-z0-9+.-]*:\/\/|www\.|[a-z0-9.-]+\.[a-z]{2,}(?:[/:?#]|$))/i)
              .map((entry) => txt(entry));
        const before = uris.length;
        // deep122640 batch2: only URI-shaped candidates become
        // login URIs; garbage segments (and object entries with
        // no url / extra keys) are preserved as fields instead
        // of being silently dropped — or imported as bogus URIs —
        // just because a sibling candidate parsed.
        const uriShaped = (candidate: string): boolean =>
          /^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)
          || /^(mailto|tel|sms|androidapp|iosapp|otpauth):/i.test(candidate)
          || /^www\./i.test(candidate)
          || /^[a-z0-9.-]+\.[a-z]{2,}([/:?#]|$)/i.test(candidate)
          || /^localhost([/:?#]|$)/i.test(candidate)
          || /^[a-z0-9.-]+:\d+([/:?#]|$)/i.test(candidate);
        const garbage: string[] = [];
        for (const candidate of candidates) {
          if (!txt(candidate)) continue;
          if (uriShaped(txt(candidate))) pushUri(candidate);
          else garbage.push(candidate);
        }
        if (parsedList) {
          for (const entry of parsedList) {
            if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
              const record = entry as Record<string, unknown>;
              const extra = Object.fromEntries(Object.entries(record)
                .filter(([key, value]) => !['url', 'uri'].includes(key)
                  && isCountableImportValue(value)));
              if (Object.keys(extra).length) garbage.push(safeImportStringify(extra) || '');
              else if (!txt(record.url ?? record.uri) && isCountableImportValue(record)) {
                garbage.push(safeImportStringify(record) || '');
              }
            } else if (entry !== null && entry !== undefined
              && typeof entry !== 'string' && isCountableImportValue(entry)) {
              garbage.push(safeImportStringify(entry) || '');
            }
          }
        }
        if (uris.length === before && !garbage.length
          && !candidates.some((c) => seenUris.has(uriDedupeKey(normalizeUri(c) || '')))) {
          processKvp(cipher, 'additional_urls', r.additional_urls, false);
        } else {
          for (const entry of garbage) processKvp(cipher, 'additional_urls', entry, false);
        }
      }
      login.uris = uris.length ? uris.map((u) => ({ uri: u, match: null })) : null;
      // deep122640 batch2: a totp column on a password row lands
      // in the native slot, not only as a custom field.
      login.totp = val(r.totp);
      preserveNordpassMisplacedColumns(cipher, r,
        ['name', 'url', 'additional_urls', 'username', 'password', 'note',
          'folder', 'type', 'custom_fields', 'totp']);
      applyNordpassCustomFields(cipher, r.custom_fields);
      const idx = result.ciphers.push(cipher) - 1;
      addFolder(result, r.folder, idx);
      continue;
    }
    if (t === 'note') {
      const cipher: Record<string, unknown> = {
        type: 2,
        name: val(r.name, '--'),
        notes: val(r.note),
        favorite: false,
        reprompt: 0,
        key: null,
        login: null,
        card: null,
        identity: null,
        secureNote: { type: 0 },
        fields: [],
        passwordHistory: null,
        sshKey: null,
      };
      if (txt(r.additional_urls)) processKvp(cipher, 'additional_urls', r.additional_urls, false);
      preserveNordpassMisplacedColumns(cipher, r,
        ['name', 'note', 'additional_urls', 'folder', 'type', 'custom_fields']);
      applyNordpassCustomFields(cipher, r.custom_fields);
      const idx = result.ciphers.push(cipher) - 1;
      addFolder(result, r.folder, idx);
      continue;
    }
    if (t === 'credit_card') {
      const expiry = parseNordpassExpiry(r.expirydate || '');
      const cipher: Record<string, unknown> = {
        type: 3,
        name: val(r.name, '--'),
        notes: val(r.note),
        favorite: false,
        reprompt: 0,
        key: null,
        login: null,
        card: {
          cardholderName: val(r.cardholdername),
          number: val(r.cardnumber),
          brand: cardBrand(val(r.cardnumber)),
          code: val(r.cvc),
          // expiry_month/expiry_year kept as fallback for hand-made files.
          expMonth: expiry.expMonth ?? validCardMonth(r.expiry_month),
          expYear: expiry.expYear ?? val(r.expiry_year),
        },
        identity: null,
        secureNote: null,
        fields: [],
        passwordHistory: null,
        sshKey: null,
      };
      // Card has no PIN/ZIP slots: preserve both as fields (PIN hidden).
      if (txt(r.pin)) processKvp(cipher, 'PIN', r.pin, true);
      if (txt(r.zipcode)) processKvp(cipher, 'zipcode', r.zipcode, false);
      if (txt(r.expirydate) && !expiry.expMonth) processKvp(cipher, 'expirydate', r.expirydate, false);
      // deep122640 batch2: separate expiry_month/expiry_year
      // columns that disagree with a parsed expirydate are the
      //次选 alias values; preserve them instead of consuming both.
      if (expiry.expMonth) {
        if (txt(r.expiry_month) && validCardMonth(r.expiry_month) !== expiry.expMonth) {
          processKvp(cipher, 'expiry_month', r.expiry_month, false);
        }
        const separateYear = txt(r.expiry_year);
        const expandedYear = separateYear.length === 2 ? `20${separateYear}` : separateYear;
        if (separateYear && expandedYear !== expiry.expYear) {
          processKvp(cipher, 'expiry_year', r.expiry_year, false);
        }
      }
      if (txt(r.additional_urls)) processKvp(cipher, 'additional_urls', r.additional_urls, false);
      preserveNordpassMisplacedColumns(cipher, r,
        ['name', 'note', 'cardholdername', 'cardnumber', 'cvc', 'pin',
          'expirydate', 'expiry_month', 'expiry_year', 'zipcode',
          'additional_urls', 'folder', 'type', 'custom_fields']);
      applyNordpassCustomFields(cipher, r.custom_fields);
      const idx = result.ciphers.push(cipher) - 1;
      addFolder(result, r.folder, idx);
      continue;
    }
    if (t === 'identity' || t === 'personal_info') {
      const fullNameParts = txt(r.full_name).split(/\s+/).filter(Boolean);
      const identity = {
        title: val(r.title),
        firstName: val(r.first_name) ?? val(fullNameParts[0]),
        middleName: val(r.middle_name) ?? val(fullNameParts.length > 2 ? fullNameParts.slice(1, -1).join(' ') : ''),
        lastName: val(r.last_name) ?? val(fullNameParts.length > 1 ? fullNameParts[fullNameParts.length - 1] : ''),
        phone: val(r.phone_number),
        email: val(r.email),
        address1: val(r.address1),
        address2: val(r.address2),
        city: val(r.city),
        state: val(r.state),
        postalCode: val(r.postal_code) ?? val(r.zipcode),
        country: val(r.country),
        username: val(r.username),
        company: val(r.company),
      };
      const cipher: Record<string, unknown> = {
        type: 4,
        name: val(r.name, '--'),
        notes: val(r.note),
        favorite: false,
        reprompt: 0,
        key: null,
        login: null,
        card: null,
        identity,
        secureNote: null,
        fields: [],
        passwordHistory: null,
        sshKey: null,
      };
      if (txt(r.additional_urls)) processKvp(cipher, 'additional_urls', r.additional_urls, false);
      // deep122640 batch2: full_name beside explicit name parts,
      // and zipcode beside postal_code, are次选 alias values;
      // preserve the distinct ones instead of consuming both.
      const composedName = [r.first_name, r.middle_name, r.last_name]
        .map((part) => txt(part)).filter(Boolean).join(' ');
      if (txt(r.full_name) && txt(r.full_name) !== composedName
        && (txt(r.first_name) || txt(r.last_name))) {
        processKvp(cipher, 'full_name', r.full_name, false);
      }
      if (txt(r.postal_code) && txt(r.zipcode) && txt(r.zipcode) !== txt(r.postal_code)) {
        processKvp(cipher, 'zipcode', r.zipcode, false);
      }
      preserveNordpassMisplacedColumns(cipher, r,
        ['name', 'note', 'full_name', 'first_name', 'middle_name', 'last_name',
          'phone_number', 'email', 'address1', 'address2', 'city', 'country',
          'state', 'title', 'postal_code', 'zipcode', 'username', 'company',
          'additional_urls', 'folder', 'type', 'custom_fields']);
      applyNordpassCustomFields(cipher, r.custom_fields);
      const idx = result.ciphers.push(cipher) - 1;
      addFolder(result, r.folder, idx);
      continue;
    }
    skipImportItem(result);
  }
  return result;
}

export function parsePassmanJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep55440 E7: Passman exports are a top-level array; an object
  // or scalar document used to throw (or import nothing cleanly).
  // Count and name it; non-object entries are skipped and counted
  // instead of crashing the whole import.
  if (!Array.isArray(parsedRaw)) {
    skipImportItem(result);
    noteUnsupported(result, 'Passman document (not a list; nothing imported)');
    return result;
  }
  const rows = parsedRaw as any[];
  for (const c of rows) {
    if (!isPlainImportRecord(c)) { skipImportItem(result); continue; }
    if (isDeletedOrArchivedImportItem(c)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(c.label, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(c.username, val(c.email));
    login.password = secretVal(c.password);
    const uri = normalizeUri(c.url);
    login.uris = uri ? [{ uri, match: null }] : null;
    noteNonStringUrlValue(result, cipher, 'url', c.url);
    // deep122640 batch2: otp also arrives as a bare string.
    login.totp = val(isPlainImportRecord(c.otp) ? c.otp.secret
      : typeof c.otp === 'string' ? c.otp : null);
    const email = txt(c.email);
    const desc = txt(c.description);
    cipher.notes = `${login.username && email && txt(login.username) !== email ? `Email: ${email}\n` : ''}${desc}` || null;
    // deep122640 batch2: custom_fields as a map keeps its keys
    // as labels (Object.values dropped them); a scalar map value
    // or scalar list entry is the field value itself.
    const customFields: any[] = Array.isArray(c.custom_fields)
      ? c.custom_fields
      : c.custom_fields && typeof c.custom_fields === 'object'
        ? Object.entries(c.custom_fields).map(([label, value]) =>
            value && typeof value === 'object' && !Array.isArray(value)
              ? { label, ...(value as Record<string, unknown>) }
              : { label, value })
        : c.custom_fields != null && c.custom_fields !== ''
          ? [{ label: 'custom_fields', value: c.custom_fields }]
          : [];
    for (const cfRaw of customFields) {
      const cf = cfRaw && typeof cfRaw === 'object' && !Array.isArray(cfRaw)
        ? cfRaw : { label: '', value: cfRaw };
      const t = txt(cf?.field_type);
      const rawValue = cf?.value;
      const value = typeof rawValue === 'string'
        ? rawValue
        : rawValue === null || rawValue === undefined
          ? ''
          : typeof rawValue === 'object'
            ? safeImportStringify(rawValue) || ''
            : String(rawValue);
      if (!value) continue;
      if (t === 'text' || t === 'password' || !t) {
        processKvp(cipher, cf.label || cf.name || cf.key || '', value, t === 'password');
      } else {
        // deep37440: non-text/password field types (email, url, date,
        // file, checkbox, ...) were silently dropped. Preserve the
        // value as a custom field (hidden for file/secret-shaped
        // types) and count it.
        processKvp(cipher, cf.label || cf.name || cf.key || t, value, t === 'file');
        noteUnsupported(result, `Passman custom field type "${t}" (preserved as a custom field)`);
      }
    }
    // deep120240 batchC L2: unmapped item keys (and otp subkeys
    // past the secret) are preserved as custom fields.
    preserveUnknownJsonKeys(cipher, c, new Set([
      'label', 'username', 'email', 'password', 'url', 'otp',
      'description', 'custom_fields', 'tags',
    ]), '', result);
    if (isPlainImportRecord(c.otp)) {
      preserveUnknownJsonKeys(cipher, c.otp, new Set(['secret']), 'otp', result);
    }
    const idx = result.ciphers.push(cipher) - 1;
    // Passman items carry several tags but only one folder here: the
    // first tag becomes the folder and the rest are preserved as
    // custom fields and counted (deep360 grouping rule), instead of
    // silently dropping every tag past the first.
    // deep122640 batch2: tags also arrive as a delimited string
    // or {name/title/label} objects; a '(none)' tag is a lost
    // grouping and is counted, not filtered silently.
    const rawTags: any[] = Array.isArray(c?.tags) ? c.tags
      : typeof c?.tags === 'string' ? c.tags.split(/[,;]/)
        : c?.tags != null && c.tags !== '' ? [c.tags] : [];
    const tagNames = rawTags
      .map((tag: any) => txt(typeof tag === 'string' ? tag
        : tag?.text ?? tag?.name ?? tag?.title ?? tag?.label).replace(/\\/g, '/'))
      .filter(Boolean);
    if (tagNames.includes('(none)')) {
      result.skippedRelationshipCount = (result.skippedRelationshipCount || 0) + 1;
    }
    const tags = [...new Set<string>(tagNames.filter((name: string) => name !== '(none)'))];
    if (tags.length) addFolder(result, tags[0], idx);
    preserveAdditionalGroupings(result, cipher, 'Additional tags', tags.slice(1));
  }
  return result;
}

export function parsePasskyJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep115440 batch5: malformed document/section/entries are
  // counted and named instead of a clean empty import or a crash.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupported(result, 'Passky document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { encrypted?: boolean; passwords?: unknown };
  if (parsed.encrypted === true) throw new Error('Unable to import an encrypted passky backup.');
  // deep120240 batchC L2: unknown top-level sections are counted
  // and named instead of vanishing.
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (['encrypted', 'passwords'].includes(section)
      || ['version', 'exportedat', 'createdat', 'updatedat'].includes(section.toLowerCase())) continue;
    const count = Array.isArray(value)
      ? value.filter((entry) => entry != null
          && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length
      : value && typeof value === 'object'
        ? (Object.keys(value).length > 0 ? 1 : 0)
        : isCountableImportValue(value) ? 1 : 0;
    if (count > 0) noteUnsupported(result, `Passky ${section} (not imported)`, count);
  }
  if (parsed.passwords != null && !Array.isArray(parsed.passwords)) {
    skipImportItem(result);
    noteUnsupported(result, 'Passky passwords (not a list; entries not imported)');
  }
  const list = Array.isArray(parsed.passwords) ? parsed.passwords : [];
  for (const p of list) {
    if (!isPlainImportRecord(p)) {
      skipImportItem(result);
      noteUnsupported(result, 'Passky password entries (not an object; not imported)');
      continue;
    }
    if (isDeletedOrArchivedImportItem(p)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(p.website, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(p.username);
    login.password = secretVal(p.password);
    const uri = normalizeUri(p.website);
    login.uris = uri ? [{ uri, match: null }] : null;
    noteNonStringUrlValue(result, cipher, 'website', p.website);
    cipher.notes = val(p.message);
    preserveUnknownJsonKeys(cipher, p,
      new Set(['website', 'username', 'password', 'message']), '', result);
    result.ciphers.push(cipher);
  }
  return result;
}

export function parsePsonoJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep115440 batch5: malformed document/sections/entries are
  // counted and named instead of vanishing or crashing.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupported(result, 'Psono document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as any;
  if (parsed.items != null && !Array.isArray(parsed.items)) {
    skipImportItem(result);
    noteUnsupported(result, 'Psono items (not a list; entries not imported)');
  }
  if (parsed.folders != null && !Array.isArray(parsed.folders)) {
    noteUnsupported(result, 'Psono folders (not a list; folders not imported)');
  }
  // deep120240 batchC L2: unknown top-level sections counted+named.
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (['items', 'folders'].includes(section)
      || ['version', 'exportedat', 'createdat', 'updatedat'].includes(section.toLowerCase())) continue;
    const count = Array.isArray(value)
      ? value.filter((entry) => entry != null
          && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length
      : value && typeof value === 'object'
        ? (Object.keys(value).length > 0 ? 1 : 0)
        : isCountableImportValue(value) ? 1 : 0;
    if (count > 0) noteUnsupported(result, `Psono ${section} (not imported)`, count);
  }

  function parseItem(item: any, folderName: string | null) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      skipImportItem(result);
      noteUnsupported(result, 'Psono entries (not an object; not imported)');
      return;
    }
    if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); return; }
    const type = txt(item.type);
    const cipher = makeLoginCipher();
    // deep122640 batch2 D-M2: the mapped set is narrowed to the
    // current type's own keys. The old all-types set silently
    // dropped misplaced fields (a website_password_password on
    // a note, totp_code on a bookmark, variables on a login);
    // those now ride as custom fields (secret-shaped hidden).
    const PSONO_MAPPED_BY_TYPE: Record<string, string[]> = {
      website_password: [
        'website_password_title', 'website_password_notes',
        'website_password_username', 'website_password_password',
        'website_password_url',
      ],
      application_password: [
        'application_password_title', 'application_password_notes',
        'application_password_username', 'application_password_password',
      ],
      totp: ['totp_title', 'totp_notes', 'totp_code'],
      bookmark: ['bookmark_title', 'bookmark_notes', 'bookmark_url'],
      note: ['note_title', 'note_notes'],
      environment_variables: [
        'environment_variables_title', 'environment_variables_notes',
        'environment_variables_variables', 'environment_variables',
        'variables',
      ],
    };
    const preservePsonoUnknown = (target: Record<string, unknown>) => {
      preserveUnknownJsonKeys(target, item,
        new Set(['type', ...(PSONO_MAPPED_BY_TYPE[type] || [])]), '', result);
    };
    if (type === 'website_password') {
      cipher.name = val(item.website_password_title, '--');
      cipher.notes = val(item.website_password_notes);
      const login = cipher.login as Record<string, unknown>;
      login.username = val(item.website_password_username);
      login.password = secretVal(item.website_password_password);
      const uri = normalizeUri(item.website_password_url);
      login.uris = uri ? [{ uri, match: null }] : null;
      noteNonStringUrlValue(result, cipher, 'website_password_url', item.website_password_url);
      preservePsonoUnknown(cipher);
      const idx = result.ciphers.push(cipher) - 1;
      if (folderName) addFolder(result, folderName, idx);
      return;
    }
    if (type === 'application_password') {
      cipher.name = val(item.application_password_title, '--');
      cipher.notes = val(item.application_password_notes);
      const login = cipher.login as Record<string, unknown>;
      login.username = val(item.application_password_username);
      login.password = secretVal(item.application_password_password);
      preservePsonoUnknown(cipher);
      const idx = result.ciphers.push(cipher) - 1;
      if (folderName) addFolder(result, folderName, idx);
      return;
    }
    if (type === 'totp') {
      cipher.name = val(item.totp_title, '--');
      cipher.notes = val(item.totp_notes);
      (cipher.login as Record<string, unknown>).totp = val(item.totp_code);
      preservePsonoUnknown(cipher);
      const idx = result.ciphers.push(cipher) - 1;
      if (folderName) addFolder(result, folderName, idx);
      return;
    }
    if (type === 'bookmark') {
      cipher.name = val(item.bookmark_title, '--');
      cipher.notes = val(item.bookmark_notes);
      const uri = normalizeUri(item.bookmark_url);
      (cipher.login as Record<string, unknown>).uris = uri ? [{ uri, match: null }] : null;
      noteNonStringUrlValue(result, cipher, 'bookmark_url', item.bookmark_url);
      preservePsonoUnknown(cipher);
      const idx = result.ciphers.push(cipher) - 1;
      if (folderName) addFolder(result, folderName, idx);
      return;
    }
    if (type === 'note' || type === 'environment_variables') {
      const secure = {
        type: 2,
        name: val(type === 'note' ? item.note_title : item.environment_variables_title, '--'),
        notes: val(type === 'note' ? item.note_notes : item.environment_variables_notes),
        favorite: false,
        reprompt: 0,
        key: null,
        login: null,
        card: null,
        identity: null,
        secureNote: { type: 0 },
        fields: [],
        passwordHistory: null,
        sshKey: null,
      } as Record<string, unknown>;
      if (type === 'environment_variables') {
        // deep37440: only title/notes were kept; the variables
        // themselves — the entire point of the entry — were dropped.
        // Accept the array-of-{key,value}, object-map and
        // KEY=value-text shapes and preserve each variable as a
        // hidden custom field.
        // deep125040 D3: every alias source is read, not just
        // the first present one — a second alias carrying
        // different variables was shadowed and dropped (all
        // three spellings are in the mapped set). Identical
        // repeats dedupe in processKvp; distinct values survive
        // as hidden fields.
        const varSources = [
          item.environment_variables_variables,
          item.environment_variables,
          item.variables,
        ].filter((source) => source !== null && source !== undefined);
        const putVar = (key: unknown, value: unknown) => {
          const name = txt(key);
          if (!name || value === null || value === undefined) return;
          const text = typeof value === 'string' ? value : safeImportStringify(value);
          if (text === null) {
            noteUnsupported(result,
              'Psono environment variable (too deeply nested; not imported)');
            return;
          }
          processKvp(secure, name, text, true);
        };
        for (const vars of varSources) {
          if (Array.isArray(vars)) {
            for (const entry of vars) {
              if (entry && typeof entry === 'object') {
                // deep125040 D3: alias spellings inside an entry
                // (key/name/variable, value/val) — distinct
                // second values are preserved, not shadowed.
                const names = [...new Set(
                  [entry.key, entry.name, entry.variable].map((n) => txt(n)).filter(Boolean))];
                const values = [entry.value, entry.val]
                  .filter((v) => v !== null && v !== undefined);
                if (names.length && values.length) {
                  putVar(names[0], values[0]);
                  for (const extraName of names.slice(1)) putVar(extraName, values[0]);
                  for (const extraValue of values.slice(1)) {
                    if (extraValue !== values[0]) putVar(names[0], extraValue);
                  }
                }
              } else if (typeof entry === 'string') {
                const eq = entry.indexOf('=');
                if (eq > 0) putVar(entry.slice(0, eq), entry.slice(eq + 1));
                else if (txt(entry)) processKvp(secure, 'environment variable', entry, true);
              } else if (entry !== null && entry !== undefined) {
                // CodeQL #170: string entries took the branch
                // above; a remaining non-null scalar is kept as
                // its string form instead of being dropped.
                processKvp(secure, 'environment variable', String(entry), true);
              }
            }
          } else if (vars && typeof vars === 'object') {
            for (const [key, value] of Object.entries(vars)) putVar(key, value);
          } else if (typeof vars === 'string' && txt(vars)) {
            for (const line of vars.split(/\r?\n/)) {
              const eq = line.indexOf('=');
              if (eq > 0) putVar(line.slice(0, eq), line.slice(eq + 1));
              else if (txt(line)) processKvp(secure, 'environment variable', line, true);
            }
          } else if (vars !== '') {
            processKvp(secure, 'environment variable', String(vars), true);
          }
        }
      }
      preservePsonoUnknown(secure);
      const idx = result.ciphers.push(secure) - 1;
      if (folderName) addFolder(result, folderName, idx);
      return;
    }
    skipImportItem(result);
    noteUnsupported(result,
      `Psono entry type "${type || '(blank)'}" (not imported)`);
  }

  function walkFolders(folders: any[], parent: string | null, depth = 0) {
    // deep125040 D1: same 100-level cap as KeePass XML groups —
    // a folder tree nested thousands deep overflowed the stack.
    if (depth > 100) {
      throw new Error('Psono folders are nested too deeply (over 100 levels); no items were imported from this file.');
    }
    for (const f of folders || []) {
      if (!f || typeof f !== 'object' || Array.isArray(f)) {
        skipImportItem(result);
        noteUnsupported(result, 'Psono folders (not an object; not imported)');
        continue;
      }
      // deep120240 batchC L2: folder keys past name/items/folders
      // have no item to land on; count and name them.
      for (const [key, value] of Object.entries(f)) {
        if (['name', 'items', 'folders', 'id', 'uuid'].includes(key)) continue;
        if (!isCountableImportValue(value)) continue;
        if (Array.isArray(value) && !value.length) continue;
        if (isPlainImportRecord(value) && !Object.keys(value).length) continue;
        noteUnsupported(result, `Psono folder field "${key}" (not imported)`);
      }
      const name = parent ? `${parent}/${txt(f.name)}` : txt(f.name);
      // deep55440 E3: an explicitly declared folder with no items
      // (and no populated subfolder) is recreated empty.
      if (txt(f.name)) ensureImportFolder(result, name);
      if (f.items != null && !Array.isArray(f.items)) {
        skipImportItem(result);
        noteUnsupported(result, 'Psono folder items (not a list; entries not imported)');
      }
      for (const item of Array.isArray(f.items) ? f.items : []) parseItem(item, name);
      if (f.folders != null && !Array.isArray(f.folders)) {
        noteUnsupported(result, 'Psono subfolders (not a list; folders not imported)');
      }
      if (Array.isArray(f.folders)) walkFolders(f.folders, name, depth + 1);
    }
  }

  for (const item of Array.isArray(parsed.items) ? parsed.items : []) parseItem(item, null);
  walkFolders(Array.isArray(parsed.folders) ? parsed.folders : [], null);
  return result;
}

export function parsePasswordBossJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep55440 E7: non-object document / non-array sections /
  // non-object entries are counted and named, never a clean empty
  // import or a crash.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupported(result, 'PasswordBoss document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { folders?: unknown; items?: unknown };
  // deep120240 batchC L2: unknown top-level sections counted+named.
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (['folders', 'items'].includes(section)
      || ['version', 'exportedat', 'createdat', 'updatedat'].includes(section.toLowerCase())) continue;
    const count = Array.isArray(value)
      ? value.filter((entry) => entry != null
          && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length
      : value && typeof value === 'object'
        ? (Object.keys(value).length > 0 ? 1 : 0)
        : isCountableImportValue(value) ? 1 : 0;
    if (count > 0) noteUnsupported(result, `PasswordBoss ${section} (not imported)`, count);
  }
  if (parsed.folders != null && !Array.isArray(parsed.folders)) {
    noteUnsupported(result, 'PasswordBoss folders (not a list; folders not imported)');
  }
  if (parsed.items != null && !Array.isArray(parsed.items)) {
    skipImportItem(result);
    noteUnsupported(result, 'PasswordBoss items (not a list; items not imported)');
  }
  const folderNameById = new Map<string, string>();
  for (const f of Array.isArray(parsed.folders) ? parsed.folders : []) {
    if (!isPlainImportRecord(f) || !txt(f.name)) { skipImportItem(result); continue; }
    if (f.id) {
      // deep122640 batch2: a repeated folder id with a different
      // name silently re-pointed every item; count+name it.
      const existingName = folderNameById.get(String(f.id));
      if (existingName && existingName !== String(f.name)) {
        noteUnsupported(result,
          'PasswordBoss duplicate folder ids (items filed under the last name)');
      }
      folderNameById.set(String(f.id), String(f.name));
    }
    // deep55440 E3: explicitly declared folders are recreated
    // even when no item references them.
    ensureImportFolder(result, f.name);
  }
  for (const item of Array.isArray(parsed.items) ? parsed.items : []) {
    if (!isPlainImportRecord(item)) { skipImportItem(result); continue; }
    if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
    if (item.identifiers != null && !isPlainImportRecord(item.identifiers)) {
      noteUnsupported(result, 'PasswordBoss identifiers (not an object; fields not imported)');
    }
    const ids = (isPlainImportRecord(item.identifiers) ? item.identifiers : {}) as any;
    const isCard = txt(item?.type) === 'CreditCard';
    // deep115440 batch5: card expiry was never read (expMonth/
    // expYear stayed null). Accept the identifier spellings
    // exports use; an unparseable value is preserved raw below.
    const expiryRaw = txt(ids.expiry ?? ids.expirationDate ?? ids.expiryDate
      ?? ids.expDate ?? ids.validThru ?? ids.valid_thru);
    const expiryMatch = expiryRaw.match(/^(\d{1,2})\s*[/\-]\s*(\d{2}|\d{4})$/) 
      || expiryRaw.match(/^(\d{4})\s*[/\-]\s*(\d{1,2})$/);
    const expiryYearFirst = !!expiryMatch && expiryMatch[1].length === 4;
    const expiryMonth = expiryMatch
      ? validCardMonth(expiryYearFirst ? expiryMatch[2] : expiryMatch[1]) : null;
    const expiryYear = expiryMatch && expiryMonth
      ? ((expiryYearFirst ? expiryMatch[1] : expiryMatch[2]).length === 2
          ? `20${expiryYearFirst ? expiryMatch[1] : expiryMatch[2]}`
          : (expiryYearFirst ? expiryMatch[1] : expiryMatch[2]))
      : null;
    const separateMonth = validCardMonth(ids.expMonth ?? ids.expiryMonth);
    const separateYear = txt(ids.expYear ?? ids.expiryYear);
    const base = isCard
      ? {
          type: 3,
          name: val(item?.name, '--'),
          notes: val(ids.notes),
          favorite: false,
          reprompt: 0,
          key: null,
          login: null,
          card: {
            number: val(ids.cardNumber),
            cardholderName: val(ids.nameOnCard),
            code: val(ids.security_code),
            brand: cardBrand(val(ids.cardNumber)),
            expMonth: expiryMonth ?? separateMonth,
            expYear: expiryYear ?? (separateYear
              ? (separateYear.length === 2 ? `20${separateYear}` : separateYear)
              : null),
          },
          identity: null,
          secureNote: null,
          fields: [],
          passwordHistory: null,
          sshKey: null,
        }
      : makeLoginCipher();
    if (!isCard) {
      base.name = val(item?.name, '--');
      base.notes = val(ids.notes);
      const login = base.login as Record<string, unknown>;
      login.username = val(ids.username, val(ids.email));
      // deep55440 E5: the second distinct alias value (email when
      // username took the slot, ids.url when login_url did) is
      // preserved as a custom field instead of being dropped.
      if (txt(ids.username) && txt(ids.email) && txt(ids.email) !== txt(ids.username)) {
        processKvp(base as Record<string, unknown>, 'email', String(ids.email), false);
      }
      login.password = secretVal(ids.password);
      login.totp = val(ids.totp);
      const uri = normalizeUri(txt(item?.login_url) ? item.login_url : ids.url);
      login.uris = uri ? [{ uri, match: null }] : null;
      noteNonStringUrlValue(result, base as Record<string, unknown>, 'login_url', item?.login_url);
      noteNonStringUrlValue(result, base as Record<string, unknown>, 'url', ids.url);
      if (txt(item?.login_url) && txt(ids.url)
        && normalizeUri(ids.url) !== normalizeUri(item.login_url)) {
        processKvp(base as Record<string, unknown>, 'url', String(ids.url), false);
      }
      // Card identifiers riding on a login item have no native
      // slot; preserve them (code hidden) instead of dropping.
      if (txt(ids.cardNumber)) {
        processKvp(base as Record<string, unknown>, 'cardNumber', String(ids.cardNumber), true);
      }
      if (txt(ids.security_code)) {
        processKvp(base as Record<string, unknown>, 'security_code', String(ids.security_code), true);
      }
    } else {
      // Login identifiers riding on a card item, same rule.
      if (txt(ids.username)) processKvp(base as Record<string, unknown>, 'username', String(ids.username), false);
      if (txt(ids.email) && txt(ids.email) !== txt(ids.username)) {
        processKvp(base as Record<string, unknown>, 'email', String(ids.email), false);
      }
      if (ids.password) processKvp(base as Record<string, unknown>, 'password', String(ids.password), true);
      if (txt(ids.totp)) processKvp(base as Record<string, unknown>, 'totp', String(ids.totp), true);
      const cardUrl = txt(item?.login_url) || txt(ids.url);
      if (cardUrl) processKvp(base as Record<string, unknown>, 'url', cardUrl, false);
      noteNonStringUrlValue(result, base as Record<string, unknown>, 'login_url', item?.login_url);
      noteNonStringUrlValue(result, base as Record<string, unknown>, 'url', ids.url);
      if (txt(item?.login_url) && txt(ids.url)
        && normalizeUri(ids.url) !== normalizeUri(item.login_url)) {
        processKvp(base as Record<string, unknown>, 'url', String(ids.url), false);
      }
    }
    if (expiryRaw && (!isCard || !expiryMonth)) {
      processKvp(base as Record<string, unknown>, 'expiry', expiryRaw, false);
    }
    // deep125040 D3: expiry alias spellings past the first
    // present one (expirationDate beside a different expiry,
    // expiryMonth beside expMonth, ...) were shadowed — all are
    // in the mapped set below. Distinct second values survive
    // as custom fields under their own spelling; a separate
    // month/year that disagrees with the combined expiry does
    // too.
    {
      const expiryAliases = ['expiry', 'expirationDate', 'expiryDate', 'expDate', 'validThru', 'valid_thru']
        .map((key) => [key, txt(ids[key])] as [string, string])
        .filter(([, value]) => !!value);
      for (const [key, value] of expiryAliases.slice(1)) {
        if (value !== expiryAliases[0][1]) {
          processKvp(base as Record<string, unknown>, key, value, false);
        }
      }
      const monthAliases = ['expMonth', 'expiryMonth']
        .map((key) => [key, txt(ids[key])] as [string, string])
        .filter(([, value]) => !!value);
      for (const [key, value] of monthAliases.slice(1)) {
        if (validCardMonth(value) !== validCardMonth(monthAliases[0][1])) {
          processKvp(base as Record<string, unknown>, key, value, false);
        }
      }
      if (isCard && expiryMonth && separateMonth && separateMonth !== expiryMonth
        && monthAliases.length) {
        processKvp(base as Record<string, unknown>, monthAliases[0][0],
          monthAliases[0][1], false);
      }
      const yearAliases = ['expYear', 'expiryYear']
        .map((key) => [key, txt(ids[key])] as [string, string])
        .filter(([, value]) => !!value);
      const normYear = (value: string) => (value.length === 2 ? `20${value}` : value);
      for (const [key, value] of yearAliases.slice(1)) {
        if (normYear(value) !== normYear(yearAliases[0][1])) {
          processKvp(base as Record<string, unknown>, key, value, false);
        }
      }
      if (isCard && expiryYear && separateYear && normYear(separateYear) !== expiryYear
        && yearAliases.length) {
        processKvp(base as Record<string, unknown>, yearAliases[0][0],
          yearAliases[0][1], false);
      }
      // A non-card item has no native expiry slot for the
      // separate month/year either; preserve them.
      if (!isCard) {
        for (const [key, value] of [...monthAliases, ...yearAliases]) {
          processKvp(base as Record<string, unknown>, key, value, false);
        }
      }
    }
    if (ids.custom_fields != null && !Array.isArray(ids.custom_fields)) {
      noteUnsupported(result, 'PasswordBoss custom_fields (not a list; fields not imported)');
    }
    if (Array.isArray(ids.custom_fields)) {
      for (const cf of ids.custom_fields) processKvp(base as Record<string, unknown>, cf?.name || '', cf?.value || '', false);
    }
    // deep120240 batchC L2: unmapped item/identifier keys are
    // preserved as custom fields instead of vanishing.
    preserveUnknownJsonKeys(base as Record<string, unknown>, item,
      new Set(['name', 'type', 'identifiers', 'login_url', 'folder']), '', result);
    preserveUnknownJsonKeys(base as Record<string, unknown>, ids, new Set([
      'notes', 'username', 'email', 'password', 'totp', 'url',
      'cardNumber', 'nameOnCard', 'security_code', 'custom_fields',
      'expiry', 'expirationDate', 'expiryDate', 'expDate',
      'validThru', 'valid_thru', 'expMonth', 'expiryMonth',
      'expYear', 'expiryYear',
    ]), '', result);
    // deep122640 batch2: an unrecognized item type imported as a
    // login with the type discarded; preserve + count it.
    const itemType = txt(item?.type);
    if (itemType && !isCard
      && !['login', 'password', 'website', 'general'].includes(itemType.toLowerCase())) {
      processKvp(base as Record<string, unknown>, 'type', itemType, false);
      noteUnsupported(result,
        `PasswordBoss item type "${itemType}" (imported as a login, type preserved as a custom field)`);
    }
    const idx = result.ciphers.push(base as Record<string, unknown>) - 1;
    const folderId = item?.folder;
    if (folderId && folderNameById.has(String(folderId))) {
      addFolder(result, folderNameById.get(String(folderId)) || '', idx);
    } else if (folderId != null && txt(folderId) !== '') {
      // deep122640 batch2: an unknown folder reference used to
      // import the item unfiled with no warning. Preserve the
      // reference as a field and count the lost relationship.
      processKvp(base as Record<string, unknown>, 'folder', String(folderId), false);
      result.skippedRelationshipCount = (result.skippedRelationshipCount || 0) + 1;
      noteUnsupported(result,
        'PasswordBoss items referencing an unknown folder (reference preserved as a custom field)');
    }
  }
  return result;
}
