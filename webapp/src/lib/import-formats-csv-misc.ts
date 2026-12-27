import type { CiphersImportPayload } from '@/lib/api/vault';
import {
  addFolder,
  cardBrand,
  convertToNoteIfNeeded,
  isCountableImportValue,
  isDeletedOrArchivedImportItem,
  makeLoginCipher,
  nameFromUrl,
  normalizeUri,
  noteNonStringUrlValue,
  parseCsv,
  parseCsvRows,
  preserveAdditionalGroupings,
  preserveUnmappedColumns,
  preserveUnknownJsonKeys,
  processKvp,
  safeImportStringify,
  secretVal,
  setLoginPassword,
  skipImportItem,
  txt,
  val,
  validCardMonth,
} from '@/lib/import-format-shared';

// deep37440: data preserved in a degraded shape (custom field instead
// of its native slot, or an entry shape this importer cannot fully
// represent) is counted and named so the import summary warns instead
// of reporting a clean migration.
function noteUnsupported(result: CiphersImportPayload, label: string, count = 1): void {
  if (count <= 0) return;
  result.unsupportedSectionCount = (result.unsupportedSectionCount || 0) + count;
  result.unsupportedSections = [...new Set([...(result.unsupportedSections || []), label])];
}

export function parseArcCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(nameFromUrl(row.url), '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.username);
    login.password = secretVal(row.password);
    const uri = normalizeUri(row.url || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    cipher.notes = val(row.note);
    preserveUnmappedColumns(cipher, row, new Set(['url', 'username', 'password', 'note']));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseAscendoCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsvRows(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (row.length < 2) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row[0], '--');
    // Layout is name, (field, value)*, notes — an even column count.
    // An odd count (notes column omitted, or a dangling field) used
    // to discard every field pair; parse the complete pairs that are
    // present, keep the last pair's value as its field value, and
    // count the row as degraded instead of losing the credentials.
    const oddColumns = row.length > 2 && row.length % 2 === 1;
    cipher.notes = oddColumns ? null : val(row[row.length - 1]);
    if (oddColumns) noteUnsupported(result, 'Ascendo rows with an odd column count (fields preserved, notes column missing)');
    if (row.length > 2) {
      const pairEnd = oddColumns ? row.length - 1 : row.length - 2;
      for (let i = 0; i < pairEnd; i += 2) {
        const field = txt(row[i + 1]);
        const rawFieldValue = row[i + 2] ?? '';
        const fieldValue = txt(rawFieldValue);
        if (!rawFieldValue) continue;
        const low = field.toLowerCase();
        const login = cipher.login as Record<string, unknown>;
        if (['password', 'pass', 'passwd'].includes(low)) {
          setLoginPassword(cipher, field, rawFieldValue);
        }
        else if (!fieldValue) continue;
        else if (!txt(login.username) && ['username', 'user', 'email', 'login', 'id'].includes(low)) login.username = fieldValue;
        else if ((!Array.isArray(login.uris) || !login.uris.length) && ['url', 'uri', 'website', 'web site', 'host', 'hostname'].includes(low)) {
          const uri = normalizeUri(fieldValue);
          login.uris = uri ? [{ uri, match: null }] : null;
        } else processKvp(cipher, field, rawFieldValue, false);
      }
    }
    convertToNoteIfNeeded(cipher);
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseBlackberryCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    // 'list' rows are grouping definitions, not entries — but they
    // were dropped uncounted, so a file of only lists reported a
    // clean empty import. Count them as skipped.
    if (txt(row.grouping) === 'list') { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.favorite = txt(row.fav) === '1';
    cipher.name = val(row.name, '--');
    cipher.notes = val(row.extra);
    if (txt(row.grouping) !== 'note') {
      const login = cipher.login as Record<string, unknown>;
      const uri = normalizeUri(row.url || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      login.password = secretVal(row.password);
      login.username = val(row.username);
    } else {
      // deep115440 batch5: a note row's login columns have no
      // native slot; preserve them as custom fields (password
      // hidden) instead of dropping them.
      if (txt(row.username)) processKvp(cipher, 'username', row.username, false);
      if (row.password) processKvp(cipher, 'password', row.password, true);
      if (txt(row.url)) processKvp(cipher, 'url', row.url, false);
    }
    preserveUnmappedColumns(cipher, row,
      new Set(['name', 'extra', 'fav', 'grouping', 'url', 'username', 'password']));
    convertToNoteIfNeeded(cipher);
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseBlurCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const label = txt(row.label) === 'null' ? '' : txt(row.label);
    const cipher = makeLoginCipher();
    cipher.name = val(label, val(nameFromUrl(row.domain), '--'));
    const login = cipher.login as Record<string, unknown>;
    const uri = normalizeUri(row.domain || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    login.password = secretVal(row.password);
    if (!txt(row.email) && txt(row.username)) login.username = val(row.username);
    else {
      login.username = val(row.email);
      cipher.notes = val(row.username);
    }
    preserveUnmappedColumns(cipher, row,
      new Set(['label', 'domain', 'password', 'email', 'username']));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseButtercupCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const official = new Set(['!group_id', '!group_name', '!type', 'title', 'username', 'password', 'url', 'note', 'id']);
  // deep37440: !type was ignored and every entry imported as a login,
  // so notes/cards/identities lost their type (and a note with no
  // credentials could still carry username/password columns that
  // vanished on conversion). Map the type, pull the type's native
  // slots out of the flattened columns, and preserve every leftover
  // column as a custom field.
  // deep55440 E5: alias columns for one slot (cardholdername /
  // cardholder / nameoncard, phone / phonenumber, ...) — the first
  // non-empty takes the slot and every further distinct value is
  // preserved as a custom field under its own column name instead
  // of being consumed and dropped.
  const column = (
    row: Record<string, string>, names: string[],
    cipher?: Record<string, unknown>
  ): string => {
    let chosen = '';
    for (const key of Object.keys(row)) {
      if (!names.includes(key.toLowerCase().replace(/[\s_-]+/g, '')) || !txt(row[key])) continue;
      if (!chosen) { chosen = row[key]; continue; }
      if (cipher && txt(row[key]) !== txt(chosen)) processKvp(cipher, key, row[key], false);
    }
    return chosen;
  };
  const consumed = (row: Record<string, string>, names: string[]): Set<string> => {
    const out = new Set<string>();
    for (const key of Object.keys(row)) {
      if (names.includes(key.toLowerCase().replace(/[\s_-]+/g, ''))) out.add(key);
    }
    return out;
  };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.title, '--');
    cipher.notes = val(row.note || row.Note || row.notes || row.Notes);
    // deep55440 E5: a second distinct note alias value survives
    // as a custom field (the notes slot keeps the first).
    for (const alias of ['note', 'Note', 'notes', 'Notes']) {
      if (txt(row[alias]) && txt(row[alias]) !== txt(cipher.notes)) {
        processKvp(cipher, alias, row[alias], false);
      }
    }
    const rawType = txt(row['!type']);
    const type = rawType.toLowerCase().replace(/[\s-]+/g, '_');
    let used = new Set<string>();
    if (type === 'note' || type === 'secure_note' || type === 'securenote') {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
    } else if (type === 'credit_card' || type === 'creditcard' || type === 'card') {
      const holderNames = ['cardholdername', 'cardholder', 'nameoncard'];
      const numberNames = ['cardnumber', 'number', 'ccnumber'];
      const codeNames = ['cvc', 'cvv', 'securitycode', 'code'];
      const expiryNames = ['expiry', 'expirydate', 'expiration', 'expirationdate', 'expdate'];
      const expiry = txt(column(row, expiryNames, cipher));
      const rawMatch = expiry.match(/^(\d{1,2})\s*[/\-]\s*(\d{2}|\d{4})$/) || expiry.match(/^(\d{4})\s*[/\-]\s*(\d{1,2})$/);
      const yearFirst = !!rawMatch && rawMatch[1].length === 4;
      // deep43440 E12: invalid month -> no native expiry, the raw
      // column stays unconsumed and is preserved as a field below.
      const m = rawMatch && validCardMonth(yearFirst ? rawMatch[2] : rawMatch[1])
        ? rawMatch : null;
      cipher.type = 3;
      cipher.login = null;
      cipher.card = {
        cardholderName: val(column(row, holderNames, cipher)),
        number: val(column(row, numberNames, cipher)),
        brand: cardBrand(val(column(row, numberNames))),
        code: val(column(row, codeNames, cipher)),
        expMonth: m ? String(Number(yearFirst ? m[2] : m[1])) : null,
        expYear: m ? ((yearFirst ? m[1] : m[2]).length === 2 ? `20${yearFirst ? m[1] : m[2]}` : (yearFirst ? m[1] : m[2])) : null,
      };
      used = new Set([...consumed(row, holderNames), ...consumed(row, numberNames),
        ...consumed(row, codeNames), ...(m ? consumed(row, expiryNames) : [])]);
    } else if (type === 'identity') {
      const slots: Array<[string, string[]]> = [
        ['firstName', ['firstname']],
        ['middleName', ['middlename']],
        ['lastName', ['lastname']],
        ['username', ['username']],
        ['email', ['email']],
        ['phone', ['phone', 'phonenumber']],
        ['company', ['company', 'organization']],
        ['address1', ['address1', 'address', 'streetaddress', 'street']],
        ['address2', ['address2']],
        ['city', ['city']],
        ['state', ['state', 'province']],
        ['postalCode', ['postalcode', 'zipcode', 'zip']],
        ['country', ['country']],
        ['ssn', ['ssn', 'socialsecuritynumber']],
        ['passportNumber', ['passportnumber', 'passport']],
        ['licenseNumber', ['licensenumber', 'driverslicense']],
      ];
      const identity: Record<string, unknown> = {};
      for (const [slot, names] of slots) {
        identity[slot] = val(column(row, names, cipher));
        for (const key of consumed(row, names)) used.add(key);
      }
      cipher.type = 4;
      cipher.login = null;
      cipher.identity = identity;
    } else {
      if (type && type !== 'login' && type !== 'password') {
        noteUnsupported(result, `Buttercup entry type "${rawType}" (imported as a login/note, type preserved as a custom field)`);
        processKvp(cipher, '!type', rawType, false);
      }
      const login = cipher.login as Record<string, unknown>;
      login.username = val(row.username);
      login.password = secretVal(row.password);
      const uri = normalizeUri(row.URL || row.url || row.Url || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      // deep55440 E5: second distinct URL alias preserved.
      for (const alias of ['URL', 'url', 'Url']) {
        if (txt(row[alias]) && normalizeUri(row[alias]) !== uri) {
          processKvp(cipher, alias, row[alias], false);
        }
      }
      convertToNoteIfNeeded(cipher);
    }
    if (Number(cipher.type) !== 1) {
      // Credentials flattened onto a non-login entry have no native
      // slot; keep them as custom fields instead of dropping them.
      if (txt(row.username) && ![...used].some((k) => k.toLowerCase() === 'username')) processKvp(cipher, 'username', row.username, false);
      if (row.password) processKvp(cipher, 'password', row.password, true);
      const rawUrl = row.URL || row.url || row.Url || '';
      if (txt(rawUrl)) processKvp(cipher, 'url', rawUrl, false);
    }
    for (const key of Object.keys(row)) {
      if (official.has(key.toLowerCase()) || used.has(key)) continue;
      processKvp(cipher, key, row[key], false);
    }
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row['!group_name'], idx);
  }
  return result;
}

export function parseCodebookCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.favorite = txt(row.Favorite).toLowerCase() === 'true';
    cipher.name = val(row.Entry, '--');
    cipher.notes = val(row.Note);
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.Username, val(row.Email));
    login.password = secretVal(row.Password);
    login.totp = val(row.TOTP);
    const uri = normalizeUri(row.Website || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    if (txt(row.Username)) processKvp(cipher, 'Email', row.Email || '', false);
    processKvp(cipher, 'Phone', row.Phone || '', false);
    processKvp(cipher, 'PIN', row.PIN || '', false);
    processKvp(cipher, 'Account', row.Account || '', false);
    processKvp(cipher, 'Date', row.Date || '', false);
    preserveUnmappedColumns(cipher, row, new Set([
      'Favorite', 'Entry', 'Note', 'Username', 'Email', 'Password',
      'TOTP', 'Website', 'Phone', 'PIN', 'Account', 'Date', 'Category',
    ]));
    convertToNoteIfNeeded(cipher);
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row.Category, idx);
  }
  return result;
}

export function parseEncryptrCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.Label, '--');
    cipher.notes = val(row.Notes);
    const text = val(row.Text);
    if (text) cipher.notes = txt(cipher.notes) ? `${txt(cipher.notes)}\n\n${text}` : text;
    const type = txt(row['Entry Type']);
    const preserveLoginColumns = () => {
      if (txt(row.Username)) processKvp(cipher, 'Username', row.Username, false);
      if (row.Password) processKvp(cipher, 'Password', row.Password, true);
      if (txt(row['Site URL'])) processKvp(cipher, 'Site URL', row['Site URL'], false);
    };
    const preserveCardColumns = () => {
      if (txt(row['Name on card'])) processKvp(cipher, 'Name on card', row['Name on card'], false);
      if (txt(row['Card Number'])) processKvp(cipher, 'Card Number', row['Card Number'], true);
      if (txt(row.Expiry)) processKvp(cipher, 'Expiry', row.Expiry, false);
      if (txt(row.CVV)) processKvp(cipher, 'CVV', row.CVV, true);
    };
    if (type === 'Password') {
      const login = cipher.login as Record<string, unknown>;
      login.username = val(row.Username);
      login.password = secretVal(row.Password);
      const uri = normalizeUri(row['Site URL'] || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      preserveCardColumns();
    } else if (type === 'Credit Card') {
      const expiry = txt(row.Expiry);
      let expMonth: string | null = null;
      let expYear: string | null = null;
      const parts = expiry.split('/');
      if (parts.length > 1 && validCardMonth(parts[0])) {
        expMonth = validCardMonth(parts[0]);
        const y = txt(parts[1]);
        expYear = y.length === 2 ? `20${y}` : y || null;
      }
      cipher.type = 3;
      cipher.login = null;
      cipher.card = {
        cardholderName: val(row['Name on card']),
        number: val(row['Card Number']),
        brand: cardBrand(val(row['Card Number'])),
        code: val(row.CVV),
        expMonth,
        expYear,
      };
      if (expiry && !expMonth) processKvp(cipher, 'Expiry', row.Expiry, false);
      preserveLoginColumns();
    } else {
      // deep37440: an unknown/blank entry type used to fall through
      // to a bare note, silently discarding its Username/Password/
      // Site URL (and card) columns. Keep the login natively when
      // login data is present, preserve card columns as fields, and
      // count the unrecognized type.
      noteUnsupported(result, `Encryptr entry type "${type || '(blank)'}" (login/card fields preserved)`);
      processKvp(cipher, 'Entry Type', type, false);
      const login = cipher.login as Record<string, unknown>;
      login.username = val(row.Username);
      login.password = secretVal(row.Password);
      const uri = normalizeUri(row['Site URL'] || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      preserveCardColumns();
    }
    preserveUnmappedColumns(cipher, row, new Set([
      'Label', 'Notes', 'Text', 'Entry Type', 'Username', 'Password',
      'Site URL', 'Name on card', 'Card Number', 'Expiry', 'CVV',
    ]));
    convertToNoteIfNeeded(cipher);
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseKeePassXCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const standardColumns = new Set(['Group', 'Title', 'Username', 'Password', 'URL', 'Notes', 'TOTP']);
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    if (!txt(row.Title)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.notes = val(row.Notes);
    cipher.name = val(row.Title, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.Username);
    login.password = secretVal(row.Password);
    login.totp = val(row.TOTP);
    const uri = normalizeUri(row.URL || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    for (const [key, value] of Object.entries(row)) {
      if (standardColumns.has(key)) continue;
      processKvp(cipher, key, value, false);
    }
    // deep43440 E13: any path segment named recycle bin/trash
    // (Root/Recycle Bin/Sub, Trash/Old, ...) is deleted content,
    // not only a trailing segment.
    const groupSegments = txt(row.Group).split(/[\\/]+/)
      .map((segment) => segment.trim().toLowerCase()).filter(Boolean);
    if (groupSegments.some((segment) => segment === 'recycle bin' || segment === 'trash')) {
      skipImportItem(result);
      continue;
    }
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, txt(row.Group).replace(/^Root\//, ''), idx);
  }
  return result;
}

export function parseKeePassCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    if (!txt(row.Account)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.Account, '--');
    cipher.notes = val(row.Comments);
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row['Login Name']);
    login.password = secretVal(row.Password);
    const uri = normalizeUri(row['Web Site'] || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    preserveUnmappedColumns(cipher, row,
      new Set(['Account', 'Comments', 'Login Name', 'Password', 'Web Site']));
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseLastPassCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const isSecureNote = txt(row.url) === 'http://sn';
    if (isSecureNote) {
      const noteCipher: Record<string, unknown> = {
        type: 2,
        name: val(row.name, '--'),
        notes: val(row.extra),
        favorite: txt(row.fav) === '1',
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
      // deep55440 E4: credential columns on a secure-note (sn)
      // row have no native slot; preserve them as custom fields,
      // password/TOTP hidden, instead of dropping them.
      if (txt(row.username)) processKvp(noteCipher, 'username', row.username, false);
      if (row.password) processKvp(noteCipher, 'password', row.password, true);
      if (txt(row.totp)) processKvp(noteCipher, 'totp', row.totp, true);
      // deep120240 batchC L2: unmapped columns ride as custom fields.
      preserveUnmappedColumns(noteCipher, row,
        new Set(['url', 'username', 'password', 'extra', 'name', 'grouping', 'fav', 'totp']));
      const idx = result.ciphers.push(noteCipher) - 1;
      addFolder(result, txt(row.grouping).replace(/[\x00-\x1F\x7F-\x9F]/g, ''), idx);
      continue;
    }
    const cipher = makeLoginCipher();
    cipher.name = val(row.name, '--');
    cipher.favorite = txt(row.fav) === '1';
    cipher.notes = val(row.extra);
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.username);
    login.password = secretVal(row.password);
    login.totp = val(row.totp);
    const uri = normalizeUri(row.url || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    preserveUnmappedColumns(cipher, row,
      new Set(['url', 'username', 'password', 'extra', 'name', 'grouping', 'fav', 'totp']));
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, txt(row.grouping).replace(/[\x00-\x1F\x7F-\x9F]/g, ''), idx);
  }
  return result;
}

export function parseDashlaneCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const keys = Object.keys(row);
    if (keys[0] === 'username') {
      const cipher = makeLoginCipher();
      cipher.name = val(row.title, '--');
      const login = cipher.login as Record<string, unknown>;
      // Dashlane credentials.csv is
      // username,username2,username3,title,password,note,url,category,otpSecret
      // (newer exports may name the grouping column "collections" and
      // the TOTP column otpUrl/totp). username2/username3 are alternate
      // logins for the same site: promote the first non-empty one when
      // username is blank, preserve the rest as custom fields instead
      // of silently dropping them.
      // deep122640 batch2: keep each alternate under its own
      // column name (filtering first mislabeled username3 as
      // username2 when username was blank).
      const usernameColumns = (['username', 'username2', 'username3'] as const)
        .map((column) => [column, txt(row[column])] as const)
        .filter(([, value]) => !!value);
      login.username = val(usernameColumns[0]?.[1]);
      for (const [column, extra] of usernameColumns.slice(1)) {
        if (extra !== usernameColumns[0][1]) processKvp(cipher, column, extra, false);
      }
      login.password = secretVal(row.password);
      login.totp = val(row.otpUrl || row.otpSecret || row.totp);
      // deep122640 batch2: distinct次选 TOTP alias values are
      // preserved hidden instead of losing to the first spelling.
      for (const column of ['otpUrl', 'otpSecret', 'totp'] as const) {
        if (txt(row[column]) && txt(row[column]) !== txt(login.totp)) {
          processKvp(cipher, column, row[column], true);
        }
      }
      const uri = normalizeUri(row.url || '');
      login.uris = uri ? [{ uri, match: null }] : null;
      cipher.notes = val(row.note);
      // deep43440 E14: category AND collections are groupings;
      // the次选 one is preserved + counted, and any other
      // unmapped column rides as a custom field.
      const mappedDashlane = new Set(['username', 'username2', 'username3',
        'title', 'password', 'note', 'url', 'category', 'collections',
        'otpSecret', 'otpUrl', 'totp']);
      for (const [key, value] of Object.entries(row)) {
        if (!mappedDashlane.has(key)) processKvp(cipher, key, value, false);
      }
      const idx = result.ciphers.push(cipher) - 1;
      const groupings = [...new Set([txt(row.category), txt(row.collections)].filter(Boolean))];
      if (groupings.length) addFolder(result, groupings[0], idx);
      preserveAdditionalGroupings(result, cipher, 'Additional collections', groupings.slice(1));
      continue;
    }
    if (keys[0] === 'title' && keys[1] === 'note') {
      const noteCipher: Record<string, unknown> = {
        type: 2,
        name: val(row.title, '--'),
        notes: val(row.note),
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
      for (const [key, value] of Object.entries(row)) {
        if (key !== 'title' && key !== 'note') processKvp(noteCipher, key, value, false);
      }
      result.ciphers.push(noteCipher);
      continue;
    }
    // deep115440 batch5: a row matching neither Dashlane shape is
    // counted and named, not just skipped.
    skipImportItem(result);
    noteUnsupported(result, 'Dashlane CSV rows with an unrecognized shape (not imported)');
  }
  return result;
}

export function parseDashlaneJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep115440 batch5: a non-object document is counted and
  // named instead of importing as a clean empty file.
  if (!parsedRaw || typeof parsedRaw !== 'object' || Array.isArray(parsedRaw)) {
    skipImportItem(result);
    noteUnsupported(result, 'Dashlane document (not an object; nothing imported)');
    return result;
  }
  const data = parsedRaw as Record<string, unknown>;
  // Dashlane exports carry more than logins (SECURENOTE, CREDITCARD,
  // IDENTITY, ADDRESS, ...). Only AUTHENTIFIANT is imported; every other
  // non-empty section is counted and named so the import summary warns
  // instead of silently discarding those entries. Scalar metadata fields
  // are not items and are ignored.
  for (const [section, value] of Object.entries(data || {})) {
    if (section === 'AUTHENTIFIANT') continue;
    let count = 0;
    if (Array.isArray(value)) {
      count = value.filter((entry) => entry && typeof entry === 'object' && Object.keys(entry as object).length > 0).length;
    } else if (value && typeof value === 'object' && Object.keys(value as object).length > 0) {
      count = 1;
    } else if (/^[A-Z][A-Z0-9_]*$/.test(section) && isCountableImportValue(value)) {
      // A section-shaped key carrying a scalar instead of a list is
      // malformed section data, not metadata: count it, don't drop it.
      count = 1;
    }
    if (count > 0) {
      result.unsupportedSectionCount = (result.unsupportedSectionCount || 0) + count;
      result.unsupportedSections = [...(result.unsupportedSections || []), section];
    }
  }
  const auth = data.AUTHENTIFIANT;
  // deep37440: a non-array AUTHENTIFIANT section (object/scalar from a
  // hand-edited or variant export) used to import zero items and
  // report clean success. Count it as skipped + named instead.
  if (auth !== undefined && auth !== null && !Array.isArray(auth)) {
    const hasContent = typeof auth === 'object'
      ? Object.keys(auth as object).length > 0
      : isCountableImportValue(auth);
    if (hasContent) {
      skipImportItem(result);
      noteUnsupported(result, 'AUTHENTIFIANT (not a list; entries not imported)');
    }
  }
  if (Array.isArray(auth)) {
    for (const item of auth) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        skipImportItem(result);
        noteUnsupported(result, 'Dashlane AUTHENTIFIANT entries (not an object; not imported)');
        continue;
      }
      if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
      const row = item as Record<string, unknown>;
      const cipher = makeLoginCipher();
      cipher.name = val(row.title, '--');
      const login = cipher.login as Record<string, unknown>;
      login.username = val(row.login, val(row.secondaryLogin, val(row.email)));
      if (txt(row.login) && txt(row.secondaryLogin) && txt(row.secondaryLogin) !== txt(row.login)) {
        processKvp(cipher, 'secondaryLogin', String(row.secondaryLogin), false);
      }
      if (txt(row.email) && txt(row.email) !== txt(login.username)) {
        processKvp(cipher, 'email', String(row.email), false);
      }
      setLoginPassword(cipher, 'password', row.password);
      // TOTP secret/URL and category were silently dropped: carry the
      // secret into login.totp and the category into a folder.
      login.totp = val(row.otpSecret ?? row.otpUrl ?? row.otp ?? row.totp);
      // deep122640 batch2: distinct次选 alias values preserved.
      for (const column of ['otpSecret', 'otpUrl', 'otp', 'totp'] as const) {
        if (txt(row[column]) && txt(row[column]) !== txt(login.totp)) {
          processKvp(cipher, column, String(row[column]), true);
        }
      }
      const uri = normalizeUri(txt(row.domain) ? row.domain : row.url);
      login.uris = uri ? [{ uri, match: null }] : null;
      noteNonStringUrlValue(result, cipher, 'domain', row.domain);
      noteNonStringUrlValue(result, cipher, 'url', row.url);
      if (txt(row.domain) && txt(row.url)
        && normalizeUri(row.url) !== uri) {
        processKvp(cipher, 'url', String(row.url), false);
      }
      cipher.notes = val(row.note);
      // deep120240 batchC L2: unmapped AUTHENTIFIANT keys are
      // preserved as custom fields instead of vanishing.
      preserveUnknownJsonKeys(cipher, row, new Set([
        'title', 'login', 'secondaryLogin', 'email', 'password',
        'otpSecret', 'otpUrl', 'otp', 'totp', 'domain', 'url',
        'note', 'category', 'collections',
      ]), '', result);
      const idx = result.ciphers.push(cipher) - 1;
      // Category + every collection are groupings; only the first
      // can become the folder. The rest are preserved as custom
      // fields and counted instead of keeping collections[0] only.
      const collectionName = (entry: unknown): string => {
        if (entry && typeof entry === 'object') {
          const record = entry as Record<string, unknown>;
          return txt(record.name ?? record.title ?? record.id);
        }
        return txt(entry);
      };
      if (row.collections != null && !Array.isArray(row.collections)
        && typeof row.collections !== 'string') {
        noteUnsupported(result, 'Dashlane collections (not a list; grouping preserved as a field)');
        processKvp(cipher, 'collections', safeImportStringify(row.collections) || '', false);
      }
      const groupings = [...new Set([
        txt(row.category),
        ...(Array.isArray(row.collections)
          ? row.collections.map(collectionName)
          : typeof row.collections === 'string'
            ? [collectionName(row.collections)]
            : []),
      ].filter(Boolean))];
      if (groupings.length) addFolder(result, groupings[0], idx);
      preserveAdditionalGroupings(result, cipher, 'Additional collections', groupings.slice(1));
    }
  }
  return result;
}

export function parseKeePassXml(textRaw: string): CiphersImportPayload {
  const doc = new DOMParser().parseFromString(textRaw, 'application/xml');
  if (doc.querySelector('parsererror')) throw new Error('Invalid XML file');
  const rootGroup = doc.querySelector('KeePassFile > Root > Group');
  if (!rootGroup) throw new Error('Invalid KeePass XML structure');
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // Entries in the Recycle Bin group are deleted entries; importing
  // them as normal items would resurrect them. The bin is identified
  // by the UUID KeePass records in Meta (name alone could be a user
  // folder). DeletedObjects/history are counted by the dispatcher.
  const recycleBinUuid = txt(doc.querySelector('KeePassFile > Meta > RecycleBinUUID')?.textContent);
  // deep122640 batch2: extra top-level content (elements beside
  // Meta/Root, or beside Group/DeletedObjects inside Root) was
  // ignored silently; count and name each non-empty one. Known
  // Meta bookkeeping (Generator, dates, ...) is not charged.
  const countExtraTopLevel = (parent: Element | null, known: string[], label: string) => {
    if (!parent) return;
    for (const child of Array.from(parent.children)) {
      if (known.includes(child.tagName)) continue;
      if (!txt(child.textContent) && !child.children.length) continue;
      noteUnsupported(result, `KeePass ${label} element "${child.tagName}" (not imported)`);
    }
  };
  countExtraTopLevel(doc.querySelector('KeePassFile'), ['Meta', 'Root'], 'top-level');
  countExtraTopLevel(doc.querySelector('KeePassFile > Root'),
    ['Group', 'DeletedObjects'], 'Root');

  // deep115440 batch8: direct children only, by tag name. The old
  // querySelectorAll descendant scan re-walked the whole subtree
  // for every group/entry/string, so a deeply nested or simply
  // large KeePass file cost quadratic time before importing
  // anything; children filtering is linear in the direct fan-out.
  function qd(parent: Element, tagName: string): Element[] {
    return Array.from(parent.children).filter((x) => x.tagName === tagName);
  }

  function ensureFolder(path: string): number {
    let i = result.folders.findIndex((f) => f.name === path);
    if (i < 0) {
      i = result.folders.length;
      result.folders.push({ name: path });
    }
    return i;
  }

  function walk(group: Element, isRoot: boolean, prefix: string, inRecycleBin = false, depth = 0): void {
    // deep115440 batch8: group nesting is recursive; a crafted
    // file nested thousands of groups deep overflowed the stack
    // (and real KeePass trees are nowhere near this). Refuse
    // loudly instead of crashing or silently dropping the tail.
    if (depth > 100) {
      throw new Error('KeePass XML groups are nested too deeply (over 100 levels); no items were imported from this file.');
    }
    const groupUuid = txt(group.querySelector(':scope > UUID')?.textContent);
    const isRecycleBin = inRecycleBin || (!!recycleBinUuid && groupUuid === recycleBinUuid);
    let current = prefix;
    let folder = -1;
    if (!isRoot && !isRecycleBin) {
      const name = txt(qd(group, 'Name')[0]?.textContent) || '-';
      current = current ? `${current}/${name}` : name;
      folder = ensureFolder(current);
    }
    // deep120240 batchC L6: group-level CustomData has no item to
    // land on; count and name it instead of dropping it silently.
    for (const customData of qd(group, 'CustomData')) {
      // deep122640 batch2: KeePassXC writes CustomData entries
      // as <Item> as well as <String>; both shapes count.
      const count = [...qd(customData, 'String'), ...qd(customData, 'Item')]
        .filter((str) => (qd(str, 'Value')[0]?.textContent ?? '') !== '').length;
      if (count) {
        noteUnsupported(result, 'KeePass group CustomData (not imported)', count);
      }
    }
    // Group expiry likewise cannot be carried; count it when set.
    for (const times of qd(group, 'Times')) {
      const expires = txt(qd(times, 'Expires')[0]?.textContent).toLowerCase();
      const expiryTime = txt(qd(times, 'ExpiryTime')[0]?.textContent);
      if (expiryTime && ['true', '1'].includes(expires)) {
        noteUnsupported(result, 'KeePass group expiry (not imported)');
      }
    }
    for (const entry of qd(group, 'Entry')) {
      if (isRecycleBin) { skipImportItem(result); continue; }
      const cipher = makeLoginCipher();
      // deep37440: a repeated standard field (second Title/UserName/
      // URL/otp) used to overwrite the first value silently. The
      // first occurrence takes the native slot; repeats are preserved
      // as custom fields. Notes append and Password already kept
      // extras via setLoginPassword.
      const seenStandard = new Set<string>();
      for (const s of qd(entry, 'String')) {
        const key = txt(qd(s, 'Key')[0]?.textContent);
        const valueNode = qd(s, 'Value')[0];
        const rawValue = valueNode?.textContent ?? '';
        const value = txt(rawValue);
        if (!rawValue) continue;
        const login = cipher.login as Record<string, unknown>;
        const hidden = ['True', 'true', '1'].includes(valueNode?.getAttribute('ProtectInMemory') || '')
          || ['True', 'true', '1'].includes(valueNode?.getAttribute('Protected') || '');
        if (['Title', 'UserName', 'URL', 'otp'].includes(key) && seenStandard.has(key)) {
          if (value) processKvp(cipher, key, rawValue, hidden || key === 'otp');
          continue;
        }
        if (key === 'Password') setLoginPassword(cipher, key, rawValue);
        else if (!value) continue;
        else if (key === 'Title') { cipher.name = value; seenStandard.add(key); }
        else if (key === 'UserName') { login.username = value; seenStandard.add(key); }
        else if (key === 'URL') {
          const uri = normalizeUri(value);
          login.uris = uri ? [{ uri, match: null }] : null;
          seenStandard.add(key);
        } else if (key === 'otp') { login.totp = value.replace('key=', ''); seenStandard.add(key); }
        else if (key === 'Notes') cipher.notes = `${txt(cipher.notes)}${txt(cipher.notes) ? '\n' : ''}${value}`;
        else processKvp(cipher, key, rawValue, hidden);
      }
      // Entry-level elements with no native slot were dropped
      // uncounted: Tags and CustomData values are preserved as
      // custom fields; AutoType/Binaries cannot be carried and are
      // counted. (UUID/Times/IconID are metadata; History and
      // DeletedObjects are counted by the dispatcher.)
      for (const tagsNode of qd(entry, 'Tags')) {
        const tags = txt(tagsNode.textContent);
        if (!tags) continue;
        processKvp(cipher, 'Tags', tags, false);
        noteUnsupported(result, 'KeePass Tags (preserved as a custom field)');
      }
      for (const customData of qd(entry, 'CustomData')) {
        let preserved = 0;
        // deep122640 batch2: <Item> shape (KeePassXC) beside
        // <String>, and ProtectInMemory/Protected values stay
        // hidden custom fields instead of rendering in plaintext.
        for (const s of [...qd(customData, 'String'), ...qd(customData, 'Item')]) {
          const key = txt(qd(s, 'Key')[0]?.textContent);
          const valueNode = qd(s, 'Value')[0];
          const rawValue = valueNode?.textContent ?? '';
          if (!rawValue) continue;
          const hidden = ['True', 'true', '1'].includes(valueNode?.getAttribute('ProtectInMemory') || '')
            || ['True', 'true', '1'].includes(valueNode?.getAttribute('Protected') || '');
          if (processKvp(cipher, key || 'CustomData', rawValue, hidden)) preserved += 1;
        }
        if (preserved) noteUnsupported(result, 'KeePass CustomData (preserved as custom fields)', preserved);
      }
      if (qd(entry, 'AutoType').length) {
        noteUnsupported(result, 'KeePass AutoType (not imported)');
      }
      // deep55440 E9: entry binaries are warned about once, here,
      // as a named unsupported section (neutral wording, existing
      // summary key). The dispatcher no longer also counts them
      // as dropped attachments, which double-reported the files
      // and claimed the format cannot carry them.
      for (const binaries of qd(entry, 'Binaries')) {
        const count = qd(binaries, 'Binary').length;
        if (count) noteUnsupported(result, 'KeePass entry binaries (not imported)', count);
      }
      // deep120240 batchC L6: an entry expiry date has no native
      // slot; preserve it as a custom field and count it instead
      // of importing the entry as if it never expires.
      for (const times of qd(entry, 'Times')) {
        const expires = txt(qd(times, 'Expires')[0]?.textContent).toLowerCase();
        const expiryTime = txt(qd(times, 'ExpiryTime')[0]?.textContent);
        if (expiryTime && ['true', '1'].includes(expires)) {
          processKvp(cipher, 'ExpiryTime', expiryTime, false);
          noteUnsupported(result, 'KeePass entry expiry (preserved as a custom field)');
        }
      }
      const idx = result.ciphers.push(cipher) - 1;
      if (!isRoot && folder >= 0) result.folderRelationships.push({ key: idx, value: folder });
    }
    for (const child of qd(group, 'Group')) walk(child, false, current, isRecycleBin, depth + 1);
  }

  walk(rootGroup, true, '');
  // deep122640 batch2: additional Root-level groups were never
  // walked; import them as named folders instead of dropping
  // their entries silently.
  const rootElement = doc.querySelector('KeePassFile > Root');
  if (rootElement) {
    for (const extraGroup of qd(rootElement, 'Group')) {
      if (extraGroup !== rootGroup) walk(extraGroup, false, '');
    }
  }
  return result;
}
