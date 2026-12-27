import type { CiphersImportPayload } from '@/lib/api/vault';
import {
  addFolder,
  ensureImportFolder,
  addLoginUri,
  cardBrand,
  convertToNoteIfNeeded,
  extractTotpValue,
  isDeletedOrArchivedImportItem,
  isPlainImportRecord,
  noteUnsupportedSection,
  isTotpFieldName,
  makeLoginCipher,
  normalizeUri,
  noteDroppedHistory,
  parseCardExpiry,
  parseCsv,
  parseEpochMaybe,
  preserveAdditionalGroupings,
  processKvp,
  secretVal,
  setLoginPassword,
  skipImportItem,
  setLoginUris,
  txt,
  val,
} from '@/lib/import-format-shared';

// deep37440: preserved-but-degraded data is counted and named so the
// import summary warns instead of reporting a clean migration.
function noteUnsupported(result: CiphersImportPayload, label: string, count = 1): void {
  if (count <= 0) return;
  result.unsupportedSectionCount = (result.unsupportedSectionCount || 0) + count;
  result.unsupportedSections = [...new Set([...(result.unsupportedSections || []), label])];
}

function onePasswordTypeHints(typeName: string): 1 | 2 | 3 | 4 {
  const t = txt(typeName).toLowerCase();
  if (t.includes('creditcard') || t.includes('credit card')) return 3;
  if (t.includes('identity')) return 4;
  if (t.includes('securenote') || t.includes('secure note')) return 2;
  return 1;
}

function onePasswordCategoryType(categoryUuid: string): 1 | 2 | 3 | 4 | 5 {
  const c = txt(categoryUuid);
  if (['002', '101'].includes(c)) return 3;
  if (['004', '103', '104', '105', '106', '107', '108'].includes(c)) return 4;
  if (['003', '100', '111', '113'].includes(c)) return 2;
  if (c === '114') return 5;
  return 1;
}

function onePasswordCsvFieldLabel(property: string): string {
  return txt(property)
    .toLowerCase()
    .replace(/^.*?:\s*/, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function isOnePasswordUriField(property: string): boolean {
  const label = onePasswordCsvFieldLabel(property);
  return ['url', 'urls', 'website', 'web site'].includes(label);
}

function isOnePasswordUsernameField(property: string): boolean {
  return ['username', 'user name', 'email', 'e-mail', 'login'].includes(onePasswordCsvFieldLabel(property));
}

function isOnePasswordPasswordField(property: string): boolean {
  return ['password', 'passphrase'].includes(onePasswordCsvFieldLabel(property));
}

function readOnePasswordFieldValue(rawValue: unknown): { value: string; kind: string; raw: unknown } {
  if (!rawValue || typeof rawValue !== 'object' || Array.isArray(rawValue)) {
    return { value: typeof rawValue === 'string' ? rawValue : txt(rawValue), kind: '', raw: rawValue };
  }

  const obj = rawValue as Record<string, unknown>;
  const keys = Object.keys(obj);
  const kind = keys.find((key) => obj[key] !== null && obj[key] !== undefined && txt(obj[key]) !== '') || keys[0] || '';
  const raw = kind ? obj[kind] : undefined;
  if (kind === 'date') {
    const iso = parseEpochMaybe(raw);
    return { value: iso ? new Date(iso).toUTCString() : txt(raw), kind, raw };
  }
  if (kind === 'monthYear') return { value: txt(raw), kind, raw };
  if (kind === 'email' && raw && typeof raw === 'object') {
    return { value: txt((raw as Record<string, unknown>).email_address), kind, raw };
  }
  if (kind === 'address' || kind === 'sshKey') return { value: '', kind, raw };
  return { value: typeof raw === 'string' ? raw : txt(raw), kind, raw };
}

// deep37440: the second address line (address2/street2/line2, or a
// newline inside street) was dropped; identity has an address2 slot.
function applyOnePasswordAddress(identity: Record<string, unknown>, addr: Record<string, unknown>): void {
  const street = txt(addr.street ?? addr.address1 ?? addr.line1);
  const streetLines = street.split(/\r?\n/).map((line) => txt(line)).filter(Boolean);
  identity.address1 = val(streetLines[0]);
  identity.address2 = val(addr.address2 ?? addr.street2 ?? addr.line2 ?? addr.addressLine2)
    ?? val(streetLines.slice(1).join(', '));
  identity.city = val(addr.city);
  identity.state = val(addr.state);
  identity.postalCode = val(addr.zip ?? addr.postalCode);
  identity.country = txt(addr.country) ? txt(addr.country).toUpperCase() : null;
}

export function parseOnePasswordCsv(textRaw: string, isMac: boolean): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const ignored = new Set(['ainfo', 'autosubmit', 'notesplain', 'ps', 'scope', 'tags', 'title', 'uuid', 'notes', 'type']);
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const title = txt(row.title || row.Title);
    if (!title) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = title || '--';
    cipher.notes = `${txt(row.notesPlain)}\n${txt(row.notes)}`.trim() || null;

    let type: 1 | 2 | 3 | 4 = 1;
    if (isMac) {
      const t = txt(row.type).toLowerCase();
      if (t === 'credit card') type = 3;
      else if (t === 'identity') type = 4;
      else if (t === 'secure note') type = 2;
    } else {
      const values = Object.keys(row).map((k) => `${k}:${txt(row[k])}`.toLowerCase());
      const hasCard = values.some((x) => /number/i.test(x)) && values.some((x) => /expiry date/i.test(x));
      const hasIdentity = values.some((x) => /first name|initial|last name|email/.test(x));
      if (hasCard) type = 3;
      else if (hasIdentity) type = 4;
    }
    if (type === 2) {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
    } else if (type === 3) {
      cipher.type = 3;
      cipher.login = null;
      cipher.card = { cardholderName: null, number: null, brand: null, expMonth: null, expYear: null, code: null };
    } else if (type === 4) {
      cipher.type = 4;
      cipher.login = null;
      cipher.identity = {
        firstName: null,
        middleName: null,
        lastName: null,
        username: null,
        email: null,
        phone: null,
        company: null,
      };
    }

    let altUsername: string | null = null;
    for (const property of Object.keys(row)) {
      const exactVal = row[property] ?? '';
      const rawVal = txt(exactVal);
      if (!exactVal) continue;
      const lower = property.toLowerCase();

      if (Number(cipher.type) === 1) {
        const login = cipher.login as Record<string, unknown>;
        if (!txt(login.username) && isOnePasswordUsernameField(lower)) {
          login.username = rawVal;
          continue;
        }
        if (isOnePasswordPasswordField(lower)) {
          setLoginPassword(cipher, property, exactVal);
          continue;
        }
        if (isOnePasswordUriField(lower)) {
          addLoginUri(login, rawVal);
          continue;
        }
        if (!txt(login.totp) && isTotpFieldName(onePasswordCsvFieldLabel(lower))) {
          login.totp = rawVal;
          continue;
        }
      } else if (Number(cipher.type) === 3 && cipher.card) {
        const card = cipher.card as Record<string, unknown>;
        if (!txt(card.number) && lower.includes('number')) {
          card.number = rawVal;
          card.brand = cardBrand(rawVal);
          continue;
        }
        if (!txt(card.code) && lower.includes('verification number')) {
          card.code = rawVal;
          continue;
        }
        if (!txt(card.cardholderName) && lower.includes('cardholder name')) {
          card.cardholderName = rawVal;
          continue;
        }
        if (!txt(card.expMonth) && !txt(card.expYear) && lower.includes('expiry date')) {
          const { month, year } = parseCardExpiry(rawVal);
          // deep55440 E6: an unparseable expiry keeps its original
          // value as a custom field instead of vanishing.
          if (!month && !year) {
            processKvp(cipher, property, exactVal, false);
          } else {
            card.expMonth = month;
            card.expYear = year;
          }
          continue;
        }
      } else if (Number(cipher.type) === 4 && cipher.identity) {
        const identity = cipher.identity as Record<string, unknown>;
        if (!txt(identity.firstName) && lower.includes('first name')) {
          identity.firstName = rawVal;
          continue;
        }
        if (!txt(identity.middleName) && lower.includes('initial')) {
          identity.middleName = rawVal;
          continue;
        }
        if (!txt(identity.lastName) && lower.includes('last name')) {
          identity.lastName = rawVal;
          continue;
        }
        if (!txt(identity.username) && lower.includes('username')) {
          identity.username = rawVal;
          continue;
        }
        if (!txt(identity.email) && lower.includes('email')) {
          identity.email = rawVal;
          continue;
        }
        if (!txt(identity.phone) && lower.includes('default phone')) {
          identity.phone = rawVal;
          continue;
        }
        if (!txt(identity.company) && lower.includes('company')) {
          identity.company = rawVal;
          continue;
        }
      }

      // deep37440: "section: X" columns were excluded wholesale, so
      // every field grouped under a section vanished. They fall
      // through to custom fields under their full column name.
      // deep43440 E6: a duplicate TOTP column falls through to a
      // hidden custom field instead of being excluded wholesale.
      if (!ignored.has(lower)
        && (!isTotpFieldName(onePasswordCsvFieldLabel(lower))
          || (Number(cipher.type) === 1
            && txt((cipher.login as Record<string, unknown>).totp)
            && txt((cipher.login as Record<string, unknown>).totp) !== rawVal))) {
        if (!altUsername && lower === 'email') altUsername = rawVal;
        if (lower === 'created date' || lower === 'modified date') {
          const readable = parseEpochMaybe(rawVal);
          processKvp(cipher, `1Password ${property}`, readable || rawVal, false);
        } else {
          const hidden = lower.includes('password') || lower.includes('key') || lower.includes('secret')
            || isTotpFieldName(onePasswordCsvFieldLabel(lower))
            || lower.includes('number') || lower.includes('verification');
          processKvp(cipher, property, exactVal, hidden);
        }
      }
    }
    if (Number(cipher.type) === 1 && !txt((cipher.login as Record<string, unknown>).username) && altUsername && !altUsername.includes('://')) {
      (cipher.login as Record<string, unknown>).username = altUsername;
    }
    convertToNoteIfNeeded(cipher);
    const idx = result.ciphers.push(cipher) - 1;
    // The tags column carries every tag (comma/semicolon separated);
    // first tag becomes the folder, the rest are preserved + counted.
    const csvTags = [...new Set(
      txt(row.tags || row.Tags).split(/[,;]/).map((tag) => txt(tag)).filter(Boolean)
    )];
    if (csvTags.length) {
      addFolder(result, csvTags[0], idx);
      preserveAdditionalGroupings(result, cipher, 'Additional tags', csvTags.slice(1));
    }
  }
  return result;
}

function parseOnePasswordFieldsIntoCipher(
  result: CiphersImportPayload,
  cipher: Record<string, unknown>,
  fields: any[],
  designationKey: string,
  valueKey: string,
  nameKey: string
): void {
  for (const field of fields || []) {
    // deep120240 batchC L1: malformed field entries counted+named.
    if (!field || typeof field !== 'object' || Array.isArray(field)) {
      noteUnsupportedSection(result, '1Password fields (not an object; not imported)');
      continue;
    }
    const raw = field?.[valueKey];
    if (raw === null || raw === undefined || raw === '') continue;
    const designation = txt(field?.[designationKey]).toLowerCase();
    const k = txt(field?.k).toLowerCase();
    const fieldName = txt(field?.[nameKey] ?? field?.t ?? field?.title) || 'no_name';
    let value = txt(raw);
    const exactValue = typeof raw === 'string' ? raw : value;
    if (k === 'date') {
      const asDate = parseEpochMaybe(raw);
      value = asDate ? new Date(asDate).toUTCString() : value;
    }
    if (Number(cipher.type) === 1) {
      const login = cipher.login as Record<string, unknown>;
      if (!txt(login.username) && designation === 'username') {
        login.username = value;
        continue;
      }
      if (designation === 'password') {
        setLoginPassword(cipher, fieldName, exactValue);
        continue;
      }
      if (!txt(login.totp) && (designation.startsWith('totp_') || isTotpFieldName(designation) || isTotpFieldName(fieldName))) {
        login.totp = extractTotpValue(raw) || value;
        continue;
      }
    } else if (Number(cipher.type) === 3 && cipher.card) {
      const card = cipher.card as Record<string, unknown>;
      if (!txt(card.number) && designation === 'ccnum') {
        card.number = value;
        card.brand = cardBrand(value);
        continue;
      }
      if (!txt(card.code) && designation === 'cvv') {
        card.code = value;
        continue;
      }
      if (!txt(card.cardholderName) && designation === 'cardholder') {
        card.cardholderName = value;
        continue;
      }
      if (!txt(card.expMonth) && !txt(card.expYear) && designation === 'expiry') {
        const { month, year } = parseCardExpiry(value);
        if (!month && !year) {
          processKvp(cipher, fieldName, exactValue, false);
        } else {
          card.expMonth = month;
          card.expYear = year;
        }
        continue;
      }
      if (designation === 'type') continue;
    } else if (Number(cipher.type) === 4 && cipher.identity) {
      const identity = cipher.identity as Record<string, unknown>;
      if (!txt(identity.firstName) && designation === 'firstname') {
        identity.firstName = value;
        continue;
      }
      if (!txt(identity.lastName) && designation === 'lastname') {
        identity.lastName = value;
        continue;
      }
      if (!txt(identity.middleName) && designation === 'initial') {
        identity.middleName = value;
        continue;
      }
      if (!txt(identity.phone) && designation === 'defphone') {
        identity.phone = value;
        continue;
      }
      if (!txt(identity.company) && designation === 'company') {
        identity.company = value;
        continue;
      }
      if (!txt(identity.email) && designation === 'email') {
        identity.email = value;
        continue;
      }
      if (!txt(identity.username) && designation === 'username') {
        identity.username = value;
        continue;
      }
      if (designation === 'address' && raw && typeof raw === 'object') {
        const addr = raw as Record<string, unknown>;
        // deep43440 E6: second address preserved, not overwriting.
        if (txt(identity.address1) || txt(identity.city)) {
          processKvp(cipher, fieldName, JSON.stringify(addr), false);
        } else {
          applyOnePasswordAddress(identity, addr);
        }
        continue;
      }
    }
    processKvp(cipher, fieldName, exactValue,
      k === 'concealed' || ['ccnum', 'cvv'].includes(designation)
      || designation.startsWith('totp_') || isTotpFieldName(designation));
  }
}

function parseOnePasswordPasswordHistory(
  result: CiphersImportPayload,
  cipher: Record<string, unknown>,
  history: any[]
): void {
  // Keep up to the vault cap (100); entries without a usable timestamp
  // keep their password (the payload builder dates them at import)
  // instead of being dropped. Excess entries are counted so the import
  // summary warns about the truncation.
  for (const h of history || []) {
    if (!h || typeof h !== 'object' || Array.isArray(h)) {
      noteUnsupportedSection(result, '1Password password history (not an object; not imported)');
    }
  }
  const parsed = (history || [])
    .filter((h) => isPlainImportRecord(h))
    .map((h) => ({ password: secretVal(h?.value), lastUsedDate: parseEpochMaybe(h?.time) }))
    .filter((x) => !!x.password)
    .sort((a, b) => (Date.parse(String(b.lastUsedDate || '')) || 0) - (Date.parse(String(a.lastUsedDate || '')) || 0));
  if (parsed.length > 100) noteDroppedHistory(result, parsed.length - 100);
  const kept = parsed.slice(0, 100);
  cipher.passwordHistory = kept.length ? kept : null;
}

export function parseOnePassword1Pif(textRaw: string): CiphersImportPayload {
  const lines = textRaw.split(/\r?\n/);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // The "***...***" separator lines between 1pif items are format
    // framing, not data. Any other non-JSON line is source content
    // that cannot be imported: count it instead of silently
    // reporting a complete migration (deep37440).
    if (/^\*+\S*\*+$/.test(trimmed)) continue;
    if (!trimmed.startsWith('{')) { skipImportItem(result); continue; }
    let item: any;
    try {
      item = JSON.parse(trimmed);
    } catch {
      skipImportItem(result);
      continue;
    }
    if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(item?.title || item?.overview?.title, '--');
    cipher.favorite = !!item?.openContents?.faveIndex;

    let type = onePasswordTypeHints(item?.typeName);
    const details = item?.details || item?.secureContents || {};
    if (details?.ccnum || details?.cvv) type = 3;
    if (details?.firstname || details?.address1) type = 4;
    if (type === 2) {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
    } else if (type === 3) {
      cipher.type = 3;
      cipher.login = null;
      cipher.card = { cardholderName: null, number: null, brand: null, expMonth: null, expYear: null, code: null };
    } else if (type === 4) {
      cipher.type = 4;
      cipher.login = null;
      cipher.identity = {
        firstName: null,
        middleName: null,
        lastName: null,
        phone: null,
        email: null,
        username: null,
        company: null,
      };
    }

    // deep120240 batchC L1: malformed 1pif sections counted+named.
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      skipImportItem(result);
      noteUnsupportedSection(result, '1Password items (not an object; not imported)');
      continue;
    }
    for (const [label, section] of [
      ['details fields', details?.fields],
      ['details sections', details?.sections],
      ['password history', details?.passwordHistory],
      ['URLs', item?.URLs ?? item?.secureContents?.URLs ?? item?.overview?.URLs],
      ['tags', item?.overview?.tags ?? item?.openContents?.tags],
    ] as Array<[string, unknown]>) {
      if (section != null && !Array.isArray(section)) {
        noteUnsupportedSection(result, `1Password ${label} (not a list; not imported)`);
      }
    }
    const uris: string[] = [];
    const locationUri = normalizeUri(item?.location || '');
    if (locationUri) uris.push(locationUri);
    const rawUrls1pif = item?.URLs || item?.secureContents?.URLs || item?.overview?.URLs || [];
    for (const u of Array.isArray(rawUrls1pif) ? rawUrls1pif : []) {
      const uri = normalizeUri(u?.url || u?.u || '');
      if (uri) uris.push(uri);
    }
    if (Number(cipher.type) === 1) {
      setLoginUris(cipher.login as Record<string, unknown>, uris);
    } else {
      // deep37440: location/URLs on a card/identity/note item were
      // dropped; preserve each distinct URI as a custom field.
      for (const uri of [...new Set(uris)]) processKvp(cipher, 'URL', uri, false);
      if (uris.length) {
        noteUnsupported(result, '1Password URLs on non-login items (preserved as custom fields)', new Set(uris).size);
      }
    }
    setLoginPassword(cipher, 'password', details?.password);
    cipher.notes = val(details?.notesPlain);
    parseOnePasswordPasswordHistory(result, cipher, Array.isArray(details?.passwordHistory) ? details.passwordHistory : []);
    parseOnePasswordFieldsIntoCipher(result, cipher, Array.isArray(details?.fields) ? details.fields : [], 'designation', 'value', 'name');
    for (const section of Array.isArray(details?.sections) ? details.sections : []) {
      if (!section || typeof section !== 'object' || Array.isArray(section)) {
        noteUnsupportedSection(result, '1Password sections (not an object; fields not imported)');
        continue;
      }
      if (section.fields != null && !Array.isArray(section.fields)) {
        noteUnsupportedSection(result, '1Password section fields (not a list; fields not imported)');
        continue;
      }
      parseOnePasswordFieldsIntoCipher(result, cipher, section?.fields || [], 'n', 'v', 't');
    }
    convertToNoteIfNeeded(cipher);
    const idx = result.ciphers.push(cipher) - 1;
    const tags = [...new Set(
      [...(Array.isArray(item?.overview?.tags) ? item.overview.tags : []),
       ...(Array.isArray(item?.openContents?.tags) ? item.openContents.tags : [])]
        .map((tag: unknown) => txt(tag)).filter(Boolean)
    )];
    if (tags.length) {
      addFolder(result, tags[0], idx);
      preserveAdditionalGroupings(result, cipher, 'Additional tags', tags.slice(1));
    }
  }
  return result;
}

export function parseOnePassword1PuxJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep120240 batchC L1: malformed document/accounts/vaults/
  // items/sections are skipped, counted and named (Passky
  // pattern) instead of a clean empty import or a crash.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupportedSection(result, '1Password document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { accounts?: unknown };
  if (parsed.accounts != null && !Array.isArray(parsed.accounts)) {
    skipImportItem(result);
    noteUnsupportedSection(result, '1Password accounts (not a list; entries not imported)');
  }
  const accounts = Array.isArray(parsed.accounts) ? parsed.accounts : [];
  for (const account of accounts) {
    if (!account || typeof account !== 'object' || Array.isArray(account)) {
      skipImportItem(result);
      noteUnsupportedSection(result, '1Password accounts (not an object; entries not imported)');
      continue;
    }
    if (account.vaults != null && !Array.isArray(account.vaults)) {
      skipImportItem(result);
      noteUnsupportedSection(result, '1Password vaults (not a list; entries not imported)');
    }
    for (const vault of Array.isArray(account.vaults) ? account.vaults : []) {
      if (!vault || typeof vault !== 'object' || Array.isArray(vault)) {
        skipImportItem(result);
        noteUnsupportedSection(result, '1Password vault (not an object; entries not imported)');
        continue;
      }
      const vaultName = txt(vault?.attrs?.name);
      // deep55440 E3: an explicitly declared vault is recreated
      // as a folder even when it holds no items (or only items
      // filed under their tags).
      if (vaultName) ensureImportFolder(result, vaultName);
      if (vault.items != null && !Array.isArray(vault.items)) {
        skipImportItem(result);
        noteUnsupportedSection(result, '1Password vault items (not a list; entries not imported)');
      }
      for (const item of Array.isArray(vault.items) ? vault.items : []) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          skipImportItem(result);
          noteUnsupportedSection(result, '1Password items (not an object; not imported)');
          continue;
        }
        if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
        for (const [label, section] of [
          ['overview URLs', item?.overview?.urls],
          ['login fields', item?.details?.loginFields],
          ['details sections', item?.details?.sections],
          ['password history', item?.details?.passwordHistory],
          ['tags', item?.overview?.tags],
        ] as Array<[string, unknown]>) {
          if (section != null && !Array.isArray(section)) {
            noteUnsupportedSection(result, `1Password ${label} (not a list; not imported)`);
          }
        }
        const cipher = makeLoginCipher();
        const categoryType = onePasswordCategoryType(item?.categoryUuid);
        if (categoryType === 2) {
          cipher.type = 2;
          cipher.login = null;
          cipher.secureNote = { type: 0 };
        } else if (categoryType === 3) {
          cipher.type = 3;
          cipher.login = null;
          cipher.card = { cardholderName: null, number: null, brand: null, expMonth: null, expYear: null, code: null };
        } else if (categoryType === 4) {
          cipher.type = 4;
          cipher.login = null;
          cipher.identity = {
            firstName: null,
            middleName: null,
            lastName: null,
            phone: null,
            email: null,
            username: null,
            company: null,
            address1: null,
            city: null,
            state: null,
            postalCode: null,
            country: null,
            passportNumber: null,
            ssn: null,
            licenseNumber: null,
          };
        } else if (categoryType === 5) {
          cipher.type = 5;
          cipher.login = null;
          cipher.sshKey = {
            privateKey: null,
            publicKey: null,
            keyFingerprint: null,
            fingerprint: null,
          };
        }
        cipher.favorite = Number(item?.favIndex) === 1;
        cipher.name = val(item?.overview?.title, '--');
        cipher.notes = val(item?.details?.notesPlain);

        {
          const urls: string[] = [];
          for (const u of Array.isArray(item?.overview?.urls) ? item.overview.urls : []) {
            const uri = normalizeUri(u?.url || '');
            if (uri) urls.push(uri);
          }
          if (!urls.length) {
            const fallbackUrl = normalizeUri(item?.overview?.url || '');
            if (fallbackUrl) urls.push(fallbackUrl);
          }
          if (Number(cipher.type) === 1) {
            setLoginUris(cipher.login as Record<string, unknown>, urls);
            if (txt(item?.categoryUuid) === '005') {
              setLoginPassword(cipher, 'password', item?.details?.password);
            }
          } else if (urls.length) {
            // deep55440 E4: overview URLs on a card/identity/note/
            // SSH item have no native slot; preserve each distinct
            // one as a custom field and count it, like 1pif.
            const uniqueUrls = [...new Set(urls)];
            for (const uri of uniqueUrls) processKvp(cipher, 'URL', uri, false);
            noteUnsupported(result,
              '1Password URLs on non-login items (preserved as custom fields)',
              uniqueUrls.length);
          }
        }

        for (const loginField of Array.isArray(item?.details?.loginFields) ? item.details.loginFields : []) {
          if (!loginField || typeof loginField !== 'object' || Array.isArray(loginField)) {
            noteUnsupportedSection(result, '1Password login fields (not an object; not imported)');
            continue;
          }
          const exactLv = typeof loginField?.value === 'string' ? loginField.value : txt(loginField?.value);
          const lv = txt(exactLv);
          if (!exactLv) continue;
          const designation = txt(loginField?.designation).toLowerCase();
          const fieldName = txt(loginField?.name);
          const fieldLabel = onePasswordCsvFieldLabel(fieldName || designation);
          const fieldType = txt(loginField?.fieldType);
          if (Number(cipher.type) === 1) {
            const login = cipher.login as Record<string, unknown>;
            if ((designation === 'username' || isOnePasswordUsernameField(fieldLabel))
              && !txt(login.username)) {
              login.username = lv;
              continue;
            }
            if (designation === 'password' || isOnePasswordPasswordField(fieldLabel)) {
              setLoginPassword(cipher, fieldName || 'password', exactLv);
              continue;
            }
            if ((designation.includes('totp') || isTotpFieldName(fieldName) || isTotpFieldName(fieldType))
              && !txt(login.totp)) {
              login.totp = lv;
              continue;
            }
          }
          processKvp(cipher, fieldName || designation || 'field', exactLv,
            fieldType === 'P' || designation.includes('totp') || isTotpFieldName(fieldName));
        }

        for (const section of Array.isArray(item?.details?.sections) ? item.details.sections : []) {
          if (!section || typeof section !== 'object' || Array.isArray(section)) {
            noteUnsupportedSection(result, '1Password sections (not an object; fields not imported)');
            continue;
          }
          if (section.fields != null && !Array.isArray(section.fields)) {
            noteUnsupportedSection(result, '1Password section fields (not a list; fields not imported)');
            continue;
          }
          const fieldTitle = txt(section?.title);
          for (const field of Array.isArray(section.fields) ? section.fields : []) {
            if (!field || typeof field !== 'object' || Array.isArray(field)) {
              noteUnsupportedSection(result, '1Password section fields (not an object; not imported)');
              continue;
            }
            const fieldId = txt(field?.id);
            const parsedField = readOnePasswordFieldValue(field?.value);
            const fieldType = parsedField.kind.toLowerCase();
            const fieldTitleLocal = txt(field?.title) || fieldTitle;
            const fieldValueObj = parsedField.raw;
            const fieldValue = parsedField.value;
            if (!fieldValue && !(fieldValueObj && typeof fieldValueObj === 'object')) continue;

            if (Number(cipher.type) === 3 && cipher.card) {
              const card = cipher.card as Record<string, unknown>;
              if ((fieldId === 'creditCardNumber' || fieldType === 'creditcardnumber') && !txt(card.number)) {
                card.number = fieldValue;
                card.brand = cardBrand(fieldValue);
                continue;
              }
              if (fieldId === 'creditCardVerificationNumber' && !txt(card.code)) {
                card.code = fieldValue;
                continue;
              }
              if (fieldId === 'creditCardCardholder' && !txt(card.cardholderName)) {
                card.cardholderName = fieldValue;
                continue;
              }
              if (fieldId === 'creditCardExpiry' && !txt(card.expMonth) && !txt(card.expYear)) {
                const { month, year } = parseCardExpiry(fieldValue);
                if (!month && !year) {
                  processKvp(cipher, fieldTitleLocal || 'expiry', fieldValue, false);
                } else {
                  card.expMonth = month;
                  card.expYear = year;
                }
                continue;
              }
            } else if (Number(cipher.type) === 4 && cipher.identity) {
              const identity = cipher.identity as Record<string, unknown>;
              if (fieldId === 'firstName' && !txt(identity.firstName)) {
                identity.firstName = fieldValue;
                continue;
              }
              if (fieldId === 'lastName' && !txt(identity.lastName)) {
                identity.lastName = fieldValue;
                continue;
              }
              if (fieldId === 'initial' && !txt(identity.middleName)) {
                identity.middleName = fieldValue;
                continue;
              }
              if (fieldId === 'company' && !txt(identity.company)) {
                identity.company = fieldValue;
                continue;
              }
              if (fieldId === 'email' && !txt(identity.email)) {
                identity.email = fieldValue;
                continue;
              }
              if (fieldId === 'phone' && !txt(identity.phone)) {
                identity.phone = fieldValue;
                continue;
              }
              if (fieldId === 'username' && !txt(identity.username)) {
                identity.username = fieldValue;
                continue;
              }
              if (fieldId === 'address' && fieldValueObj && typeof fieldValueObj === 'object') {
                const addr = fieldValueObj as Record<string, unknown>;
                if (txt(identity.address1) || txt(identity.city)) {
                  processKvp(cipher, fieldTitleLocal || 'address', JSON.stringify(addr), false);
                } else {
                  applyOnePasswordAddress(identity, addr);
                }
                continue;
              }
              if (fieldId === 'socialSecurityNumber' && !txt(identity.ssn)) {
                identity.ssn = fieldValue;
                continue;
              }
              if (fieldId === 'passportNumber' && !txt(identity.passportNumber)) {
                identity.passportNumber = fieldValue;
                continue;
              }
              if (fieldId === 'licenseNumber' && !txt(identity.licenseNumber)) {
                identity.licenseNumber = fieldValue;
                continue;
              }
            } else if (Number(cipher.type) === 1) {
              const login = cipher.login as Record<string, unknown>;
              if (fieldId === 'url' || fieldType === 'url') {
                addLoginUri(login, fieldValue);
                continue;
              }
              if ((fieldId === 'username' || onePasswordCsvFieldLabel(fieldTitleLocal) === 'username') && !txt(login.username)) {
                login.username = fieldValue;
                continue;
              }
              if (fieldId === 'password' || onePasswordCsvFieldLabel(fieldTitleLocal) === 'password') {
                setLoginPassword(cipher, fieldTitleLocal || 'password', fieldValue);
                continue;
              }
              if (txt(item?.categoryUuid) === '112' && onePasswordCsvFieldLabel(fieldTitleLocal) === 'credential') {
                setLoginPassword(cipher, fieldTitleLocal || 'credential', fieldValue);
                continue;
              }
              if (txt(item?.categoryUuid) === '112' && onePasswordCsvFieldLabel(fieldTitleLocal) === 'hostname') {
                addLoginUri(login, fieldValue);
                continue;
              }
              if (
                (fieldId === 'oneTimePassword' || fieldId === 'totp' || fieldId.startsWith('TOTP_') || fieldType === 'totp' || fieldType === 'otp' || isTotpFieldName(fieldTitleLocal)) &&
                !txt(login.totp)
              ) {
                login.totp = extractTotpValue(fieldValueObj) || fieldValue;
                continue;
              }
            } else if (Number(cipher.type) === 5 && cipher.sshKey && fieldType === 'sshkey' && fieldValueObj && typeof fieldValueObj === 'object') {
              const ssh = fieldValueObj as Record<string, any>;
              const metadata = ssh.metadata && typeof ssh.metadata === 'object' ? ssh.metadata : {};
              // deep37440: publicKey/fingerprint may sit at the top
              // level of the sshKey value, not only under metadata;
              // reading metadata alone imported a private key with
              // no public key.
              const nextSsh = {
                privateKey: val(metadata.privateKey ?? ssh.privateKey),
                publicKey: val(metadata.publicKey ?? ssh.publicKey),
                keyFingerprint: val(metadata.fingerprint ?? ssh.fingerprint ?? ssh.keyFingerprint),
                fingerprint: val(metadata.fingerprint ?? ssh.fingerprint ?? ssh.keyFingerprint),
              };
              const existingSsh = cipher.sshKey as Record<string, unknown>;
              if (!txt(existingSsh.privateKey) && !txt(existingSsh.publicKey)) {
                cipher.sshKey = nextSsh;
              } else {
                // deep43440 E6: second SSH key -> custom fields
                // (private hidden), never overwrite the first.
                if (nextSsh.privateKey && nextSsh.privateKey !== existingSsh.privateKey) {
                  processKvp(cipher, 'Additional SSH private key', nextSsh.privateKey, true);
                }
                if (nextSsh.publicKey && nextSsh.publicKey !== existingSsh.publicKey) {
                  processKvp(cipher, 'Additional SSH public key', nextSsh.publicKey, false);
                }
                if (nextSsh.keyFingerprint
                  && nextSsh.keyFingerprint !== existingSsh.keyFingerprint) {
                  processKvp(cipher, 'Additional SSH key fingerprint', nextSsh.keyFingerprint, false);
                }
              }
              continue;
            }

            const hidden = fieldType === 'concealed' || fieldType === 'totp' || fieldType === 'otp'
              || ['creditCardNumber', 'creditCardVerificationNumber', 'socialSecurityNumber',
                'passportNumber', 'licenseNumber'].includes(fieldId)
              || fieldType === 'creditcardnumber';
            processKvp(cipher, fieldTitleLocal || fieldId || 'field', fieldValue, hidden);
          }
        }
        parseOnePasswordPasswordHistory(result, cipher, Array.isArray(item?.details?.passwordHistory) ? item.details.passwordHistory : []);
        convertToNoteIfNeeded(cipher);
        const idx = result.ciphers.push(cipher) - 1;
        // Every tag is a grouping, and the vault is one too; only the
        // first tag (else the vault) can become the folder. Remaining
        // tags — and the vault name when a tag took the folder slot —
        // are preserved as custom fields and counted, not dropped.
        const tags: string[] = Array.isArray(item?.overview?.tags)
          ? [...new Set<string>(item.overview.tags.map((tag: unknown) => txt(tag)).filter((tag: string) => !!tag))]
          : [];
        if (tags.length) {
          addFolder(result, tags[0], idx);
          preserveAdditionalGroupings(result, cipher, 'Additional tags', tags.slice(1));
          if (vaultName && vaultName !== tags[0]) {
            preserveAdditionalGroupings(result, cipher, '1Password vault', [vaultName]);
          }
        } else if (vaultName) addFolder(result, vaultName, idx);
      }
    }
  }
  return result;
}
