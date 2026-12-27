import type { CiphersImportPayload } from '@/lib/api/vault';
import {
  addFolder,
  ensureImportFolder,
  isPlainImportRecord,
  noteUnsupportedSection,
  cardBrand,
  isCountableImportValue,
  isDeletedOrArchivedImportItem,
  makeLoginCipher,
  normalizeUri,
  noteNonStringUrlValue,
  parseCardExpiry,
  parseCsv,
  parseCsvRows,
  preserveAdditionalGroupings,
  preserveUnknownJsonKeys,
  processKvp,
  safeImportStringify,
  secretVal,
  setLoginPassword,
  skipImportItem,
  splitFullName,
  txt,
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

export function parseEnpassCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsvRows(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  let first = true;
  for (const r of rows) {
    if (first && (r[0] === 'Title' || r[0] === 'title')) {
      first = false;
      continue;
    }
    first = false;
    if (r.length < 2) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(r[0], '--');
    // Layout is title, (field, value)*, notes — even column count.
    // deep37440: an odd count (notes omitted / dangling field) used
    // to discard every field pair; parse the complete pairs, keep
    // the last value with its field, and count the degraded row.
    const oddColumns = r.length > 2 && r.length % 2 === 1;
    cipher.notes = oddColumns ? null : val(r[r.length - 1]);
    if (oddColumns) noteUnsupported(result, 'Enpass rows with an odd column count (fields preserved, notes column missing)');
    const hasLoginHints = r.some((x) => ['username', 'password', 'email', 'url'].includes(txt(x).toLowerCase()));
    const hasCardHints = r.some((x) => ['cardholder', 'number', 'expiry date'].includes(txt(x).toLowerCase()));
    if (r.length === 2 || !hasLoginHints) {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
    }
    if (hasCardHints) {
      cipher.type = 3;
      cipher.login = null;
      cipher.card = { cardholderName: null, number: null, brand: null, expMonth: null, expYear: null, code: null };
    }
    if (r.length > 2) {
      const pairEnd = oddColumns ? r.length - 1 : r.length - 2;
      for (let i = 0; i < pairEnd; i += 2) {
        const fieldName = txt(r[i + 1]);
        const rawFieldValue = r[i + 2] ?? '';
        const fieldValue = txt(rawFieldValue);
        if (!rawFieldValue) continue;
        const low = fieldName.toLowerCase();
        if (cipher.type === 1) {
          const login = cipher.login as Record<string, unknown>;
          if (low === 'url' && !Array.isArray(login.uris)) {
            const uri = normalizeUri(fieldValue);
            login.uris = uri ? [{ uri, match: null }] : null;
            continue;
          }
          if ((low === 'username' || low === 'email') && !txt(login.username)) {
            login.username = fieldValue;
            continue;
          }
          if (low === 'password') {
            setLoginPassword(cipher, fieldName, rawFieldValue);
            continue;
          }
          if (low === 'totp' && !txt(login.totp)) {
            login.totp = fieldValue;
            continue;
          }
        } else if (cipher.type === 3 && cipher.card) {
          const card = cipher.card as Record<string, unknown>;
          if (low === 'cardholder' && !txt(card.cardholderName)) {
            card.cardholderName = fieldValue;
            continue;
          }
          if (low === 'number' && !txt(card.number)) {
            card.number = fieldValue;
            card.brand = cardBrand(fieldValue);
            continue;
          }
          if (low === 'cvc' && !txt(card.code)) {
            card.code = fieldValue;
            continue;
          }
          if (low === 'expiry date' && !txt(card.expMonth) && !txt(card.expYear)) {
            const m = fieldValue.match(/^0?([1-9]|1[0-2])\/((?:[1-2][0-9])?[0-9]{2})$/);
            if (m) {
              card.expMonth = m[1];
              card.expYear = m[2].length === 2 ? `20${m[2]}` : m[2];
              continue;
            }
          }
          // deep120240 batchC L6: the card type value was
          // discarded; preserve it as a custom field.
          if (low === 'type') {
            processKvp(cipher, fieldName, rawFieldValue, false);
            continue;
          }
        }
        processKvp(cipher, fieldName, rawFieldValue, false);
      }
    }
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseEnpassJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep55440 E7: a non-object document or non-array
  // folders/items section used to import as a clean empty file
  // (or crash); count and name the malformed section instead.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupportedSection(result, 'Enpass document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { folders?: unknown; items?: unknown };
  // deep122640 batch2: unknown top-level sections counted+named.
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (['folders', 'items'].includes(section)
      || ['version', 'exportedat', 'createdat', 'updatedat'].includes(section.toLowerCase())) continue;
    const count = Array.isArray(value)
      ? value.filter((entry) => isCountableImportValue(entry)).length
      : isCountableImportValue(value) ? 1 : 0;
    if (count > 0) noteUnsupportedSection(result, `Enpass ${section} (not imported)`, count);
  }
  if (parsed.folders != null && !Array.isArray(parsed.folders)) {
    noteUnsupportedSection(result, 'Enpass folders (not a list; folders not imported)');
  }
  if (parsed.items != null && !Array.isArray(parsed.items)) {
    skipImportItem(result);
    noteUnsupportedSection(result, 'Enpass items (not a list; items not imported)');
  }
  const folderTitleById = new Map<string, string>();
  for (const f of Array.isArray(parsed.folders) ? parsed.folders : []) {
    if (!isPlainImportRecord(f) || !txt(f.title)) { skipImportItem(result); continue; }
    if (f.uuid) folderTitleById.set(String(f.uuid), txt(f.title));
    // deep55440 E3: explicitly declared folders are recreated
    // even when no item references them.
    ensureImportFolder(result, f.title);
  }

  for (const item of Array.isArray(parsed.items) ? parsed.items : []) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) { skipImportItem(result); continue; }
    if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(item?.title, '--');
    cipher.favorite = Number(item?.favorite || 0) > 0;
    cipher.notes = val(item?.note);
    const templateType = txt(item?.template_type);
    if (item?.fields != null && !Array.isArray(item.fields)) {
      noteUnsupportedSection(result, 'Enpass item fields (not a list; fields not imported)');
    }
    const fields = Array.isArray(item?.fields) ? item.fields : [];
    // deep122640 batch2: structured field values JSON-encode
    // instead of String()-ing into "[object Object]".
    const fieldText = (field: any): string => {
      const raw = field?.value;
      if (typeof raw === 'string') return raw;
      if (raw === null || raw === undefined) return '';
      if (typeof raw === 'number' || typeof raw === 'boolean') return String(raw);
      return (safeImportStringify(raw) || '');
    };

    if (templateType.startsWith('creditcard.')) {
      cipher.type = 3;
      cipher.login = null;
      const card: Record<string, unknown> = {
        cardholderName: null,
        number: null,
        code: null,
        expMonth: null,
        expYear: null,
        brand: null,
      };
      for (const field of fields) {
        const t = txt(field?.type);
        const v = txt(fieldText(field));
        if (!v) continue;
        if (t === 'section') {
          // deep122640 batch2: a section header carrying a value
          // is preserved, not dropped with the header.
          processKvp(cipher, txt(field?.label) || 'section', fieldText(field), false);
          continue;
        }
        // deep120240 batchC L6: ccType (card brand/type) was
        // discarded; preserve it as a custom field.
        if (t === 'ccType') {
          processKvp(cipher, txt(field?.label) || 'type', fieldText(field), false);
          continue;
        }
        if (t === 'ccName' && !txt(card.cardholderName)) card.cardholderName = v;
        else if (t === 'ccNumber' && !txt(card.number)) {
          card.number = v;
          card.brand = cardBrand(v);
        } else if (t === 'ccCvc' && !txt(card.code)) card.code = v;
        else if (t === 'ccExpiry' && !txt(card.expYear)) {
          const m = v.match(/^0?([1-9]|1[0-2])\/((?:[1-2][0-9])?[0-9]{2})$/);
          if (m) {
            card.expMonth = m[1];
            card.expYear = m[2].length === 2 ? `20${m[2]}` : m[2];
          } else {
            processKvp(cipher, txt(field?.label), fieldText(field), Number(field?.sensitive || 0) === 1);
          }
        } else {
          processKvp(cipher, txt(field?.label), fieldText(field), Number(field?.sensitive || 0) === 1);
        }
      }
      cipher.card = card;
    } else if (
      templateType.startsWith('login.') ||
      templateType.startsWith('password.') ||
      fields.some((f: any) => txt(f?.type) === 'password' && typeof f?.value === 'string' && f.value.length > 0)
    ) {
      const login = cipher.login as Record<string, unknown>;
      const urls: string[] = [];
      for (const field of fields) {
        const t = txt(field?.type);
        const v = txt(fieldText(field));
        if (t === 'section') {
          if (v) processKvp(cipher, txt(field?.label) || 'section', fieldText(field), false);
          continue;
        }
        if (t === 'password') {
          setLoginPassword(cipher, txt(field?.label) || 'password', field?.value);
        }
        else if (!v) continue;
        else if ((t === 'username' || t === 'email') && !txt(login.username)) login.username = v;
        else if (t === 'totp' && !txt(login.totp)) login.totp = v;
        else if (t === 'url') {
          const n = normalizeUri(v);
          if (n) urls.push(n);
        } else if (t === '.Android#') {
          let cleaned = v.startsWith('androidapp://') ? v : `androidapp://${v}`;
          cleaned = cleaned.replace('android://', '').replace(/androidapp:\/\/.*==@/g, 'androidapp://');
          const n = normalizeUri(cleaned) || cleaned;
          urls.push(n);
        } else {
          processKvp(cipher, txt(field?.label), fieldText(field), Number(field?.sensitive || 0) === 1);
        }
      }
      login.uris = urls.length ? urls.map((u) => ({ uri: u, match: null })) : null;
    } else {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
      // deep120240 batchC L6: an unmapped template_type was lost
      // when the item flattened to a note; preserve + count it.
      if (templateType && !templateType.startsWith('note.')
        && !templateType.startsWith('misc.')) {
        processKvp(cipher, 'template_type', templateType, false);
        noteUnsupportedSection(result,
          `Enpass template type "${templateType}" (fields preserved as custom fields)`);
      }
      for (const field of fields) {
        if (!fieldText(field)) continue;
        if (txt(field?.type) === 'section') {
          processKvp(cipher, txt(field?.label) || 'section', fieldText(field), false);
          continue;
        }
        processKvp(cipher, txt(field?.label), fieldText(field), Number(field?.sensitive || 0) === 1);
      }
    }

    // deep122640 batch2: unmapped item keys preserved as fields.
    preserveUnknownJsonKeys(cipher, item, new Set([
      'title', 'favorite', 'note', 'template_type', 'fields', 'folders',
    ]), '', result);
    const idx = result.ciphers.push(cipher) - 1;
    // An Enpass item can sit in several folders; only the first can
    // become its folder here. The rest (and folder ids with no known
    // title) are preserved as custom fields and counted, not dropped.
    if (item?.folders != null && !Array.isArray(item.folders)) {
      noteUnsupportedSection(result, 'Enpass item folders (not a list; folders not imported)');
    }
    const folderIds: string[] = Array.isArray(item?.folders)
      ? [...new Set<string>(item.folders.map((id: unknown) => String(id || '').trim()).filter((id: string) => !!id))]
      : [];
    const folderNames = folderIds.map((id) => folderTitleById.get(id) || '');
    const primaryIndex = folderNames.findIndex(Boolean);
    if (primaryIndex >= 0) addFolder(result, folderNames[primaryIndex], idx);
    preserveAdditionalGroupings(
      result,
      cipher,
      'Additional folders',
      folderIds
        .filter((_, i) => i !== primaryIndex)
        .map((id) => folderTitleById.get(id) || `folder id ${id}`)
        .filter((name) => name !== folderNames[primaryIndex])
    );
  }
  return result;
}

export function parseKeeperCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsvRows(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (row.length < 6) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row[1], '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row[2]);
    login.password = secretVal(row[3]);
    const uri = normalizeUri(row[4] || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    cipher.notes = val(row[5]);
    // deep43440 E14: column 6 sat between notes and the custom
    // key/value pairs and was dropped; preserve it (masked, its
    // content is unlabelled) as a custom field.
    if (txt(row[6])) processKvp(cipher, 'Keeper custom field', row[6], true);
    if (row.length > 7) {
      for (let i = 7; i < row.length; i += 2) {
        const k = txt(row[i]);
        const v = txt(row[i + 1]);
        if (k && i + 1 >= row.length) {
          // deep115440 batch5: a dangling label with no value
          // column is malformed; count and name it.
          noteUnsupported(result, 'Keeper CSV custom fields without a value (not imported)');
          continue;
        }
        if (!k) {
          // deep122640 batch2: a value under an empty label is
          // preserved (masked, unlabelled) instead of dropped.
          if (txt(row[i + 1])) processKvp(cipher, 'Keeper custom field', row[i + 1] ?? '', true);
          continue;
        }
        if (k === 'TFC:Keeper') {
          // deep43440 E6: duplicate TOTP slot -> hidden custom field.
          const login = cipher.login as Record<string, unknown>;
          if (!txt(login.totp)) login.totp = val(v);
          else if (txt(login.totp) !== v) processKvp(cipher, k, row[i + 1] ?? '', true);
        }
        else processKvp(cipher, k, row[i + 1] ?? '', false);
      }
    }
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row[0], idx);
  }
  return result;
}

export function parseKeeperJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep115440 batch5: malformed document/section/entries are
  // counted and named instead of a clean empty import or a crash.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupported(result, 'Keeper document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { records?: unknown };
  // deep122640 batch2: unknown top-level sections counted+named.
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (section === 'records'
      || ['version', 'exportedat', 'createdat', 'updatedat'].includes(section.toLowerCase())) continue;
    const count = Array.isArray(value)
      ? value.filter((entry) => isCountableImportValue(entry)).length
      : isCountableImportValue(value) ? 1 : 0;
    if (count > 0) noteUnsupported(result, `Keeper ${section} (not imported)`, count);
  }
  if (parsed.records != null && !Array.isArray(parsed.records)) {
    skipImportItem(result);
    noteUnsupported(result, 'Keeper records (not a list; entries not imported)');
  }
  const records = Array.isArray(parsed.records) ? parsed.records : [];
  for (const record of records) {
    if (!isPlainImportRecord(record)) {
      skipImportItem(result);
      noteUnsupported(result, 'Keeper records (not an object; not imported)');
      continue;
    }
    if (isDeletedOrArchivedImportItem(record)) { skipImportItem(result); continue; }
    if (record.fields != null && !Array.isArray(record.fields)) {
      noteUnsupported(result, 'Keeper record fields (not a list; fields not imported)');
    }
    if (record.custom != null && !Array.isArray(record.custom)) {
      noteUnsupported(result, 'Keeper record custom fields (not a list; fields not imported)');
    }
    if (record.custom_fields != null && !isPlainImportRecord(record.custom_fields)) {
      noteUnsupported(result, 'Keeper custom_fields (not an object; fields not imported)');
    }
    if (record.folders != null && !Array.isArray(record.folders)) {
      noteUnsupported(result, 'Keeper record folders (not a list; folders not imported)');
    }
    const cipher = makeLoginCipher();
    cipher.name = val(record.title, '--');
    cipher.notes = val(record.notes);
    // deep37440: typed Keeper records ({type, fields:[{type,label,
    // value:[...]}], custom:[...]}) were read through the legacy
    // login/password/login_url slots only, importing as empty
    // logins with every field lost. Restore the record type and map
    // typed fields onto native slots; anything unmapped is preserved
    // as a custom field.
    const recordType = txt(record.type).toLowerCase();
    const typedFields: any[] = [
      ...(Array.isArray(record.fields) ? record.fields : []),
      ...(Array.isArray(record.custom) ? record.custom : []),
    ];
    if (['bankcard', 'paymentcard', 'creditcard', 'card'].includes(recordType)) {
      cipher.type = 3;
      cipher.login = null;
      cipher.card = { cardholderName: null, number: null, brand: null, expMonth: null, expYear: null, code: null };
    } else if (['address', 'identity', 'driverlicense', 'passport', 'ssncard', 'birthcertificate'].includes(recordType)) {
      cipher.type = 4;
      cipher.login = null;
      cipher.identity = {
        firstName: null, middleName: null, lastName: null, username: null,
        email: null, phone: null, company: null, address1: null, address2: null,
        city: null, state: null, postalCode: null, country: null,
        ssn: null, passportNumber: null, licenseNumber: null,
      };
    } else if (['securenote', 'note'].includes(recordType)) {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
    } else if (['sshkeys', 'sshkey'].includes(recordType)) {
      cipher.type = 5;
      cipher.login = null;
      cipher.sshKey = { privateKey: null, publicKey: null, keyFingerprint: null, fingerprint: null };
    } else if (recordType && !['login', 'password', 'general'].includes(recordType)) {
      noteUnsupported(result, `Keeper record type "${txt(record.type)}" (fields preserved)`);
      processKvp(cipher, 'Keeper record type', txt(record.type), false);
    }

    const login = cipher.login as Record<string, unknown> | null;
    if (login) {
      login.username = val(record.login);
      login.password = secretVal(record.password);
      const uri = normalizeUri(record.login_url);
      login.uris = uri ? [{ uri, match: null }] : null;
      noteNonStringUrlValue(result, cipher, 'login_url', record.login_url);
    } else {
      if (txt(record.login)) processKvp(cipher, 'login', String(record.login), false);
      if (secretVal(record.password)) processKvp(cipher, 'password', secretVal(record.password) || '', true);
      if (txt(record.login_url)) processKvp(cipher, 'login_url', String(record.login_url), false);
      noteNonStringUrlValue(result, cipher, 'login_url', record.login_url);
    }
    const cf = isPlainImportRecord(record.custom_fields) ? record.custom_fields : {};
    if (login && cf['TFC:Keeper']) login.totp = val(cf['TFC:Keeper']);
    for (const key of Object.keys(cf)) {
      if (key === 'TFC:Keeper' && login) continue;
      // deep122640 batch2: structured custom-field values
      // JSON-encode instead of "[object Object]".
      const cfValue = cf[key];
      processKvp(cipher, key,
        typeof cfValue === 'string' ? cfValue
          : cfValue === null || cfValue === undefined ? ''
            : typeof cfValue === 'object' ? (safeImportStringify(cfValue) || '')
              : String(cfValue),
        key === 'TFC:Keeper');
    }
    // deep122640 batch2: unmapped record keys preserved as fields.
    preserveUnknownJsonKeys(cipher, record, new Set([
      'title', 'notes', 'type', 'login', 'password', 'login_url',
      'fields', 'custom', 'custom_fields', 'folders',
    ]), '', result);

    const fieldValues = (field: any): unknown[] => {
      const raw = field?.value;
      if (Array.isArray(raw)) return raw;
      return raw === null || raw === undefined || raw === '' ? [] : [raw];
    };
    for (const field of typedFields) {
      if (!field || typeof field !== 'object' || Array.isArray(field)) {
        noteUnsupported(result, 'Keeper typed fields (not an object; not imported)');
        continue;
      }
      const fieldType = txt(field?.type);
      const label = txt(field?.label) || fieldType || 'field';
      for (const rawValue of fieldValues(field)) {
        const value = typeof rawValue === 'string' ? rawValue : txt(rawValue);
        const obj = rawValue && typeof rawValue === 'object' ? rawValue as Record<string, unknown> : null;
        const card = cipher.card as Record<string, unknown> | null;
        const identity = cipher.identity as Record<string, unknown> | null;
        const ssh = cipher.sshKey as Record<string, unknown> | null;
        if (fieldType === 'password') { setLoginPassword(cipher, label, rawValue); continue; }
        if (login && (fieldType === 'login' || fieldType === 'email') && !txt(login.username) && value) {
          login.username = value; continue;
        }
        if (login && fieldType === 'url' && value) {
          const uri = normalizeUri(value);
          const existing = Array.isArray(login.uris) ? login.uris as Array<Record<string, unknown>> : [];
          if (uri && !existing.some((u) => u.uri === uri)) login.uris = [...existing, { uri, match: null }];
          continue;
        }
        if (login && fieldType === 'oneTimeCode' && !txt(login.totp) && value) {
          login.totp = value; continue;
        }
        if (card && fieldType === 'cardNumber' && !txt(card.number) && value) {
          card.number = value; card.brand = cardBrand(value); continue;
        }
        if (card && fieldType === 'cardSecurityCode' && !txt(card.code) && value) {
          card.code = value; continue;
        }
        if (card && fieldType === 'cardExpirationDate' && value) {
          const m = value.match(/^(\d{1,2})\s*[/\-]\s*(\d{2}|\d{4})$/);
          if (m && validCardMonth(m[1]) && !txt(card.expMonth)) {
            card.expMonth = validCardMonth(m[1]);
            card.expYear = m[2].length === 2 ? `20${m[2]}` : m[2];
            continue;
          }
        }
        if (fieldType === 'name' && (card || identity)) {
          const full = obj
            ? [txt(obj.first), txt(obj.middle), txt(obj.last)].filter(Boolean).join(' ')
            : value;
          if (card && !txt(card.cardholderName) && full) { card.cardholderName = full; continue; }
          if (identity && !txt(identity.firstName) && full) {
            const name = obj
              ? { firstName: val(obj.first), middleName: val(obj.middle), lastName: val(obj.last) }
              : splitFullName(full);
            identity.firstName = name.firstName;
            identity.middleName = name.middleName;
            identity.lastName = name.lastName;
            continue;
          }
        }
        if (identity && fieldType === 'address' && obj
          && (txt(identity.address1) || txt(identity.city))) {
          // deep43440 E6: second address preserved, not overwriting.
          processKvp(cipher, label, (safeImportStringify(obj) || ''), false);
          continue;
        }
        if (identity && fieldType === 'address' && obj) {
          identity.address1 = val(obj.street1 ?? obj.street ?? obj.address1);
          identity.address2 = val(obj.street2 ?? obj.address2);
          identity.city = val(obj.city);
          identity.state = val(obj.state);
          identity.postalCode = val(obj.zip ?? obj.postalCode);
          identity.country = txt(obj.country) ? txt(obj.country).toUpperCase() : null;
          continue;
        }
        if (identity && fieldType === 'email' && !txt(identity.email) && value) {
          identity.email = value; continue;
        }
        if (identity && fieldType === 'phone') {
          const phone = obj ? txt(obj.number ?? obj.phone) : value;
          if (!txt(identity.phone) && phone) { identity.phone = phone; continue; }
        }
        if (identity && fieldType === 'login' && !txt(identity.username) && value) {
          identity.username = value; continue;
        }
        // deep43440 E6: duplicate SSH slots -> custom fields
        // (private key hidden), never overwrite the first.
        if (ssh && fieldType === 'privateKey' && value && !txt(ssh.privateKey)) { ssh.privateKey = value; continue; }
        if (ssh && fieldType === 'publicKey' && value && !txt(ssh.publicKey)) { ssh.publicKey = value; continue; }
        if (ssh && (fieldType === 'keyFingerprint' || fieldType === 'fingerprint') && value
          && !txt(ssh.keyFingerprint)) {
          ssh.keyFingerprint = value; ssh.fingerprint = value; continue;
        }
        // Unmapped typed field: preserve verbatim (structured values
        // as JSON) instead of dropping it.
        const preserved = typeof rawValue === 'string'
          ? rawValue
          : rawValue === null || rawValue === undefined
            ? ''
            : (safeImportStringify(rawValue) || '');
        if (preserved) {
          const secretField = ['password', 'cardNumber', 'cardSecurityCode',
            'privateKey', 'oneTimeCode'].includes(fieldType);
          processKvp(cipher, label, preserved, secretField);
        }
      }
    }
    const idx = result.ciphers.push(cipher) - 1;
    if (Array.isArray(record.folders)) {
      // A record can sit in several Keeper folders/shared folders but
      // only one folder here: the first becomes the folder and the
      // rest are preserved as custom fields and counted (deep360
      // grouping rule), instead of extra relationships the importer
      // silently ignored downstream.
      // deep125040 D3: folder and shared_folder on the same
      // entry are two groupings; the second distinct name was
      // shadowed by `folder || shared_folder`. Both are read —
      // the first becomes the folder, the rest are preserved
      // and counted below. A bare-string entry is a folder name.
      const folderNames = [...new Set<string>(
        record.folders
          .flatMap((f: any) => (typeof f === 'string'
            ? [f]
            : [txt(f?.folder), txt(f?.shared_folder)]))
          .map((name: string) => txt(name).replace(/\\/g, '/'))
          .filter((name: string) => !!name && name !== '(none)')
      )];
      if (folderNames.length) addFolder(result, folderNames[0], idx);
      preserveAdditionalGroupings(result, cipher, 'Additional folders', folderNames.slice(1));
    }
  }
  return result;
}

export function parseLogMeOnceCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsvRows(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (row.length < 4) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row[0], '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row[2]);
    login.password = secretVal(row[3]);
    const uri = normalizeUri(row[1] || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    // deep115440 batch5: columns past the positional four are
    // preserved as custom fields instead of being dropped.
    for (let i = 4; i < row.length; i++) {
      if (txt(row[i])) processKvp(cipher, `column ${i + 1}`, row[i], false);
    }
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseMeldiumCsv(textRaw: string): CiphersImportPayload {
  const rows = parseCsv(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const row of rows) {
    if (isDeletedOrArchivedImportItem(row)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(row.DisplayName, '--');
    cipher.notes = val(row.Notes);
    const login = cipher.login as Record<string, unknown>;
    login.username = val(row.UserName);
    login.password = secretVal(row.Password);
    const uri = normalizeUri(row.Url || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    for (const [key, value] of Object.entries(row)) {
      if (['DisplayName', 'Notes', 'UserName', 'Password', 'Url'].includes(key)) continue;
      processKvp(cipher, key, value, false);
    }
    result.ciphers.push(cipher);
  }
  return result;
}

// Proton Pass extra fields (recovery codes, PINs, hidden notes) hang
// off data.extraFields for every item type, and identity items also
// carry data.content.extraSections[].sectionFields. Only the login
// branch used to read extraFields, so a note/card/identity item's
// extra fields were silently lost. Read them for every type.
function processProtonExtraFields(
  result: CiphersImportPayload, cipher: Record<string, unknown>, item: any
): void {
  const extras: any[] = [];
  // deep120240 batchC L1: malformed extra-field sections are
  // counted and named (Passky pattern), not silently ignored.
  if (item?.data?.extraFields != null && !Array.isArray(item.data.extraFields)) {
    noteUnsupportedSection(result, 'Proton Pass extraFields (not a list; fields not imported)');
  }
  if (Array.isArray(item?.data?.extraFields)) extras.push(...item.data.extraFields);
  const sections = item?.data?.content?.extraSections;
  if (sections != null && !Array.isArray(sections)) {
    noteUnsupportedSection(result, 'Proton Pass extraSections (not a list; fields not imported)');
  }
  if (Array.isArray(sections)) {
    for (const section of sections) {
      if (!section || typeof section !== 'object' || Array.isArray(section)) {
        noteUnsupportedSection(result, 'Proton Pass extraSections (not an object; fields not imported)');
        continue;
      }
      if (section.sectionFields != null && !Array.isArray(section.sectionFields)) {
        noteUnsupportedSection(result, 'Proton Pass sectionFields (not a list; fields not imported)');
        continue;
      }
      if (Array.isArray(section.sectionFields)) extras.push(...section.sectionFields);
    }
  }
  for (const extra of extras) {
    if (!extra || typeof extra !== 'object' || Array.isArray(extra)) {
      noteUnsupportedSection(result, 'Proton Pass extra fields (not an object; not imported)');
      continue;
    }
    const t = txt(extra?.type);
    const rawContent = extra?.data?.content;
    // deep122640 batch2: structured extra-field content
    // JSON-encodes instead of "[object Object]".
    const contentText = typeof rawContent === 'string' ? rawContent
      : typeof rawContent === 'number' || typeof rawContent === 'boolean' ? String(rawContent)
        : rawContent && typeof rawContent === 'object' ? (safeImportStringify(rawContent) || '')
          : val(rawContent);
    const fieldValue = t === 'totp'
      ? val(extra?.data?.totpUri) || contentText
      : contentText;
    processKvp(cipher, txt(extra?.fieldName), fieldValue || '', t !== 'text');
  }
}

export function parseProtonPassJson(textRaw: string): CiphersImportPayload {
  const parsedRaw: unknown = JSON.parse(textRaw);
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  // deep120240 batchC L1: malformed document/vaults/vault/items/
  // item sections are skipped, counted and named (Passky
  // pattern) instead of a clean empty import or a crash.
  if (!isPlainImportRecord(parsedRaw)) {
    skipImportItem(result);
    noteUnsupportedSection(result, 'Proton Pass document (not an object; nothing imported)');
    return result;
  }
  const parsed = parsedRaw as { encrypted?: boolean; vaults?: unknown };
  if (parsed.encrypted) throw new Error('Unable to import an encrypted Proton Pass export.');
  // L2: unknown top-level sections counted and named.
  for (const [section, value] of Object.entries(parsedRaw)) {
    if (['encrypted', 'vaults', 'version'].includes(section)) continue;
    const count = Array.isArray(value)
      ? value.filter((entry) => entry != null
          && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length
      : value && typeof value === 'object'
        ? (Object.keys(value).length > 0 ? 1 : 0)
        : isCountableImportValue(value) ? 1 : 0;
    if (count > 0) noteUnsupportedSection(result, `Proton Pass ${section} (not imported)`, count);
  }
  if (parsed.vaults != null && !isPlainImportRecord(parsed.vaults)) {
    skipImportItem(result);
    noteUnsupportedSection(result, 'Proton Pass vaults (not an object; nothing imported)');
    return result;
  }
  const vaults = isPlainImportRecord(parsed.vaults) ? parsed.vaults : {};
  for (const vault of Object.values(vaults)) {
    if (!isPlainImportRecord(vault)) {
      skipImportItem(result);
      noteUnsupportedSection(result, 'Proton Pass vault (not an object; entries not imported)');
      continue;
    }
    // L2: vault keys past name/items have no item to land on.
    for (const [key, value] of Object.entries(vault)) {
      if (['name', 'items', 'id'].includes(key)) continue;
      if (!isCountableImportValue(value)) continue;
      if (Array.isArray(value) && !value.length) continue;
      if (isPlainImportRecord(value) && !Object.keys(value).length) continue;
      noteUnsupportedSection(result, `Proton Pass vault field "${key}" (not imported)`);
    }
    const vaultName = txt(vault.name);
    // deep55440 E3: an explicitly declared vault with no items
    // (or only skipped ones) is recreated as an empty folder.
    if (vaultName) ensureImportFolder(result, vaultName);
    if (vault.items != null && !Array.isArray(vault.items)) {
      skipImportItem(result);
      noteUnsupportedSection(result, 'Proton Pass vault items (not a list; entries not imported)');
    }
    const items = Array.isArray(vault.items) ? vault.items : [];
    for (const item of items) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        skipImportItem(result);
        noteUnsupportedSection(result, 'Proton Pass items (not an object; not imported)');
        continue;
      }
      if (Number(item?.state) === 2 || isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
      const itemType = txt(item?.data?.type);
      const cipher = makeLoginCipher();
      cipher.name = val(item?.data?.metadata?.name, '--');
      cipher.notes = val(item?.data?.metadata?.note);
      cipher.favorite = !!item?.pinned;

      if (itemType === 'login') {
        const content = isPlainImportRecord(item?.data?.content) ? item.data.content : {};
        if (item?.data?.content != null && !isPlainImportRecord(item.data.content)) {
          noteUnsupportedSection(result, 'Proton Pass login content (not an object; fields not imported)');
        }
        const login = cipher.login as Record<string, unknown>;
        const urls: string[] = [];
        // A bare-string urls value used to iterate per character.
        const rawUrls = Array.isArray(content?.urls)
          ? content.urls
          : typeof content?.urls === 'string' && txt(content.urls)
            ? [content.urls]
            : [];
        if (content?.urls != null && !Array.isArray(content.urls)
          && typeof content.urls !== 'string') {
          noteUnsupportedSection(result, 'Proton Pass login urls (not a list; urls not imported)');
        }
        for (const u of rawUrls) {
          const uri = normalizeUri(u || '');
          if (uri) urls.push(uri);
        }
        login.uris = urls.length ? urls.map((uri) => ({ uri, match: null })) : null;
        const username = val(content?.itemUsername);
        const email = val(content?.itemEmail);
        login.username = username || email;
        if (username && email) processKvp(cipher, 'email', email, false);
        login.password = secretVal(content?.password);
        login.totp = val(content?.totpUri);
        preserveUnknownJsonKeys(cipher, content, new Set([
          'urls', 'itemUsername', 'itemEmail', 'password', 'totpUri',
        ]), '', result);
      } else if (itemType === 'note') {
        cipher.type = 2;
        cipher.login = null;
        cipher.secureNote = { type: 0 };
        if (isPlainImportRecord(item?.data?.content)) {
          preserveUnknownJsonKeys(cipher, item.data.content, new Set(['extraSections']), '', result);
        } else if (item?.data?.content != null) {
          noteUnsupportedSection(result, 'Proton Pass note content (not an object; fields not imported)');
        }
      } else if (itemType === 'creditCard') {
        const content = isPlainImportRecord(item?.data?.content) ? item.data.content : {};
        if (item?.data?.content != null && !isPlainImportRecord(item.data.content)) {
          noteUnsupportedSection(result, 'Proton Pass card content (not an object; fields not imported)');
        }
        const { month, year } = parseCardExpiry(txt(content?.expirationDate));
        cipher.type = 3;
        cipher.login = null;
        cipher.card = {
          cardholderName: val(content?.cardholderName),
          number: val(content?.number),
          brand: cardBrand(val(content?.number)),
          code: val(content?.verificationNumber),
          expMonth: month,
          expYear: year,
        };
        if (content?.pin != null && String(content.pin) !== '') processKvp(cipher, 'PIN', String(content.pin), true);
        // deep115440 batch5: an expirationDate the parser cannot
        // read is preserved verbatim instead of vanishing.
        if (txt(content?.expirationDate) && !month) {
          processKvp(cipher, 'expirationDate', String(content.expirationDate), false);
        }
        preserveUnknownJsonKeys(cipher, content, new Set([
          'cardholderName', 'number', 'verificationNumber',
          'expirationDate', 'pin', 'extraSections',
        ]), '', result);
      } else if (itemType === 'identity') {
        const content = isPlainImportRecord(item?.data?.content) ? item.data.content : {};
        if (item?.data?.content != null && !isPlainImportRecord(item.data.content)) {
          noteUnsupportedSection(result, 'Proton Pass identity content (not an object; fields not imported)');
        }
        const name = splitFullName(val(content?.fullName));
        cipher.type = 4;
        cipher.login = null;
        cipher.identity = {
          firstName: val(content?.firstName) || name.firstName,
          middleName: val(content?.middleName) || name.middleName,
          lastName: val(content?.lastName) || name.lastName,
          email: val(content?.email),
          phone: val(content?.phoneNumber),
          company: val(content?.company),
          ssn: val(content?.socialSecurityNumber),
          passportNumber: val(content?.passportNumber),
          licenseNumber: val(content?.licenseNumber),
          address1: val(content?.organization),
          address2: val(content?.streetAddress),
          address3: `${txt(content?.floor)} ${txt(content?.county)}`.trim() || null,
          city: val(content?.city),
          state: val(content?.stateOrProvince),
          postalCode: val(content?.zipOrPostalCode),
          country: val(content?.countryOrRegion),
        };
        // deep122640 batch2: fullName beside explicit name parts
        // is the次选 alias; a distinct value is preserved. A
        // mapped identity key carrying a structured value is
        // JSON-preserved instead of "[object Object]".
        for (const [slot, slotValue] of Object.entries(
          cipher.identity as Record<string, unknown>)) {
          if (slotValue === '[object Object]') {
            (cipher.identity as Record<string, unknown>)[slot] = null;
          }
        }
        const composedProtonName = [
          content?.firstName, content?.middleName, content?.lastName,
        ].map((part) => txt(part)).filter(Boolean).join(' ');
        if (txt(content?.fullName) && txt(content.fullName) !== composedProtonName
          && (txt(content?.firstName) || txt(content?.lastName))) {
          processKvp(cipher, 'fullName', String(content.fullName), false);
        }
        for (const [key, value] of Object.entries(content)) {
          if (value && typeof value === 'object' && !Array.isArray(value)
            && key !== 'extraSections') {
            processKvp(cipher, key, (safeImportStringify(value) || ''), false);
          }
        }
        for (const key of Object.keys(content || {})) {
          if (
            [
              'fullName',
              'firstName',
              'middleName',
              'lastName',
              'email',
              'phoneNumber',
              'company',
              'socialSecurityNumber',
              'passportNumber',
              'licenseNumber',
              'organization',
              'streetAddress',
              'floor',
              'county',
              'city',
              'stateOrProvince',
              'zipOrPostalCode',
              'countryOrRegion',
            ].includes(key)
          ) {
            continue;
          }
          if (key === 'extraSections') continue; // handled by processProtonExtraFields
          if (Array.isArray(content[key])) {
            for (const extra of content[key]) {
              const extraContent = extra?.data?.content;
              processKvp(cipher, txt(extra?.fieldName),
                typeof extraContent === 'string' ? extraContent
                  : extraContent && typeof extraContent === 'object'
                    ? (safeImportStringify(extraContent) || '')
                    : txt(extraContent),
                txt(extra?.type) === 'hidden');
            }
            continue;
          }
          processKvp(cipher, key,
            typeof content[key] === 'string' ? content[key]
              : content[key] == null ? ''
                : typeof content[key] === 'object' ? (safeImportStringify(content[key]) || '')
                  : String(content[key]),
            false);
        }
      } else {
        skipImportItem(result);
        noteUnsupportedSection(result,
          `Proton Pass item type "${itemType || '(blank)'}" (not imported)`);
        continue;
      }

      // L2: unmapped item/data/metadata keys preserved as fields.
      preserveUnknownJsonKeys(cipher, item, new Set([
        'data', 'pinned', 'itemId', 'shareId', 'vaultId',
        'createTime', 'modifyTime',
      ]), '', result);
      if (isPlainImportRecord(item?.data)) {
        preserveUnknownJsonKeys(cipher, item.data,
          new Set(['type', 'metadata', 'content', 'extraFields']), '', result);
      } else if (item?.data != null) {
        noteUnsupportedSection(result, 'Proton Pass item data (not an object; fields not imported)');
      }
      if (isPlainImportRecord(item?.data?.metadata)) {
        preserveUnknownJsonKeys(cipher, item.data.metadata, new Set(['name', 'note']), '', result);
      } else if (item?.data?.metadata != null) {
        noteUnsupportedSection(result, 'Proton Pass item metadata (not an object; fields not imported)');
      }
      processProtonExtraFields(result, cipher, item);
      const idx = result.ciphers.push(cipher) - 1;
      if (vaultName) addFolder(result, vaultName, idx);
    }
  }
  return result;
}
