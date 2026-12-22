import type { CiphersImportPayload } from '@/lib/api/vault';
import {
  addFolder,
  cardBrand,
  isDeletedOrArchivedImportItem,
  makeLoginCipher,
  normalizeUri,
  parseCardExpiry,
  parseCsv,
  parseCsvRows,
  preserveAdditionalGroupings,
  processKvp,
  secretVal,
  setLoginPassword,
  skipImportItem,
  splitFullName,
  txt,
  val,
} from '@/lib/import-format-shared';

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
    cipher.notes = val(r[r.length - 1]);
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
    if (r.length > 2 && r.length % 2 === 0) {
      for (let i = 0; i < r.length - 2; i += 2) {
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
          if (low === 'type') continue;
        }
        processKvp(cipher, fieldName, rawFieldValue, false);
      }
    }
    result.ciphers.push(cipher);
  }
  return result;
}

export function parseEnpassJson(textRaw: string): CiphersImportPayload {
  const parsed = JSON.parse(textRaw) as { folders?: any[]; items?: any[] };
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const folderTitleById = new Map<string, string>();
  for (const f of parsed.folders || []) {
    if (f?.uuid && f?.title) folderTitleById.set(String(f.uuid), String(f.title).trim());
  }

  for (const item of parsed.items || []) {
    if (isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(item?.title, '--');
    cipher.favorite = Number(item?.favorite || 0) > 0;
    cipher.notes = val(item?.note);
    const templateType = txt(item?.template_type);
    const fields = Array.isArray(item?.fields) ? item.fields : [];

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
        const v = txt(field?.value);
        if (!v || t === 'section' || t === 'ccType') continue;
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
            processKvp(cipher, txt(field?.label), typeof field?.value === 'string' ? field.value : v, Number(field?.sensitive || 0) === 1);
          }
        } else {
          processKvp(cipher, txt(field?.label), typeof field?.value === 'string' ? field.value : v, Number(field?.sensitive || 0) === 1);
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
        const v = txt(field?.value);
        if (t === 'section') continue;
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
          processKvp(cipher, txt(field?.label), typeof field?.value === 'string' ? field.value : v, Number(field?.sensitive || 0) === 1);
        }
      }
      login.uris = urls.length ? urls.map((u) => ({ uri: u, match: null })) : null;
    } else {
      cipher.type = 2;
      cipher.login = null;
      cipher.secureNote = { type: 0 };
      for (const field of fields) {
        const v = txt(field?.value);
        if ((typeof field?.value !== 'string' || field.value.length === 0) && !v) continue;
        if (txt(field?.type) === 'section') continue;
        processKvp(cipher, txt(field?.label), typeof field?.value === 'string' ? field.value : v, Number(field?.sensitive || 0) === 1);
      }
    }

    const idx = result.ciphers.push(cipher) - 1;
    // An Enpass item can sit in several folders; only the first can
    // become its folder here. The rest (and folder ids with no known
    // title) are preserved as custom fields and counted, not dropped.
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
    if (row.length > 7) {
      for (let i = 7; i < row.length; i += 2) {
        const k = txt(row[i]);
        const v = txt(row[i + 1]);
        if (!k) continue;
        if (k === 'TFC:Keeper') (cipher.login as Record<string, unknown>).totp = val(v);
        else processKvp(cipher, k, row[i + 1] ?? '', false);
      }
    }
    const idx = result.ciphers.push(cipher) - 1;
    addFolder(result, row[0], idx);
  }
  return result;
}

export function parseKeeperJson(textRaw: string): CiphersImportPayload {
  const parsed = JSON.parse(textRaw) as { records?: any[] };
  const records = Array.isArray(parsed.records) ? parsed.records : [];
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  for (const record of records) {
    if (isDeletedOrArchivedImportItem(record)) { skipImportItem(result); continue; }
    const cipher = makeLoginCipher();
    cipher.name = val(record.title, '--');
    const login = cipher.login as Record<string, unknown>;
    login.username = val(record.login);
    login.password = secretVal(record.password);
    const uri = normalizeUri(record.login_url || '');
    login.uris = uri ? [{ uri, match: null }] : null;
    cipher.notes = val(record.notes);
    const cf = record.custom_fields || {};
    if (cf['TFC:Keeper']) login.totp = val(cf['TFC:Keeper']);
    for (const key of Object.keys(cf)) {
      if (key === 'TFC:Keeper') continue;
      processKvp(cipher, key, String(cf[key] ?? ''), false);
    }
    const idx = result.ciphers.push(cipher) - 1;
    if (Array.isArray(record.folders)) {
      // A record can sit in several Keeper folders/shared folders but
      // only one folder here: the first becomes the folder and the
      // rest are preserved as custom fields and counted (deep360
      // grouping rule), instead of extra relationships the importer
      // silently ignored downstream.
      const folderNames = [...new Set<string>(
        record.folders
          .map((f: any) => txt(f?.folder || f?.shared_folder).replace(/\\/g, '/'))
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
    result.ciphers.push(cipher);
  }
  return result;
}

// Proton Pass extra fields (recovery codes, PINs, hidden notes) hang
// off data.extraFields for every item type, and identity items also
// carry data.content.extraSections[].sectionFields. Only the login
// branch used to read extraFields, so a note/card/identity item's
// extra fields were silently lost. Read them for every type.
function processProtonExtraFields(cipher: Record<string, unknown>, item: any): void {
  const extras: any[] = [];
  if (Array.isArray(item?.data?.extraFields)) extras.push(...item.data.extraFields);
  const sections = item?.data?.content?.extraSections;
  if (Array.isArray(sections)) {
    for (const section of sections) {
      if (Array.isArray(section?.sectionFields)) extras.push(...section.sectionFields);
    }
  }
  for (const extra of extras) {
    const t = txt(extra?.type);
    const rawContent = extra?.data?.content;
    const fieldValue = t === 'totp'
      ? val(extra?.data?.totpUri) || (typeof rawContent === 'string' ? rawContent : val(rawContent))
      : typeof rawContent === 'string' ? rawContent
        : typeof rawContent === 'number' || typeof rawContent === 'boolean' ? String(rawContent)
          : val(rawContent);
    processKvp(cipher, txt(extra?.fieldName), fieldValue || '', t !== 'text');
  }
}

export function parseProtonPassJson(textRaw: string): CiphersImportPayload {
  const parsed = JSON.parse(textRaw) as { encrypted?: boolean; vaults?: Record<string, any> };
  if (parsed?.encrypted) throw new Error('Unable to import an encrypted Proton Pass export.');
  const result: CiphersImportPayload = { ciphers: [], folders: [], folderRelationships: [] };
  const vaults = parsed?.vaults && typeof parsed.vaults === 'object' ? parsed.vaults : {};
  for (const vault of Object.values(vaults)) {
    const vaultName = txt((vault as Record<string, unknown>).name);
    const items = Array.isArray((vault as Record<string, unknown>).items) ? ((vault as Record<string, unknown>).items as any[]) : [];
    for (const item of items) {
      if (Number(item?.state) === 2 || isDeletedOrArchivedImportItem(item)) { skipImportItem(result); continue; }
      const itemType = txt(item?.data?.type);
      const cipher = makeLoginCipher();
      cipher.name = val(item?.data?.metadata?.name, '--');
      cipher.notes = val(item?.data?.metadata?.note);
      cipher.favorite = !!item?.pinned;

      if (itemType === 'login') {
        const content = item?.data?.content || {};
        const login = cipher.login as Record<string, unknown>;
        const urls: string[] = [];
        for (const u of content?.urls || []) {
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
      } else if (itemType === 'note') {
        cipher.type = 2;
        cipher.login = null;
        cipher.secureNote = { type: 0 };
      } else if (itemType === 'creditCard') {
        const content = item?.data?.content || {};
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
      } else if (itemType === 'identity') {
        const content = item?.data?.content || {};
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
              processKvp(cipher, txt(extra?.fieldName), typeof extra?.data?.content === 'string' ? extra.data.content : txt(extra?.data?.content), txt(extra?.type) === 'hidden');
            }
            continue;
          }
          processKvp(cipher, key, typeof content[key] === 'string' ? content[key] : txt(content[key]), false);
        }
      } else {
        skipImportItem(result);
        continue;
      }

      processProtonExtraFields(cipher, item);
      const idx = result.ciphers.push(cipher) - 1;
      if (vaultName) addFolder(result, vaultName, idx);
    }
  }
  return result;
}
