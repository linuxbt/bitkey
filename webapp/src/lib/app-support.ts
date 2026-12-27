import { hkdf } from '@/lib/crypto';
import { cipherFieldMetadata } from './cipher-fields';
import { isSecretFieldName, uriDedupeKey } from './import-format-shared';
import { t } from '@/lib/i18n';
import type { VaultDraft } from '@/lib/types';
import type { ImportResultSummary } from '@/components/ImportPage';

const SEND_KEY_SALT = 'bitwarden-send';
const SEND_KEY_PURPOSE = 'send';
const SIGNALR_RECORD_SEPARATOR = String.fromCharCode(0x1e);

export interface WebVaultSignalRInvocation {
  type?: number;
  target?: string;
  arguments?: Array<{
    ContextId?: string | null;
    Type?: number;
    Payload?: {
      UserId?: string;
      Date?: string;
      RevisionDate?: string;
      [key: string]: unknown;
    };
  }>;
}

export function looksLikeCipherString(value: unknown): boolean {
  const text = String(value || '').trim();
  const dot = text.indexOf('.');
  if (dot !== 1 || !/^[0-7]$/.test(text[0])) return false;
  const type = Number(text[0]);
  const parts = text.slice(2).split('|');
  // Decoded-length checks, not just shape: plaintext that merely
  // resembles an EncString ("2.hello|world|again", "7.notes") used
  // to be judged ciphertext and hidden/replaced by fallbacks.
  const decodedLength = (part: string): number => {
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(part) || part.length % 4 === 1) return -1;
    const padding = part.endsWith('==') ? 2 : part.endsWith('=') ? 1 : 0;
    if (padding && part.length % 4 !== 0) return -1;
    return Math.floor((part.length * 3) / 4) - padding;
  };
  const lengths = parts.map(decodedLength);
  if (lengths.some((length) => length <= 0)) return false;
  if (type === 7) return parts.length === 1 && lengths[0] >= 64;
  if (type === 2) {
    return parts.length === 3 && lengths[0] === 16
      && lengths[1] % 16 === 0 && lengths[2] === 32;
  }
  if (type === 0 || type === 1) {
    return parts.length >= 2 && parts.length <= 3 && lengths[0] === 16
      && lengths[1] % 16 === 0 && (parts.length === 2 || lengths[2] === 32);
  }
  if (type === 3 || type === 4) return parts.length === 1 && lengths[0] >= 128;
  return parts.length >= 1 && parts.length <= 2 && lengths[0] >= 128
    && (parts.length === 1 || lengths[1] === 32);
}

function asText(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  // deep127440 batchB: a structured value in a text slot must not
  // become "[object Object]" in the draft (and then in the vault).
  // It reads as empty here; preserveUnmappedImportDraftData keeps
  // the structured value itself as a custom field.
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return String(value);
  }
  return '';
}

function isImportTotpFieldName(value: unknown): boolean {
  const name = asText(value).trim().toLowerCase().replace(/[\s_-]+/g, '');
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

let cachedInviteCode = '';

/** deep2640: once consumed, the code must not resurrect on
 *  hashchange/popstate and drag the user back to register. */
export function clearCachedInviteCode(): void {
  cachedInviteCode = '';
}

export function readInviteCodeFromUrl(): string {
  if (typeof window === 'undefined') return '';

  const searchParams = new URLSearchParams(window.location.search || '');
  const searchInvite = searchParams.get('invite');
  const rawHash = String(window.location.hash || '');
  const queryIndex = rawHash.indexOf('?');
  const hashParams = queryIndex >= 0 ? new URLSearchParams(rawHash.slice(queryIndex + 1)) : null;
  const hashInvite = hashParams?.get('invite');
  const code = (searchInvite || hashInvite || '').trim() || cachedInviteCode;
  if (code) cachedInviteCode = code;

  // deep840: always scrub the invite code from the visible URL (history,
  // screenshots, referrers), whatever phase the app is in.
  if (searchParams.has('invite') || hashParams?.has('invite')) {
    try {
      searchParams.delete('invite');
      hashParams?.delete('invite');
      const search = searchParams.toString();
      const hashBase = queryIndex >= 0 ? rawHash.slice(0, queryIndex) : rawHash;
      const hashQuery = hashParams?.toString() || '';
      const next = `${window.location.pathname}${search ? `?${search}` : ''}${hashBase}${hashQuery ? `?${hashQuery}` : ''}`;
      window.history.replaceState(null, '', next);
    } catch {
      // History unavailable; the code is still returned for registration.
    }
  }
  return code;
}

export function summarizeImportResult(
  ciphers: Array<Record<string, unknown>>,
  folderCount: number,
  attachmentSummary?: {
    total: number;
    imported: number;
    failed: Array<{ fileName: string; reason: string }>;
  },
  skippedCount = 0,
  droppedAttachmentCount = 0,
  droppedPasskeyCount = 0,
  droppedHistoryCount = 0,
  serverSkippedItems: Array<{ index: number; reason: string }> = [],
  unsupportedSectionCount = 0,
  unsupportedSections: string[] = [],
  additionalGroupingCount = 0,
  skippedFolderCount = 0,
  skippedRelationshipCount = 0,
  skippedFolderIndexes: number[] = [],
  skippedNestedCount = 0,
  serverSkippedNestedItems: Array<{ index: number; reason: string }> = []
): ImportResultSummary {
  const typeLabel = (type: number): string => {
    if (type === 1) return t('txt_login');
    if (type === 2) return t('txt_secure_note');
    if (type === 3) return t('txt_card');
    if (type === 4) return t('txt_identity');
    if (type === 5) return t('txt_ssh_key');
    if (type === 6) return t('txt_bank_account');
    if (type === 7) return t('txt_drivers_license');
    if (type === 8) return t('txt_passport');
    return t('txt_other');
  };
  const counter = new Map<number, number>();
  for (const raw of ciphers) {
    const cipherType = Number(raw?.type || 1) || 1;
    counter.set(cipherType, (counter.get(cipherType) || 0) + 1);
  }
  const order = [1, 2, 3, 4, 5, 6, 7, 8];
  const seen = new Set<number>(order);
  const typeCounts = order
    .filter((type) => (counter.get(type) || 0) > 0)
    .map((type) => ({ label: typeLabel(type), count: counter.get(type) || 0 }));
  for (const [type, count] of counter.entries()) {
    if (!seen.has(type) && count > 0) typeCounts.push({ label: typeLabel(type), count });
  }
  return {
    totalItems: ciphers.length,
    skippedCount: Math.max(0, skippedCount || 0),
    folderCount: Math.max(0, folderCount),
    typeCounts,
    attachmentCount: Math.max(0, attachmentSummary?.total || 0),
    importedAttachmentCount: Math.max(0, attachmentSummary?.imported || 0),
    failedAttachments: attachmentSummary?.failed || [],
    droppedAttachmentCount: Math.max(0, droppedAttachmentCount || 0),
    droppedPasskeyCount: Math.max(0, droppedPasskeyCount || 0),
    droppedHistoryCount: Math.max(0, droppedHistoryCount || 0),
    serverSkippedItems: Array.isArray(serverSkippedItems) ? serverSkippedItems : [],
    unsupportedSectionCount: Math.max(0, unsupportedSectionCount || 0),
    unsupportedSections: Array.isArray(unsupportedSections) ? unsupportedSections : [],
    additionalGroupingCount: Math.max(0, additionalGroupingCount || 0),
    skippedFolderCount: Math.max(0, skippedFolderCount || 0),
    skippedRelationshipCount: Math.max(0, skippedRelationshipCount || 0),
    skippedFolderIndexes: Array.isArray(skippedFolderIndexes) ? skippedFolderIndexes : [],
    skippedNestedCount: Math.max(0, skippedNestedCount || 0),
    serverSkippedNestedItems: Array.isArray(serverSkippedNestedItems) ? serverSkippedNestedItems : [],
  };
}

function buildEmptyImportDraft(type: number): VaultDraft {
  return {
    type,
    favorite: false,
    name: '',
    folderId: '',
    notes: '',
    reprompt: false,
    loginUsername: '',
    loginPassword: '',
    loginTotp: '',
    loginUris: [{ uri: '', match: null }],
    loginFido2Credentials: [],
    cardholderName: '',
    cardNumber: '',
    cardBrand: '',
    cardExpMonth: '',
    cardExpYear: '',
    cardCode: '',
    identTitle: '',
    identFirstName: '',
    identMiddleName: '',
    identLastName: '',
    identUsername: '',
    identCompany: '',
    identSsn: '',
    identPassportNumber: '',
    identLicenseNumber: '',
    identEmail: '',
    identPhone: '',
    identAddress1: '',
    identAddress2: '',
    identAddress3: '',
    identCity: '',
    identState: '',
    identPostalCode: '',
    identCountry: '',
    sshPrivateKey: '',
    sshPublicKey: '',
    sshFingerprint: '',
    bankName: '',
    bankNameOnAccount: '',
    bankAccountType: '',
    bankAccountNumber: '',
    bankRoutingNumber: '',
    bankBranchNumber: '',
    bankPin: '',
    bankSwiftCode: '',
    bankIban: '',
    bankContactPhone: '',
    licenseFirstName: '',
    licenseMiddleName: '',
    licenseLastName: '',
    licenseDateOfBirth: '',
    licenseNumber: '',
    licenseIssuingCountry: '',
    licenseIssuingState: '',
    licenseIssueDate: '',
    licenseExpirationDate: '',
    licenseIssuingAuthority: '',
    licenseClass: '',
    passportSurname: '',
    passportGivenName: '',
    passportDateOfBirth: '',
    passportSex: '',
    passportBirthPlace: '',
    passportNationality: '',
    passportIssuingCountry: '',
    passportNumber: '',
    passportType: '',
    passportNationalIdentificationNumber: '',
    passportIssuingAuthority: '',
    passportIssueDate: '',
    passportExpirationDate: '',
    customFields: [],
  };
}


// deep55440 E2: plaintext draft conversion read only the section
// matching the cipher type and only its known keys, so a
// non-matching payload (a login item also carrying card data, a
// card carrying login credentials) and unknown keys at any level
// were silently dropped on import. Preserve every non-empty such
// value as a custom field (hidden when secret-shaped) instead of
// merely counting the loss. Keys handled elsewhere in the import
// pipeline (ids, folder/collection assignment, attachment
// metadata, trash/archive/creation stamps) are not duplicated
// into fields.
const IMPORT_DRAFT_SECTION_KEYS: Record<string, { type: number; keys: string[] }> = {
  login: {
    type: 1,
    keys: ['username', 'password', 'totp', 'uris', 'uri', 'fido2Credentials',
      'autofillOnPageLoad', 'httpAuthenticationEnabled', 'passwordRevisionDate'],
  },
  secureNote: { type: 2, keys: ['type'] },
  card: { type: 3, keys: ['cardholderName', 'number', 'brand', 'expMonth', 'expYear', 'code'] },
  identity: {
    type: 4,
    keys: ['title', 'firstName', 'middleName', 'lastName', 'username', 'company',
      'ssn', 'passportNumber', 'licenseNumber', 'email', 'phone', 'address1',
      'address2', 'address3', 'city', 'state', 'postalCode', 'country'],
  },
  sshKey: { type: 5, keys: ['privateKey', 'publicKey', 'keyFingerprint', 'fingerprint'] },
  bankAccount: {
    type: 6,
    keys: ['bankName', 'nameOnAccount', 'accountType', 'accountNumber',
      'routingNumber', 'branchNumber', 'pin', 'swiftCode', 'iban', 'bankContactPhone'],
  },
  driversLicense: {
    type: 7,
    keys: ['firstName', 'middleName', 'lastName', 'dateOfBirth', 'licenseNumber',
      'issuingCountry', 'issuingState', 'issueDate', 'expirationDate',
      'issuingAuthority', 'licenseClass'],
  },
  passport: {
    type: 8,
    keys: ['surname', 'givenName', 'dateOfBirth', 'sex', 'birthPlace',
      'nationality', 'issuingCountry', 'passportNumber', 'passportType',
      'nationalIdentificationNumber', 'issuingAuthority', 'issueDate', 'expirationDate'],
  },
};

const IMPORT_DRAFT_KNOWN_TOP_KEYS = new Set([
  'type', 'name', 'notes', 'favorite', 'reprompt', 'key', 'fields',
  'passwordHistory', 'id', 'folderId', 'organizationId', 'collectionIds',
  'attachments', 'attachments2', 'deletedDate', 'archivedDate',
  'creationDate', 'revisionDate', 'object',
  // deep127440 batchB: the sealed-blob `data` is account-encrypted
  // material a plaintext import cannot use; it must not ride along
  // as a custom field. It is dropped and counted instead.
  'data',
  ...Object.keys(IMPORT_DRAFT_SECTION_KEYS),
]);

function preserveUnmappedImportDraftData(
  cipher: Record<string, unknown>, draft: VaultDraft
): { droppedSealedDataCount: number; droppedUnencodableCount: number } {
  let droppedSealedDataCount = 0;
  let droppedUnencodableCount = 0;
  const sealedData = cipher.data;
  if (sealedData !== null && sealedData !== undefined && sealedData !== ''
    && !(typeof sealedData === 'object' && !Array.isArray(sealedData)
      && !Object.keys(sealedData as Record<string, unknown>).length)) {
    droppedSealedDataCount = 1;
  }
  const sensitiveKey = (label: string): boolean => {
    const key = label.split('.').pop() || label;
    return isSecretFieldName(label) || isSecretFieldName(key)
      || ['number', 'code', 'ssn', 'passportNumber', 'licenseNumber',
        'accountNumber', 'routingNumber', 'iban'].includes(key);
  };
  const addField = (label: string, value: unknown): void => {
    if (value === null || value === undefined || value === '') return;
    if (Array.isArray(value) && value.length === 0) return;
    if (value && typeof value === 'object' && Object.keys(value).length === 0) return;
    // deep127440 batchB: safe stringify — a cyclic or
    // adversarially deep value made JSON.stringify throw and
    // failed the whole import; count it as dropped instead.
    let text: string | null;
    if (typeof value === 'string') text = value;
    else if (typeof value === 'number' || typeof value === 'boolean') text = String(value);
    else {
      try {
        text = JSON.stringify(value) ?? null;
      } catch {
        text = null;
      }
    }
    if (!text) {
      droppedUnencodableCount += 1;
      return;
    }
    if (draft.customFields.some((field) => field.label === label && field.value === text)) return;
    draft.customFields.push({
      type: sensitiveKey(label) ? 1 : 0,
      label,
      value: text,
    });
  };
  for (const [key, value] of Object.entries(cipher)) {
    if (!IMPORT_DRAFT_KNOWN_TOP_KEYS.has(key)) addField(key, value);
  }
  // deep127440 batchB: a structured value in a known text slot
  // reads as empty via asText; preserve the value itself here
  // instead of losing it (or storing "[object Object]").
  const isStructured = (value: unknown): boolean =>
    !!value && typeof value === 'object';
  if (isStructured(cipher.name)) addField('name', cipher.name);
  if (isStructured(cipher.notes)) addField('notes', cipher.notes);
  for (const [section, spec] of Object.entries(IMPORT_DRAFT_SECTION_KEYS)) {
    const raw = cipher[section];
    if (raw === null || raw === undefined) continue;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      addField(section, raw);
      continue;
    }
    const record = raw as Record<string, unknown>;
    for (const [key, value] of Object.entries(record)) {
      // Matching section: known keys already landed in native
      // slots. Non-matching section: every value is unmapped.
      // Structured known keys (uris, fido2Credentials) are handled
      // natively; a structured value in a text slot is preserved.
      if (spec.type === draft.type && spec.keys.includes(key)) {
        if (isStructured(value) && key !== 'uris' && key !== 'fido2Credentials') {
          addField(`${section}.${key}`, value);
        }
        continue;
      }
      addField(`${section}.${key}`, value);
    }
  }
  if (Array.isArray(cipher.fields)) {
    for (const rawField of cipher.fields) {
      if (!rawField || typeof rawField !== 'object' || Array.isArray(rawField)) continue;
      const field = rawField as Record<string, unknown>;
      const label = asText(field.name).trim() || 'field';
      if (isStructured(field.name)) addField('field.name', field.name);
      if (isStructured(field.value)) addField(`${label}.value`, field.value);
      for (const [key, value] of Object.entries(field)) {
        if (['name', 'value', 'type', 'linkedId'].includes(key)) continue;
        addField(`${label}.${key}`, value);
      }
    }
  }
  return { droppedSealedDataCount, droppedUnencodableCount };
}

export function importCipherToDraft(cipher: Record<string, unknown>, folderId: string | null): VaultDraft {
  const type = Number(cipher.type || 1) || 1;
  const draft = buildEmptyImportDraft(type);
  draft.name = asText(cipher.name).trim() || 'Untitled';
  draft.notes = asText(cipher.notes);
  draft.favorite = !!cipher.favorite;
  draft.reprompt = Number(cipher.reprompt || 0) === 1;
  draft.folderId = folderId || '';

  // Carry plaintext password history through the draft so the payload
  // builder encrypts and stores it; dropping it here silently lost the
  // history of every plaintext (Bitwarden JSON / 1Password) import.
  // Passwords keep exact whitespace; decPassword marks them as plaintext
  // so a history password that happens to look like a cipher string is
  // still encrypted instead of passed through as ciphertext. Capped at
  // the server maximum (cipherMaxPasswordHistory) so one oversized
  // history cannot fail the whole import.
  const historyRaw = Array.isArray(cipher.passwordHistory) ? cipher.passwordHistory : [];
  const passwordHistory = historyRaw
    .map((entry) => {
      const row = (entry || {}) as Record<string, unknown>;
      const password = typeof row.password === 'string' ? row.password : '';
      if (!password) return null;
      return {
        password,
        decPassword: password,
        lastUsedDate: asText(row.lastUsedDate) || null,
      };
    })
    .filter((entry): entry is { password: string; decPassword: string; lastUsedDate: string | null } => !!entry)
    .slice(0, 100);
  if (passwordHistory.length) draft.passwordHistory = passwordHistory;

  const customFieldsRaw = Array.isArray(cipher.fields) ? cipher.fields : [];
  draft.customFields = customFieldsRaw
    .map((raw) => {
      const field = (raw || {}) as Record<string, unknown>;
      const label = asText(field.name).trim();
      // Unlabelled fields with data (value/linkedId) survive import;
      // dropping them silently lost the value. Empty rows still skip.
      if (!label && !asText(field.value) && field.linkedId == null) return null;
      const parsedType = Number(field.type ?? 0);
      const fieldType = parsedType === 1 || parsedType === 2 || parsedType === 3 ? (parsedType as 1 | 2 | 3) : 0;
      return {
        type: fieldType,
        // Plaintext import cannot safely pass through unknown encrypted values.
        ...cipherFieldMetadata({ linkedId: field.linkedId }),
        label,
        value: asText(field.value),
      };
    })
    .filter((x): x is VaultDraft['customFields'][number] => !!x);

  if (type === 1) {
    const login = (cipher.login || {}) as Record<string, unknown>;
    draft.loginUsername = asText(login.username);
    draft.loginPassword = asText(login.password);
    draft.loginTotp = asText(login.totp);
    const urisRaw = Array.isArray(login.uris) ? login.uris : [];
    const seenUris = new Set<string>();
    const uris = urisRaw
      .map((u) => {
        const row = (u || {}) as Record<string, unknown>;
        const uri = asText(row.uri).trim();
        const matchRaw = row.match;
        return {
          uri,
          match: typeof matchRaw === 'number' && Number.isFinite(matchRaw) ? matchRaw : null,
          originalUri: uri,
          extra: Object.fromEntries(
            Object.entries(row).filter(([key]) => !['uri', 'match'].includes(key))
          ),
        };
      })
      .filter((u) => {
        if (!u.uri) return false;
        // Only scheme/host are case-insensitive; URIs differing in
        // path/query case are distinct and both must survive.
        const key = `${uriDedupeKey(u.uri)}\n${u.match ?? ''}`;
        if (seenUris.has(key)) return false;
        seenUris.add(key);
        return true;
      });
    // deep37440: legacy login.uri (pre-uris single-URI field)
    // survives plaintext import: kept on the draft for the
    // payload builder and folded into loginUris when not already
    // listed, so autofill sees it too.
    const legacyUri = asText(login.uri).trim();
    if (legacyUri) {
      draft.loginLegacyUri = legacyUri;
      if (!uris.some((u) => uriDedupeKey(u.uri) === uriDedupeKey(legacyUri))) {
        uris.push({ uri: legacyUri, match: null, originalUri: legacyUri, extra: {} });
      }
    }
    draft.loginUris = uris.length ? uris : [{ uri: '', match: null, originalUri: '', extra: {} }];
    if (!draft.loginTotp) {
      const totpFieldIndex = draft.customFields.findIndex((field) => isImportTotpFieldName(field.label));
      if (totpFieldIndex >= 0) {
        draft.loginTotp = asText(draft.customFields[totpFieldIndex].value);
        draft.customFields = draft.customFields.filter((_, index) => index !== totpFieldIndex);
      }
    }
    // deep115440 batch5: incomplete Passkeys (empty
    // credentialId/keyValue/rpId) are skipped here too, never
    // stored as shells; the parsers count them as dropped.
    draft.loginFido2Credentials = Array.isArray(login.fido2Credentials)
      ? login.fido2Credentials.filter((item): item is Record<string, unknown> =>
          !!item && typeof item === 'object'
          && !!asText(item.credentialId).trim()
          && !!asText(item.keyValue).trim()
          && !!asText(item.rpId).trim())
      : [];
    draft.loginAutofillOnPageLoad = typeof login.autofillOnPageLoad === 'boolean' ? login.autofillOnPageLoad : null;
    draft.loginHttpAuthenticationEnabled = typeof login.httpAuthenticationEnabled === 'boolean' ? login.httpAuthenticationEnabled : null;
    draft.loginPasswordRevisionDate = asText(login.passwordRevisionDate).trim() || null;
  } else if (type === 3) {
    const card = (cipher.card || {}) as Record<string, unknown>;
    draft.cardholderName = asText(card.cardholderName);
    draft.cardNumber = asText(card.number);
    draft.cardBrand = asText(card.brand);
    draft.cardExpMonth = asText(card.expMonth);
    draft.cardExpYear = asText(card.expYear);
    draft.cardCode = asText(card.code);
  } else if (type === 4) {
    const identity = (cipher.identity || {}) as Record<string, unknown>;
    draft.identTitle = asText(identity.title);
    draft.identFirstName = asText(identity.firstName);
    draft.identMiddleName = asText(identity.middleName);
    draft.identLastName = asText(identity.lastName);
    draft.identUsername = asText(identity.username);
    draft.identCompany = asText(identity.company);
    draft.identSsn = asText(identity.ssn);
    draft.identPassportNumber = asText(identity.passportNumber);
    draft.identLicenseNumber = asText(identity.licenseNumber);
    draft.identEmail = asText(identity.email);
    draft.identPhone = asText(identity.phone);
    draft.identAddress1 = asText(identity.address1);
    draft.identAddress2 = asText(identity.address2);
    draft.identAddress3 = asText(identity.address3);
    draft.identCity = asText(identity.city);
    draft.identState = asText(identity.state);
    draft.identPostalCode = asText(identity.postalCode);
    draft.identCountry = asText(identity.country);
  } else if (type === 5) {
    const sshKey = (cipher.sshKey || {}) as Record<string, unknown>;
    draft.sshPrivateKey = asText(sshKey.privateKey);
    draft.sshPublicKey = asText(sshKey.publicKey);
    draft.sshFingerprint = asText(sshKey.keyFingerprint ?? sshKey.fingerprint);
  } else if (type === 6) {
    const bankAccount = (cipher.bankAccount || {}) as Record<string, unknown>;
    draft.bankName = asText(bankAccount.bankName);
    draft.bankNameOnAccount = asText(bankAccount.nameOnAccount);
    draft.bankAccountType = asText(bankAccount.accountType);
    draft.bankAccountNumber = asText(bankAccount.accountNumber);
    draft.bankRoutingNumber = asText(bankAccount.routingNumber);
    draft.bankBranchNumber = asText(bankAccount.branchNumber);
    draft.bankPin = asText(bankAccount.pin);
    draft.bankSwiftCode = asText(bankAccount.swiftCode);
    draft.bankIban = asText(bankAccount.iban);
    draft.bankContactPhone = asText(bankAccount.bankContactPhone);
  } else if (type === 7) {
    const driversLicense = (cipher.driversLicense || {}) as Record<string, unknown>;
    draft.licenseFirstName = asText(driversLicense.firstName);
    draft.licenseMiddleName = asText(driversLicense.middleName);
    draft.licenseLastName = asText(driversLicense.lastName);
    draft.licenseDateOfBirth = asText(driversLicense.dateOfBirth);
    draft.licenseNumber = asText(driversLicense.licenseNumber);
    draft.licenseIssuingCountry = asText(driversLicense.issuingCountry);
    draft.licenseIssuingState = asText(driversLicense.issuingState);
    draft.licenseIssueDate = asText(driversLicense.issueDate);
    draft.licenseExpirationDate = asText(driversLicense.expirationDate);
    draft.licenseIssuingAuthority = asText(driversLicense.issuingAuthority);
    draft.licenseClass = asText(driversLicense.licenseClass);
  } else if (type === 8) {
    const passport = (cipher.passport || {}) as Record<string, unknown>;
    draft.passportSurname = asText(passport.surname);
    draft.passportGivenName = asText(passport.givenName);
    draft.passportDateOfBirth = asText(passport.dateOfBirth);
    draft.passportSex = asText(passport.sex);
    draft.passportBirthPlace = asText(passport.birthPlace);
    draft.passportNationality = asText(passport.nationality);
    draft.passportIssuingCountry = asText(passport.issuingCountry);
    draft.passportNumber = asText(passport.passportNumber);
    draft.passportType = asText(passport.passportType);
    draft.passportNationalIdentificationNumber = asText(passport.nationalIdentificationNumber);
    draft.passportIssuingAuthority = asText(passport.issuingAuthority);
    draft.passportIssueDate = asText(passport.issueDate);
    draft.passportExpirationDate = asText(passport.expirationDate);
  }
  if (type === 2) {
    const secureNote = (cipher.secureNote || {}) as Record<string, unknown>;
    const noteType = secureNote.type;
    draft.secureNoteType = typeof noteType === 'number' && Number.isInteger(noteType)
      ? noteType
      : null;
  }

  const preserveCounts = preserveUnmappedImportDraftData(cipher, draft);
  // deep115440 batch5: preserved unmapped data can push the draft
  // past the vault caps (200 fields / 100 URIs), which made the
  // server skip the whole item. Drop only the excess here; the
  // import page counts it before chunking.
  const droppedFieldCount = Math.max(0, draft.customFields.length - 200);
  const droppedUriCount = Math.max(0, draft.loginUris.length - 100);
  if (droppedFieldCount > 0) draft.customFields = draft.customFields.slice(0, 200);
  if (droppedUriCount > 0) draft.loginUris = draft.loginUris.slice(0, 100);
  if (droppedFieldCount + droppedUriCount > 0) {
    const counts = draft as unknown as Record<string, unknown>;
    counts.droppedFieldCount = droppedFieldCount;
    counts.droppedUriCount = droppedUriCount;
  }
  // deep127440 batchB: sealed-data / unencodable drops ride on
  // the draft like the truncation counts; the import page counts
  // them into the summary warnings before chunking.
  if (preserveCounts.droppedSealedDataCount + preserveCounts.droppedUnencodableCount > 0) {
    const counts = draft as unknown as Record<string, unknown>;
    counts.droppedSealedDataCount = preserveCounts.droppedSealedDataCount;
    counts.droppedUnencodableCount = preserveCounts.droppedUnencodableCount;
  }
  return draft;
}

export function buildPublicSendUrl(origin: string, accessId: string, keyPart: string): string {
  return `${origin}/#/send/${accessId}/${keyPart}`;
}

export function parseSignalRTextFrames(raw: string): WebVaultSignalRInvocation[] {
  return raw
    .split(SIGNALR_RECORD_SEPARATOR)
    .map((frame) => frame.trim())
    .filter(Boolean)
    .map((frame) => {
      try {
        return JSON.parse(frame) as WebVaultSignalRInvocation;
      } catch {
        return null;
      }
    })
    .filter((frame): frame is WebVaultSignalRInvocation => !!frame);
}

export async function deriveSendKeyParts(sendKeyMaterial: Uint8Array): Promise<{ enc: Uint8Array; mac: Uint8Array }> {
  if (sendKeyMaterial.length >= 48) {
    return { enc: sendKeyMaterial.slice(0, 32), mac: sendKeyMaterial.slice(32, 48) };
  }
  const derived = await hkdf(sendKeyMaterial, SEND_KEY_SALT, SEND_KEY_PURPOSE, 48);
  try {
    return { enc: derived.slice(0, 32), mac: derived.slice(32, 48) };
  } finally {
    derived.fill(0);
  }
}

