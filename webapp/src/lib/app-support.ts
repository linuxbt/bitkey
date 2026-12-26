import { hkdf } from '@/lib/crypto';
import { cipherFieldMetadata } from './cipher-fields';
import { uriDedupeKey } from './import-format-shared';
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
  return String(value);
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
    draft.loginFido2Credentials = Array.isArray(login.fido2Credentials)
      ? login.fido2Credentials.filter((item): item is Record<string, unknown> => !!item && typeof item === 'object')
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
  return { enc: derived.slice(0, 32), mac: derived.slice(32, 48) };
}

