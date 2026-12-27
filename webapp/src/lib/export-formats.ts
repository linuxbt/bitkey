import { argon2idAsync } from '@noble/hashes/argon2.js';
import { strToU8, zipSync } from 'fflate';
import { Uint8ArrayReader, Uint8ArrayWriter, ZipReader, ZipWriter, configure as configureZipJs } from '@zip.js/zip.js';
import type { PreloginKdfConfig } from './api/auth';
import { expandSealedCipher } from './cipher-blob';
import { parseSealedCipherBlob } from '@shared/cipher-blob';
import { base64ToBytes, bytesToBase64, decryptStr, encryptLegacyBw, encryptStr, hkdfExpand, unwrapXaesKey, pbkdf2, requireWebCrypto } from './crypto';
import { looksLikeCipherString as isCipherString } from './app-support';
import { validatePasswordProtectedExportKdfConfig, validatePasswordProtectedFileKdfConfig } from '../../../shared/kdf';
import type { Cipher, Folder } from './types';
import { sha256HexOfBytes } from './import-attachments';

configureZipJs({ useWebWorkers: false });

export const EXPORT_FORMATS = [
  { id: 'bitwarden_json', label: 'Bitwarden (vault as json)' },
  { id: 'bitwarden_csv', label: 'Bitwarden (vault as csv)' },
  { id: 'bitwarden_encrypted_json', label: 'Bitwarden (encrypted vault as json)' },
  { id: 'bitwarden_json_zip', label: 'Bitwarden (vault + attachments as zip)' },
  { id: 'bitwarden_encrypted_json_zip', label: 'Bitwarden (encrypted vault + attachments as zip)' },
  { id: 'nodewarden_json', label: 'NodeWarden (vault + attachments as json)' },
  { id: 'nodewarden_encrypted_json', label: 'NodeWarden (encrypted vault + attachments as json)' },
] as const;

export type ExportFormatId = (typeof EXPORT_FORMATS)[number]['id'];
export type EncryptedJsonMode = 'account' | 'password';

export interface ExportRequest {
  format: ExportFormatId;
  encryptedJsonMode?: EncryptedJsonMode;
  filePassword?: string;
  zipPassword?: string;
  masterPassword?: string;
}

export interface ExportDownloadPayload {
  fileName: string;
  mimeType: string;
  bytes: Uint8Array;
}

export interface ZipAttachmentEntry {
  cipherId: string;
  // deep127440 batchB: the source cipher object itself. Duplicate
  // cipher ids in the snapshot made the id->index map point every
  // attachment at the last duplicate; identity keeps each
  // attachment on the item it was collected from.
  cipherRef?: object;
  // Source attachment id: the unique identity of this file within its
  // cipher, carried into NodeWarden records so import can deduplicate
  // by identity instead of by file name.
  attachmentId?: string | null;
  fileName: string;
  bytes: Uint8Array;
}

export interface NodeWardenAttachmentRecord {
  cipherId: string;
  cipherIndex: number | null;
  attachmentId: string | null;
  fileName: string;
  // Plaintext size and SHA-256 of the plaintext bytes: import verifies
  // the hash before mounting, so a corrupted or swapped record is
  // counted and skipped instead of landing on the item.
  size: number;
  sha256: string;
  data: string;
}

interface BuildPlainJsonArgs {
  folders: Folder[];
  ciphers: Cipher[];
  userEncB64: string;
  userMacB64: string;
  // Damaged folders no exported item references export with a blank
  // name instead of aborting (deep6240); the count is reported here
  // so the loss is warned about, never silent.
  onDamagedUnusedFolders?: (count: number) => void;
}

interface BuildEncryptedJsonArgs {
  folders: Folder[];
  ciphers: Cipher[];
  userEncB64: string;
  userMacB64: string;
}

interface PasswordProtectedArgs {
  plaintextJson: string;
  password: string;
  kdf: PreloginKdfConfig;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object';
}

function csvText(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

// Neutralize spreadsheet formulas (= + - @ and full-width variants) by
// prefixing a tab, so opening the CSV cannot execute attacker-controlled
// cells. Secret cells (login password / TOTP) are exempt: prefixing them
// changed the credential itself, so re-importing the CSV silently
// imported a different password. They are written exact, and the export
// warning tells the user not to open the file as a spreadsheet.
function escapeCsvCell(value: unknown, preserveExact = false): string {
  let text = csvText(value);
  if (!preserveExact && /^[\s\p{Cc}\p{Cf}]*[=+\-@＝＋－＠]/u.test(text)) {
    text = `\t${text}`;
  }
  if (!/[",\r\n]/.test(text)) return text;
  return `"${text.replace(/"/g, '""')}"`;
}

// Column indexes in BITWARDEN_CSV_HEADERS whose values are secrets and
// must round-trip byte-exact: login_password and login_totp.
const CSV_EXACT_SECRET_COLUMNS = new Set([9, 10]);

function buildCsvString(rows: string[][]): string {
  return `${rows.map((row) => row.map((cell, index) => escapeCsvCell(cell, CSV_EXACT_SECRET_COLUMNS.has(index))).join(',')).join('\r\n')}\r\n`;
}

// The login_uri cell is itself a one-row CSV list nested inside the
// outer CSV row: a URI containing a comma or quote is quoted (and its
// quotes doubled) at this inner level, the whole cell is escaped
// again by buildCsvString, and the importer parses the inner row
// back with parseSerializedUris. Values are written exact here — the
// spreadsheet-formula tab prefix belongs to the outer cell only, a
// tab inside the nested list would become part of the URI.
function buildSingleRowCsvString(values: string[]): string {
  return values.map((value) => escapeCsvCell(value, true)).join(',');
}

// Largest NodeWarden JSON export the importer accepts. Attachment
// bytes ride base64-in-JSON, so ~24 MiB of attachments already
// export past the generic 32 MiB import-text cap and the file could
// not be re-imported. The importer allows this source up to the
// same 256 MiB ceiling as a ZIP bundle; exports beyond it (roughly
// 190 MiB of attachments) should use the ZIP format instead, whose
// attachments are separate entries. Shared so exporter and importer
// cannot drift apart.
export const NODEWARDEN_JSON_MAX_IMPORT_BYTES = 256 * 1024 * 1024;

function normalizeString(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return String(value);
}

function normalizeNumber(value: unknown, fallback = 0): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return n;
}

function cloneValue<T>(value: T): T {
  if (value === null || value === undefined) return value;
  if (typeof structuredClone === 'function') {
    try {
      return structuredClone(value);
    } catch {
      // ignore and fallback
    }
  }
  try {
    return JSON.parse(JSON.stringify(value)) as T;
  } catch {
    return value;
  }
}

function randomGuid(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function getCipherKeyParts(cipher: Cipher, userEnc: Uint8Array, userMac: Uint8Array): Promise<{ enc: Uint8Array; mac: Uint8Array }> {
  if (cipher.key && typeof cipher.key === 'string') {
    const raw = await unwrapXaesKey(cipher.key, userEnc, userMac);
    return { enc: raw.enc, mac: raw.kid };
  }
  return { enc: userEnc, mac: userMac };
}

// A plaintext export must never silently mix ciphertext into the output:
// a field that looks encrypted but cannot be decrypted is recorded here
// and the whole export aborts with a count (see
// buildPlainBitwardenJsonDocument). Substituting the raw cipher string
// would produce a "plaintext" backup that quietly loses that field on
// re-import, and marking it inline would corrupt the import format.
export class PlainExportDecryptError extends Error {
  readonly failureCount: number;
  readonly failures: string[];
  constructor(failures: string[]) {
    super(
      `Plaintext export aborted: ${failures.length} field(s) could not be decrypted ` +
      `(${failures.slice(0, 10).join(', ')}${failures.length > 10 ? ', ...' : ''}). ` +
      'No export file was produced and no ciphertext was substituted. ' +
      'Use an encrypted export, or repair/remove the damaged item(s) and retry.'
    );
    this.name = 'PlainExportDecryptError';
    this.failureCount = failures.length;
    this.failures = failures;
  }
}

async function decryptMaybe(
  value: unknown,
  enc: Uint8Array,
  mac: Uint8Array,
  failures?: string[],
  fieldLabel = 'field'
): Promise<string | null> {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string') {
    // deep43440 E1: an object/array where a scalar field belongs is
    // corrupt data — String() would export "[object Object]" as if
    // it were the value. Record a decrypt failure and abort like
    // an undecryptable cipher string. Numbers/booleans keep the
    // legacy String() compatibility.
    if (typeof value === 'object') {
      if (failures) {
        failures.push(fieldLabel);
        return null;
      }
      throw new PlainExportDecryptError([fieldLabel]);
    }
    return String(value);
  }
  const raw = value;
  if (!raw) return '';
  if (!isCipherString(raw)) return raw;
  try {
    return await decryptStr(raw, enc, mac);
  } catch {
    if (failures) {
      failures.push(fieldLabel);
      return null;
    }
    throw new PlainExportDecryptError([fieldLabel]);
  }
}

async function deepDecryptUnknown(
  value: unknown,
  enc: Uint8Array,
  mac: Uint8Array,
  failures?: string[],
  path = 'field'
): Promise<unknown> {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return decryptMaybe(value, enc, mac, failures, path);
  if (Array.isArray(value)) {
    return Promise.all(value.map((item, index) => deepDecryptUnknown(item, enc, mac, failures, `${path}[${index}]`)));
  }
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = await deepDecryptUnknown(v, enc, mac, failures, `${path}.${k}`);
    }
    return out;
  }
  return value;
}

function mapCipherCommonMetadata(cipher: Cipher): Record<string, unknown> {
  const out: Record<string, unknown> = {
    id: cipher.id,
    type: normalizeNumber(cipher.type, 1),
    reprompt: normalizeNumber(cipher.reprompt, 0),
    favorite: !!cipher.favorite,
    folderId: normalizeString(cipher.folderId),
    creationDate: normalizeString(cipher.creationDate),
    revisionDate: normalizeString(cipher.revisionDate),
    // Carry trash/archive state so re-importing this export does not
    // resurrect archived (or deleted) items as normal vault items.
    deletedDate: normalizeString(cipher.deletedDate),
    archivedDate: normalizeString(cipher.archivedDate),
    collectionIds: null,
  };
  if ((out.creationDate as string | null) === null) delete out.creationDate;
  if ((out.revisionDate as string | null) === null) delete out.revisionDate;
  if ((out.deletedDate as string | null) === null) delete out.deletedDate;
  if ((out.archivedDate as string | null) === null) delete out.archivedDate;
  if ((out.folderId as string | null) === null) delete out.folderId;
  return out;
}


// deep37440 D-M5: account-encrypted export typed payloads are
// whitelist-built. Arbitrary keys riding in stored login/sshKey/
// bankAccount/driversLicense/passport objects (dec* plaintext
// mirrors aside, already stripped) must not leak into the export
// file; every official field is kept, folding a PascalCase alias
// when the camelCase spelling is absent so legacy rows lose
// nothing legitimate.
const EXPORT_TYPED_FIELDS: Record<string, readonly string[]> = {
  bankAccount: ['bankName', 'nameOnAccount', 'accountType', 'accountNumber', 'routingNumber', 'branchNumber', 'pin', 'swiftCode', 'iban', 'bankContactPhone'],
  driversLicense: ['firstName', 'middleName', 'lastName', 'dateOfBirth', 'licenseNumber', 'issuingCountry', 'issuingState', 'issueDate', 'expirationDate', 'issuingAuthority', 'licenseClass'],
  passport: ['surname', 'givenName', 'dateOfBirth', 'sex', 'birthPlace', 'nationality', 'issuingCountry', 'passportNumber', 'passportType', 'nationalIdentificationNumber', 'issuingAuthority', 'issueDate', 'expirationDate'],
};
const EXPORT_FIDO2_FIELDS = [
  'credentialId', 'keyValue', 'rpId', 'keyType', 'keyAlgorithm',
  'keyCurve', 'counter', 'discoverable', 'userHandle', 'userName',
  'rpName', 'userDisplayName', 'creationDate',
] as const;

function pickExportFields(
  source: unknown,
  keys: readonly string[]
): Record<string, unknown> | null {
  if (!source || typeof source !== 'object' || Array.isArray(source)) return null;
  const record = source as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(record, key)) {
      out[key] = cloneValue(record[key] ?? null);
    } else {
      const alias = key.charAt(0).toUpperCase() + key.slice(1);
      out[key] = Object.prototype.hasOwnProperty.call(record, alias)
        ? cloneValue(record[alias] ?? null)
        : null;
    }
  }
  return out;
}

function mapCipherEncrypted(cipher: Cipher): Record<string, unknown> {
  const out = mapCipherCommonMetadata(cipher);
  out.name = cipher.name ?? null;
  out.notes = cipher.notes ?? null;
  out.key = cipher.key ?? null;
  out.fields = Array.isArray(cipher.fields)
    ? cipher.fields.map((field) => ({
        name: field?.name ?? null,
        value: field?.value ?? null,
        type: normalizeNumber(field?.type, 0),
        linkedId: field?.linkedId ?? null,
      }))
    : [];

  const login = cipher.login;
  out.login = login
    ? {
        username: login.username ?? null,
        password: login.password ?? null,
        totp: login.totp ?? null,
        // Legacy single-URI field and login settings are official
        // fields and stay; anything else in the stored object does
        // not ride into the export.
        uri: (login as Record<string, unknown>).uri
          ?? (login as Record<string, unknown>).Uri ?? null,
        autofillOnPageLoad: typeof login.autofillOnPageLoad === 'boolean'
          ? login.autofillOnPageLoad : null,
        httpAuthenticationEnabled: typeof login.httpAuthenticationEnabled === 'boolean'
          ? login.httpAuthenticationEnabled : null,
        passwordRevisionDate: normalizeString(login.passwordRevisionDate),
        uris: Array.isArray(login.uris)
          ? login.uris.map((uri) => pickExportFields(uri, ['uri', 'uriChecksum', 'match']))
          : [],
        fido2Credentials: Array.isArray(login.fido2Credentials)
          ? login.fido2Credentials.map((credential) => pickExportFields(credential, EXPORT_FIDO2_FIELDS))
          : [],
      }
    : null;

  out.card = cipher.card
    ? {
        cardholderName: cipher.card.cardholderName ?? null,
        brand: cipher.card.brand ?? null,
        number: cipher.card.number ?? null,
        expMonth: cipher.card.expMonth ?? null,
        expYear: cipher.card.expYear ?? null,
        code: cipher.card.code ?? null,
      }
    : null;

  out.identity = cipher.identity
    ? {
        title: cipher.identity.title ?? null,
        firstName: cipher.identity.firstName ?? null,
        middleName: cipher.identity.middleName ?? null,
        lastName: cipher.identity.lastName ?? null,
        username: cipher.identity.username ?? null,
        company: cipher.identity.company ?? null,
        ssn: cipher.identity.ssn ?? null,
        passportNumber: cipher.identity.passportNumber ?? null,
        licenseNumber: cipher.identity.licenseNumber ?? null,
        email: cipher.identity.email ?? null,
        phone: cipher.identity.phone ?? null,
        address1: cipher.identity.address1 ?? null,
        address2: cipher.identity.address2 ?? null,
        address3: cipher.identity.address3 ?? null,
        city: cipher.identity.city ?? null,
        state: cipher.identity.state ?? null,
        postalCode: cipher.identity.postalCode ?? null,
        country: cipher.identity.country ?? null,
      }
    : null;

  out.secureNote = cipher.secureNote
    ? {
        type: normalizeNumber((cipher.secureNote as { type?: unknown }).type, 0),
      }
    : null;

  out.passwordHistory = Array.isArray(cipher.passwordHistory)
    ? cipher.passwordHistory.map((entry) => ({
        password: (entry as { password?: unknown }).password ?? null,
        lastUsedDate: (entry as { lastUsedDate?: unknown }).lastUsedDate ?? null,
      }))
    : [];

  out.sshKey = cipher.sshKey
    ? {
        privateKey: cipher.sshKey.privateKey ?? null,
        publicKey: cipher.sshKey.publicKey ?? null,
        keyFingerprint: cipher.sshKey.keyFingerprint ?? cipher.sshKey.fingerprint ?? null,
        // Keep legacy alias for compatibility with older importers.
        fingerprint: cipher.sshKey.keyFingerprint ?? cipher.sshKey.fingerprint ?? null,
      }
    : null;
  out.bankAccount = pickExportFields(cipher.bankAccount, EXPORT_TYPED_FIELDS.bankAccount);
  out.driversLicense = pickExportFields(cipher.driversLicense, EXPORT_TYPED_FIELDS.driversLicense);
  out.passport = pickExportFields(cipher.passport, EXPORT_TYPED_FIELDS.passport);

  // deep4320: a sealed blob rides along beside the outer fields,
  // never instead of them — the outer copy may be newer than the
  // sealed snapshot, and dropping it lost the current content on
  // re-import (deep2640 kept data but discarded the outer fields).
  const sealedBlob = cipher.data != null ? parseSealedCipherBlob(cipher.data, cipher.key) : null;
  if (sealedBlob) {
    // deep14640: rebuild the sealed blob from its three known fields
    // so extra keys riding in the stored JSON never leak into the
    // export (they are not part of the sealed format).
    out.data = JSON.stringify({
      format_version: sealedBlob.format_version,
      wrapped_cek: sealedBlob.wrapped_cek,
      envelope: sealedBlob.envelope,
    });
  }

  return out;
}

// deep4320: does the outer (field-model) copy carry any content of
// its own, beyond the name? Metadata-only shells (a login object of
// nulls, a secureNote type, dates, uri checksums) do not count.
function hasOuterCipherContent(cipher: Cipher): boolean {
  const metadataKeys = new Set([
    'creationDate', 'passwordRevisionDate', 'lastUsedDate', 'uriChecksum',
  ]);
  const scan = (value: unknown): boolean => {
    if (typeof value === 'string') return value !== '';
    if (Array.isArray(value)) return value.some(scan);
    if (value && typeof value === 'object') {
      return Object.entries(value).some(
        ([key, entry]) => !key.startsWith('dec') && !metadataKeys.has(key) && scan(entry)
      );
    }
    return false;
  };
  return scan([
    cipher.notes, cipher.fields, cipher.passwordHistory,
    cipher.login, cipher.card, cipher.identity, cipher.sshKey,
    cipher.bankAccount, cipher.driversLicense, cipher.passport,
  ]);
}

async function mapCipherPlain(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  failures: string[]
): Promise<Record<string, unknown>> {
  const attemptFailures: string[] = [];
  const out = await mapCipherPlainOnce(cipher, userEnc, userMac, attemptFailures);
  if (!attemptFailures.length) return out;
  // deep31440: fields actually encrypted under the USER key beside
  // a stale/damaged item key (or an item key that no longer
  // unwraps) get one retry with the item key stripped, so
  // getCipherKeyParts falls back to the user key. Only a clean
  // retry wins; otherwise the original failures stand.
  // Exception: when the item's content lives only in the sealed
  // blob (no outer fields), stripping the key makes the retry
  // "succeed" as a blank item — an unauthentic/damaged blob then
  // exported silently instead of aborting. That shape must keep
  // the original failure (the sealed retry below cannot rescue a
  // blob that does not expand either).
  const contentOnlyInBlob = cipher.data != null && !hasOuterCipherContent(cipher);
  if (cipher.key && !contentOnlyInBlob) {
    const userKeyFailures: string[] = [];
    const userKeyRetry = await mapCipherPlainOnce(
      { ...cipher, key: null }, userEnc, userMac, userKeyFailures);
    if (!userKeyFailures.length) return userKeyRetry;
  }
  // export-key: an SDK item can carry a legacy item key (not an XAES
  // key) beside outer fields, so unwrap fails with `.key` even though
  // the sealed blob is intact and the Web Vault displays the item via
  // its sealed fallback. Mirror decrypt-cipher: on any outer failure,
  // expand the sealed snapshot and retry once before aborting.
  if (cipher.data != null && parseSealedCipherBlob(cipher.data, cipher.key)
    && cipher.name != null && hasOuterCipherContent(cipher)) {
    try {
      const expanded = await expandSealedCipher(cipher, userEnc, userMac);
      const retryFailures: string[] = [];
      const retry = await mapCipherPlainOnce(expanded, userEnc, userMac, retryFailures);
      if (!retryFailures.length) return retry;
    } catch {
      // Keep the original failures; the export aborts loudly below.
    }
  }
  failures.push(...attemptFailures);
  return out;
}

async function mapCipherPlainOnce(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  failures: string[]
): Promise<Record<string, unknown>> {
  const owner = `item ${cipher.id || '(no id)'}`;
  const localFailures: string[] = [];
  // deep4320: expand the sealed snapshot only when it is the item's
  // content (nameless sealed row, or an outer shell with no content
  // of its own), matching decrypt-cipher. When the outer fields
  // carry content they are the current copy and the sealed blob may
  // be stale — expanding it exported the old content over the new.
  if (cipher.data != null && parseSealedCipherBlob(cipher.data, cipher.key)
    && (cipher.name == null || !hasOuterCipherContent(cipher))) {
    try {
      cipher = await expandSealedCipher(cipher, userEnc, userMac);
    } catch {
      failures.push(`${owner}.data`);
      return mapCipherCommonMetadata(cipher);
    }
  }
  let keyParts: { enc: Uint8Array; mac: Uint8Array };
  try {
    keyParts = await getCipherKeyParts(cipher, userEnc, userMac);
  } catch {
    failures.push(`${owner}.key`);
    return mapCipherCommonMetadata(cipher);
  }
  const out = mapCipherCommonMetadata(cipher);

  out.name = await decryptMaybe(cipher.name ?? null, keyParts.enc, keyParts.mac, localFailures, 'name');
  out.notes = await decryptMaybe(cipher.notes ?? null, keyParts.enc, keyParts.mac, localFailures, 'notes');
  out.fields = Array.isArray(cipher.fields)
    ? await Promise.all(
        cipher.fields.map(async (field, index) => ({
          name: await decryptMaybe(field?.name ?? null, keyParts.enc, keyParts.mac, localFailures, `fields[${index}].name`),
          value: await decryptMaybe(field?.value ?? null, keyParts.enc, keyParts.mac, localFailures, `fields[${index}].value`),
          type: normalizeNumber(field?.type, 0),
          linkedId: field?.linkedId ?? null,
        }))
      )
    : [];

  if (cipher.login) {
    const plainUris = Array.isArray(cipher.login.uris)
      ? await Promise.all(
          cipher.login.uris.map(async (uri, index) => ({
            uri: await decryptMaybe(uri?.uri ?? null, keyParts.enc, keyParts.mac, localFailures, `login.uris[${index}].uri`),
            // deep122640 batch2: uriChecksum rides in the
            // plaintext JSON too (the encrypted export kept it;
            // dropping it here reset URI verification on
            // re-import).
            uriChecksum: await decryptMaybe(
              (uri as { uriChecksum?: unknown })?.uriChecksum ?? null,
              keyParts.enc, keyParts.mac, localFailures,
              `login.uris[${index}].uriChecksum`),
            match: (uri as { match?: unknown })?.match ?? null,
          }))
        )
      : [];
    // deep2760: legacy login.uri (pre-uris single-URI field) was dropped
    // here, so a plaintext export silently lost the only URI of an old
    // item. Decrypt and write it back, and fold it into uris when uris
    // carries nothing usable so importers/CSV that only read uris keep it.
    const legacyUri = await decryptMaybe(cipher.login.uri ?? null, keyParts.enc, keyParts.mac, localFailures, 'login.uri');
    const hasUsableUri = plainUris.some((entry) => typeof entry.uri === 'string' && entry.uri.trim());
    out.login = {
      // Login settings are not encrypted fields, but dropping them
      // here silently reset autofill behaviour / password age on
      // every plaintext export -> re-import round trip.
      autofillOnPageLoad: typeof cipher.login.autofillOnPageLoad === 'boolean' ? cipher.login.autofillOnPageLoad : null,
      passwordRevisionDate: normalizeString(cipher.login.passwordRevisionDate),
      httpAuthenticationEnabled: typeof (cipher.login as Record<string, unknown>).httpAuthenticationEnabled === 'boolean'
        ? (cipher.login as Record<string, unknown>).httpAuthenticationEnabled as boolean
        : null,
      username: await decryptMaybe(cipher.login.username ?? null, keyParts.enc, keyParts.mac, localFailures, 'login.username'),
      password: await decryptMaybe(cipher.login.password ?? null, keyParts.enc, keyParts.mac, localFailures, 'login.password'),
      totp: await decryptMaybe(cipher.login.totp ?? null, keyParts.enc, keyParts.mac, localFailures, 'login.totp'),
      uri: legacyUri,
      uris: !hasUsableUri && legacyUri && legacyUri.trim()
        ? [{ uri: legacyUri, match: null }]
        : plainUris,
      fido2Credentials: Array.isArray(cipher.login.fido2Credentials)
        ? await Promise.all(
            cipher.login.fido2Credentials.map((credential, index) => deepDecryptUnknown(credential, keyParts.enc, keyParts.mac, localFailures, `login.fido2Credentials[${index}]`))
          )
        : [],
    };
  } else {
    out.login = null;
  }

  out.card = cipher.card ? await deepDecryptUnknown(cloneWithoutDecodedFields(cipher.card), keyParts.enc, keyParts.mac, localFailures, 'card') : null;
  out.identity = cipher.identity ? await deepDecryptUnknown(cloneWithoutDecodedFields(cipher.identity), keyParts.enc, keyParts.mac, localFailures, 'identity') : null;
  if (cipher.sshKey) {
    const decryptedSshKey = (await deepDecryptUnknown(
      cloneWithoutDecodedFields(cipher.sshKey),
      keyParts.enc,
      keyParts.mac,
      localFailures,
      'sshKey'
    )) as Record<string, unknown>;
    const fingerprint = (decryptedSshKey.keyFingerprint ?? decryptedSshKey.fingerprint ?? null) as string | null;
    out.sshKey = {
      ...decryptedSshKey,
      privateKey: decryptedSshKey.privateKey ?? null,
      publicKey: decryptedSshKey.publicKey ?? null,
      keyFingerprint: fingerprint,
      // Keep legacy alias for compatibility with older importers.
      fingerprint,
    };
  } else {
    out.sshKey = null;
  }
  out.bankAccount = cipher.bankAccount
    ? await deepDecryptUnknown(cloneWithoutDecodedFields(cipher.bankAccount), keyParts.enc, keyParts.mac, localFailures, 'bankAccount')
    : null;
  out.driversLicense = cipher.driversLicense
    ? await deepDecryptUnknown(cloneWithoutDecodedFields(cipher.driversLicense), keyParts.enc, keyParts.mac, localFailures, 'driversLicense')
    : null;
  out.passport = cipher.passport
    ? await deepDecryptUnknown(cloneWithoutDecodedFields(cipher.passport), keyParts.enc, keyParts.mac, localFailures, 'passport')
    : null;
  out.secureNote = cipher.secureNote
    ? {
        type: normalizeNumber((cipher.secureNote as { type?: unknown }).type, 0),
      }
    : null;

  out.passwordHistory = Array.isArray(cipher.passwordHistory)
    ? await Promise.all(
        cipher.passwordHistory.map(async (entry, index) => ({
          password: await decryptMaybe((entry as { password?: unknown }).password ?? null, keyParts.enc, keyParts.mac, localFailures, `passwordHistory[${index}].password`),
          lastUsedDate: normalizeString((entry as { lastUsedDate?: unknown }).lastUsedDate),
        }))
      )
    : [];

  for (const failure of localFailures) failures.push(`${owner}.${failure}`);
  return out;
}

async function decryptFolderName(
  folder: Folder,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  failures: string[]
): Promise<string> {
  const value = await decryptMaybe(folder.name ?? '', userEnc, userMac, failures, `folder ${folder.id || '(no id)'}.name`);
  return value || '';
}

function trimNullKeys(value: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

function filterExportableCiphers(ciphers: Cipher[]): Cipher[] {
  // Only trash is excluded (the export UI warns about that). Items
  // carrying an organizationId marker (e.g. imported from an
  // organization export before collections were converted to
  // folders) must NOT be silently excluded: they are exported as
  // personal items, and if one is really encrypted under an
  // organization key the plaintext export aborts loudly with a
  // decrypt-failure count instead of producing a backup that is
  // quietly missing items.
  return ciphers.filter((cipher) => !cipher.deletedDate);
}

// deep3600: NodeWarden attachment records point at items by index in
// the exported items array. Derive that index from the same
// filterExportableCiphers order both document builders use, straight
// from the raw snapshot — the account-encrypted export must not need
// the plaintext document (and its decrypt-failure abort) just to
// number the attachments.
export function buildExportableCipherIndexById(ciphers: Cipher[]): Map<string, number> {
  const indexById = new Map<string, number>();
  filterExportableCiphers(ciphers).forEach((cipher, index) => {
    const id = String(cipher.id || '').trim();
    if (id) indexById.set(id, index);
  });
  return indexById;
}

// deep127440 batchB: identity twin of the id map above, for
// attachment records collected from the cipher objects directly.
export function buildExportableCipherIndexByIdentity(ciphers: Cipher[]): Map<object, number> {
  const indexByIdentity = new Map<object, number>();
  filterExportableCiphers(ciphers).forEach((cipher, index) => {
    indexByIdentity.set(cipher, index);
  });
  return indexByIdentity;
}

export async function buildPlainBitwardenJsonDocument(args: BuildPlainJsonArgs): Promise<Record<string, unknown>> {
  const userEnc = base64ToBytes(args.userEncB64);
  const userMac = base64ToBytes(args.userMacB64);

  const failures: string[] = [];
  const exportableCiphers = filterExportableCiphers(args.ciphers);
  // deep6240: a damaged folder that no exported item references must
  // not abort the whole plaintext export; only folders actually in
  // use contribute decrypt failures. Unused folders still export
  // (blank name when undecryptable) so the folder list is preserved.
  const usedFolderIds = new Set(
    exportableCiphers.map((cipher) => String(cipher.folderId || '').trim()).filter(Boolean)
  );
  const unusedFolderFailures: string[] = [];
  const folders = await Promise.all(
    args.folders.map(async (folder) => ({
      id: folder.id,
      name: await decryptFolderName(
        folder, userEnc, userMac,
        usedFolderIds.has(String(folder.id || '').trim()) ? failures : unusedFolderFailures
      ),
    }))
  );
  if (unusedFolderFailures.length) {
    args.onDamagedUnusedFolders?.(unusedFolderFailures.length);
  }

  const items = await Promise.all(
    exportableCiphers.map((cipher) => mapCipherPlain(cipher, userEnc, userMac, failures))
  );

  // Abort instead of emitting a plaintext file with ciphertext mixed in
  // (or fields silently blanked). CSV, password-protected JSON and
  // NodeWarden plaintext exports all build on this document, so they
  // abort the same way; account-encrypted export does not decrypt and
  // remains available for damaged items.
  if (failures.length) throw new PlainExportDecryptError(failures);

  return {
    encrypted: false,
    folders,
    items: items.map((item) => trimNullKeys(item)),
  };
}

export async function buildPlainBitwardenJsonString(args: BuildPlainJsonArgs): Promise<string> {
  const doc = await buildPlainBitwardenJsonDocument(args);
  return JSON.stringify(doc, null, 2);
}

const BITWARDEN_CSV_HEADERS = [
  'folder',
  'favorite',
  'type',
  'name',
  'notes',
  'fields',
  'reprompt',
  'login_uri',
  'login_username',
  'login_password',
  'login_totp',
  // Bitkey extension columns (ignored by other CSV importers). The
  // stock Bitwarden columns cannot express archive/trash state, item
  // types other than login/note, or custom fields losslessly: without
  // these, re-importing our own CSV resurrected archived items as live
  // ones and downgraded bank-account / drivers-license / passport
  // items (types 6/7/8) to secure notes. archived_date/deleted_date
  // carry the state, nodewarden_type the numeric item type, and
  // nodewarden_data_json the exact custom fields plus the typed
  // object (card/identity/sshKey/bankAccount/driversLicense/passport)
  // as JSON, so values containing ': ' or newlines and field names
  // that look like metadata (nodewardenType, card.number, ...) can no
  // longer be split wrong or hijack the item type on re-import. The
  // legacy `fields` column is still written for other importers.
  'archived_date',
  'deleted_date',
  'nodewarden_type',
  'nodewarden_data_json',
] as const;

function bitwardenCsvType(type: number): 'login' | 'note' {
  return type === 1 ? 'login' : 'note';
}

function sourceTypeLabel(type: number): string {
  if (type === 3) return 'card';
  if (type === 4) return 'identity';
  if (type === 5) return 'sshKey';
  if (type === 6) return 'bankAccount';
  if (type === 7) return 'driversLicense';
  if (type === 8) return 'passport';
  if (type === 2) return 'note';
  return `type ${type}`;
}

function appendFieldLine(lines: string[], name: unknown, value: unknown): void {
  const key = csvText(name).trim();
  const text = csvText(value);
  if (!key || !text) return;
  lines.push(`${key}: ${text}`);
}

function appendRecordFieldLines(lines: string[], prefix: string, value: unknown): void {
  if (!isRecord(value)) return;
  for (const [key, fieldValue] of Object.entries(value)) {
    appendFieldLine(lines, `${prefix}.${key}`, fieldValue);
  }
}

function cloneWithoutDecodedFields(value: unknown): Record<string, unknown> | null {
  if (!isRecord(value)) return null;
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    // deep117840 B1: variant spellings (DecName, dec_name,
    // dec-name) are decrypted-field markers too, not just decName.
    if (/^[Dd]ec(?:[A-Z]|[_-])/.test(key)) continue;
    out[key] = cloneValue(item);
  }
  return out;
}

const BITWARDEN_CSV_OBJECT_FIELDS: Record<string, readonly string[]> = {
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

function appendKnownRecordFieldLines(lines: string[], prefix: string, value: unknown): void {
  if (!isRecord(value)) return;
  const keys = BITWARDEN_CSV_OBJECT_FIELDS[prefix];
  if (!keys) {
    appendRecordFieldLines(lines, prefix, value);
    return;
  }
  for (const key of keys) {
    appendFieldLine(lines, `${prefix}.${key}`, value[key]);
  }
}

function buildBitwardenCsvFields(item: Record<string, unknown>, type: number): string {
  const lines: string[] = [];
  const fields = Array.isArray(item.fields) ? item.fields : [];
  for (const field of fields) {
    if (!isRecord(field)) continue;
    appendFieldLine(lines, field.name, field.value);
  }
  if (type !== 1 && type !== 2) {
    const sourceLabel = sourceTypeLabel(type);
    appendFieldLine(lines, 'nodewardenType', sourceLabel);
    appendKnownRecordFieldLines(lines, sourceLabel, item[sourceLabel]);
  }
  for (const field of unknownCsvExportFields(item, type)) {
    appendFieldLine(lines, field.name, field.value);
  }
  return lines.join('\n');
}

// Exact custom fields + typed object as JSON for the
// nodewarden_data_json column. Unlike the legacy `name: value` lines
// in `fields`, this preserves empty values, field type/linkedId, and
// values or names containing ': ' or newlines byte-for-byte, and a
// custom field named e.g. nodewardenType stays a custom field.
function buildBitwardenCsvNodeWardenData(item: Record<string, unknown>, type: number): string {
  const fieldsRaw = Array.isArray(item.fields) ? item.fields : [];
  const fields = [
    ...fieldsRaw
      .filter((field) => isRecord(field))
      .map((field) => {
        const row = field as Record<string, unknown>;
        return {
          name: row.name == null ? null : csvText(row.name),
          value: row.value == null ? null : csvText(row.value),
          type: normalizeNumber(row.type, 0),
          linkedId: row.linkedId == null ? null : normalizeNumber(row.linkedId, 0),
        };
      }),
    ...unknownCsvExportFields(item, type),
  ];
  let object: Record<string, unknown> | null = null;
  if (type !== 1 && type !== 2) {
    const sourceLabel = sourceTypeLabel(type);
    const raw = item[sourceLabel];
    if (isRecord(raw)) {
      object = {};
      const keys = BITWARDEN_CSV_OBJECT_FIELDS[sourceLabel];
      if (keys) {
        for (const key of keys) {
          object[key] = raw[key] == null ? null : csvText(raw[key]);
        }
      } else {
        for (const [key, value] of Object.entries(raw)) {
          object[key] = value == null ? null : csvText(value);
        }
      }
    }
  }
  // Login settings + per-URI match types have no Bitwarden CSV
  // columns; carry them in the extension JSON so our own CSV
  // round-trips them instead of silently resetting them. uriMatches
  // aligns with the (non-empty) login_uri cell entries, in order.
  let login: Record<string, unknown> | null = null;
  if (type === 1 && isRecord(item.login)) {
    const rawLogin = item.login as Record<string, unknown>;
    const uriMatches = bitwardenCsvLoginUriEntries(rawLogin)
      .map((entry) => entry.match);
    login = {
      autofillOnPageLoad: typeof rawLogin.autofillOnPageLoad === 'boolean' ? rawLogin.autofillOnPageLoad : null,
      passwordRevisionDate: typeof rawLogin.passwordRevisionDate === 'string' ? rawLogin.passwordRevisionDate : null,
      httpAuthenticationEnabled: typeof rawLogin.httpAuthenticationEnabled === 'boolean' ? rawLogin.httpAuthenticationEnabled : null,
      uriMatches,
    };
  }
  // deep43440 E2: passkeys + password history have no CSV columns
  // either; carry them in the extension JSON (whitelisted keys,
  // same shape as the JSON export). Older importers parse this
  // column by picking known keys only, so the new keys are ignored
  // there instead of breaking the row.
  const rawLoginForFido2 = type === 1 && isRecord(item.login)
    ? item.login as Record<string, unknown> : null;
  const fido2Credentials = Array.isArray(rawLoginForFido2?.fido2Credentials)
    ? rawLoginForFido2.fido2Credentials
        .filter((credential) => isRecord(credential))
        .map((credential) => pickExportFields(credential, EXPORT_FIDO2_FIELDS))
    : [];
  const passwordHistory = (Array.isArray(item.passwordHistory) ? item.passwordHistory : [])
    .filter((entry) => isRecord(entry))
    .map((entry) => ({
      password: (entry as Record<string, unknown>).password == null
        ? null : csvText((entry as Record<string, unknown>).password),
      lastUsedDate: (entry as Record<string, unknown>).lastUsedDate == null
        ? null : csvText((entry as Record<string, unknown>).lastUsedDate),
    }));
  // deep49440 C8: secureNote.type and creationDate have no CSV
  // columns either; without them a note round-trip reset the note
  // type to 0 and every item's creation time to the import time.
  const secureNote = type === 2 && isRecord(item.secureNote)
    ? {
        type: typeof item.secureNote.type === 'number' && Number.isInteger(item.secureNote.type)
          ? item.secureNote.type : null,
      }
    : null;
  const creationDate = typeof item.creationDate === 'string' && item.creationDate.trim()
    ? item.creationDate.trim() : null;
  // deep120240 batchC L7: exact name/notes ride in the extension
  // JSON; the name/notes columns are formula-escaped (tab prefix)
  // and trimmed on re-import, so values starting with '=' or
  // carrying edge whitespace changed on a CSV round trip. The
  // importer prefers these and falls back to the columns for
  // older files.
  const name = item.name == null ? null : csvText(item.name);
  const notes = item.notes == null ? null : csvText(item.notes);
  return JSON.stringify({ v: 1, fields, object, login, fido2Credentials, passwordHistory, secureNote, creationDate, name, notes });
}

function buildFolderNameById(foldersRaw: unknown): Map<string, string> {
  const out = new Map<string, string>();
  const folders = Array.isArray(foldersRaw) ? foldersRaw : [];
  for (const folder of folders) {
    if (!isRecord(folder)) continue;
    const id = csvText(folder.id).trim();
    if (!id) continue;
    out.set(id, csvText(folder.name));
  }
  return out;
}

// deep122640 batch2: the CSV login_uri cell carries the legacy
// single-URI field too when it is distinct from every uris entry
// (it was dropped from CSV even though JSON kept it), and the
// extension-JSON uriMatches list aligns with this same entry
// list (legacy entry match = null) so pairing cannot shift.
function bitwardenCsvLoginUriEntries(
  login: Record<string, unknown> | null
): Array<{ uri: string; match: number | null }> {
  const entries = (Array.isArray(login?.uris) ? login.uris : [])
    .filter((uri) => isRecord(uri) && csvText(uri.uri).trim())
    .map((uri) => {
      const match = (uri as Record<string, unknown>).match;
      return {
        uri: csvText((uri as Record<string, unknown>).uri).trim(),
        match: typeof match === 'number' && Number.isFinite(match) ? match : null,
      };
    });
  const legacyUri = csvText(login?.uri).trim();
  if (legacyUri && !entries.some((entry) => entry.uri === legacyUri)) {
    entries.push({ uri: legacyUri, match: null });
  }
  return entries;
}

function buildBitwardenCsvLoginUri(login: Record<string, unknown> | null): string {
  return buildSingleRowCsvString(
    bitwardenCsvLoginUriEntries(login).map((entry) => entry.uri));
}

// deep122640 batch2: keys on the export document that no CSV
// column or extension field expresses (unknown item/login/typed
// keys from a variant document) are preserved as custom fields
// instead of being silently dropped from the CSV. The normal
// plaintext document carries only known keys, so ordinary
// exports are unchanged.
const CSV_KNOWN_ITEM_KEYS = new Set([
  'id', 'type', 'name', 'notes', 'favorite', 'reprompt', 'folderId',
  'creationDate', 'revisionDate', 'deletedDate', 'archivedDate',
  'collectionIds', 'fields', 'login', 'card', 'identity',
  'secureNote', 'passwordHistory', 'sshKey', 'bankAccount',
  'driversLicense', 'passport', 'key', 'data', 'attachments',
  'organizationId',
]);
const CSV_KNOWN_LOGIN_KEYS = new Set([
  'username', 'password', 'totp', 'uri', 'uris', 'fido2Credentials',
  'autofillOnPageLoad', 'httpAuthenticationEnabled',
  'passwordRevisionDate',
]);

function unknownCsvExportFields(
  item: Record<string, unknown>, type: number
): Array<{ name: string; value: string; type: number; linkedId: null }> {
  const out: Array<{ name: string; value: string; type: number; linkedId: null }> = [];
  const push = (name: string, value: unknown) => {
    if (value === null || value === undefined || value === '') return;
    const text = typeof value === 'string' ? value
      : typeof value === 'number' || typeof value === 'boolean' ? String(value)
        : JSON.stringify(value);
    if (!text) return;
    const hidden = /password|secret|token|private[\s_-]?key|totp/i.test(name);
    out.push({ name, value: text, type: hidden ? 1 : 0, linkedId: null });
  };
  for (const [key, value] of Object.entries(item)) {
    if (!CSV_KNOWN_ITEM_KEYS.has(key)) push(key, value);
  }
  if (isRecord(item.login)) {
    for (const [key, value] of Object.entries(item.login)) {
      if (!CSV_KNOWN_LOGIN_KEYS.has(key)) push(`login.${key}`, value);
    }
  }
  if (type !== 1 && type !== 2) {
    const sourceLabel = sourceTypeLabel(type);
    const raw = item[sourceLabel];
    const known = BITWARDEN_CSV_OBJECT_FIELDS[sourceLabel];
    if (isRecord(raw) && known) {
      for (const [key, value] of Object.entries(raw)) {
        if (!known.includes(key)) push(`${sourceLabel}.${key}`, value);
      }
    }
  }
  return out;
}

function buildBitwardenCsvRows(bitwardenJsonDoc: Record<string, unknown>): string[][] {
  const folderNameById = buildFolderNameById(bitwardenJsonDoc.folders);
  const rows: string[][] = [[...BITWARDEN_CSV_HEADERS]];
  const items = Array.isArray(bitwardenJsonDoc.items) ? bitwardenJsonDoc.items : [];
  for (const itemRaw of items) {
    if (!isRecord(itemRaw)) continue;
    const type = normalizeNumber(itemRaw.type, 1);
    const isLogin = type === 1;
    const login = isRecord(itemRaw.login) ? itemRaw.login : null;
    const folderId = csvText(itemRaw.folderId).trim();
    rows.push([
      folderNameById.get(folderId) || '',
      itemRaw.favorite ? '1' : '0',
      bitwardenCsvType(type),
      csvText(itemRaw.name) || '--',
      csvText(itemRaw.notes),
      buildBitwardenCsvFields(itemRaw, type),
      String(normalizeNumber(itemRaw.reprompt, 0)),
      isLogin ? buildBitwardenCsvLoginUri(login) : '',
      isLogin ? csvText(login?.username) : '',
      isLogin ? csvText(login?.password) : '',
      isLogin ? csvText(login?.totp) : '',
      csvText(itemRaw.archivedDate),
      csvText(itemRaw.deletedDate),
      String(type),
      buildBitwardenCsvNodeWardenData(itemRaw, type),
    ]);
  }
  return rows;
}

export function hasBitwardenCsvFormulaRisk(bitwardenJsonDoc: Record<string, unknown>): boolean {
  return buildBitwardenCsvRows(bitwardenJsonDoc).some(row =>
    row.some(cell => /^[\s\p{Cc}\p{Cf}]*[=+\-@＝＋－＠]/u.test(cell))
  );
}

export function buildBitwardenCsvString(bitwardenJsonDoc: Record<string, unknown>): string {
  const rows = buildBitwardenCsvRows(bitwardenJsonDoc);
  return `\uFEFF${buildCsvString(rows)}`;
}

export async function buildAccountEncryptedBitwardenJsonString(args: BuildEncryptedJsonArgs): Promise<string> {
  const userEnc = base64ToBytes(args.userEncB64);
  const userMac = base64ToBytes(args.userMacB64);
  const validation = await encryptStr(randomGuid(), userEnc, userMac);

  const folders = args.folders.map((folder) => ({
    id: folder.id,
    name: folder.name,
  }));

  const items = filterExportableCiphers(args.ciphers).map((cipher) => mapCipherEncrypted(cipher));

  const doc = {
    encrypted: true,
    encKeyValidation_DO_NOT_EDIT: validation,
    folders,
    items,
  };
  return JSON.stringify(doc, null, 2);
}

export const INVALID_PASSWORD_PROTECTED_SALT_ERROR = 'Invalid password-protected file salt';

export async function derivePasswordProtectedKey(kdf: PreloginKdfConfig, password: string, saltB64: string): Promise<{ enc: Uint8Array; mac: Uint8Array }> {
  const validationError = validatePasswordProtectedFileKdfConfig(kdf);
  if (validationError) throw new Error(validationError);
  // deep4320: the imported salt is base64 text (24 chars for the
  // 16-byte salts exporters write). Bound it before hashing/KDF so a
  // hostile file cannot feed an unbounded or whitespace/control-
  // laden string into key derivation.
  if (typeof saltB64 !== 'string' || saltB64.length < 16 || saltB64.length > 128
    || /[\s\u0000-\u001f\u007f-\u009f]/.test(saltB64)) {
    throw new Error(INVALID_PASSWORD_PROTECTED_SALT_ERROR);
  }
  const iterations = kdf.kdfIterations;
  const kdfType = kdf.kdfType;
  const saltTextBytes = new TextEncoder().encode(saltB64);

  let keyMaterial: Uint8Array | null = null;
  try {
    if (kdfType === 1) {
      const memoryKiB = kdf.kdfMemory! * 1024;
      const maxmem = memoryKiB * 1024 + 1024 * 1024;
      // Bitwarden hashes the case-sensitive Base64 text for Argon2id only.
      const salt = new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', saltTextBytes));
      const passwordBytes = new TextEncoder().encode(password);
      try {
        keyMaterial = await argon2idAsync(passwordBytes, salt, {
          t: iterations,
          m: memoryKiB,
          p: kdf.kdfParallelism!,
          dkLen: 32,
          maxmem,
          asyncTick: 10,
        });
      } finally {
        passwordBytes.fill(0);
        salt.fill(0);
      }
    } else if (kdfType === 0) {
      keyMaterial = await pbkdf2(password, saltTextBytes, iterations, 32);
    } else {
      throw new Error('Unsupported KDF type');
    }

    const enc = await hkdfExpand(keyMaterial, 'enc', 32);
    const mac = await hkdfExpand(keyMaterial, 'mac', 32);
    return { enc, mac };
  } finally {
    // deep43440 H10: enc/mac are returned (caller-owned); the
    // intermediate keyMaterial and salt bytes are wiped here.
    keyMaterial?.fill(0);
    saltTextBytes.fill(0);
  }
}

export async function buildPasswordProtectedBitwardenJsonString(args: PasswordProtectedArgs): Promise<string> {
  const { password } = args;
  if (!password) throw new Error('File password is required');
  const exportError = validatePasswordProtectedExportKdfConfig(args.kdf);
  if (exportError) throw new Error(exportError);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const saltB64 = bytesToBase64(salt);
  salt.fill(0);
  const key = await derivePasswordProtectedKey(args.kdf, password, saltB64);

  let validation: string;
  let data: string;
  try {
    validation = await encryptLegacyBw(new TextEncoder().encode(randomGuid()), key.enc, key.mac);
    data = await encryptLegacyBw(new TextEncoder().encode(args.plaintextJson), key.enc, key.mac);
  } finally {
    // deep49440 F11: file key wiped once the export is sealed.
    key.enc.fill(0);
    key.mac.fill(0);
  }

  const kdfType = args.kdf.kdfType;
  const out: Record<string, unknown> = {
    encrypted: true,
    passwordProtected: true,
    salt: saltB64,
    kdfType,
    kdfIterations: args.kdf.kdfIterations,
    encKeyValidation_DO_NOT_EDIT: validation,
    data,
  };
  if (kdfType === 1) {
    out.kdfMemory = args.kdf.kdfMemory;
    out.kdfParallelism = args.kdf.kdfParallelism;
  }

  return JSON.stringify(out, null, 2);
}

// deep1200: attachment names and cipher ids become ZIP entry paths.
// Strip every path separator and Windows-illegal character, dot-only
// names ('..' traversed out of attachments/<cipherId>/ on unzip),
// trailing dots/spaces (Windows silently strips them, changing the
// name) and reserved device names (CON/PRN/AUX/NUL/COMn/LPTn cannot
// be extracted on Windows at all). Legitimate names pass unchanged.
const WINDOWS_RESERVED_NAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

// deep3120: truncate by UTF-8 bytes, not code points — 240 CJK
// characters are 720 bytes, past the 255-byte filename limit of
// common filesystems, so extraction failed or renamed the file.
const MAX_ZIP_FILE_NAME_BYTES = 240;
const zipNameEncoder = new TextEncoder();
// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any dot/space run.
function stripTrailingDotsAndSpaces(value: string): string {
  let end = value.length;
  while (end > 0 && (value[end - 1] === '.' || value[end - 1] === ' ')) end -= 1;
  return value.slice(0, end);
}

function truncateToUtf8Bytes(value: string, maxBytes: number): string {
  if (zipNameEncoder.encode(value).byteLength <= maxBytes) return value;
  let out = '';
  let bytes = 0;
  for (const char of value) {
    const charBytes = zipNameEncoder.encode(char).byteLength;
    if (bytes + charBytes > maxBytes) break;
    out += char;
    bytes += charBytes;
  }
  return stripTrailingDotsAndSpaces(out);
}

export function sanitizeZipFileName(name: string, fallback = 'attachment.bin'): string {
  let normalized = String(name || '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/[\x00-\x1F\x7F]/g, '')
    .trim();
  normalized = stripTrailingDotsAndSpaces(normalized);
  if (!normalized || /^\.+$/.test(normalized)) return fallback;
  if (WINDOWS_RESERVED_NAME.test(normalized)) normalized = `_${normalized}`;
  if (zipNameEncoder.encode(normalized).byteLength > MAX_ZIP_FILE_NAME_BYTES) {
    const dot = normalized.lastIndexOf('.');
    if (dot > 0 && normalized.length - dot <= 16) {
      const ext = normalized.slice(dot);
      const base = truncateToUtf8Bytes(
        normalized.slice(0, dot),
        MAX_ZIP_FILE_NAME_BYTES - zipNameEncoder.encode(ext).byteLength
      );
      return base ? `${base}${ext}` : truncateToUtf8Bytes(normalized, MAX_ZIP_FILE_NAME_BYTES);
    }
    return truncateToUtf8Bytes(normalized, MAX_ZIP_FILE_NAME_BYTES) || fallback;
  }
  return normalized;
}

function sanitizeFileName(name: string, fallback = 'attachment.bin'): string {
  return sanitizeZipFileName(name, fallback);
}

// deep2520/deep25440: collision keys are NFC + case-insensitive —
// "A.txt" vs "a.txt", and NFC vs NFD spellings of one name, are
// distinct zip entries but one file on Windows/macOS extraction,
// where the second silently overwrites the first.
export function zipEntryCollisionKey(path: string): string {
  return path.normalize('NFC').toLowerCase();
}

export function uniqueAttachmentFileName(cipherId: string, originalName: string, used: Set<string>): string {
  const safe = sanitizeFileName(originalName);
  const keyBase = zipEntryCollisionKey(`${cipherId}/${safe}`);
  if (!used.has(keyBase)) {
    used.add(keyBase);
    return safe;
  }

  const dot = safe.lastIndexOf('.');
  const base = dot > 0 ? safe.slice(0, dot) : safe;
  const ext = dot > 0 ? safe.slice(dot) : '';
  let idx = 1;
  while (idx < 10000) {
    const candidate = sanitizeZipFileName(`${base} (${idx})${ext}`);
    const key = zipEntryCollisionKey(`${cipherId}/${candidate}`);
    if (!used.has(key)) {
      used.add(key);
      return candidate;
    }
    idx += 1;
  }
  // deep23040: the exhausted-suffix fallback must stay unique too —
  // keep incrementing (sanitizing and registering each candidate)
  // until one is unused, instead of returning an unregistered
  // timestamp name that can collide with a sibling entry. The base
  // is pre-truncated so sanitize truncation can never erase the
  // distinguishing counter and loop on the same candidate.
  const shortBase = truncateToUtf8Bytes(base, 120) || 'attachment';
  const shortExt = zipNameEncoder.encode(ext).byteLength <= 32 ? ext : '';
  let fallbackIdx = idx;
  for (;;) {
    const candidate = sanitizeZipFileName(`${shortBase}-${Date.now()}-${fallbackIdx}${shortExt}`);
    const key = zipEntryCollisionKey(`${cipherId}/${candidate}`);
    if (!used.has(key)) {
      used.add(key);
      return candidate;
    }
    fallbackIdx += 1;
  }
}

// deep37440 D-M3: the importer refuses a single attachment entry
// over 100 MiB, so an export carrying one is a package that can
// never be restored whole. Refuse at build time (before any file
// is produced) instead of shipping an unrecoverable archive; the
// export flow skips-and-warns such attachments before this point.
export const EXPORT_ATTACHMENT_MAX_BYTES = 100 * 1024 * 1024;

export function assertExportAttachmentSizes(attachments: ZipAttachmentEntry[]): void {
  for (const attachment of attachments) {
    if (attachment.bytes.byteLength > EXPORT_ATTACHMENT_MAX_BYTES) {
      throw new Error(
        `Attachment "${attachment.fileName || 'attachment.bin'}" exceeds the 100 MiB ` +
        'single-file import limit and cannot be restored from an export package');
    }
  }
}

export function buildBitwardenZipBytes(dataJson: string, attachments: ZipAttachmentEntry[]): Uint8Array {
  assertExportAttachmentSizes(attachments);
  const files: Record<string, Uint8Array> = {
    'data.json': strToU8(dataJson),
  };
  const used = new Set<string>();
  for (const attachment of attachments) {
    const rawCipherId = String(attachment.cipherId || '').trim();
    if (!rawCipherId) continue;
    // The id is a path segment too: '../../x' must not escape
    // attachments/ inside the archive.
    const cipherId = sanitizeFileName(rawCipherId, 'cipher');
    const fileName = uniqueAttachmentFileName(cipherId, attachment.fileName || 'attachment.bin', used);
    files[`attachments/${cipherId}/${fileName}`] = attachment.bytes;
  }
  return zipSync(files, { level: 6 });
}

// WinZip AES (encryptionStrength 3 = AES-256) derives its key with
// PBKDF2-HMAC-SHA1 at a fixed 1000 iterations: that KDF is part of
// the ZIP format itself and cannot be strengthened without breaking
// compatibility with standard unzip tools, and entry file names
// (including attachment names and cipher ids) stay plaintext in the
// archive directory. The password therefore needs to be long and
// unique, and anyone holding the file can see the file names and
// attack the password offline at PBKDF2-SHA1/1000 speed. Prefer the
// password-protected JSON export (Argon2id/PBKDF2 with vault-grade
// parameters) when attachment file names are sensitive.
export const ENCRYPTED_ZIP_KDF_WARNING =
  'Encrypted ZIP uses WinZip AES-256, whose key derivation is fixed by the ZIP format at PBKDF2-HMAC-SHA1 with only 1000 iterations, and file names inside the archive remain visible without the password. Use a long, unique ZIP password; for stronger protection prefer the password-protected JSON export.';

export async function encryptZipBytesWithPassword(
  zipBytes: Uint8Array,
  passwordRaw: string
): Promise<{ bytes: Uint8Array; encrypted: boolean; warning: string | null }> {
  const password = String(passwordRaw || '');
  if (!password) return { bytes: zipBytes, encrypted: false, warning: null };
  const zipReader = new ZipReader(new Uint8ArrayReader(zipBytes), { useWebWorkers: false });
  const zipWriter = new ZipWriter(new Uint8ArrayWriter(), { useWebWorkers: false });
  try {
    const entries = await zipReader.getEntries();
    const usedNames = new Set<string>();
    for (const entry of entries) {
      // Entry names are re-emitted into the encrypted archive: sanitize
      // every path segment so a crafted source ZIP cannot plant
      // '../' traversal names that escape on extraction, and dedupe
      // names that collide after sanitizing.
      const segments = String(entry.filename || '')
        .split(/[\\/]+/)
        .map((segment) => segment.trim())
        .filter((segment) => segment && segment !== '.' && segment !== '..')
        .map((segment) => sanitizeFileName(segment, 'file'));
      if (!segments.length) continue;
      let filename = segments.join('/');
      if (entry.directory) filename = `${filename}/`;
      // deep2520/deep25440: NFC + case-insensitive collision keys
      // (see uniqueAttachmentFileName).
      if (usedNames.has(zipEntryCollisionKey(filename))) {
        const dot = filename.lastIndexOf('.');
        const base = dot > 0 ? filename.slice(0, dot) : filename;
        const ext = dot > 0 ? filename.slice(dot) : '';
        let idx = 1;
        while (usedNames.has(zipEntryCollisionKey(`${base} (${idx})${ext}`))) idx += 1;
        filename = `${base} (${idx})${ext}`;
      }
      usedNames.add(zipEntryCollisionKey(filename));

      if (entry.directory) {
        await zipWriter.add(filename, undefined, {
          directory: true,
          password,
          encryptionStrength: 3,
        });
        continue;
      }

      const data = await entry.getData(new Uint8ArrayWriter());
      await zipWriter.add(filename, new Uint8ArrayReader(data), {
        password,
        encryptionStrength: 3,
        level: 6,
      });
    }

    return {
      bytes: await zipWriter.close(),
      encrypted: true,
      warning: ENCRYPTED_ZIP_KDF_WARNING,
    };
  } finally {
    await zipReader.close();
  }
}

function nowStamp(now = new Date()): string {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  return `${y}${m}${d}_${hh}${mm}${ss}`;
}

export function buildExportFileName(format: ExportFormatId, zipEncrypted = false): string {
  const stamp = nowStamp();
  if (
    format === 'bitwarden_csv' ||
    format === 'bitwarden_json' ||
    format === 'bitwarden_encrypted_json' ||
    format === 'nodewarden_json' ||
    format === 'nodewarden_encrypted_json'
  ) {
    if (format === 'bitwarden_csv') return `bitwarden_export_${stamp}.csv`;
    if (format.startsWith('nodewarden_')) return `nodewarden_export_${stamp}.json`;
    return `bitwarden_export_${stamp}.json`;
  }
  if (format === 'bitwarden_json_zip' || format === 'bitwarden_encrypted_json_zip') {
    if (zipEncrypted) return `bitwarden_export_${stamp}.zip`;
    return `bitwarden_export_${stamp}.zip`;
  }
  return `bitwarden_export_${stamp}.bin`;
}

export async function buildNodeWardenAttachmentRecords(
  attachments: ZipAttachmentEntry[],
  cipherIndexById?: Map<string, number>,
  cipherIndexByIdentity?: Map<object, number>
): Promise<NodeWardenAttachmentRecord[]> {
  assertExportAttachmentSizes(attachments);
  const out: NodeWardenAttachmentRecord[] = [];
  for (const attachment of attachments) {
    const cipherId = String(attachment.cipherId || '').trim();
    if (!cipherId) continue;
    const fileName = sanitizeFileName(String(attachment.fileName || '').trim() || 'attachment.bin');
    out.push({
      cipherId,
      // Identity wins over id: with duplicate cipher ids the id
      // map cannot tell the duplicates apart.
      cipherIndex: (attachment.cipherRef
        ? cipherIndexByIdentity?.get(attachment.cipherRef)
        : undefined) ?? cipherIndexById?.get(cipherId) ?? null,
      attachmentId: String(attachment.attachmentId || '').trim() || null,
      fileName,
      size: attachment.bytes.byteLength,
      sha256: await sha256HexOfBytes(attachment.bytes),
      data: bytesToBase64(attachment.bytes),
    });
  }
  return out;
}

export function buildNodeWardenPlainJsonDocument(
  bitwardenJsonDoc: Record<string, unknown>,
  attachments: NodeWardenAttachmentRecord[]
): Record<string, unknown> {
  return {
    ...bitwardenJsonDoc,
    nodewardenFormat: 'nodewarden_json',
    nodewardenVersion: 1,
    nodewardenAttachments: attachments,
  };
}

export async function attachNodeWardenEncryptedAttachmentPayload(
  encryptedBitwardenJson: string,
  attachments: NodeWardenAttachmentRecord[],
  userEncB64: string,
  userMacB64: string
): Promise<string> {
  const parsed = JSON.parse(encryptedBitwardenJson) as Record<string, unknown>;
  const userEnc = base64ToBytes(userEncB64);
  const userMac = base64ToBytes(userMacB64);
  const payload = JSON.stringify({
    nodewardenFormat: 'nodewarden_json',
    nodewardenVersion: 1,
    nodewardenAttachments: attachments,
  });
  parsed.nodewardenFormat = 'nodewarden_json';
  parsed.nodewardenVersion = 1;
  parsed.nodewardenAttachmentsEnc = await encryptStr(payload, userEnc, userMac);
  return JSON.stringify(parsed, null, 2);
}
