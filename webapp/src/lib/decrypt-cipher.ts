import { decryptStr, unwrapXaesKey } from './crypto';
import { expandSealedCipher } from './cipher-blob';
import { looksLikeCipherString } from './app-support';
import type { Cipher } from './types';

// Bounded parallel map: nested cipher arrays (URIs, password history, custom
// fields, attachments) must not launch unbounded concurrent WebCrypto jobs
// even though the top-level vault loop is also bounded.
const NESTED_DECRYPT_CONCURRENCY = 4;

async function mapWithConcurrency<T, R>(
  values: T[],
  limit: number,
  worker: (value: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let nextIndex = 0;
  const run = async () => {
    while (true) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= values.length) return;
      results[index] = await worker(values[index]);
    }
  };
  // deep55440 H4: settle every lane before returning/throwing —
  // the caller wipes item-key material in a finally, and a lane
  // still decrypting must never read wiped keys.
  const settled = await Promise.allSettled(
    Array.from({ length: Math.min(limit, values.length) }, run));
  for (const outcome of settled) {
    if (outcome.status === 'rejected') throw outcome.reason;
  }
  return results;
}

async function decryptCipherField(
  value: string | null | undefined,
  itemEnc: Uint8Array,
  itemMac: Uint8Array,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  canFallbackToUserKey: boolean,
  onError?: () => void
): Promise<string> {
  if (!value || typeof value !== 'string') return '';
  try {
    return await decryptStr(value, itemEnc, itemMac);
  } catch {
    // Try the legacy user-key path for mixed key/field ciphers.
  }
  if (canFallbackToUserKey) {
    try {
      return await decryptStr(value, userEnc, userMac);
    } catch {
      // Preserve the old raw fallback for fields that are genuinely unreadable.
    }
  }
  if (looksLikeCipherString(value)) {
    onError?.();
    return '';
  }
  return value;
}

async function decryptCipherObjectFields<T extends Record<string, unknown>>(
  source: T | null | undefined,
  fields: readonly string[],
  itemEnc: Uint8Array,
  itemMac: Uint8Array,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  canFallbackToUserKey: boolean,
  onError?: () => void
): Promise<T | null | undefined> {
  if (!source || typeof source !== 'object') return source;
  const next: Record<string, unknown> = { ...source };
  for (const field of fields) {
    const decKey = `dec${field.charAt(0).toUpperCase()}${field.slice(1)}`;
    next[decKey] = await decryptCipherField(
      source[field] as string | null | undefined,
      itemEnc,
      itemMac,
      userEnc,
      userMac,
      canFallbackToUserKey,
      onError
    );
  }
  return next as T;
}

export async function decryptSingleCipher(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array,
): Promise<Cipher> {
  const decrypted = await decryptSingleCipherOnce(cipher, userEnc, userMac);
  // editfix: a stored name/key mismatch (name encrypted under a key
  // other than the recorded one, from the pre-itemfix2 retain-key
  // save) rendered the item nameless/empty in the Web Vault even
  // though the sealed SDK blob in `data` was intact and official
  // clients read it fine. Expansion used to run only when name was
  // null; fall back to expanding the sealed blob whenever field
  // decryption failed and a blob is present.
  if (decrypted.unresolved && cipher.data != null && cipher.name != null) {
    try {
      const expanded = await expandSealedCipher(cipher, userEnc, userMac);
      const retry = await decryptSingleCipherOnce(expanded, userEnc, userMac);
      if (!retry.unresolved) return retry;
    } catch {
      // Keep the unresolved result; the editor blocks saving it.
    }
  }
  return decrypted;
}

async function decryptSingleCipherOnce(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array,
): Promise<Cipher> {
  let itemEnc = userEnc;
  let itemMac = userMac;
  let usesItemKey = false;
  try {
    if (cipher.name == null && cipher.data != null) cipher = await expandSealedCipher(cipher, userEnc, userMac);
    if (cipher.key) {
      const itemKey = await unwrapXaesKey(cipher.key, userEnc, userMac);
      itemEnc = itemKey.enc;
      itemMac = itemKey.kid;
      usesItemKey = true;
    }
  } catch {
    return { ...cipher, unresolved: true };
  }

  try {
    return await decryptSingleCipherFields(
      cipher, itemEnc, itemMac, userEnc, userMac, usesItemKey);
  } finally {
    // deep55440 H4: wipe the unwrapped item key once every field
    // (including the concurrent nested lanes, which settle before
    // throwing) is done. When there is no item key, itemEnc/itemMac
    // alias the caller's user key — never wipe those.
    if (usesItemKey) {
      if (itemEnc !== userEnc) itemEnc.fill(0);
      if (itemMac !== userMac) itemMac.fill(0);
    }
  }
}

async function decryptSingleCipherFields(
  cipher: Cipher,
  itemEnc: Uint8Array,
  itemMac: Uint8Array,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  usesItemKey: boolean,
): Promise<Cipher> {
  const canFallbackToUserKey = usesItemKey;
  let hasDecryptionFailure = false;
  const onDecryptError = () => { hasDecryptionFailure = true; };
  const decField = (val: string | null | undefined) =>
    decryptCipherField(val, itemEnc, itemMac, userEnc, userMac, canFallbackToUserKey, onDecryptError);
  const decObjFields = <T extends Record<string, unknown>>(src: T | null | undefined, flds: readonly string[]) =>
    decryptCipherObjectFields(src, flds, itemEnc, itemMac, userEnc, userMac, canFallbackToUserKey, onDecryptError);

  const nextCipher: Cipher = {
    ...cipher,
    decName: await decField(cipher.name || ''),
    decNotes: await decField(cipher.notes || ''),
  };

  if (cipher.login) {
    nextCipher.login = {
      ...cipher.login,
      decUsername: await decField(cipher.login.username || ''),
      decPassword: await decField(cipher.login.password || ''),
      decTotp: await decField(cipher.login.totp || ''),
      uris: await mapWithConcurrency(
        cipher.login.uris || [],
        NESTED_DECRYPT_CONCURRENCY,
        async (uri) => ({
          ...uri,
          decUri: await decField(uri.uri || ''),
        })
      ),
    };
  }

  if (Array.isArray(cipher.passwordHistory)) {
    nextCipher.passwordHistory = await mapWithConcurrency(
      cipher.passwordHistory,
      NESTED_DECRYPT_CONCURRENCY,
      async (entry) => ({
        ...entry,
        decPassword: await decField(entry?.password || ''),
      })
    );
  }

  if (cipher.card) {
    nextCipher.card = {
      ...cipher.card,
      decCardholderName: await decField(cipher.card.cardholderName || ''),
      decNumber: await decField(cipher.card.number || ''),
      decBrand: await decField(cipher.card.brand || ''),
      decExpMonth: await decField(cipher.card.expMonth || ''),
      decExpYear: await decField(cipher.card.expYear || ''),
      decCode: await decField(cipher.card.code || ''),
    };
  }

  if (cipher.identity) {
    nextCipher.identity = {
      ...cipher.identity,
      decTitle: await decField(cipher.identity.title || ''),
      decFirstName: await decField(cipher.identity.firstName || ''),
      decMiddleName: await decField(cipher.identity.middleName || ''),
      decLastName: await decField(cipher.identity.lastName || ''),
      decUsername: await decField(cipher.identity.username || ''),
      decCompany: await decField(cipher.identity.company || ''),
      decSsn: await decField(cipher.identity.ssn || ''),
      decPassportNumber: await decField(cipher.identity.passportNumber || ''),
      decLicenseNumber: await decField(cipher.identity.licenseNumber || ''),
      decEmail: await decField(cipher.identity.email || ''),
      decPhone: await decField(cipher.identity.phone || ''),
      decAddress1: await decField(cipher.identity.address1 || ''),
      decAddress2: await decField(cipher.identity.address2 || ''),
      decAddress3: await decField(cipher.identity.address3 || ''),
      decCity: await decField(cipher.identity.city || ''),
      decState: await decField(cipher.identity.state || ''),
      decPostalCode: await decField(cipher.identity.postalCode || ''),
      decCountry: await decField(cipher.identity.country || ''),
    };
  }

  if (cipher.sshKey) {
    const encryptedFingerprint = cipher.sshKey.keyFingerprint || cipher.sshKey.fingerprint || '';
    nextCipher.sshKey = {
      ...cipher.sshKey,
      decPrivateKey: await decField(cipher.sshKey.privateKey || ''),
      decPublicKey: await decField(cipher.sshKey.publicKey || ''),
      keyFingerprint: encryptedFingerprint || null,
      fingerprint: encryptedFingerprint || null,
      decFingerprint: await decField(encryptedFingerprint),
    };
  }

  if (cipher.bankAccount) {
    nextCipher.bankAccount = await decObjFields(
      cipher.bankAccount,
      ['bankName', 'nameOnAccount', 'accountType', 'accountNumber', 'routingNumber', 'branchNumber', 'pin', 'swiftCode', 'iban', 'bankContactPhone']
    );
  }

  if (cipher.driversLicense) {
    nextCipher.driversLicense = await decObjFields(
      cipher.driversLicense,
      ['firstName', 'middleName', 'lastName', 'dateOfBirth', 'licenseNumber', 'issuingCountry', 'issuingState', 'issueDate', 'expirationDate', 'issuingAuthority', 'licenseClass']
    );
  }

  if (cipher.passport) {
    nextCipher.passport = await decObjFields(
      cipher.passport,
      ['surname', 'givenName', 'dateOfBirth', 'sex', 'birthPlace', 'nationality', 'issuingCountry', 'passportNumber', 'passportType', 'nationalIdentificationNumber', 'issuingAuthority', 'issueDate', 'expirationDate']
    );
  }

  if (cipher.fields) {
    nextCipher.fields = await mapWithConcurrency(
      cipher.fields,
      NESTED_DECRYPT_CONCURRENCY,
      async (field) => ({
        ...field,
        decName: await decField(field.name || ''),
        decValue: await decField(field.value || ''),
      })
    );
  }

  if (Array.isArray(cipher.attachments)) {
    nextCipher.attachments = await mapWithConcurrency(
      cipher.attachments,
      NESTED_DECRYPT_CONCURRENCY,
      async (attachment) => ({
        ...attachment,
        decFileName: await decryptCipherField(attachment.fileName, itemEnc, itemMac, userEnc, userMac, canFallbackToUserKey),
      })
    );
  }

  nextCipher.unresolved = hasDecryptionFailure;
  return nextCipher;
}
