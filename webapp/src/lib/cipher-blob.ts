import { Decoder } from 'cbor-x';
import { parseSealedCipherBlob } from '@shared/cipher-blob';
import { assertCborStructure } from '@shared/cbor-precheck';
import { createXaesKey, decryptVaultItemEnvelope, encodeXaesKey, encryptBw, encryptStr, sha256Base64, unwrapXaesKey } from './crypto';
import type { Cipher, CipherField, CipherLoginUri, CipherPasswordHistoryEntry } from './types';

const decoder = new Decoder({ mapsAsObjects: true });

// deep2040: expanded-array caps mirror the server cipher limits
// (cipherMaxFields/PasswordHistory/Uris/Fido2Credentials); a sealed
// blob is authenticated, but a corrupt/hostile one must not make
// the Web Vault seal unbounded entries on expand.
function cappedArray<T>(value: unknown, cap: number): T[] {
  if (value == null) return [];
  if (!Array.isArray(value) || value.length > cap) {
    throw new Error('Invalid vault item content');
  }
  return value as T[];
}
const itemTypes = ['', 'login', 'secureNote', 'card', 'identity', 'sshKey', 'bankAccount', 'driversLicense', 'passport'];

// Convert the SDK's authenticated, whole-item format to the web vault's encrypted field model.
// The original encrypted snapshot stays untouched. Nothing is written until the user saves an edit.
export async function expandSealedCipher(cipher: Cipher, userEnc: Uint8Array, userKid: Uint8Array): Promise<Cipher> {
  const blob = parseSealedCipherBlob(cipher.data, cipher.key);
  if (!blob || !cipher.key) throw new Error('Invalid sealed vault item');
  const bytes = await decryptVaultItemEnvelope(cipher.key, blob.wrapped_cek, blob.envelope, userEnc, userKid);
  assertCborStructure(bytes, { maxBytes: 4 * 1024 * 1024 });
  const { version, content } = decoder.decode(bytes);
  const kind = itemTypes[cipher.type];
  if (version !== '1' || typeof content?.name !== 'string' || !kind || content.typeData?.type !== kind) {
    throw new Error('Invalid vault item content');
  }

  // JSON imports have no attachments. Never replace a key that also protects attached files.
  const replaceKey = blob.wrapped_cek.startsWith('2.');
  if (replaceKey && cipher.attachments?.length) throw new Error('Unsupported attachment key');
  const item = replaceKey ? createXaesKey() : await unwrapXaesKey(cipher.key, userEnc, userKid);
  const key = replaceKey ? await encryptBw(encodeXaesKey(item.enc, item.kid, false), userEnc, userKid, 'coseKey') : cipher.key;
  const seal = (value: unknown) => value == null ? null : encryptStr(String(value), item.enc, item.kid);
  const sealFields = async (values: Record<string, unknown>) => Object.fromEntries(await Promise.all(
    Object.entries(values).map(async ([name, value]) => [name, await seal(value)])
  ));
  const result: Cipher = {
    ...cipher, key, data: null, name: await seal(content.name), notes: await seal(content.notes),
    expandedKeyReplaced: replaceKey,
    login: null, card: null, identity: null, secureNote: null, sshKey: null, bankAccount: null, driversLicense: null, passport: null,
    fields: await Promise.all(cappedArray<CipherField>(content.fields, 200).map(async (field: CipherField) => ({
      type: field.type, linkedId: field.linkedId, name: await seal(field.name), value: await seal(field.value),
    }))),
    passwordHistory: await Promise.all(cappedArray<CipherPasswordHistoryEntry>(content.passwordHistory, 100).map(async (entry: CipherPasswordHistoryEntry) => ({
      lastUsedDate: entry.lastUsedDate, password: await seal(entry.password),
    }))),
  };
  const { type: _type, ...fields } = content.typeData;
  if (kind === 'login') {
    const { uris, fido2Credentials, passwordRevisionDate, autofillOnPageLoad, httpAuthenticationEnabled, ...text } = fields;
    result.login = {
      ...await sealFields(text), passwordRevisionDate, autofillOnPageLoad, httpAuthenticationEnabled,
      uris: await Promise.all(cappedArray<CipherLoginUri>(uris, 100).map(async ({ uri, match }: CipherLoginUri) => ({
        uri: await seal(uri), match, uriChecksum: uri ? await seal(await sha256Base64(uri)) : null,
      }))),
      fido2Credentials: await Promise.all(cappedArray<Record<string, unknown>>(fido2Credentials, 50).map(async ({ creationDate, ...credential }: Record<string, unknown>) => ({
        ...await sealFields(credential), creationDate,
      }))),
    };
  } else if (kind === 'secureNote') {
    result.secureNote = { type: fields.secureNoteType };
  } else {
    const sealed = await sealFields(fields);
    if (kind === 'sshKey') sealed.keyFingerprint = sealed.fingerprint;
    Object.assign(result, { [kind]: sealed });
  }
  return result;
}
