import {
  createXaesKey, decryptStr, encryptBw, encryptStr, rewrapKeyString,
  type XaesKeyParts,
} from './crypto';

// Client-side transform for true user-key rotation. Everything the
// old user key can decrypt is re-encrypted/rewrapped under a fresh
// user key; anything it cannot decrypt is item/send-key material
// and stays byte-identical (AEAD decides, never heuristics). A
// field that looks encrypted but decrypts under neither is left
// alone only when it is not user-key material — the caller aborts
// the whole rotation if a required wrapping (cipher key, send key,
// private key, folder name) fails to transform.

export interface RawCipherRow {
  id: string; name?: string | null; notes?: string | null;
  data: string; key?: string | null;
}
export interface RawFolderRow { id: string; name: string }
export interface RawSendRow {
  id: string; name: string; notes?: string | null; data: string; key: string;
}

export interface RotationPayload {
  ciphers: Array<{ id: string; name: string | null; notes: string | null; data: string; key: string | null }>;
  folders: Array<{ id: string; name: string }>;
  sends: Array<{ id: string; name: string; notes: string | null; data: string; key: string }>;
  attachments: Array<{ id: string; fileName: string; key: string | null }>;
  newPrivateKey: string | null;
  signatures: Record<string, unknown> | null;
}

const ENC_STRING = /^(?:7\.[A-Za-z0-9+/=]+|2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+)$/;
// Any Bitwarden EncString shape (types 0-7, either alphabet): used
// only to REFUSE a required field that did not transform. The
// transform itself still requires the canonical type-7/type-2
// shapes above (AEAD decides), but a required direct-user-key field
// stored as type 0/1/3/4/5/6 (legacy RSA/Cose wrappings) must abort
// the rotation, never sail through byte-identical under the old key.
const ANY_ENC_STRING = /^[0-7]\.[A-Za-z0-9+/=_-]+(?:\|[A-Za-z0-9+/=_-]+)*$/;

async function transformText(
  value: string | null | undefined,
  oldKey: XaesKeyParts, newKey: XaesKeyParts,
  required = false,
): Promise<string | null> {
  if (value == null) return null;
  // closeout3: judge the trimmed value — a whitespace-padded
  // EncString (" 7.… ") matched neither pattern and sailed through
  // byte-identical under the old key on required fields.
  const trimmed = value.trim();
  if (!ENC_STRING.test(trimmed)) {
    if (required && ANY_ENC_STRING.test(trimmed)) {
      throw new Error(
        'A vault item without an item key has a field in a legacy '
        + 'encryption format that cannot be rotated; rotation '
        + 'aborted, repair or delete that item first');
    }
    return value;
  }
  try {
    const plain = await decryptStr(trimmed, oldKey.enc, oldKey.kid);
    return await encryptStr(plain, newKey.enc, newKey.kid);
  } catch {
    // closeout P0-1: a cipher with no item key encrypts its fields
    // directly under the user key, so an undecryptable field there
    // is not item-key material — leaving it would strand it under
    // the old key. Abort the whole rotation instead.
    if (required) {
      throw new Error(
        'A vault item without an item key has a field that does not '
        + 'decrypt under the current user key; rotation aborted, '
        + 'repair or delete that item first');
    }
    return value; // item/send-key field; untouched
  }
}

async function transformJsonText(
  value: unknown,
  oldKey: XaesKeyParts, newKey: XaesKeyParts,
  required = false,
): Promise<unknown> {
  if (typeof value === 'string') {
    return transformText(value, oldKey, newKey, required);
  }
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const entry of value) out.push(await transformJsonText(entry, oldKey, newKey, required));
    return out;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = await transformJsonText(v, oldKey, newKey, required);
    }
    return out;
  }
  return value;
}

// Scalar columns (name/notes/key) and the attachments table are the
// authority; buildCipherData strips these copies on every live
// write, but legacy rows can still embed them in data — including
// an old-user-key wrapping of the item key and attachments[].key
// copies. Rotating the columns while leaving the embedded copies
// would keep old-key wrappings alive inside data forever, so the
// cipher transform drops the copies outright (the columns and
// attachment rows carry the rewrapped values).
const CIPHER_DATA_SCALAR_COPIES = [
  'key', 'Key', 'name', 'Name', 'notes', 'Notes',
  'attachments', 'Attachments', 'attachments2', 'Attachments2',
];

async function transformData(
  data: string, oldKey: XaesKeyParts, newKey: XaesKeyParts,
  required = false, stripCipherScalarCopies = false,
): Promise<string> {
  const parsed = JSON.parse(data) as unknown;
  if (stripCipherScalarCopies && parsed && typeof parsed === 'object'
      && !Array.isArray(parsed)) {
    for (const field of CIPHER_DATA_SCALAR_COPIES) {
      delete (parsed as Record<string, unknown>)[field];
    }
  }
  return JSON.stringify(await transformJsonText(parsed, oldKey, newKey, required));
}

export async function buildRotationPayload(input: {
  ciphers: RawCipherRow[];
  folders: RawFolderRow[];
  sends: RawSendRow[];
  attachmentRows: Array<{ id: string; cipherId?: string; fileName: string; key?: string | null }>;
  encryptedPrivateKey: string | null;
  accountSignatures: Record<string, unknown> | null;
  oldKey: XaesKeyParts;
  newKey: XaesKeyParts;
}): Promise<RotationPayload> {
  const { oldKey, newKey } = input;
  const ciphers: RotationPayload['ciphers'] = [];
  const attachments: RotationPayload['attachments'] = [];
  for (const cipher of input.ciphers) {
    let key: string | null = null;
    if (cipher.key) {
      key = await rewrapKeyString(cipher.key, oldKey.enc, oldKey.kid, newKey.enc, newKey.kid);
      if (!key) throw new Error(`Cipher ${cipher.id} key does not unwrap under the current user key`);
    }
    const directUserKeyFields = !cipher.key;
    ciphers.push({
      id: cipher.id,
      name: await transformText(cipher.name, oldKey, newKey, directUserKeyFields),
      notes: await transformText(cipher.notes, oldKey, newKey, directUserKeyFields),
      data: await transformData(cipher.data, oldKey, newKey, directUserKeyFields, true),
      key,
    });
  }
  const parentHasItemKey = new Map(
    input.ciphers.map((cipher) => [cipher.id, !!cipher.key]));
  for (const attachment of input.attachmentRows) {
    // closeout P0-1: a legacy attachment with no attachment key
    // has its blob encrypted directly under the user key. The
    // blob is not part of this transform, so rotating would
    // strand it under the old key forever. Abort and say so.
    if (!attachment.key) {
      throw new Error(
        'A legacy attachment without an attachment key is encrypted '
        + 'directly under the current user key and cannot be rotated '
        + 'in place; download it, delete it, rotate, then re-upload');
    }
    // closeout3: when the parent cipher has no item key, the
    // attachment key/fileName are wrapped directly under the user
    // key — the item-key fallback (keep byte-identical) would strand
    // the old wrapping. Require both to actually transform; a
    // parent with an item key keeps the fallback (AEAD decides).
    const parentDirect = attachment.cipherId !== undefined
      && parentHasItemKey.get(attachment.cipherId) === false;
    let attachmentKey: string | null = null;
    if (attachment.key) {
      // Usually item-key wrapped (stays); user-key wrapped rewraps.
      attachmentKey = await rewrapKeyString(
        attachment.key, oldKey.enc, oldKey.kid, newKey.enc, newKey.kid)
        ?? (parentDirect ? null : attachment.key);
      if (!attachmentKey) {
        throw new Error(
          'A legacy attachment on an item without an item key has a key '
          + 'that does not unwrap under the current user key; rotation aborted');
      }
    }
    const fileName = await transformText(
      attachment.fileName, oldKey, newKey, parentDirect);
    if (parentDirect && (!fileName || fileName === attachment.fileName)) {
      throw new Error(
        'A legacy attachment on an item without an item key has a file name '
        + 'that does not decrypt under the current user key; rotation aborted');
    }
    attachments.push({
      id: attachment.id,
      fileName: fileName ?? attachment.fileName,
      key: attachmentKey,
    });
  }
  const folders: RotationPayload['folders'] = [];
  for (const folder of input.folders) {
    const name = await transformText(folder.name, oldKey, newKey);
    if (!name || name === folder.name) {
      throw new Error(`Folder ${folder.id} name does not decrypt under the current user key`);
    }
    folders.push({ id: folder.id, name });
  }
  const sends: RotationPayload['sends'] = [];
  for (const send of input.sends) {
    const key = await rewrapKeyString(send.key, oldKey.enc, oldKey.kid, newKey.enc, newKey.kid);
    if (!key) throw new Error(`Send ${send.id} key does not unwrap under the current user key`);
    sends.push({
      id: send.id,
      name: (await transformText(send.name, oldKey, newKey)) ?? send.name,
      notes: await transformText(send.notes, oldKey, newKey),
      data: await transformData(send.data, oldKey, newKey),
      key,
    });
  }
  let newPrivateKey: string | null = null;
  if (input.encryptedPrivateKey) {
    newPrivateKey = await rewrapKeyString(
      input.encryptedPrivateKey, oldKey.enc, oldKey.kid, newKey.enc, newKey.kid);
    if (!newPrivateKey) throw new Error('Account private key does not unwrap under the current user key');
  }
  let signatures: Record<string, unknown> | null = null;
  if (input.accountSignatures) {
    const wrapped = input.accountSignatures.wrappedSigningKey;
    if (typeof wrapped !== 'string') throw new Error('Account signatures are malformed');
    const rewrapped = await rewrapKeyString(wrapped, oldKey.enc, oldKey.kid, newKey.enc, newKey.kid);
    if (!rewrapped) throw new Error('Account signing key does not unwrap under the current user key');
    signatures = { ...input.accountSignatures, wrappedSigningKey: rewrapped };
  }
  return { ciphers, folders, sends, attachments, newPrivateKey, signatures };
}

export function generateUserKey(): XaesKeyParts & { encoded: Uint8Array } {
  return createXaesKey();
}

export async function wrapUserKeyForMaster(
  encodedUserKey: Uint8Array,
  masterEnc: Uint8Array, masterMac: Uint8Array,
): Promise<string> {
  // Same legacy type-2 wrapping the master key uses at registration:
  // AES-256-CBC + HMAC-SHA256 over the COSE-encoded user key.
  const { encryptLegacyBw } = await import('./crypto');
  return encryptLegacyBw(encodedUserKey, masterEnc, masterMac);
}

export { encryptBw };
