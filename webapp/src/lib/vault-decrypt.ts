import { base64ToBytes, decryptBw, decryptStr } from './crypto';
import { deriveSendKeyParts, looksLikeCipherString } from './app-support';
import type { Cipher, Folder, Send } from './types';
import { decryptSingleCipher } from './decrypt-cipher';

export interface DecryptVaultCoreArgs {
  folders: Folder[];
  ciphers: Cipher[];
  symEncKeyB64: string;
  symMacKeyB64: string;
}

export interface DecryptVaultCoreResult {
  folders: Folder[];
  ciphers: Cipher[];
}

export interface DecryptSendsArgs {
  sends: Send[];
  symEncKeyB64: string;
  symMacKeyB64: string;
  origin: string;
}

// Bounded parallel map: a large vault must not launch thousands of concurrent
// decrypt jobs (each one allocates key material and awaits WebCrypto).
const VAULT_DECRYPT_CONCURRENCY = 8;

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
  // deep55440 H4: wait for every lane to settle before returning or
  // throwing — callers wipe the shared key material in a finally,
  // and a lane still decrypting must never read wiped keys. The
  // first rejection (in lane order) is rethrown after settling.
  const settled = await Promise.allSettled(
    Array.from({ length: Math.min(limit, values.length) }, run));
  for (const outcome of settled) {
    if (outcome.status === 'rejected') throw outcome.reason;
  }
  return results;
}

async function decryptField(
  value: string | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<string> {
  if (!value || typeof value !== 'string') return '';
  try {
    return await decryptStr(value, enc, mac);
  } catch {
    return looksLikeCipherString(value) ? '' : value;
  }
}

export async function decryptVaultCore(args: DecryptVaultCoreArgs): Promise<DecryptVaultCoreResult> {
  const userEnc = base64ToBytes(args.symEncKeyB64);
  const userMac = base64ToBytes(args.symMacKeyB64);

  try {
    const folders = await mapWithConcurrency(
      args.folders,
      VAULT_DECRYPT_CONCURRENCY,
      async (folder) => ({
        ...folder,
        decName: await decryptField(folder.name, userEnc, userMac),
      })
    );

    const ciphers = await mapWithConcurrency(
      args.ciphers,
      VAULT_DECRYPT_CONCURRENCY,
      (cipher) => decryptSingleCipher(cipher, userEnc, userMac)
    );

    return { folders, ciphers };
  } finally {
    // deep55440 H4: these copies exist only for this decrypt pass;
    // wipe them once every concurrent lane has settled (the map
    // above settles all lanes before throwing). The caller's own
    // key material (base64 strings / session keys) is untouched.
    userEnc.fill(0);
    userMac.fill(0);
  }
}

export async function decryptSends(args: DecryptSendsArgs): Promise<Send[]> {
  const userEnc = base64ToBytes(args.symEncKeyB64);
  const userMac = base64ToBytes(args.symMacKeyB64);
  try {
    return await mapWithConcurrency(
    args.sends,
    VAULT_DECRYPT_CONCURRENCY,
    async (send) => {
      const nextSend: Send = { ...send };
      let sendKeyRaw: Uint8Array | null = null;
      let derived: { enc: Uint8Array; mac: Uint8Array } | null = null;
      try {
        if (send.key) {
          sendKeyRaw = await decryptBw(send.key, userEnc, userMac);
          derived = await deriveSendKeyParts(sendKeyRaw);
          nextSend.decName = await decryptField(send.name || '', derived.enc, derived.mac);
          nextSend.decNotes = await decryptField(send.notes || '', derived.enc, derived.mac);
          nextSend.decText = await decryptField(send.text?.text || '', derived.enc, derived.mac);
          if (send.file?.fileName) {
            const decFileName = await decryptField(send.file.fileName, derived.enc, derived.mac);
            nextSend.file = {
              ...(send.file || {}),
              fileName: decFileName || send.file.fileName,
            };
          }
          const shareKeyEncoded = btoa(String.fromCharCode(...sendKeyRaw))
            .replace(/\+/g, '-')
            .replace(/\//g, '_');
          let shareKeyEnd = shareKeyEncoded.length;
          while (shareKeyEnd > 0 && shareKeyEncoded[shareKeyEnd - 1] === '=') shareKeyEnd -= 1;
          nextSend.decShareKey = shareKeyEncoded.slice(0, shareKeyEnd);
          nextSend.shareUrl = `${args.origin}/#/send/${send.accessId}/${nextSend.decShareKey}`;
        } else {
          nextSend.decName = '';
          nextSend.decNotes = '';
          nextSend.decText = '';
        }
      } catch {
        nextSend.decName = 'Decrypt failed';
      } finally {
        // deep55440 H4: the raw Send key and its derived parts are
        // per-Send copies; wipe after this Send settles (the share
        // key string above is the deliberate UI output). Derived
        // parts are slices, so wiping them does not touch user keys.
        sendKeyRaw?.fill(0);
        derived?.enc.fill(0);
        derived?.mac.fill(0);
      }
      return nextSend;
    }
    );
  } finally {
    // deep55440 H4: wipe the per-pass user-key copies once every
    // concurrent lane has settled.
    userEnc.fill(0);
    userMac.fill(0);
  }
}
