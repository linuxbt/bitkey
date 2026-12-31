import { useMemo, useRef, useState } from 'preact/hooks';
import { copyTextToClipboard } from '@/lib/clipboard';
import { cipherFieldMetadata } from '@/lib/cipher-fields';
import type { ImportAttachmentFile, ImportResultSummary } from '@/components/ImportPage';
import type { ExportRequest, ZipAttachmentEntry } from '@/lib/export-formats';
import {
  attachNodeWardenEncryptedAttachmentPayload,
  buildAccountEncryptedBitwardenJsonString,
  buildExportableCipherIndexById,
  buildExportableCipherIndexByIdentity,
  buildBitwardenCsvString,
  buildBitwardenZipBytes,
  buildExportFileName,
  buildNodeWardenAttachmentRecords,
  buildNodeWardenPlainJsonDocument,
  buildPasswordProtectedBitwardenJsonString,
  buildPlainBitwardenJsonString,
  encryptZipBytesWithPassword,
} from '@/lib/export-formats';
import { base64ToBytes, decryptBwFileData, decryptStr, hmacSha256Hex, unwrapXaesKey } from '@/lib/crypto';
import { decryptSingleCipher } from '@/lib/decrypt-cipher';
import { t } from '@/lib/i18n';
import {
  buildPublicSendUrl,
  importCipherToDraft,
  looksLikeCipherString,
  summarizeImportResult,
} from '@/lib/app-support';
import { buildSendShareKey, bulkDeleteSends, createSend, deleteSend, removeSendPassword, resolveSendDeletionIso, resolveSendExpirationIso, sendAccessWidened, sendDeletionMovedEarlier, updateSend } from '@/lib/api/send';
import {
  archiveCipher,
  buildCipherImportPayload,
  bulkArchiveCiphers,
  bulkDeleteCiphers,
  bulkDeleteFolders,
  bulkMoveCiphers,
  bulkPermanentDeleteCiphers,
  bulkRestoreCiphers,
  bulkUnarchiveCiphers,
  createVaultCipher,
  createFolder,
  bulkDeleteCipherAttachments,
  deleteCipher,
  deleteFolder,
  downloadCipherAttachmentDecrypted,
  encryptFolderImportName,
  getAttachmentDownloadInfo,
  getCipherById,
  hasUnresolvedEncryptedFields,
  importCiphers,
  permanentDeleteCipher,
  type CiphersImportPayload,
  type ImportedCipherMapEntry,
  updateCipher,
  updateFolder,
  unarchiveCipher,
  uploadCipherAttachment,
} from '@/lib/api/vault';
import { stableImportStringify } from '@/lib/import-formats';
import { deriveLoginHash, deriveLoginHashLocally, getPreloginKdfConfig, stepUpProofFromInput, unlockVaultKey, verifyMasterPassword } from '@/lib/api/auth';
import { getOfflineUnlockKdfConfig, unlockOfflineVaultWithMasterKey } from '@/lib/offline-auth';
import { browserReportsOffline } from '@/lib/network-status';
import { validateExportPasswordStrength } from '@/lib/password-security';
import { consumeExistingAttachmentByContent, resolveImportAttachmentTarget } from '@/lib/import-attachments';
import type { AuthedFetch, SensitiveOperationProof, SensitiveProofInput } from '@/lib/api/shared';
import { downloadBytesAsFile, readResponseBytesWithProgress } from '@/lib/download';
import { getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';
import { assessFreshVaultSnapshotForExport, assessVaultExportReadiness } from '@/lib/vault-export-readiness';
import type { Cipher, Folder as VaultFolder, Profile, Send, SendDraft, SessionState, VaultDraft } from '@/lib/types';

type Notify = (type: 'success' | 'error' | 'warning', text: string) => void;

// deep55440 C1: the two-request edit (remove password first, then
// update) must not discover a draft the update would refuse only
// after the password is already gone. This mirrors the update
// payload's own pre-flight checks (api/send updateSend) and the
// server rules it would hit (future deletion within the window,
// expiration not past/after deletion, access-count range, type
// fixed), so an invalid draft fails before anything changes. An
// untouched deletion/expiration echoes the stored date and keeps
// its exemption. This is mitigation, not atomicity: a server-side
// failure after removal is reported as such by the caller.
export function validateSendDraftBeforePasswordRemoval(send: Send, draft: SendDraft): void {
  if (!send.key) throw new Error('Send key unavailable');
  if (!String(draft.name || '').trim()) throw new Error('Send name is required');
  const storedType = send.type === 1 ? 'file' : 'text';
  if (draft.type !== storedType) throw new Error("Sends can't change type");
  if (draft.type === 'file' && draft.file) {
    throw new Error('Updating file content is not supported yet');
  }
  if (draft.type === 'text' && !String(draft.text || '').length) {
    throw new Error('Send text is required');
  }
  const deletionIso = resolveSendDeletionIso(send, draft);
  const expirationIso = resolveSendExpirationIso(send, draft);
  const deletionMs = Date.parse(deletionIso);
  if (deletionIso !== send.deletionDate) {
    if (!Number.isFinite(deletionMs) || deletionMs <= Date.now()) {
      throw new Error('Invalid deletion days');
    }
    if (deletionMs > Date.now() + 31 * 24 * 60 * 60 * 1000) {
      throw new Error('Deletion date is too far in the future');
    }
  }
  if (expirationIso) {
    const expirationMs = Date.parse(expirationIso);
    if (expirationIso !== (send.expirationDate ?? null)
      && (!Number.isFinite(expirationMs) || expirationMs <= Date.now())) {
      throw new Error('Invalid expiration days');
    }
    if (Number.isFinite(expirationMs) && Number.isFinite(deletionMs)
      && expirationMs > deletionMs) {
      throw new Error('Expiration must not be after deletion');
    }
  }
  const maxRaw = String(draft.maxAccessCount ?? '').trim();
  if (maxRaw) {
    const parsed = Number(maxRaw);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error('Invalid max access count');
    }
    const floored = Math.floor(parsed);
    if ((floored < 1 || floored > 1_000_000) && floored !== send.maxAccessCount) {
      throw new Error('Invalid max access count');
    }
  }
}

interface UseVaultSendActionsOptions {
  authedFetch: AuthedFetch;
  importAuthedFetch: AuthedFetch;
  session: SessionState | null;
  profile: Profile | null;
  defaultKdfIterations: number;
  encryptedCiphers: Cipher[] | undefined;
  encryptedFolders: VaultFolder[] | undefined;
  decryptedCipherCount: number;
  decryptedFolderCount: number;
  vaultDecryptDone: boolean;
  vaultDecryptError: boolean;
  // Strict server revalidation for export: resolves to the fresh snapshot,
  // or null when freshness cannot be proven (offline, sync failure, or a
  // local patch racing the refresh). Never a stale cache fallback.
  refreshVaultSnapshot: () => Promise<{ folders: VaultFolder[]; ciphers: Cipher[] } | null>;
  refetchCiphers: (options?: { force?: boolean }) => Promise<{ data?: Cipher[] | undefined } | unknown>;
  refetchFolders: () => Promise<{ data?: VaultFolder[] | undefined } | unknown>;
  refetchSends: () => Promise<unknown>;
  onNotify: Notify;
  patchEncryptedCiphers: (updater: (prev: Cipher[]) => Cipher[]) => void;
  patchEncryptedFolders: (updater: (prev: VaultFolder[]) => VaultFolder[]) => void;
  patchEncryptedSends: (updater: (prev: Send[]) => Send[]) => void;
  patchDecryptedCiphers: (updater: (prev: Cipher[]) => Cipher[]) => void;
  patchDecryptedFolders: (updater: (prev: VaultFolder[]) => VaultFolder[]) => void;
  patchDecryptedSends: (updater: (prev: Send[]) => Send[]) => void;
}

function createOptimisticCipherId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `optimistic:${crypto.randomUUID()}`;
  }
  return `optimistic:${Date.now().toString(36)}:${Math.random().toString(36).slice(2, 10)}`;
}

function optimisticCipherFromDraft(draft: VaultDraft, current?: Cipher | null): Cipher {
  const now = new Date().toISOString();
  const type = Number(draft.type || current?.type || 1) || 1;
  const next: Cipher = {
    ...(current || {}),
    id: current?.id || createOptimisticCipherId(),
    type,
    folderId: draft.folderId || null,
    favorite: !!draft.favorite,
    reprompt: draft.reprompt ? 1 : 0,
    name: draft.name || '',
    notes: draft.notes || '',
    decName: draft.name || '',
    decNotes: draft.notes || '',
    creationDate: current?.creationDate || now,
    revisionDate: now,
    deletedDate: current?.deletedDate || null,
    archivedDate: current?.archivedDate || null,
  };

  if (type === 1) {
    next.login = {
      ...(current?.login || {}),
      username: draft.loginUsername || '',
      password: draft.loginPassword || '',
      totp: draft.loginTotp || '',
      decUsername: draft.loginUsername || '',
      decPassword: draft.loginPassword || '',
      decTotp: draft.loginTotp || '',
      uris: draft.loginUris.map((uri) => ({
        ...(uri.extra || {}),
        uri: uri.uri || '',
        decUri: uri.uri || '',
        match: uri.match ?? null,
      })),
      fido2Credentials: draft.loginFido2Credentials.map((credential) => ({ ...credential })),
    };
  } else {
    next.login = null;
  }

  if (type === 3) {
    next.card = {
      ...(current?.card || {}),
      cardholderName: draft.cardholderName || '',
      number: draft.cardNumber || '',
      brand: draft.cardBrand || '',
      expMonth: draft.cardExpMonth || '',
      expYear: draft.cardExpYear || '',
      code: draft.cardCode || '',
      decCardholderName: draft.cardholderName || '',
      decNumber: draft.cardNumber || '',
      decBrand: draft.cardBrand || '',
      decExpMonth: draft.cardExpMonth || '',
      decExpYear: draft.cardExpYear || '',
      decCode: draft.cardCode || '',
    };
  } else {
    next.card = null;
  }

  if (type === 4) {
    next.identity = {
      ...(current?.identity || {}),
      title: draft.identTitle || '',
      firstName: draft.identFirstName || '',
      middleName: draft.identMiddleName || '',
      lastName: draft.identLastName || '',
      username: draft.identUsername || '',
      company: draft.identCompany || '',
      ssn: draft.identSsn || '',
      passportNumber: draft.identPassportNumber || '',
      licenseNumber: draft.identLicenseNumber || '',
      email: draft.identEmail || '',
      phone: draft.identPhone || '',
      address1: draft.identAddress1 || '',
      address2: draft.identAddress2 || '',
      address3: draft.identAddress3 || '',
      city: draft.identCity || '',
      state: draft.identState || '',
      postalCode: draft.identPostalCode || '',
      country: draft.identCountry || '',
      decTitle: draft.identTitle || '',
      decFirstName: draft.identFirstName || '',
      decMiddleName: draft.identMiddleName || '',
      decLastName: draft.identLastName || '',
      decUsername: draft.identUsername || '',
      decCompany: draft.identCompany || '',
      decSsn: draft.identSsn || '',
      decPassportNumber: draft.identPassportNumber || '',
      decLicenseNumber: draft.identLicenseNumber || '',
      decEmail: draft.identEmail || '',
      decPhone: draft.identPhone || '',
      decAddress1: draft.identAddress1 || '',
      decAddress2: draft.identAddress2 || '',
      decAddress3: draft.identAddress3 || '',
      decCity: draft.identCity || '',
      decState: draft.identState || '',
      decPostalCode: draft.identPostalCode || '',
      decCountry: draft.identCountry || '',
    };
  } else {
    next.identity = null;
  }

  if (type === 5) {
    next.sshKey = {
      ...(current?.sshKey || {}),
      privateKey: draft.sshPrivateKey || '',
      publicKey: draft.sshPublicKey || '',
      keyFingerprint: draft.sshFingerprint || '',
      fingerprint: draft.sshFingerprint || '',
      decPrivateKey: draft.sshPrivateKey || '',
      decPublicKey: draft.sshPublicKey || '',
      decFingerprint: draft.sshFingerprint || '',
    };
  } else {
    next.sshKey = null;
  }

  next.fields = draft.customFields.map((field) => ({
    ...cipherFieldMetadata(field.extra || {}).extra,
    type: field.type,
    ...(field.type === 3 ? { linkedId: field.linkedId ?? null } : {}),
    name: field.label,
    value: field.value,
    decName: field.label,
    decValue: field.value,
  }));

  return next;
}

export default function useVaultSendActions(options: UseVaultSendActionsOptions) {
  const {
    authedFetch,
    importAuthedFetch,
    session,
    profile,
    defaultKdfIterations,
    encryptedCiphers,
    encryptedFolders,
    decryptedCipherCount,
    decryptedFolderCount,
    vaultDecryptDone,
    vaultDecryptError,
    refreshVaultSnapshot,
    refetchCiphers,
    refetchFolders,
    refetchSends,
    onNotify,
    patchEncryptedCiphers,
    patchEncryptedFolders,
    patchEncryptedSends,
    patchDecryptedCiphers,
    patchDecryptedFolders,
    patchDecryptedSends,
  } = options;
  const [downloadingAttachmentKey, setDownloadingAttachmentKey] = useState('');
  const [attachmentDownloadPercent, setAttachmentDownloadPercent] = useState<number | null>(null);
  const [uploadingAttachmentName, setUploadingAttachmentName] = useState('');
  const [attachmentUploadPercent, setAttachmentUploadPercent] = useState<number | null>(null);
  const [uploadingSendFileName, setUploadingSendFileName] = useState('');
  const [sendUploadPercent, setSendUploadPercent] = useState<number | null>(null);
  // dupfix: a slow create invites a second save tap; each submit
  // re-encrypts, so the server cannot tell it from a deliberate
  // identical item. One create at a time from this client.
  const createInFlightRef = useRef(false);

  return useMemo(() => {
    const refetchVault = async () => {
      await Promise.all([refetchCiphers(), refetchFolders(), refetchSends()]);
    };

    const requireOnlineWrite = () => {
      if (session?.accessToken) return;
      throw new Error(t('txt_offline_vault_readonly'));
    };

    // Derive the server proof for destructive / protection-removing
    // operations from the UI-collected master password + step-up code.
    async function sensitiveProof(input?: SensitiveProofInput): Promise<SensitiveOperationProof> {
      const email = String(profile?.email || session?.email || '').trim();
      if (!input?.masterPassword || !email) {
        throw new Error(t('txt_master_password_is_required_2'));
      }
      const derived = await deriveLoginHash(email, input.masterPassword, defaultKdfIterations);
      return { masterPasswordHash: derived.hash, ...stepUpProofFromInput(input.stepUpCode) };
    }

    // Volume-budget gates (bulk move/archive/soft-delete, Send content
    // overwrite / deletion extension) refuse past 20/hour without proof,
    // which the caller cannot know in advance. On that specific refusal,
    // collect a fresh proof through the caller's collector and retry the
    // operation exactly once; cancelling rethrows the original error.
    async function withBulkBudgetProofRetry<T>(
      run: (proof?: SensitiveOperationProof) => Promise<T>,
      collectProofInput?: () => Promise<SensitiveProofInput | null>
    ): Promise<T> {
      try {
        return await run(undefined);
      } catch (error) {
        const message = error instanceof Error ? error.message : '';
        if (!collectProofInput || !/bulk-(move|archive|delete|overwrit|extend)/i.test(message)) {
          throw error;
        }
        const input = await collectProofInput();
        if (!input) throw error;
        return run(await sensitiveProof(input));
      }
    }

    async function decryptAndPatch(encrypted: Cipher) {
      if (!session?.symEncKey || !session?.symMacKey) {
        await refetchCiphers();
        return;
      }
      patchEncryptedCiphers((prev) => {
        const idx = prev.findIndex((c) => c.id === encrypted.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = encrypted;
          return next;
        }
        return [encrypted, ...prev];
      });
      const encKey = base64ToBytes(session.symEncKey);
      const macKey = base64ToBytes(session.symMacKey);
      const decrypted = await decryptSingleCipher(encrypted, encKey, macKey);
      patchDecryptedCiphers((prev) => {
        const idx = prev.findIndex((c) => c.id === decrypted.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = decrypted;
          return next;
        }
        return [decrypted, ...prev];
      });
    }

    async function decryptAndReplaceOptimistic(optimisticId: string, encrypted: Cipher) {
      if (!session?.symEncKey || !session?.symMacKey) {
        await refetchCiphers();
        return;
      }
      patchEncryptedCiphers((prev) => [encrypted, ...prev.filter((cipher) => cipher.id !== optimisticId && cipher.id !== encrypted.id)]);
      const encKey = base64ToBytes(session.symEncKey);
      const macKey = base64ToBytes(session.symMacKey);
      const decrypted = await decryptSingleCipher(encrypted, encKey, macKey);
      patchDecryptedCiphers((prev) => {
        const next = prev.filter((cipher) => cipher.id !== optimisticId && cipher.id !== decrypted.id);
        return [decrypted, ...next];
      });
    }

    function patchCipherBatch(
      ids: string[],
      updater: (cipher: Cipher) => Cipher | null,
      options?: { patchEncrypted?: boolean; patchDecrypted?: boolean }
    ) {
      const idSet = new Set(ids.map((id) => String(id || '').trim()).filter(Boolean));
      if (!idSet.size) return;
      const shouldPatchEncrypted = options?.patchEncrypted !== false;
      const shouldPatchDecrypted = options?.patchDecrypted !== false;
      if (shouldPatchEncrypted) {
        patchEncryptedCiphers((prev) => {
          let changed = false;
          const next: Cipher[] = [];
          for (const cipher of prev) {
            if (!idSet.has(cipher.id)) {
              next.push(cipher);
              continue;
            }
            const updated = updater(cipher);
            changed = true;
            if (updated) next.push(updated);
          }
          return changed ? next : prev;
        });
      }
      if (shouldPatchDecrypted) {
        patchDecryptedCiphers((prev) => {
          let changed = false;
          const next: Cipher[] = [];
          for (const cipher of prev) {
            if (!idSet.has(cipher.id)) {
              next.push(cipher);
              continue;
            }
            const updated = updater(cipher);
            changed = true;
            if (updated) next.push(updated);
          }
          return changed ? next : prev;
        });
      }
    }

    function patchFolderBatch(ids: string[], updater: (folder: VaultFolder) => VaultFolder | null) {
      const idSet = new Set(ids.map((id) => String(id || '').trim()).filter(Boolean));
      if (!idSet.size) return;
      patchEncryptedFolders((prev) => {
        let changed = false;
        const next: VaultFolder[] = [];
        for (const folder of prev) {
          if (!idSet.has(folder.id)) {
            next.push(folder);
            continue;
          }
          const updated = updater(folder);
          changed = true;
          if (updated) next.push(updated);
        }
        return changed ? next : prev;
      });
      patchDecryptedFolders((prev) => {
        let changed = false;
        const next: VaultFolder[] = [];
        for (const folder of prev) {
          if (!idSet.has(folder.id)) {
            next.push(folder);
            continue;
          }
          const updated = updater(folder);
          changed = true;
          if (updated) next.push(updated);
        }
        return changed ? next : prev;
      });
    }

    function upsertEncryptedFolder(folder: VaultFolder) {
      patchEncryptedFolders((prev) => {
        const index = prev.findIndex((item) => item.id === folder.id);
        if (index < 0) return [folder, ...prev];
        const next = [...prev];
        next[index] = folder;
        return next;
      });
    }

    function upsertSend(send: Send) {
      patchEncryptedSends((prev) => {
        const index = prev.findIndex((item) => item.id === send.id);
        if (index < 0) return [send, ...prev];
        const next = [...prev];
        next[index] = send;
        return next;
      });
    }

    function removeSend(id: string) {
      patchEncryptedSends((prev) => prev.filter((send) => send.id !== id));
      patchDecryptedSends((prev) => prev.filter((send) => send.id !== id));
    }

    const uploadImportedAttachments = async (
      attachments: ImportAttachmentFile[],
      cipherMap: ImportedCipherMapEntry[] | null
    ): Promise<{ total: number; imported: number; failed: Array<{ fileName: string; reason: string }> }> => {
      if (!attachments.length) {
        return { total: 0, imported: 0, failed: [] };
      }
      if (!session?.symEncKey || !session?.symMacKey) throw new Error(t('txt_vault_key_unavailable'));

      const initialCiphers = (((await refetchCiphers()) as { data?: Cipher[] | undefined })?.data) || [];
      const cipherById = new Map(initialCiphers.map((cipher) => [String(cipher.id || ''), cipher]));
      // Retrying an import whose ciphers were deduplicated server-side
      // must not re-upload attachments that already landed. Presence is
      // decided by content hash (existing files are downloaded and
      // hashed), never by name alone: a same-named file with different
      // content is uploaded, not silently counted as imported.
      const consumedExistingIds = new Set<string>();
      const existingHashCache = new Map<string, string | null>();
      // The same source attachment record appearing twice in one
      // bundle (same unique attachment id + target + content) is one
      // file. A key is recorded only AFTER that copy is confirmed
      // present (already in the vault by content, or uploaded
      // successfully): recording it before the upload made a second
      // copy count as imported when the first upload had failed, and
      // made a same-id record with different bytes count as imported
      // without ever being uploaded. Content identity uses the
      // bundle SHA-256 when present, else a hash of the bytes.
      const handledAttachmentKeys = new Set<string>();
      const attachmentContentKey = async (attachment: ImportAttachmentFile): Promise<string> => {
        const declared = String(attachment.sha256 || '').trim().toLowerCase();
        if (declared) return declared;
        const digest = await crypto.subtle.digest('SHA-256', Uint8Array.from(attachment.bytes));
        return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
      };
      const failed: Array<{ fileName: string; reason: string }> = [];
      let imported = 0;

      for (const attachment of attachments) {
        const name = String(attachment.fileName || '').trim() || 'attachment.bin';
        // Index is the precise identity; source id only resolves when
        // unique. A missing index never becomes index 0, and an
        // ambiguous/mismatched target fails instead of guessing.
        const resolution = resolveImportAttachmentTarget(attachment, cipherMap || []);
        if (!resolution.targetCipherId) {
          failed.push({
            fileName: name,
            reason: t('txt_import_attachment_target_not_found'),
          });
          continue;
        }
        const targetCipherId = resolution.targetCipherId;
        const attachmentId = String(attachment.attachmentId || '').trim();
        const handledKey = attachmentId
          ? `${targetCipherId}\n${attachmentId}\n${await attachmentContentKey(attachment)}`
          : '';
        if (handledKey && handledAttachmentKeys.has(handledKey)) {
          imported += 1;
          continue;
        }

        const cipher = cipherById.get(targetCipherId) || null;
        const existing = (cipher?.attachments || [])
          .map((entry) => ({
            id: String(entry?.id || '').trim(),
            fileName: String(entry?.decFileName || '').trim(),
            size: entry?.size == null || entry?.size === '' ? null : Number(entry.size),
          }))
          .filter((entry) => entry.id);
        const alreadyPresentId = existing.length && cipher
          ? await consumeExistingAttachmentByContent({
              existing,
              incomingFileName: name,
              incomingBytes: attachment.bytes,
              incomingSha256: attachment.sha256,
              consumedIds: consumedExistingIds,
              hashCache: existingHashCache,
              download: async (existingId) =>
                (await downloadCipherAttachmentDecrypted(importAuthedFetch, session, cipher, existingId)).bytes,
            })
          : null;
        if (alreadyPresentId) {
          if (handledKey) handledAttachmentKeys.add(handledKey);
          imported += 1;
          continue;
        }
        const fileBytes = Uint8Array.from(attachment.bytes);
        const file = new File([fileBytes], name, { type: 'application/octet-stream' });
        try {
          setUploadingAttachmentName(name);
          setAttachmentUploadPercent(0);
          await uploadCipherAttachment(importAuthedFetch, session, targetCipherId, file, cipher, setAttachmentUploadPercent);
          if (handledKey) handledAttachmentKeys.add(handledKey);
          imported += 1;
        } catch (error) {
          failed.push({
            fileName: name,
            reason: error instanceof Error ? error.message : t('txt_upload_attachment_failed'),
          });
        } finally {
          setUploadingAttachmentName('');
          setAttachmentUploadPercent(null);
        }
      }

      await refetchCiphers();
      return { total: attachments.length, imported, failed };
    };

    return {
      async refreshVault() {
        await refetchVault();
        onNotify('success', t('txt_vault_synced'));
      },

      async createVaultItem(draft: VaultDraft, attachments: File[] = []) {
        if (!session || createInFlightRef.current) return;
        createInFlightRef.current = true;
        try {
          requireOnlineWrite();
        } catch (error) {
          createInFlightRef.current = false;
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        const optimistic = optimisticCipherFromDraft(draft, null);
        patchDecryptedCiphers((prev) => [optimistic, ...prev.filter((cipher) => cipher.id !== optimistic.id)]);
        let created: Cipher | null = null;
        try {
          created = await createVaultCipher(authedFetch, session, draft);
          for (const file of attachments) {
            setUploadingAttachmentName(file.name);
            setAttachmentUploadPercent(0);
            await uploadCipherAttachment(authedFetch, session, created.id, file, undefined, setAttachmentUploadPercent);
          }
          const finalCipher = attachments.length ? await getCipherById(authedFetch, created.id) : created;
          await decryptAndReplaceOptimistic(optimistic.id, finalCipher);
          onNotify('success', t('txt_item_created'));
        } catch (error) {
          if (created) {
            // The item itself landed; only an attachment failed.
            // Surface the created item and close the editor instead
            // of throwing: a retry from the still-creating form
            // would create a duplicate item.
            const landed = await getCipherById(authedFetch, created.id).catch(() => created as Cipher);
            await decryptAndReplaceOptimistic(optimistic.id, landed).catch(() => {});
            onNotify('error', error instanceof Error ? error.message : t('txt_upload_attachment_failed'));
            return;
          }
          patchDecryptedCiphers((prev) => prev.filter((cipher) => cipher.id !== optimistic.id));
          onNotify('error', error instanceof Error ? error.message : t('txt_create_item_failed'));
          throw error;
        } finally {
          createInFlightRef.current = false;
          setUploadingAttachmentName('');
          setAttachmentUploadPercent(null);
        }
      },

      async updateVaultItem(cipher: Cipher, draft: VaultDraft, options?: { addFiles?: File[]; removeAttachmentIds?: string[]; proof?: SensitiveProofInput; collectBulkOverwriteProofInput?: () => Promise<SensitiveProofInput | null> }) {
        if (!session) return;
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        if (hasUnresolvedEncryptedFields(cipher)) {
          const message = t('txt_decrypt_failed_2');
          onNotify('error', message);
          throw new Error(message);
        }
        const addFiles = Array.isArray(options?.addFiles) ? options.addFiles : [];
        const removeAttachmentIds = Array.isArray(options?.removeAttachmentIds) ? options.removeAttachmentIds : [];
        // Removing reprompt rides the update request; deleting
        // attachments is a second request, and step-up codes are
        // single-use, so one collected proof cannot cover both. Refuse
        // the combination before anything is written and let the owner
        // save them separately.
        const repromptRemoved = Number(cipher.reprompt || 0) === 1 && !draft.reprompt;
        const updateNeedsProof = repromptRemoved || !!cipher.expandedKeyReplaced;
        if (updateNeedsProof && removeAttachmentIds.length) {
          const message = t('txt_reprompt_removal_and_attachment_delete_separate');
          onNotify('error', message);
          throw new Error(message);
        }
        const previousCipher: Cipher = {
          ...cipher,
          login: cipher.login ? { ...cipher.login, uris: cipher.login.uris ? [...cipher.login.uris] : cipher.login.uris } : cipher.login,
          card: cipher.card ? { ...cipher.card } : cipher.card,
          identity: cipher.identity ? { ...cipher.identity } : cipher.identity,
          sshKey: cipher.sshKey ? { ...cipher.sshKey } : cipher.sshKey,
          fields: cipher.fields ? cipher.fields.map((field) => ({ ...field })) : cipher.fields,
          attachments: cipher.attachments ? cipher.attachments.map((attachment) => ({ ...attachment })) : cipher.attachments,
          passwordHistory: cipher.passwordHistory ? cipher.passwordHistory.map((entry) => ({ ...entry })) : cipher.passwordHistory,
        };
        const optimistic = optimisticCipherFromDraft(draft, cipher);
        if (removeAttachmentIds.length || addFiles.length) {
          const removedSet = new Set(removeAttachmentIds.map((id) => String(id || '').trim()).filter(Boolean));
          optimistic.attachments = (cipher.attachments || [])
            .filter((attachment) => !removedSet.has(String(attachment?.id || '').trim()))
            .map((attachment) => ({ ...attachment }));
        }
        patchCipherBatch([cipher.id], () => optimistic, { patchEncrypted: false });
        try {
          let updated: Cipher;
          try {
            updated = await updateCipher(
              authedFetch, session, cipher, draft, undefined,
              updateNeedsProof ? { proof: await sensitiveProof(options?.proof) } : undefined
            );
          } catch (error) {
            // Abnormal-volume overwrite gate: past 20 content rewrites
            // per hour the server demands master-password + step-up
            // proof, which the editor cannot know in advance. Collect
            // a fresh proof (options.proof stays reserved for the
            // attachment-removal request; codes are single-use) and
            // retry the update exactly once. Cancelling rethrows.
            const message = error instanceof Error ? error.message : '';
            if (updateNeedsProof || !options?.collectBulkOverwriteProofInput || !/bulk-overwrit/i.test(message)) {
              throw error;
            }
            const input = await options.collectBulkOverwriteProofInput();
            if (!input) throw error;
            updated = await updateCipher(
              authedFetch, session, cipher, draft, undefined,
              { proof: await sensitiveProof(input) }
            );
          }
          const attachmentIdsToRemove = removeAttachmentIds
            .map((id) => String(id || '').trim()).filter(Boolean);
          if (attachmentIdsToRemove.length) {
            // One proof for the whole batch (step-up codes are single-use).
            await bulkDeleteCipherAttachments(
              authedFetch, cipher.id, attachmentIdsToRemove, await sensitiveProof(options?.proof)
            );
          }
          for (const file of addFiles) {
            setUploadingAttachmentName(file.name);
            setAttachmentUploadPercent(0);
            await uploadCipherAttachment(authedFetch, session, cipher.id, file, cipher, setAttachmentUploadPercent);
          }
          const finalCipher = addFiles.length || removeAttachmentIds.length
            ? await getCipherById(authedFetch, cipher.id)
            : updated;
          await decryptAndPatch(finalCipher);
          onNotify('success', t('txt_item_updated'));
        } catch (error) {
          patchCipherBatch([cipher.id], () => previousCipher, { patchEncrypted: false });
          if (error instanceof Error && error.message === t('txt_item_changed_elsewhere')) {
            // Fetch the current item for reopening; the editor keeps the draft.
            // Force a full sync: stamp validation can return the same
            // stale snapshot that caused the conflict, forever.
            await refetchCiphers({ force: true }).catch(() => {});
          }
          onNotify('error', error instanceof Error ? error.message : t('txt_update_item_failed'));
          throw error;
        } finally {
          setUploadingAttachmentName('');
          setAttachmentUploadPercent(null);
        }
      },

      async downloadVaultAttachment(
        cipher: Cipher,
        attachmentId: string,
        collectRepairProofInput?: () => Promise<SensitiveProofInput | null>
      ) {
        if (!session) return;
        const generation = getLockGeneration();
        const downloadKey = `${cipher.id}:${attachmentId}`;
        setDownloadingAttachmentKey(downloadKey);
        setAttachmentDownloadPercent(null);
        try {
          const file = await downloadCipherAttachmentDecrypted(
            authedFetch, session, cipher, attachmentId, setAttachmentDownloadPercent,
            // Legacy repair rewrites attachment fileName/key and needs
            // master-password + step-up proof; the page collects the
            // input, this layer derives the hash. Cancelling defers
            // the repair and the download still completes.
            collectRepairProofInput
              ? async () => {
                  const input = await collectRepairProofInput();
                  return input ? sensitiveProof(input) : null;
                }
              : undefined
          );
          // Locked while downloading/decrypting: the plaintext file must
          // not land on the lock screen.
          if (!isLockGenerationCurrent(generation)) throw new Error(t('txt_download_cancelled_locked'));
          const fileName = String(file.fileName || '').trim() || 'attachment.bin';
          downloadBytesAsFile(file.bytes, fileName, 'application/octet-stream');
          if (file.repairDeferred) {
            onNotify('warning', t('txt_attachment_repair_deferred'));
          }
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_download_failed'));
          throw error;
        } finally {
          setDownloadingAttachmentKey('');
          setAttachmentDownloadPercent(null);
        }
      },

      async deleteVaultItem(cipher: Cipher, proof?: SensitiveProofInput) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        const previousCipher = { ...cipher };
        if (cipher.deletedDate || (cipher as { deletedAt?: string | null }).deletedAt) {
          try {
            await permanentDeleteCipher(authedFetch, cipher.id, await sensitiveProof(proof));
            patchCipherBatch([cipher.id], () => null);
            onNotify('success', t('txt_item_deleted_permanently'));
          } catch (error) {
            onNotify('error', error instanceof Error ? error.message : t('txt_permanent_delete_item_failed'));
            throw error;
          }
          return;
        }
        const deletedDate = new Date().toISOString();
        patchCipherBatch([cipher.id], (current) => ({ ...current, deletedDate, archivedDate: null, revisionDate: deletedDate }));
        try {
          const deleted = await deleteCipher(authedFetch, cipher.id);
          await decryptAndPatch(deleted);
          onNotify('success', t('txt_item_deleted'));
        } catch (error) {
          patchCipherBatch([cipher.id], () => previousCipher, { patchEncrypted: false });
          onNotify('error', error instanceof Error ? error.message : t('txt_delete_item_failed'));
          throw error;
        }
      },

      async archiveVaultItem(cipher: Cipher) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        const previousCipher = { ...cipher };
        const archivedDate = new Date().toISOString();
        patchCipherBatch([cipher.id], (current) => ({ ...current, archivedDate, deletedDate: null, revisionDate: archivedDate }));
        try {
          const archived = await archiveCipher(authedFetch, cipher.id);
          await decryptAndPatch(archived);
          onNotify('success', t('txt_item_archived'));
        } catch (error) {
          patchCipherBatch([cipher.id], () => previousCipher, { patchEncrypted: false });
          onNotify('error', error instanceof Error ? error.message : t('txt_archive_item_failed'));
          throw error;
        }
      },

      async unarchiveVaultItem(cipher: Cipher) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        const previousCipher = { ...cipher };
        const revisionDate = new Date().toISOString();
        patchCipherBatch([cipher.id], (current) => ({ ...current, archivedDate: null, revisionDate }));
        try {
          const unarchived = await unarchiveCipher(authedFetch, cipher.id);
          await decryptAndPatch(unarchived);
          onNotify('success', t('txt_item_unarchived'));
        } catch (error) {
          patchCipherBatch([cipher.id], () => previousCipher, { patchEncrypted: false });
          onNotify('error', error instanceof Error ? error.message : t('txt_unarchive_item_failed'));
          throw error;
        }
      },

      async bulkDeleteVaultItems(ids: string[], collectProofInput?: () => Promise<SensitiveProofInput | null>) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await withBulkBudgetProofRetry(
            (proof) => bulkDeleteCiphers(authedFetch, ids, proof), collectProofInput
          );
          const deletedDate = new Date().toISOString();
          // Server bulk ops are partial-success: refetch after the
          // optimistic patch so items that did not change (already
          // trashed/archived/moved, or changed concurrently) show
          // their real state instead of the patched one.
          patchCipherBatch(ids, (cipher) => ({ ...cipher, deletedDate, archivedDate: null }));
          await refetchCiphers().catch(() => {});
          onNotify('success', t('txt_deleted_selected_items'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_delete_failed'));
          throw error;
        }
      },

      async bulkArchiveVaultItems(ids: string[], collectProofInput?: () => Promise<SensitiveProofInput | null>) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await withBulkBudgetProofRetry(
            (proof) => bulkArchiveCiphers(authedFetch, ids, proof), collectProofInput
          );
          const archivedDate = new Date().toISOString();
          patchCipherBatch(ids, (cipher) => ({ ...cipher, archivedDate, deletedDate: null }));
          await refetchCiphers().catch(() => {});
          onNotify('success', t('txt_archived_selected_items'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_archive_failed'));
          throw error;
        }
      },

      async bulkUnarchiveVaultItems(ids: string[]) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await bulkUnarchiveCiphers(authedFetch, ids);
          patchCipherBatch(ids, (cipher) => ({ ...cipher, archivedDate: null }));
          await refetchCiphers().catch(() => {});
          onNotify('success', t('txt_unarchived_selected_items'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_unarchive_failed'));
          throw error;
        }
      },

      async bulkMoveVaultItems(ids: string[], folderId: string | null, collectProofInput?: () => Promise<SensitiveProofInput | null>) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await withBulkBudgetProofRetry(
            (proof) => bulkMoveCiphers(authedFetch, ids, folderId, proof), collectProofInput
          );
          patchCipherBatch(ids, (cipher) => ({ ...cipher, folderId }));
          await refetchCiphers().catch(() => {});
          onNotify('success', t('txt_moved_selected_items'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_move_failed'));
          throw error;
        }
      },

      async createFolder(name: string) {
        const folderName = name.trim();
        if (!folderName) {
          onNotify('error', t('txt_folder_name_is_required'));
          return;
        }
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          if (!session) throw new Error(t('txt_vault_key_unavailable'));
          const created = await createFolder(authedFetch, session, folderName);
          upsertEncryptedFolder(created);
          patchDecryptedFolders((prev) => [
            {
              id: created.id,
              name: created.name || folderName,
              decName: folderName,
              revisionDate: created.revisionDate,
              creationDate: created.creationDate,
            },
            ...prev,
          ]);
          onNotify('success', t('txt_folder_created'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_create_folder_failed'));
          throw error;
        }
      },

      async deleteFolder(folderId: string, proof?: SensitiveProofInput) {
        const id = String(folderId || '').trim();
        if (!id) {
          onNotify('error', t('txt_folder_not_found'));
          return;
        }
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await deleteFolder(authedFetch, id, await sensitiveProof(proof));
          patchFolderBatch([id], () => null);
          patchEncryptedCiphers((prev) => prev.map((cipher) => (cipher.folderId === id ? { ...cipher, folderId: null } : cipher)));
          patchDecryptedCiphers((prev) => prev.map((cipher) => (cipher.folderId === id ? { ...cipher, folderId: null } : cipher)));
          onNotify('success', t('txt_folder_deleted'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_delete_folder_failed'));
          throw error;
        }
      },

      async renameFolder(folderId: string, name: string) {
        const id = String(folderId || '').trim();
        const nextName = String(name || '').trim();
        if (!id) {
          onNotify('error', t('txt_folder_not_found'));
          return;
        }
        if (!nextName) {
          onNotify('error', t('txt_folder_name_is_required'));
          return;
        }
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          if (!session) throw new Error(t('txt_vault_key_unavailable'));
          const updated = await updateFolder(authedFetch, session, id, nextName);
          upsertEncryptedFolder(updated);
          patchDecryptedFolders((prev) => prev.map((folder) => (
            folder.id === id
              ? { ...folder, name: updated.name || folder.name, decName: nextName, revisionDate: updated.revisionDate }
              : folder
          )));
          onNotify('success', t('txt_folder_updated'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_update_folder_failed'));
          throw error;
        }
      },

      async bulkRestoreVaultItems(ids: string[]) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await bulkRestoreCiphers(authedFetch, ids);
          patchCipherBatch(ids, (cipher) => ({ ...cipher, deletedDate: null }));
          await refetchCiphers().catch(() => {});
          onNotify('success', t('txt_restored_selected_items'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_restore_failed'));
          throw error;
        }
      },

      async bulkPermanentDeleteVaultItems(ids: string[], proof?: SensitiveProofInput) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await bulkPermanentDeleteCiphers(authedFetch, ids, await sensitiveProof(proof));
          patchCipherBatch(ids, () => null);
          await refetchCiphers().catch(() => {});
          onNotify('success', t('txt_deleted_selected_items_permanently'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_permanent_delete_failed'));
          throw error;
        }
      },

      async bulkDeleteFolders(folderIds: string[], proof?: SensitiveProofInput) {
        const ids = Array.from(new Set(folderIds.map((id) => String(id || '').trim()).filter(Boolean)));
        if (!ids.length) return;
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await bulkDeleteFolders(authedFetch, ids, await sensitiveProof(proof));
          const removedIds = new Set(ids);
          patchEncryptedFolders((prev) => prev.filter((folder) => !removedIds.has(folder.id)));
          patchEncryptedCiphers((prev) => prev.map((cipher) => (cipher.folderId && removedIds.has(cipher.folderId) ? { ...cipher, folderId: null } : cipher)));
          patchDecryptedFolders((prev) => prev.filter((folder) => !removedIds.has(folder.id)));
          patchDecryptedCiphers((prev) => prev.map((cipher) => (cipher.folderId && removedIds.has(cipher.folderId) ? { ...cipher, folderId: null } : cipher)));
          onNotify('success', t('txt_folders_deleted'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_delete_all_folders_failed'));
          throw error;
        }
      },

      async verifyMasterPassword(email: string, password: string) {
        // Local verification: derive the master key and check that it
        // unwraps exactly the vault keys this unlocked session already
        // holds. Used when the vault was unlocked offline (no access
        // token, so the server endpoint is unreachable by construction)
        // and as a fallback when the network drops mid-verification.
        // A server rejection is authoritative and never falls back.
        const verifyLocally = async (masterKey?: Uint8Array): Promise<boolean> => {
          const normalizedEmail = String(email || '').trim().toLowerCase();
          if (!session?.symEncKey || !session?.symMacKey) return false;
          if (!normalizedEmail || normalizedEmail !== String(session.email || '').trim().toLowerCase()) return false;
          try {
            let key = masterKey;
            if (!key) {
              const offlineKdf = getOfflineUnlockKdfConfig(normalizedEmail);
              const derived = offlineKdf
                ? await deriveLoginHashLocally(normalizedEmail, password, offlineKdf)
                : await deriveLoginHashLocally(normalizedEmail, password, defaultKdfIterations);
              key = derived.masterKey;
            }
            const profileKey = String(profile?.key || '').trim();
            if (profileKey) {
              const unwrapped = await unlockVaultKey(profileKey, key);
              return unwrapped.symEncKey === session.symEncKey && unwrapped.symMacKey === session.symMacKey;
            }
            const offline = await unlockOfflineVaultWithMasterKey(session, profile, key);
            return offline.session.symEncKey === session.symEncKey && offline.session.symMacKey === session.symMacKey;
          } catch {
            return false;
          }
        };
        if (!session?.accessToken || browserReportsOffline()) {
          if (await verifyLocally()) return;
          throw new Error(t('txt_master_password_verify_failed'));
        }
        let derived;
        try {
          derived = await deriveLoginHash(email, password, defaultKdfIterations);
        } catch (error) {
          if (await verifyLocally()) return;
          throw error;
        }
        try {
          await verifyMasterPassword(authedFetch, derived.hash);
        } catch (error) {
          // fetch network failures surface as TypeError; an HTTP
          // rejection from the server is a plain Error and stands.
          if (error instanceof TypeError && (await verifyLocally(derived.masterKey))) return;
          throw error;
        }
      },

      async createSend(draft: SendDraft, autoCopyLink: boolean) {
        if (!session) return;
        const lockGeneration = getLockGeneration();
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          const fileName = draft.type === 'file' ? String(draft.file?.name || '').trim() : '';
          if (fileName) {
            setUploadingSendFileName(fileName);
            setSendUploadPercent(0);
          }
          const created = await createSend(authedFetch, session, draft, fileName ? setSendUploadPercent : undefined);
          upsertSend(created);
          let autoCopyFailed = false;
          if (autoCopyLink && created.key && session.symEncKey && session.symMacKey) {
            const keyPart = await buildSendShareKey(created.key, session.symEncKey, session.symMacKey);
            const shareUrl = buildPublicSendUrl(window.location.origin, created.accessId, keyPart);
            // deep14640: notify:false silences the clipboard helper, so
            // a failed auto-copy must be reported here or the user
            // pastes whatever was on the clipboard before.
            autoCopyFailed = !(await copyTextToClipboard(shareUrl, { notify: false, lockGeneration }));
          }
          onNotify('success', t('txt_send_created'));
          if (autoCopyFailed) onNotify('error', t('txt_copy_failed'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_create_send_failed'));
          throw error;
        } finally {
          setUploadingSendFileName('');
          setSendUploadPercent(null);
        }
      },

      async updateSend(send: Send, draft: SendDraft, autoCopyLink: boolean, proofInput?: SensitiveProofInput, collectProofInput?: () => Promise<SensitiveProofInput | null>) {
        if (!session) return;
        const lockGeneration = getLockGeneration();
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        let passwordRemovedFirst = false;
        let removedPasswordSend: Send | null = null;
        let sendUpdateSaved = false;
        try {
          // Removing the password goes through the dedicated endpoint
          // (password: null in an update means "unchanged"); setting or
          // changing it carries the proof inside the update. Removal runs
          // first so a wrong proof changes nothing. Moving the deletion
          // date earlier is delete-class, and widening the access limits
          // (re-enable, higher/unlimited maxAccessCount, extended or
          // cleared expiration) is protection-class; both carry the
          // proof in the update. Combined with a removal they clear the
          // password inside the same update instead, so one (single-use)
          // proof covers everything rather than being burned by the
          // first request.
          const removingPassword = !!send.password && !draft.hasPassword && !draft.password;
          const changingPassword = !!draft.password;
          const movingDeletionEarlier = sendDeletionMovedEarlier(send, draft);
          const wideningAccess = sendAccessWidened(send, draft);
          const updateNeedsProof = changingPassword || movingDeletionEarlier || wideningAccess;
          const removingPasswordFirst = removingPassword && !movingDeletionEarlier && !wideningAccess;
          if (removingPasswordFirst) {
            // deep55440 C1: same draft validation the update would
            // run, before the password removal (and before proof
            // derivation) — an invalid draft changes nothing.
            if (!session.symEncKey || !session.symMacKey) {
              throw new Error('Vault key unavailable');
            }
            validateSendDraftBeforePasswordRemoval(send, draft);
          }
          const proof = removingPassword || updateNeedsProof
            ? await sensitiveProof(proofInput)
            : undefined;
          if (removingPasswordFirst && proof) {
            removedPasswordSend = await removeSendPassword(authedFetch, send.id, proof);
            passwordRemovedFirst = true;
            // Local state tells the truth immediately: the password
            // is gone even if the update below then fails.
            upsertSend(removedPasswordSend);
          }
          // Past the hourly Send overwrite/extension allowance the
          // server refuses a proof-less content rewrite or deletion-date
          // extension; collect a fresh proof and retry once. When this
          // edit already carries proof (sensitive change) the budget
          // gate does not trigger, and a password removal that ran
          // first has burned its code, so the retry always collects anew.
          const updated = await withBulkBudgetProofRetry(
            (retryProof) => updateSend(
              authedFetch, session, send, draft,
              retryProof ?? (updateNeedsProof ? proof : undefined),
              removingPassword && (movingDeletionEarlier || wideningAccess)
            ),
            collectProofInput
          );
          upsertSend(updated);
          sendUpdateSaved = true;
          let autoCopyFailed = false;
          if (autoCopyLink && updated.key && session.symEncKey && session.symMacKey) {
            const keyPart = await buildSendShareKey(updated.key, session.symEncKey, session.symMacKey);
            const shareUrl = buildPublicSendUrl(window.location.origin, updated.accessId, keyPart);
            autoCopyFailed = !(await copyTextToClipboard(shareUrl, { notify: false, lockGeneration }));
          }
          onNotify('success', t('txt_send_updated'));
          if (autoCopyFailed) onNotify('error', t('txt_copy_failed'));
        } catch (error) {
          if (passwordRemovedFirst && !sendUpdateSaved) {
            // deep55440 C1: the removal landed but the rest of the
            // edit did not. Resync from the server (falling back to
            // the removal response) and say exactly what diverged
            // instead of a bare update failure.
            await refetchSends().catch(() => {
              if (removedPasswordSend) upsertSend(removedPasswordSend);
            });
            const detail = error instanceof Error ? error.message : t('txt_update_send_failed');
            const diverged = new Error(
              `Send password was removed, but the remaining edits were not saved: ${detail}`
            );
            onNotify('error', diverged.message);
            throw diverged;
          }
          onNotify('error', error instanceof Error ? error.message : t('txt_update_send_failed'));
          throw error;
        }
      },

      async deleteSend(send: Send, proofInput?: SensitiveProofInput) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await deleteSend(authedFetch, send.id, await sensitiveProof(proofInput));
          removeSend(send.id);
          onNotify('success', t('txt_send_deleted'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_delete_send_failed'));
          throw error;
        }
      },

      async bulkDeleteSends(ids: string[], proofInput?: SensitiveProofInput) {
        try {
          requireOnlineWrite();
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_offline_vault_readonly'));
          throw error;
        }
        try {
          await bulkDeleteSends(authedFetch, ids, await sensitiveProof(proofInput));
          const idSet = new Set(ids.map((id) => String(id || '').trim()).filter(Boolean));
          patchEncryptedSends((prev) => prev.filter((send) => !idSet.has(send.id)));
          patchDecryptedSends((prev) => prev.filter((send) => !idSet.has(send.id)));
          onNotify('success', t('txt_deleted_selected_sends'));
        } catch (error) {
          onNotify('error', error instanceof Error ? error.message : t('txt_bulk_delete_sends_failed'));
          throw error;
        }
      },

      async importVault(
        payload: CiphersImportPayload,
        options: { folderMode: 'original' | 'none' | 'target'; targetFolderId: string | null; idempotencyKey?: string; importBaseKey?: string; folderSourceIndexes?: number[] },
        attachments: ImportAttachmentFile[] = []
      ): Promise<ImportResultSummary> {
        if (!session?.symEncKey || !session?.symMacKey) throw new Error(t('txt_vault_key_unavailable'));
        requireOnlineWrite();

        const mode = options.folderMode || 'original';
        const targetFolderId = (options.targetFolderId || '').trim() || null;
        const nextPayload: CiphersImportPayload = {
          ciphers: [],
          folders: [],
          folderRelationships: [],
          idempotencyKey: options.idempotencyKey,
        };

        // deep127440 batchB: same-name source folders merge into
        // one folder here; count the merges so the summary warns
        // instead of reporting a clean import.
        let mergedFolderCount = 0;
        let emptyNameFolderCount = 0;
        if (mode === 'original') {
          const folderIndexByLegacyId = new Map<string, number>();
          const folderIndexByName = new Map<string, number>();
          for (let i = 0; i < payload.folders.length; i++) {
            const folderRaw = (payload.folders[i] || {}) as Record<string, unknown>;
            const name = String(folderRaw.name || '').trim();
            // closeout3: count empty-name folders for the summary
            // warning instead of dropping them silently.
            if (!name) { emptyNameFolderCount += 1; continue; }
            let folderIndex = folderIndexByName.get(name);
            if (folderIndex == null) {
              folderIndex = nextPayload.folders.length;
              // Stable cross-chunk folder identity: HMAC over the
              // import base key + plaintext folder name (this route
              // merges same-name folders, so name identity matches
              // the merge semantics; the base key keeps another
              // file's same-name folder a separate folder).
              const sourceKey = options.importBaseKey
                ? await hmacSha256Hex(base64ToBytes(session.symMacKey),
                    `bitkey-import-folder:v1\n${options.importBaseKey}\nname\n${name}`)
                : undefined;
              nextPayload.folders.push({
                name: await encryptFolderImportName(session, name),
                ...(sourceKey ? { sourceKey } : {}),
              });
              folderIndexByName.set(name, folderIndex);
            } else {
              mergedFolderCount += 1;
            }
            const legacyId = String(folderRaw.id || '').trim();
            if (legacyId) folderIndexByLegacyId.set(legacyId, folderIndex);
          }

          for (let i = 0; i < payload.ciphers.length; i++) {
            const raw = (payload.ciphers[i] || {}) as Record<string, unknown>;
            let folderIndex: number | undefined;
            for (const relation of payload.folderRelationships || []) {
              const cipherIndex = Number(relation?.key);
              const relFolderIndex = Number(relation?.value);
              if (cipherIndex !== i || !Number.isFinite(relFolderIndex)) continue;
              const importedFolder = payload.folders[relFolderIndex] as Record<string, unknown> | undefined;
              const importedName = String(importedFolder?.name || '').trim();
              if (importedName) folderIndex = folderIndexByName.get(importedName);
              if (folderIndex != null) break;
            }
            if (folderIndex == null) {
              const rawFolderId = String(raw.folderId || '').trim();
              if (rawFolderId) folderIndex = folderIndexByLegacyId.get(rawFolderId);
            }
            if (folderIndex == null) {
              const rawFolderName = String(raw.folder || '').trim();
              if (rawFolderName) folderIndex = folderIndexByName.get(rawFolderName);
            }
            if (folderIndex != null) {
              nextPayload.folderRelationships.push({ key: i, value: folderIndex });
            }
          }
        }

        for (let i = 0; i < payload.ciphers.length; i++) {
          const raw = (payload.ciphers[i] || {}) as Record<string, unknown>;
          const draft = importCipherToDraft(raw, mode === 'target' ? targetFolderId : null);
          const cipherPayload = await buildCipherImportPayload(session, draft);
          const sourceId = String(raw.id || '').trim();
          if (sourceId) cipherPayload.id = sourceId;
          // deep49440 C6: creationDate rides along too — the server
          // import validates/clamps it, but dropping it here reset
          // every plaintext-imported item's creation time to now.
          for (const stateKey of ['deletedDate', 'archivedDate', 'creationDate'] as const) {
            const stateValue = raw[stateKey];
            // closeout3: numeric epoch / boolean-true state markers
            // ride along too — the server normalizes them; dropping
            // them here resurrected trashed/archived items.
            if ((typeof stateValue === 'string' && stateValue.trim())
              || (typeof stateValue === 'number' && Number.isFinite(stateValue) && stateValue > 0)
              || stateValue === true) {
              (cipherPayload as Record<string, unknown>)[stateKey] = stateValue;
            }
          }
          nextPayload.ciphers.push(cipherPayload);
        }

        // Bind idempotency to the plaintext chunk: re-encryption
        // below/above uses fresh IVs per attempt, so the wire body
        // differs on every retry and a body-hash seed would
        // duplicate the chunk. The HMAC (user MAC key, stable
        // serialization of the plaintext payload + folder options)
        // is identical across retries of the same chunk and
        // different for a different chunk under the same key.
        nextPayload.payloadHmac = await hmacSha256Hex(
          base64ToBytes(session.symMacKey),
          `bitkey-import-payload:v1\n${mode}\n${targetFolderId || ''}\n`
            + stableImportStringify({
              folders: payload.folders,
              ciphers: payload.ciphers,
              folderRelationships: payload.folderRelationships,
            }));
        // Always request the cipher map: the server precheck skips
        // oversized/unimportable items and imports the rest, and the
        // summary must count only what actually landed plus warn
        // about the skipped remainder.
        const importResult = await importCiphers(importAuthedFetch, nextPayload, {
          returnCipherMap: true,
        });
        await Promise.all([refetchFolders(), refetchCiphers()]);
        const attachmentSummary = attachments.length
          ? await uploadImportedAttachments(attachments, importResult.cipherMap)
          : undefined;
        const serverSkipped = new Set(importResult.skippedIndexes);
        const importedCiphers = payload.ciphers.filter((_, index) => !serverSkipped.has(index));
        return summarizeImportResult(importedCiphers, mode === 'original' ? Math.max(0, nextPayload.folders.length - importResult.skippedFolderCount) : 0, attachmentSummary, payload.skippedCount || 0, payload.droppedAttachmentCount || 0, payload.droppedPasskeyCount || 0, payload.droppedHistoryCount || 0, importResult.skippedItems, (payload.unsupportedSectionCount || 0) + mergedFolderCount + emptyNameFolderCount, (mergedFolderCount > 0 || emptyNameFolderCount > 0) ? [...new Set([...(payload.unsupportedSections || []), ...(mergedFolderCount > 0 ? ['duplicate folder names (merged into one folder)'] : []), ...(emptyNameFolderCount > 0 ? ['folders with empty names (skipped; their items import unfiled)'] : [])])] : payload.unsupportedSections || [], payload.additionalGroupingCount || 0, importResult.skippedFolderCount, importResult.skippedRelationshipCount + (payload.skippedRelationshipCount || 0), importResult.skippedFolderIndexes, importResult.skippedNestedCount, importResult.skippedNestedItems);
      },

      async importEncryptedRaw(
        payload: CiphersImportPayload,
        options: { folderMode: 'original' | 'none' | 'target'; targetFolderId: string | null; idempotencyKey?: string; importBaseKey?: string; folderSourceIndexes?: number[] },
        attachments: ImportAttachmentFile[] = []
      ): Promise<ImportResultSummary> {
        const mode = options.folderMode || 'original';
        const targetFolderId = (options.targetFolderId || '').trim() || null;
        // Stable cross-chunk folder identity by SOURCE folder
        // index (this route keeps same-name source folders distinct,
        // so identity is the source entry, not the name): the same
        // source folder riding in several chunks derives one server
        // folder instead of a duplicate per chunk. Needs the base
        // key (different file = different folders) and the chunk's
        // source indexes; without either, folders keep the legacy
        // per-chunk derivation.
        const rawFolders = mode === 'original' ? payload.folders : [];
        const foldersWithSourceKey = await Promise.all(rawFolders.map(async (folder, index) => {
          const sourceIndex = options.folderSourceIndexes?.[index];
          if (!options.importBaseKey || sourceIndex === undefined
              || !session?.symMacKey) {
            return folder;
          }
          const sourceKey = await hmacSha256Hex(
            base64ToBytes(session.symMacKey),
            `bitkey-import-folder:v1\n${options.importBaseKey}\nindex\n${sourceIndex}`);
          return { ...folder, sourceKey };
        }));
        const nextPayload: CiphersImportPayload = {
          ciphers: payload.ciphers.map((raw) => ({ ...(raw as Record<string, unknown>) })),
          folders: foldersWithSourceKey,
          folderRelationships: mode === 'original' ? payload.folderRelationships : [],
          idempotencyKey: options.idempotencyKey,
        };
        if (mode === 'none' || mode === 'original') {
          // deep122640 batch2: in original mode the folder
          // relationship carries the filing; leaving the source
          // vault's folderId on the cipher made the server count
          // a skipped relationship (and could duplicate the
          // folder) for every filed item.
          for (const raw of nextPayload.ciphers) (raw as Record<string, unknown>).folderId = null;
        } else if (mode === 'target' && targetFolderId) {
          for (const raw of nextPayload.ciphers) (raw as Record<string, unknown>).folderId = targetFolderId;
        }

        const importResult = await importCiphers(importAuthedFetch, nextPayload, {
          returnCipherMap: true,
        });
        await Promise.all([refetchCiphers(), refetchFolders()]);
        const attachmentSummary = attachments.length
          ? await uploadImportedAttachments(attachments, importResult.cipherMap)
          : undefined;
        const serverSkipped = new Set(importResult.skippedIndexes);
        return summarizeImportResult(
          nextPayload.ciphers.filter((_, index) => !serverSkipped.has(index)),
          mode === 'original' ? Math.max(0, nextPayload.folders.length - importResult.skippedFolderCount) : 0,
          attachmentSummary,
          payload.skippedCount || 0,
          payload.droppedAttachmentCount || 0,
          payload.droppedPasskeyCount || 0,
          payload.droppedHistoryCount || 0,
          importResult.skippedItems,
          payload.unsupportedSectionCount || 0,
          payload.unsupportedSections || [],
          payload.additionalGroupingCount || 0,
          importResult.skippedFolderCount,
          importResult.skippedRelationshipCount + (payload.skippedRelationshipCount || 0),
          importResult.skippedFolderIndexes,
          importResult.skippedNestedCount,
          importResult.skippedNestedItems
        );
      },

      async exportVault(request: ExportRequest) {
        if (!session?.symEncKey || !session?.symMacKey) throw new Error(t('txt_vault_key_unavailable'));
        const generation = getLockGeneration();
        const assertStillUnlocked = () => {
          if (!isLockGenerationCurrent(generation)) throw new Error(t('txt_download_cancelled_locked'));
        };
        // Readiness gate: the vault must be fully loaded and decrypted
        // before export. Previously defaulting unloaded arrays to empty
        // made the not-ready check dead code, so exporting before load (or
        // from an unsettled snapshot) silently produced an empty file and
        // still reported success.
        const blockReason = assessVaultExportReadiness({
          encryptedFolders,
          encryptedCiphers,
          decryptedFolderCount,
          decryptedCipherCount,
          decryptDone: vaultDecryptDone,
          decryptError: vaultDecryptError,
        });
        if (blockReason) throw new Error(t('txt_vault_not_ready'));
        const masterPassword = String(request.masterPassword || '');
        if (!masterPassword) throw new Error(t('txt_master_password_is_required'));
        // File/ZIP passwords protect the whole vault against offline
        // guessing; enforce the strength floor here as well as in the
        // export form so no caller can mint a weak-password export.
        if (request.encryptedJsonMode === 'password' && validateExportPasswordStrength(String(request.filePassword || ''))) {
          throw new Error(t('txt_export_password_too_weak'));
        }
        if ((request.format === 'bitwarden_json_zip' || request.format === 'bitwarden_encrypted_json_zip') &&
            String(request.zipPassword || '') && validateExportPasswordStrength(String(request.zipPassword || ''))) {
          throw new Error(t('txt_export_password_too_weak'));
        }
        const email = String(profile?.email || session.email || '').trim().toLowerCase();
        if (!email) throw new Error(t('txt_profile_unavailable'));
        const verifyDerived = await deriveLoginHash(email, masterPassword, defaultKdfIterations);
        await verifyMasterPassword(authedFetch, verifyDerived.hash);
        assertStillUnlocked();

        // Revalidate against the server so the export cannot be a stale
        // cached snapshot. If freshness cannot be proven, block explicitly
        // instead of exporting possibly incomplete data.
        const fresh = await refreshVaultSnapshot();
        assertStillUnlocked();
        if (!fresh) throw new Error(t('txt_vault_export_stale'));
        const freshBlockReason = assessFreshVaultSnapshotForExport(fresh);
        if (freshBlockReason === 'empty') throw new Error(t('txt_vault_export_empty'));
        if (freshBlockReason) throw new Error(t('txt_vault_not_ready'));
        const rawFolders = fresh.folders;
        const rawCiphers = fresh.ciphers;

        let plainJsonCache: string | null = null;
        let plainJsonDocCache: Record<string, unknown> | null = null;
        let encryptedJsonCache: string | null = null;
        let nodeWardenAttachmentsCache: Awaited<ReturnType<typeof buildNodeWardenAttachmentRecords>> | null = null;
        // deep2040: attachments whose blob is gone (404) are skipped
        // and counted, not fatal to the whole export; the count is
        // surfaced as a warning after the download.
        let skippedMissingAttachments = 0;
        // deep31440: trashed-item and id-less attachments are not
        // "missing (404)"; count them apart so the warning names
        // the real reason. (Localized strings are batch D's; these
        // two warnings are literal until then.)
        let skippedTrashedAttachments = 0;
        let skippedInvalidAttachments = 0;
        // deep37440 D-M3: single attachments over the 100 MiB
        // import limit are skipped with a warning so the rest of
        // the package stays restorable, instead of producing an
        // archive the importer refuses whole.
        let skippedOversizedAttachments = 0;
        let skippedTotalLimitAttachments = 0;
        let damagedUnusedFolders = 0;

        const getPlainJson = async () => {
          if (!plainJsonCache) {
            plainJsonCache = await buildPlainBitwardenJsonString({
              folders: rawFolders,
              ciphers: rawCiphers,
              userEncB64: session.symEncKey!,
              userMacB64: session.symMacKey!,
              onDamagedUnusedFolders: (count) => { damagedUnusedFolders = count; },
            });
          }
          return plainJsonCache;
        };

        const getPlainJsonDoc = async () => {
          if (!plainJsonDocCache) {
            plainJsonDocCache = JSON.parse(await getPlainJson()) as Record<string, unknown>;
          }
          return plainJsonDocCache;
        };

        const getEncryptedJson = async () => {
          if (!encryptedJsonCache) {
            encryptedJsonCache = await buildAccountEncryptedBitwardenJsonString({
              folders: rawFolders,
              ciphers: rawCiphers,
              userEncB64: session.symEncKey!,
              userMacB64: session.symMacKey!,
            });
          }
          return encryptedJsonCache;
        };

        const zipAttachments = async (): Promise<ZipAttachmentEntry[]> => {
          const userEnc = base64ToBytes(session.symEncKey!);
          const userMac = base64ToBytes(session.symMacKey!);
          const out: ZipAttachmentEntry[] = [];
          skippedMissingAttachments = 0;
          skippedTrashedAttachments = 0;
          skippedInvalidAttachments = 0;
          skippedOversizedAttachments = 0;
          skippedTotalLimitAttachments = 0;
          // deep1440: bound total attachment bytes held in memory
          // during ZIP export (per-file and aggregate).
          let totalAttachmentBytes = 0;
          const MAX_EXPORT_ATTACHMENT_BYTES = 128 * 1024 * 1024;
          // Organization items are exported too (collections become folders);
          // only trashed items are excluded from attachment collection.
          // deep11040: trashed items' attachments are not collected, but
          // count them into the skipped-attachment warning instead of
          // dropping them silently (collection scope unchanged).
          skippedTrashedAttachments += rawCiphers.reduce(
            (count, cipher) => count + (cipher.deletedDate && Array.isArray(cipher.attachments)
              ? cipher.attachments.length
              : 0),
            0,
          );
          const activeCiphers = rawCiphers.filter((cipher) => !cipher.deletedDate);

          for (const cipher of activeCiphers) {
            const cipherId = String(cipher.id || '').trim();
            const attachments = Array.isArray(cipher.attachments) ? cipher.attachments : [];
            // deep23040: an empty-id cipher/attachment can never be
            // fetched; count it into the skipped warning (ZIP and
            // NodeWarden share this collection) instead of dropping
            // it silently.
            if (!cipherId) {
              skippedInvalidAttachments += attachments.length;
              continue;
            }
            if (!attachments.length) continue;

            let itemEnc = userEnc;
            let itemMac = userMac;
            const itemKey = String(cipher.key || '').trim();
            if (itemKey && looksLikeCipherString(itemKey)) {
              try {
                const rawItemKey = await unwrapXaesKey(itemKey, userEnc, userMac);
                itemEnc = rawItemKey.enc;
                itemMac = rawItemKey.kid;
              } catch {
                // fallback to user key
              }
            }

            for (const attachment of attachments) {
              assertStillUnlocked();
              const attachmentId = String(attachment?.id || '').trim();
              if (!attachmentId) {
                skippedInvalidAttachments += 1;
                continue;
              }
              // deep43440 E10: declared size over the 100 MiB
              // single-file import limit skips (counted) before any
              // download, instead of fetching/decrypting it first —
              // and never fails the whole export.
              const declaredSizeEarly = Number((attachment as { size?: unknown })?.size);
              if (Number.isFinite(declaredSizeEarly)
                && declaredSizeEarly > 100 * 1024 * 1024) {
                skippedOversizedAttachments += 1;
                continue;
              }
              let info;
              try {
                info = await getAttachmentDownloadInfo(authedFetch, cipherId, attachmentId);
              } catch (error) {
                if ((error as { status?: number })?.status === 404) {
                  skippedMissingAttachments += 1;
                  continue;
                }
                throw error;
              }
              const declaredSize = Number((attachment as { size?: unknown })?.size);
              if (Number.isFinite(declaredSize)
                && totalAttachmentBytes + declaredSize > MAX_EXPORT_ATTACHMENT_BYTES) {
                // deep43440 E10: cumulative limit skips this and
                // later attachments with a warning, not a failed
                // whole export.
                skippedTotalLimitAttachments += 1;
                continue;
              }
              const fileResp = await fetch(info.url, { cache: 'no-store' });
              if (fileResp.status === 404) {
                skippedMissingAttachments += 1;
                continue;
              }
              if (!fileResp.ok) throw new Error(`Failed to download attachment ${attachmentId}`);
              const contentLength = Number(fileResp.headers.get('content-length'));
              if (Number.isFinite(contentLength)
                && totalAttachmentBytes + contentLength > MAX_EXPORT_ATTACHMENT_BYTES) {
                skippedTotalLimitAttachments += 1;
                await fileResp.body?.cancel().catch(() => undefined);
                continue;
              }
              // deep3120: capped streaming read — arrayBuffer() held
              // the whole body before the aggregate check ran, so a
              // missing/lying content-length could OOM the tab.
              let encryptedBytes: Uint8Array;
              try {
                encryptedBytes = await readResponseBytesWithProgress(
                  fileResp, undefined, MAX_EXPORT_ATTACHMENT_BYTES - totalAttachmentBytes);
              } catch {
                // Stream exceeded the remaining aggregate cap
                // (missing/lying content-length): skip + warn.
                skippedTotalLimitAttachments += 1;
                continue;
              }
              // deep120240 batchC L8: the aggregate budget is
              // charged only once the attachment is kept (below,
              // after the oversized skip) — charging here let a
              // skipped oversized file eat budget and starve
              // later attachments into total-limit skips.
              // Legacy attachments may carry their key wrapped under
              // the user key (pre-item-key format) or no attachment
              // key at all (blob encrypted directly under the item or
              // user key) — the same candidates the download path
              // tries. ZIP export used to try only the item-key
              // unwrap, so legacy attachments aborted the export.
              const candidates: Array<{ enc: Uint8Array; mac: Uint8Array }> = [];
              const attachmentKeyCipher = String(info.key || attachment?.key || '').trim();
              if (attachmentKeyCipher && looksLikeCipherString(attachmentKeyCipher)) {
                for (const wrap of [{ enc: itemEnc, mac: itemMac }, { enc: userEnc, mac: userMac }]) {
                  try {
                    const rawAttachmentKey = await unwrapXaesKey(attachmentKeyCipher, wrap.enc, wrap.mac);
                    candidates.push({ enc: rawAttachmentKey.enc, mac: rawAttachmentKey.kid });
                  } catch {
                    // try the next wrapping key
                  }
                }
              }
              candidates.push({ enc: itemEnc, mac: itemMac }, { enc: userEnc, mac: userMac });
              let plainBytes: Uint8Array | null = null;
              for (const candidate of candidates) {
                try {
                  plainBytes = await decryptBwFileData(encryptedBytes, candidate.enc, candidate.mac);
                  break;
                } catch {
                  // try the next candidate
                }
              }
              if (!plainBytes) throw new Error(`Failed to decrypt attachment ${attachmentId}`);
              if (plainBytes.byteLength > 100 * 1024 * 1024) {
                skippedOversizedAttachments += 1;
                continue;
              }
              totalAttachmentBytes += encryptedBytes.length;
              const fileNameRaw = String(info.fileName || attachment?.fileName || '').trim();
              let fileName = fileNameRaw || `attachment-${attachmentId}`;
              if (fileNameRaw && looksLikeCipherString(fileNameRaw)) {
                // deep1320: an undecryptable attachment name aborts
                // the ZIP export instead of shipping the raw
                // EncString as a filename in a misleading archive.
                fileName = await decryptStr(fileNameRaw, itemEnc, itemMac)
                  .catch(() => decryptStr(fileNameRaw, userEnc, userMac).catch(() => ''));
                if (!fileName.trim()) throw new Error(t('txt_export_attachment_name_decrypt_failed'));
              }

              out.push({ cipherId, cipherRef: cipher, attachmentId, fileName, bytes: plainBytes });
            }
          }
          return out;
        };

        const getNodeWardenAttachmentRecords = async () => {
          if (nodeWardenAttachmentsCache) return nodeWardenAttachmentsCache;
          // deep3600: index from the fresh raw snapshot, not the
          // plaintext document — the account-encrypted NodeWarden
          // export stays available for items whose fields no longer
          // decrypt, exactly like the plain account-encrypted export.
          // Plain/password NodeWarden exports still build (and abort
          // on) the plaintext document in their own branch.
          const attachments = await zipAttachments();
          nodeWardenAttachmentsCache = await buildNodeWardenAttachmentRecords(
            attachments, buildExportableCipherIndexById(rawCiphers),
            buildExportableCipherIndexByIdentity(rawCiphers));
          return nodeWardenAttachmentsCache;
        };

        let result: { fileName: string; mimeType: string; bytes: Uint8Array } | null = null;
        const format = request.format;

        if (format === 'bitwarden_json') {
          result = {
            fileName: buildExportFileName(format),
            mimeType: 'application/json',
            bytes: new TextEncoder().encode(await getPlainJson()),
          };
        } else if (format === 'bitwarden_csv') {
          const doc = await getPlainJsonDoc();
          // deep122640 batch2: the CSV warning is unconditional.
          // It also covers what CSV never carries (attachments,
          // empty folders, passkeys/history outside the extension
          // column), which the formula-risk condition hid on
          // ordinary vaults. Warn, never escape — re-import must
          // stay exact (deep3240).
          onNotify('warning', t('txt_csv_formula_warning'));
          result = {
            fileName: buildExportFileName(format),
            mimeType: 'text/csv;charset=utf-8',
            bytes: new TextEncoder().encode(buildBitwardenCsvString(doc)),
          };
        } else if (format === 'bitwarden_encrypted_json') {
          if (request.encryptedJsonMode === 'password') {
            const plainJson = await getPlainJson();
            const kdf = await getPreloginKdfConfig(profile?.email || session.email, defaultKdfIterations);
            const encrypted = await buildPasswordProtectedBitwardenJsonString({
              plaintextJson: plainJson,
              password: String(request.filePassword || ''),
              kdf,
            });
            result = {
              fileName: buildExportFileName(format),
              mimeType: 'application/json',
              bytes: new TextEncoder().encode(encrypted),
            };
          } else {
            result = {
              fileName: buildExportFileName(format),
              mimeType: 'application/json',
              bytes: new TextEncoder().encode(await getEncryptedJson()),
            };
          }
        } else if (format === 'nodewarden_json') {
          const [plainDoc, attachments] = await Promise.all([getPlainJsonDoc(), getNodeWardenAttachmentRecords()]);
          const nodeWardenDoc = buildNodeWardenPlainJsonDocument(plainDoc, attachments);
          result = {
            fileName: buildExportFileName(format),
            mimeType: 'application/json',
            bytes: new TextEncoder().encode(JSON.stringify(nodeWardenDoc, null, 2)),
          };
        } else if (format === 'nodewarden_encrypted_json') {
          if (request.encryptedJsonMode === 'password') {
            const [plainDoc, attachments] = await Promise.all([getPlainJsonDoc(), getNodeWardenAttachmentRecords()]);
            const nodeWardenDoc = buildNodeWardenPlainJsonDocument(plainDoc, attachments);
            const kdf = await getPreloginKdfConfig(profile?.email || session.email, defaultKdfIterations);
            const encrypted = await buildPasswordProtectedBitwardenJsonString({
              plaintextJson: JSON.stringify(nodeWardenDoc, null, 2),
              password: String(request.filePassword || ''),
              kdf,
            });
            result = {
              fileName: buildExportFileName(format),
              mimeType: 'application/json',
              bytes: new TextEncoder().encode(encrypted),
            };
          } else {
            const [encryptedJson, attachments] = await Promise.all([getEncryptedJson(), getNodeWardenAttachmentRecords()]);
            const withAttachments = await attachNodeWardenEncryptedAttachmentPayload(
              encryptedJson,
              attachments,
              session.symEncKey!,
              session.symMacKey!
            );
            result = {
              fileName: buildExportFileName(format),
              mimeType: 'application/json',
              bytes: new TextEncoder().encode(withAttachments),
            };
          }
        } else if (format === 'bitwarden_json_zip' || format === 'bitwarden_encrypted_json_zip') {
          // Attachments enter the ZIP as decrypted plain files with plain
          // names; data.json encryption does not cover them. An "encrypted"
          // ZIP export without a ZIP password would silently ship plaintext
          // attachments, so the ZIP password is mandatory for that format.
          if (format === 'bitwarden_encrypted_json_zip' && !String(request.zipPassword || '')) {
            throw new Error(t('txt_encrypted_zip_password_required'));
          }
          // deep31440: account-encrypted ZIP never materializes the
          // plaintext document — only the plain ZIP and the
          // password-protected mode need it.
          let dataJson: string;
          if (format === 'bitwarden_encrypted_json_zip'
            && request.encryptedJsonMode !== 'password') {
            dataJson = await getEncryptedJson();
          } else if (format === 'bitwarden_encrypted_json_zip') {
            const kdf = await getPreloginKdfConfig(profile?.email || session.email, defaultKdfIterations);
            dataJson = await buildPasswordProtectedBitwardenJsonString({
              plaintextJson: await getPlainJson(),
              password: String(request.filePassword || ''),
              kdf,
            });
          } else {
            dataJson = await getPlainJson();
          }
          const attachments = await zipAttachments();
          const zipBytes = buildBitwardenZipBytes(dataJson, attachments);
          const encryptedZip = await encryptZipBytesWithPassword(zipBytes, String(request.zipPassword || ''));
          result = {
            fileName: buildExportFileName(format, encryptedZip.encrypted),
            mimeType: 'application/zip',
            bytes: encryptedZip.bytes,
          };
        }

        if (!result) throw new Error(t('txt_unsupported_export_format'));
        // Final gate: if the vault was locked while the export was being
        // built, the plaintext file must not land on the lock screen.
        assertStillUnlocked();
        downloadBytesAsFile(result.bytes, result.fileName, result.mimeType);
        if (skippedMissingAttachments > 0) {
          onNotify('warning', t('txt_export_attachments_skipped_missing', { count: skippedMissingAttachments }));
        }
        if (skippedTrashedAttachments > 0) {
          onNotify('warning', t('txt_export_attachments_skipped_trashed', { count: skippedTrashedAttachments }));
        }
        if (skippedInvalidAttachments > 0) {
          onNotify('warning', t('txt_export_attachments_skipped_invalid', { count: skippedInvalidAttachments }));
        }
        if (skippedOversizedAttachments > 0) {
          onNotify('warning', t('txt_export_attachments_skipped_oversized', { count: skippedOversizedAttachments }));
        }
        if (skippedTotalLimitAttachments > 0) {
          onNotify('warning', t('txt_export_attachments_skipped_total_limit', { count: skippedTotalLimitAttachments }));
        }
        if (damagedUnusedFolders > 0) {
          onNotify('warning', t('txt_export_damaged_unused_folders', { count: damagedUnusedFolders }));
        }
        // deep115440 batch6: report the downloaded file size so
        // ImportPage can warn when it exceeds the import limit
        // for this format (the warning was dead without it).
        return { byteLength: result.bytes.byteLength };
      },
      downloadingAttachmentKey,
      attachmentDownloadPercent,
      uploadingAttachmentName,
      attachmentUploadPercent,
      uploadingSendFileName,
      sendUploadPercent,
    };
  }, [
    attachmentDownloadPercent,
    attachmentUploadPercent,
    authedFetch,
    defaultKdfIterations,
    decryptedCipherCount,
    decryptedFolderCount,
    downloadingAttachmentKey,
    encryptedCiphers,
    encryptedFolders,
    importAuthedFetch,
    onNotify,
    patchDecryptedCiphers,
    patchDecryptedFolders,
    patchDecryptedSends,
    patchEncryptedCiphers,
    patchEncryptedFolders,
    patchEncryptedSends,
    profile,
    refreshVaultSnapshot,
    refetchCiphers,
    refetchFolders,
    refetchSends,
    session,
    sendUploadPercent,
    vaultDecryptDone,
    vaultDecryptError,
    uploadingAttachmentName,
    uploadingSendFileName,
  ]);
}
