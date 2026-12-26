import { Env, SyncResponse, CipherResponse, FolderResponse, ProfileResponse, User } from '../types';
import { isSendEnabled } from '../../shared/features';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { errorResponse } from '../utils/response';
import { cipherToResponse, isCipherResponseSyncCompatible, isValidEncString, sanitizeResponseDate, shouldPreserveRepairableCipherUris } from './ciphers';
import { isSendDeletionDue, isSendSyncCompatible, sendToResponse } from './sends';
import {
  buildUserDecryptionCompat,
  buildUserDecryptionOptions,
} from '../utils/user-decryption';
import { buildDomainsResponse } from '../services/domain-rules';
import { buildWebAuthnPrfOption } from '../utils/account-passkeys';
import { buildProfileResponse } from '../utils/profile-response';

// CONTRACT:
// /api/sync reuses cipherToResponse() as the single cipher response shaper.
// Filtering invalid cipher responses here protects clients from stored rows that
// would otherwise make official apps fail after an HTTP 200 sync.
// Keep this aligned with src/handlers/ciphers.ts when adding new vault fields.
export async function handleSync(request: Request, env: Env, userId: string, currentUser?: User): Promise<Response> {
  // stalefix: bootstrap revision and vault payload must come from
  // the primary; a lagging replica body would keep handing clients
  // stale revisionDates (edit -> "out of date" -> resync -> same
  // body).
  const storage = new StorageService(primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
  const url = new URL(request.url);
  const excludeDomainsParam = url.searchParams.get('excludeDomains');
  const excludeDomains = excludeDomainsParam !== null && /^(1|true|yes)$/i.test(excludeDomainsParam);
  const excludeSendsParam = url.searchParams.get('excludeSends');
  const excludeSends = !isSendEnabled() || (excludeSendsParam !== null && /^(1|true|yes)$/i.test(excludeSendsParam));
  const preserveRepairableUris = shouldPreserveRepairableCipherUris(request);

  // Router already loaded and verified this row.
  const user = currentUser && currentUser.id === userId ? currentUser : await storage.getUserById(userId);
  if (!user) {
    return errorResponse('User not found', 404);
  }

  // deep2160: revision/passkeys and the vault payload come from
  // ONE D1 batch snapshot, so the revision stamp can never
  // describe a different write generation than the body.
  const vaultData = await storage.getSyncSnapshot(userId, { excludeSends, excludeDomains });
  const { revisionDate, allPasskeys } = vaultData;
  const accountPasskeys = allPasskeys.filter((credential) => credential.purpose === 'login');
  const hasTwoFactorPasskey = allPasskeys.some((credential) => credential.purpose === 'twoFactor');
  const { ciphers, sends, attachmentsByCipher, domainSettings } = vaultData;
  // deep2160: a legacy folder row whose name is not an EncString
  // breaks strict clients' whole sync parse; drop it here and from
  // validFolderIds (its ciphers then read as unfiled, like a
  // dangling folder reference already does).
  const folders = vaultData.folders.filter((folder) => isValidEncString(folder.name));
  const webAuthnPrfOptions = accountPasskeys
    .map((credential) => buildWebAuthnPrfOption(credential))
    .filter((option): option is NonNullable<typeof option> => !!option);
  const userDecryptionOptions = buildUserDecryptionOptions(user, webAuthnPrfOptions[0] || null);
  const validFolderIds = new Set(folders.map((folder) => folder.id));

  const profile: ProfileResponse = buildProfileResponse(user, hasTwoFactorPasskey);

  const cipherResponses: CipherResponse[] = [];
  for (const cipher of ciphers) {
    const response = cipherToResponse(cipher, attachmentsByCipher.get(cipher.id) || [], { preserveRepairableUris, validFolderIds, dropIncompleteFido2Credentials: true });
    if (isCipherResponseSyncCompatible(response)) {
      cipherResponses.push(response);
    }
  }

  const folderResponses: FolderResponse[] = [];
  for (const folder of folders) {
    folderResponses.push({
      id: folder.id,
      name: folder.name,
      revisionDate: sanitizeResponseDate(folder.updatedAt, sanitizeResponseDate(folder.createdAt)),
      creationDate: sanitizeResponseDate(folder.createdAt),
      object: 'folder',
    });
  }

  // deep1680: deletion-due Sends are dead (purge-on-access elsewhere);
  // do not keep shipping them in every sync until a purge path runs.
  // Expiration-due but not deletion-due Sends stay: the owner may
  // still edit them back. Response-layer only, no write here.
  // deep18240: legacy Sends whose name/key/content are not
  // EncStrings are isolated here too, like invalid ciphers/folders
  // above; the row stays stored and owner list/get still return
  // it for repair or deletion.
  const sendResponses = sends
    .filter((send) => !isSendDeletionDue(send) && isSendSyncCompatible(send))
    .map(sendToResponse);
  const syncResponse: SyncResponse = {
    revisionStamp: new Date(revisionDate).getTime() || 0,
    profile,
    folders: folderResponses,
    collections: [],
    ciphers: cipherResponses,
    domains: excludeDomains
      ? null
      : buildDomainsResponse(
          domainSettings?.equivalentDomains || [],
          domainSettings?.customEquivalentDomains || [],
          domainSettings?.excludedGlobalEquivalentDomains || [],
          { omitExcludedGlobals: true }
        ),
    policies: [],
    policiesNew: [],
    sends: sendResponses,
    UserDecryption: {
      MasterPasswordUnlock: userDecryptionOptions.MasterPasswordUnlock,
      TrustedDeviceOption: null,
      KeyConnectorOption: null,
      WebAuthnPrfOption: webAuthnPrfOptions[0] || null,
      WebAuthnPrfOptions: webAuthnPrfOptions,
      V2UpgradeToken: null,
      UserKeyId: user.userKeyId ?? null,
      Object: 'userDecryption',
    },
    UserDecryptionOptions: userDecryptionOptions,
    userDecryption: buildUserDecryptionCompat(user) as SyncResponse['userDecryption'],
    object: 'sync',
  };

  const body = JSON.stringify(syncResponse);
  // no-store: a private max-age let official clients serve a
  // pre-delete sync body from their HTTP cache, so a just-deleted
  // item reappeared until the TTL expired. No server-side Cache
  // API copy either: the full vault ciphertext must not sit in
  // the CF edge cache (user decision 2026-12-25); every sync is
  // built fresh from the primary snapshot.
  const headers = {
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
  };
  return new Response(body, { status: 200, headers });
}
