import { Env, SyncResponse, CipherResponse, FolderResponse, ProfileResponse, User } from '../types';
import { isSendEnabled } from '../../shared/features';
import { APP_VERSION } from '../../shared/app-version';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { errorResponse } from '../utils/response';
import { cipherToResponse, isCipherResponseSyncCompatible, isValidEncString, sanitizeResponseDate, shouldPreserveRepairableCipherUris } from './ciphers';
import { isSendDeletionDue, sendToResponse } from './sends';
import { LIMITS } from '../config/limits';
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
function buildSyncCacheRequest(
  request: Request,
  userId: string,
  revisionDate: string,
  securityStampHash: string,
  accountPasskeyCacheTag: string,
  profileCacheTag: string,
  hasTwoFactorPasskey: boolean,
  excludeDomains: boolean,
  excludeSends: boolean,
  preserveRepairableUris: boolean
): Request {
  const url = new URL(request.url);
  const cacheUrl = new URL(
    // stalefix: v3 abandons any v2 entry cached from a lagging
    // replica read under the then-current revision key.
    // deep3600: APP_VERSION in the key, so the first sync after an
    // upgrade deploy misses instead of serving a body shaped (and
    // global-domain-expanded) by the previous release for the TTL.
    `/__nodewarden/cache/sync/v3/${encodeURIComponent(APP_VERSION)}/${encodeURIComponent(userId)}/${encodeURIComponent(revisionDate)}/${encodeURIComponent(securityStampHash)}/${encodeURIComponent(accountPasskeyCacheTag)}/${encodeURIComponent(profileCacheTag)}/${hasTwoFactorPasskey ? '1' : '0'}/${excludeDomains ? '1' : '0'}/${excludeSends ? '1' : '0'}/${preserveRepairableUris ? '1' : '0'}`,
    url.origin
  );
  return new Request(cacheUrl.toString(), { method: 'GET' });
}

// The Cache API is an optimization only: a match/put failure (or a
// runtime without caches) must degrade to an uncached sync, never fail
// a sync that otherwise succeeded.
async function readSyncCache(cacheRequest: Request): Promise<Response | null> {
  try {
    const hit = await caches.default.match(cacheRequest);
    if (!hit) return null;
    // Stored copy carries a TTL for the Cache API; clients still get
    // no-store so a pre-delete body is never served from HTTP cache.
    const headers = new Headers(hit.headers);
    headers.set('Cache-Control', 'private, no-store');
    return new Response(hit.body, { status: hit.status, headers });
  } catch {
    return null;
  }
}

async function writeSyncCache(cacheRequest: Request, body: string, headers: HeadersInit): Promise<void> {
  // Oversized bodies are served normally but not stored: an unbounded
  // put of a multi-megabyte vault response can fail or evict the whole
  // cache, and the size cap keeps the stored entry predictable.
  if (new TextEncoder().encode(body).byteLength > LIMITS.cache.syncResponseMaxBodyBytes) return;
  try {
    await caches.default.put(cacheRequest, new Response(body, { status: 200, headers }));
  } catch {
    // Degrade to uncached; the caller still returns the fresh response.
  }
}

// GET /api/sync
// deep2400: a cached sync body must not outlive the nearest Send
// deletionDate it contains, or a deletion-due Send keeps shipping
// from the Cache API copy until the hour TTL expires.
function syncCacheTtlSeconds(sends: Array<{ deletionDate?: string | null }>): number {
  let ttl = 3600;
  const now = Date.now();
  for (const send of sends) {
    const at = send.deletionDate ? Date.parse(send.deletionDate) : NaN;
    if (Number.isFinite(at)) ttl = Math.min(ttl, Math.max(0, Math.floor((at - now) / 1000)));
  }
  return ttl;
}

export async function handleSync(request: Request, env: Env, userId: string, currentUser?: User, ctx?: ExecutionContext): Promise<Response> {
  // stalefix: bootstrap revision and vault payload must come from
  // the primary; a lagging replica body cached under the current
  // revision key would keep handing clients stale revisionDates
  // (edit -> "out of date" -> resync -> same body) for the TTL.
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

  // deep2160: cache-key inputs (revision/passkeys) and the vault
  // payload come from ONE D1 batch snapshot — a cache hit wastes
  // the payload read but answers at the same latency, and the key
  // can never describe a different write generation than the body.
  const vaultData = await storage.getSyncSnapshot(userId, { excludeSends, excludeDomains });
  const { revisionDate, allPasskeys } = vaultData;
  const accountPasskeys = allPasskeys.filter((credential) => credential.purpose === 'login');
  const hasTwoFactorPasskey = allPasskeys.some((credential) => credential.purpose === 'twoFactor');
  const accountPasskeyCacheTag = accountPasskeys
    .map((credential) => [
      credential.id,
      credential.updatedAt,
      credential.supportsPrf ? '1' : '0',
    ].join(':'))
    .join(',');
  // The stamp segment keeps a pre-rotation body (old wrapped key, old
  // two-factor state, old profile stamp) from being served after a
  // password/factor change that did not move the revision date. Hash only:
  // the raw stamp must not sit in a cache key.
  const stampDigest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`bitkey-sync-stamp:${user.securityStamp || ''}`)
  );
  const securityStampHash = [...new Uint8Array(stampDigest)]
    .map((byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32);
  // deep5040: the cached body embeds the profile (name/hint/key/
  // privateKey/role/status/createdAt), the KDF settings and
  // UserKeyId, none of which necessarily move the revision date or
  // the security stamp (e.g. a KDF/userKeyId write from another
  // path). Hash them into the key — hash only, never the raw
  // profile material in a cache key.
  const profileDigest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(JSON.stringify([
      user.name, user.email, user.masterPasswordHint, user.key,
      user.privateKey, user.publicKey, user.role, user.status,
      user.createdAt, user.totpSecret ? 1 : 0,
      user.yubikeyKey1, user.yubikeyKey2, user.yubikeyKey3,
      user.yubikeyKey4, user.yubikeyKey5, user.yubikeyNfc ? 1 : 0,
      user.kdfType, user.kdfIterations, user.kdfMemory ?? null,
      user.kdfParallelism ?? null, user.userKeyId ?? null,
      user.accountSignatures ?? null,
    ]))
  );
  const profileCacheTag = [...new Uint8Array(profileDigest)]
    .map((byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32);
  const cacheRequest = buildSyncCacheRequest(request, userId, revisionDate, securityStampHash, accountPasskeyCacheTag, profileCacheTag, hasTwoFactorPasskey, excludeDomains, excludeSends, preserveRepairableUris);
  const cachedResponse = await readSyncCache(cacheRequest);
  if (cachedResponse) {
    return cachedResponse;
  }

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
  const sendResponses = sends.filter((send) => !isSendDeletionDue(send)).map(sendToResponse);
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
  // no-store to the client: a private max-age let official clients
  // serve a pre-delete sync body from their HTTP cache, so a
  // just-deleted item reappeared until the TTL expired. The
  // server-side Cache API copy stays, keyed by revision date, so
  // repeat syncs at the same revision are still cheap.
  const headers = {
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
  };
  // speedfix: the cache copy is an optimization for the NEXT sync;
  // never make this response wait for the put.
  const cacheWrite = writeSyncCache(cacheRequest, body, {
    'Content-Type': 'application/json',
    // deep1080: explicit TTL bounds orphaned revision-keyed entries;
    // without it the no-store header could keep the copy unstored.
    'Cache-Control': `private, max-age=${syncCacheTtlSeconds(sendResponses)}`,
  });
  if (ctx) ctx.waitUntil(cacheWrite);
  else void cacheWrite;
  return new Response(body, { status: 200, headers });
}
