import type { Env } from '../types';
import { openAccountSecret, sealAccountSecret } from './account-secret-crypto';
import { envBooleanOr } from '../utils/env-bool';
import { primaryConsistentDb } from './primary-db';

// Mobile push relay (Bitwarden's push service) is opt-in via
// ENABLE_PUSH_RELAY=1 and off by default: a fresh or upgraded deployment
// must not silently register an installation with Bitwarden or send it
// device push tokens. When disabled every entry point below is a no-op
// that makes no network request. Installation credentials are sealed at
// rest with ACCOUNT_ENCRYPTION_KEY (same AES-GCM scheme as account
// secrets); pre-existing plaintext rows are migrated in place on first
// use / database initialization, without contacting Bitwarden.

const PUSH_RELAY_URI = 'https://push.bitwarden.com';
const PUSH_IDENTITY_URI = 'https://identity.bitwarden.com';
const INSTALLATIONS_URI = 'https://api.bitwarden.com/installations';
const PUSH_INSTALLATION_ID_KEY = 'push.installation.id';
const PUSH_INSTALLATION_KEY_KEY = 'push.installation.key';
// Authoritative credential record: id+key sealed together in ONE row, so
// storing a pair is a single atomic upsert. The legacy two rows are kept
// in sync best-effort for downgrade compatibility, but are no longer
// authoritative: writing them in two statements could crash (or race a
// concurrent registration) between the writes and leave a mismatched
// id/key pair that fails authentication forever with no self-heal.
const PUSH_INSTALLATION_CREDENTIALS_KEY = 'push.installation.credentials';
const PUSH_REQUEST_TIMEOUT_MS = 5000;
// deep2160: relay responses are tiny JSON; cap every body read.
const PUSH_RESPONSE_MAX_BYTES = 64 * 1024;

async function readPushResponseText(response: Response): Promise<string | null> {
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > PUSH_RESPONSE_MAX_BYTES) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > PUSH_RESPONSE_MAX_BYTES) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

async function readPushResponseJson<T>(response: Response): Promise<T | null> {
  const text = await readPushResponseText(response);
  if (text === null) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

interface CachedPushAccessToken {
  token: string;
  expiresAt: number;
  installationId: string;
}

let cachedPushAccessToken: CachedPushAccessToken | null = null;

export function isPushRelayEnabled(env: Pick<Env, 'ENABLE_PUSH_RELAY'>): boolean {
  // Fail closed: only a recognized true value enables the relay.
  return envBooleanOr(env.ENABLE_PUSH_RELAY, false);
}

async function fetchPushEndpoint(url: string, init: RequestInit, errorMessage: string): Promise<Response | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), PUSH_REQUEST_TIMEOUT_MS);
  try {
    // deep1680: never follow redirects — installation credentials in
    // the request must not be re-sent to a redirect target.
    // deep2760: on success the timer is deliberately NOT cleared
    // here: fetch resolves at headers, and clearing then left the
    // caller's body read unbounded. The abort still fires at the
    // deadline during the body read; after a completed/cancelled
    // body it is a no-op.
    return await fetch(url, { ...init, redirect: 'manual', signal: controller.signal });
  } catch (error) {
    clearTimeout(timeout);
    console.error(errorMessage, error);
    return null;
  }
}

function randomInstallationEmail(): string {
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  const localPart = Array.from(bytes, (byte) => (byte % 36).toString(36)).join('');
  return `${localPart}@nodewarden.app`;
}

const SEALED_PREFIX = 'aesgcm:v1:';
// AAD scope for sealAccountSecret/openAccountSecret: binds each sealed
// value to this service and its config key, so rows cannot be swapped.
const SEAL_SCOPE = 'push-relay';

async function getConfigValue(db: D1Database, key: string): Promise<string | null> {
  const row = await db.prepare('SELECT value FROM config WHERE key = ? LIMIT 1').bind(key).first<{ value: string }>();
  return typeof row?.value === 'string' ? row.value : null;
}

// Seal one config value in place if it is still plaintext. The UPDATE is
// CAS-guarded on the value read, so a concurrent rotation is never
// clobbered. Returns the plaintext, or null when sealing is unavailable
// (missing/invalid ACCOUNT_ENCRYPTION_KEY): callers fail closed rather
// than keep using — or newly store — plaintext credentials.
async function sealConfigValueInPlace(
  db: D1Database,
  accountEncryptionKey: string | undefined,
  configKey: string,
  storedValue: string
): Promise<string | null> {
  if (storedValue.startsWith(SEALED_PREFIX)) {
    try {
      return await openAccountSecret(storedValue, accountEncryptionKey, SEAL_SCOPE, configKey);
    } catch (error) {
      console.error('Failed to open sealed push installation credential:', error);
      return null;
    }
  }
  try {
    const sealed = await sealAccountSecret(storedValue, accountEncryptionKey, SEAL_SCOPE, configKey);
    if (!sealed) return null;
    await db
      .prepare('UPDATE config SET value = ? WHERE key = ? AND value = ?')
      .bind(sealed, configKey, storedValue)
      .run();
    return storedValue;
  } catch (error) {
    console.error('Failed to seal push installation credential:', error);
    return null;
  }
}

interface PushInstallationCredentials { id: string; key: string }

async function readCombinedCredentials(
  db: D1Database,
  accountEncryptionKey: string | undefined
): Promise<{ credentials: PushInstallationCredentials; sealed: string } | { corruptSealed: string } | null> {
  const sealed = await getConfigValue(db, PUSH_INSTALLATION_CREDENTIALS_KEY);
  if (!sealed?.trim()) return null;
  try {
    const opened = await openAccountSecret(sealed.trim(), accountEncryptionKey, SEAL_SCOPE, PUSH_INSTALLATION_CREDENTIALS_KEY);
    if (!opened) throw new Error('sealed credentials could not be opened');
    const parsed = JSON.parse(opened) as Partial<PushInstallationCredentials>;
    const id = String(parsed.id || '').trim();
    const key = String(parsed.key || '').trim();
    if (id && key) return { credentials: { id, key }, sealed };
  } catch (error) {
    console.error('Failed to open sealed push installation credentials:', error);
  }
  return { corruptSealed: sealed };
}

async function deleteConfigValueIfUnchanged(db: D1Database, configKey: string, expectedValue: string): Promise<void> {
  await db.prepare('DELETE FROM config WHERE key = ? AND value = ?').bind(configKey, expectedValue).run();
}

// Keep the legacy id/key rows in sync for downgrade compatibility. The
// combined row is authoritative, so a failure here is not fatal; the two
// writes go in one D1 batch (transactional) when available.
async function writeLegacyCredentialRows(
  db: D1Database,
  accountEncryptionKey: string | undefined,
  credentials: PushInstallationCredentials
): Promise<void> {
  try {
    const [sealedId, sealedKey] = await Promise.all([
      sealAccountSecret(credentials.id, accountEncryptionKey, SEAL_SCOPE, PUSH_INSTALLATION_ID_KEY),
      sealAccountSecret(credentials.key, accountEncryptionKey, SEAL_SCOPE, PUSH_INSTALLATION_KEY_KEY),
    ]);
    if (!sealedId || !sealedKey) return;
    const statements = [
      db.prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .bind(PUSH_INSTALLATION_ID_KEY, sealedId),
      db.prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .bind(PUSH_INSTALLATION_KEY_KEY, sealedKey),
    ];
    if (typeof db.batch === 'function') {
      await db.batch(statements);
    } else {
      for (const statement of statements) await statement.run();
    }
  } catch (error) {
    console.error('Failed to sync legacy push installation credential rows:', error);
  }
}

// Store a credential pair atomically: one sealed row, insert-if-absent
// so concurrent registrations cannot interleave — the first writer wins
// whole, and every caller returns the stored (winning) pair rather than
// a pair that was never persisted.
async function storePushInstallationCredentials(
  db: D1Database,
  accountEncryptionKey: string | undefined,
  credentials: PushInstallationCredentials
): Promise<PushInstallationCredentials | null> {
  const sealed = await sealAccountSecret(
    JSON.stringify(credentials), accountEncryptionKey, SEAL_SCOPE, PUSH_INSTALLATION_CREDENTIALS_KEY
  );
  if (!sealed) return null;
  const result = await db
    .prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING')
    .bind(PUSH_INSTALLATION_CREDENTIALS_KEY, sealed)
    .run();
  if (Number(result.meta?.changes ?? 0) === 1) {
    await writeLegacyCredentialRows(db, accountEncryptionKey, credentials);
    return credentials;
  }
  const stored = await readCombinedCredentials(db, accountEncryptionKey);
  return stored && 'credentials' in stored ? stored.credentials : null;
}

async function readLegacyCredentials(
  db: D1Database,
  accountEncryptionKey: string | undefined
): Promise<PushInstallationCredentials | null> {
  const [storedId, storedKey] = await Promise.all([
    getConfigValue(db, PUSH_INSTALLATION_ID_KEY),
    getConfigValue(db, PUSH_INSTALLATION_KEY_KEY),
  ]);
  if (!storedId?.trim() || !storedKey?.trim()) return null;
  const [id, key] = await Promise.all([
    sealConfigValueInPlace(db, accountEncryptionKey, PUSH_INSTALLATION_ID_KEY, storedId.trim()),
    sealConfigValueInPlace(db, accountEncryptionKey, PUSH_INSTALLATION_KEY_KEY, storedKey.trim()),
  ]);
  return id && key ? { id, key } : null;
}

// Migrate any pre-existing plaintext installation credentials to sealed
// form, and fold a readable legacy pair into the atomic combined row.
// Local-only: never registers with Bitwarden, so database initialization
// can run it regardless of the opt-in switch.
export async function migratePushInstallationCredentials(
  db: D1Database,
  accountEncryptionKey: string | undefined
): Promise<void> {
  for (const configKey of [PUSH_INSTALLATION_ID_KEY, PUSH_INSTALLATION_KEY_KEY]) {
    const stored = await getConfigValue(db, configKey);
    if (stored && !stored.startsWith(SEALED_PREFIX)) {
      await sealConfigValueInPlace(db, accountEncryptionKey, configKey, stored);
    }
  }
  const combined = await readCombinedCredentials(db, accountEncryptionKey);
  if (combined && 'credentials' in combined) return;
  const legacy = await readLegacyCredentials(db, accountEncryptionKey);
  if (legacy) {
    if (combined && 'corruptSealed' in combined) {
      await deleteConfigValueIfUnchanged(db, PUSH_INSTALLATION_CREDENTIALS_KEY, combined.corruptSealed);
    }
    await storePushInstallationCredentials(db, accountEncryptionKey, legacy);
  }
}

async function getPushInstallationCredentials(
  db: D1Database,
  accountEncryptionKey: string | undefined
): Promise<PushInstallationCredentials | null> {
  const combined = await readCombinedCredentials(db, accountEncryptionKey);
  if (combined && 'credentials' in combined) return combined.credentials;
  if (combined && 'corruptSealed' in combined) {
    // Unreadable combined row (corrupt, or sealed under a rotated
    // ACCOUNT_ENCRYPTION_KEY): drop exactly that value so a readable
    // legacy pair — or a fresh registration — can replace it instead of
    // failing closed forever.
    await deleteConfigValueIfUnchanged(db, PUSH_INSTALLATION_CREDENTIALS_KEY, combined.corruptSealed);
  }
  const legacy = await readLegacyCredentials(db, accountEncryptionKey);
  if (!legacy) return null;
  // Fold the legacy pair into the atomic row; a concurrent winner's
  // pair is returned instead if one landed first.
  return await storePushInstallationCredentials(db, accountEncryptionKey, legacy) ?? legacy;
}

// Remove stored credentials only if they are still exactly the pair that
// failed authentication, so a concurrent reinstall is never clobbered.
async function invalidatePushInstallationCredentials(
  db: D1Database,
  accountEncryptionKey: string | undefined,
  failed: PushInstallationCredentials
): Promise<void> {
  const combined = await readCombinedCredentials(db, accountEncryptionKey);
  if (combined && 'credentials' in combined
    && combined.credentials.id === failed.id && combined.credentials.key === failed.key) {
    await deleteConfigValueIfUnchanged(db, PUSH_INSTALLATION_CREDENTIALS_KEY, combined.sealed);
  }
  for (const [configKey, expected] of [
    [PUSH_INSTALLATION_ID_KEY, failed.id],
    [PUSH_INSTALLATION_KEY_KEY, failed.key],
  ] as const) {
    const stored = await getConfigValue(db, configKey);
    if (!stored?.trim()) continue;
    const opened = await sealConfigValueInPlace(db, accountEncryptionKey, configKey, stored.trim());
    if (opened === expected) {
      await deleteConfigValueIfUnchanged(db, configKey, stored);
    }
  }
}

export async function ensurePushInstallationCredentials(env: Env): Promise<PushInstallationCredentials | null> {
  if (!isPushRelayEnabled(env)) return null;
  const existing = await getPushInstallationCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (existing) return existing;

  // Refuse to register (and then have nowhere safe to store the result)
  // when credentials cannot be sealed.
  try {
    await sealAccountSecret('probe', env.ACCOUNT_ENCRYPTION_KEY, SEAL_SCOPE, PUSH_INSTALLATION_CREDENTIALS_KEY);
  } catch (error) {
    console.error('Push relay enabled but ACCOUNT_ENCRYPTION_KEY cannot seal installation credentials:', error);
    return null;
  }

  const response = await fetchPushEndpoint(
    INSTALLATIONS_URI,
    {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        email: randomInstallationEmail(),
      }),
    },
    'Failed to request Bitwarden push installation:'
  );
  if (!response) return null;

  if (!response.ok) {
    console.error('Failed to request Bitwarden push installation:', response.status, ((await readPushResponseText(response)) || '').slice(0, 200));
    return null;
  }

  const body = await readPushResponseJson<{ id?: string; Id?: string; key?: string; Key?: string; enabled?: boolean; Enabled?: boolean }>(response);
  const id = String(body?.id || body?.Id || '').trim();
  const key = String(body?.key || body?.Key || '').trim();
  if (!id || !key) {
    console.error('Bitwarden push installation response did not include id/key');
    return null;
  }

  return storePushInstallationCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY, { id, key });
}

async function getPushAccessToken(env: Env, allowReinstall = true): Promise<string | null> {
  const credentials = await ensurePushInstallationCredentials(env);
  if (!credentials) return null;

  const now = Date.now();
  if (cachedPushAccessToken && cachedPushAccessToken.installationId === credentials.id
    && cachedPushAccessToken.expiresAt > now + 30_000) {
    return cachedPushAccessToken.token;
  }

  const params = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: 'api.push',
    client_id: `installation.${credentials.id}`,
    client_secret: credentials.key,
  });

  const response = await fetchPushEndpoint(
    `${PUSH_IDENTITY_URI}/connect/token`,
    {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    },
    'Failed to get Bitwarden push relay token:'
  );
  if (!response) return null;

  if (!response.ok) {
    const detail = ((await readPushResponseText(response)) || '').slice(0, 200);
    // Self-check: a definitive invalid_client means the stored pair does
    // not belong together (e.g. a mismatched legacy id/key left by the
    // old two-statement write) or was revoked upstream. Drop exactly
    // that pair and reinstall once, instead of silently failing every
    // push forever. Transient failures (5xx, network) never reinstall:
    // a new installation orphans devices registered under the old id.
    if (allowReinstall && (response.status === 400 || response.status === 401)
      && /invalid_client/i.test(detail)) {
      console.error('Push installation credentials rejected (invalid_client); reinstalling:', response.status);
      cachedPushAccessToken = null;
      await invalidatePushInstallationCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY, credentials);
      return getPushAccessToken(env, false);
    }
    console.error('Failed to get Bitwarden push relay token:', response.status, detail);
    return null;
  }

  const body = await readPushResponseJson<{ access_token?: string; expires_in?: number }>(response);
  const token = String(body?.access_token || '').trim();
  if (!token) {
    console.error('Bitwarden push relay token response did not include an access_token');
    return null;
  }

  // deep2520: clamp the relay-supplied lifetime; an absurd
  // expires_in must not pin a token in cache effectively forever.
  const expiresInSeconds = Math.min(86_400, Math.max(60, Number(body?.expires_in || 3600) || 3600));
  cachedPushAccessToken = {
    token,
    expiresAt: now + Math.floor(expiresInSeconds * 500),
    installationId: credentials.id,
  };
  return token;
}

async function postToPushRelay(env: Env, path: string, body?: unknown, retried401 = false): Promise<boolean> {
  const token = await getPushAccessToken(env);
  if (!token) return false;

  const response = await fetchPushEndpoint(
    `${PUSH_RELAY_URI}${path}`,
    {
      method: 'POST',
      headers: {
        accept: 'application/json',
        authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    },
    `Bitwarden push relay request failed: ${path}`
  );
  if (!response) return false;

  if (!response.ok) {
    // deep2520: a 401 means the cached access token died early
    // (revoked/rotated upstream); drop it and retry exactly once
    // with a fresh token instead of failing every push until the
    // cache entry ages out.
    if (response.status === 401 && !retried401) {
      await response.body?.cancel().catch(() => undefined);
      cachedPushAccessToken = null;
      return postToPushRelay(env, path, body, true);
    }
    console.error('Bitwarden push relay request failed:', path, response.status, ((await readPushResponseText(response)) || '').slice(0, 200));
    return false;
  }
  // Success body is unused; do not drain an unbounded stream.
  await response.body?.cancel().catch(() => undefined);
  return true;
}

function mobilePayloadFromSignalR(_updateType: number, userId: string, revisionDate: string, payload: Record<string, unknown> | null | undefined): Record<string, unknown> {
  const source = payload || {};
  const id = source.Id ?? source.id;
  const organizationId = source.OrganizationId ?? source.organizationId ?? null;
  const collectionIds = source.CollectionIds ?? source.collectionIds ?? null;

  if (id != null) {
    return {
      id,
      userId: source.UserId ?? source.userId ?? userId,
      organizationId,
      collectionIds,
      revisionDate: source.RevisionDate ?? source.revisionDate ?? revisionDate,
    };
  }

  return {
    userId: source.UserId ?? source.userId ?? userId,
    date: source.Date ?? source.date ?? revisionDate,
  };
}

export async function registerMobilePushDevice(
  env: Env,
  input: {
    userId: string;
    deviceIdentifier: string;
    type: number;
    pushUuid: string;
    pushToken: string;
  }
): Promise<boolean> {
  if (!isPushRelayEnabled(env)) return false;
  // deep2520: never relay an oversized push token, whoever called.
  if (!input.pushToken || input.pushToken.length > 2048) return false;
  // Self-check first: if the stored pair is mismatched, this reinstalls
  // it, so the device is registered under the installation id that will
  // actually authenticate — not the dead one.
  if (!await getPushAccessToken(env)) return false;
  const credentials = await ensurePushInstallationCredentials(env);
  if (!credentials) return false;

  return postToPushRelay(env, '/push/register', {
    deviceId: input.pushUuid,
    pushToken: input.pushToken,
    userId: input.userId,
    type: input.type,
    identifier: input.deviceIdentifier,
    installationId: credentials.id,
  });
}

// deep5280: persist a new push token only if the relay accepts it.
// Previously the token was stored first and a failed registration
// was swallowed; because re-registration is gated on the token
// changing, the same token then never retried and push stayed dead
// for that device. Now a failed registration rolls the stored
// token back (CAS, via the caller's rollback) so the next
// register/login/token-update with the same token retries. The
// main flow never fails: callers ignore the boolean as before.
// Relay disabled keeps the old persist-only behavior (tokens are
// stored for when the relay is enabled later; re-registering those
// stored tokens on enable is a separate, list-only concern).
export async function persistPushTokenWithRelayRegistration(
  env: Env,
  input: {
    userId: string;
    deviceIdentifier: string;
    type: number;
    pushUuid: string;
    pushToken: string;
  },
  persist: () => Promise<boolean>,
  rollback: () => Promise<unknown>
): Promise<boolean> {
  if (!await persist()) return false;
  if (!isPushRelayEnabled(env)) return true;
  if (await registerMobilePushDevice(env, input)) return true;
  await rollback().catch(() => undefined);
  return false;
}

export async function unregisterMobilePushDevice(env: Env, pushUuid: string | null | undefined): Promise<boolean> {
  if (!isPushRelayEnabled(env)) return false;
  const normalized = String(pushUuid || '').trim();
  if (!normalized) return false;
  return postToPushRelay(env, '/push/delete', { id: normalized });
}

export async function notifyMobilePush(
  env: Env,
  input: {
    userId: string;
    updateType: number;
    revisionDate: string;
    contextId: string | null;
    payload: Record<string, unknown> | null | undefined;
    targetDeviceIdentifier?: string | null;
  }
): Promise<void> {
  // deep2520: belt-and-braces with the hub — a device-targeted
  // update never goes out over the account-wide push relay.
  if (input.targetDeviceIdentifier) return;
  if (!isPushRelayEnabled(env)) return;
  // deep49440 G4: the active/not-banned gate reads the primary —
  // a lagging replica pushed to a just-banned/revoked device.
  const db = primaryConsistentDb(env.DB);
  const hasPushDevice = await db
    .prepare(
      'SELECT 1 FROM devices JOIN users ON users.id = devices.user_id ' +
      "WHERE devices.user_id = ? AND users.status = 'active' AND COALESCE(devices.banned, 0) = 0 " +
      "AND devices.push_token IS NOT NULL AND devices.push_token <> ? LIMIT 1"
    )
    .bind(input.userId, '')
    .first<{ '1': number }>();
  if (!hasPushDevice) return;

  let actingPushUuid: string | null = null;
  if (input.contextId) {
    const row = await db
      .prepare('SELECT push_uuid FROM devices WHERE user_id = ? AND device_identifier = ? LIMIT 1')
      .bind(input.userId, input.contextId)
      .first<{ push_uuid: string | null }>();
    actingPushUuid = row?.push_uuid ?? null;
  }

  await postToPushRelay(env, '/push/send', {
    userId: input.userId,
    organizationId: null,
    deviceId: actingPushUuid,
    identifier: input.contextId,
    type: input.updateType,
    payload: mobilePayloadFromSignalR(input.updateType, input.userId, input.revisionDate, input.payload),
    clientType: null,
    installationId: null,
  });
}
