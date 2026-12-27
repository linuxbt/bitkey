import { Env } from './types';
import { NotificationsHub } from './durable/notifications-hub';
import { BackupTransferRunner } from './durable/backup-transfer-runner';
import { handleRequest } from './router';
import { StorageService } from './services/storage';
import { migrateLegacySendPasswords } from './services/storage-send-repo';
import { migrateLegacyMasterPasswords } from './services/storage-user-repo';
import { applyCors, errorResponse, jsonResponse } from './utils/response';
import { runScheduledBackupIfDue, type MaintenanceLeaseHandle } from './handlers/backup';
import { purgeAllExpiredSends } from './handlers/sends-shared';
import { purgeExpiredTrash } from './handlers/ciphers';
import { sweepOrphanedAttachmentBlobs } from './handlers/attachments';
import { knownDummyServerSecretName } from './config/known-dummy-secrets';
import { LIMITS } from './config/limits';
import { isRestoreQuiesceActive } from './services/backup-import';
import { RateLimitService } from './services/ratelimit';
import { markAccountPasskeySchemaReady } from './services/storage-account-passkey-repo';
import { MAINTENANCE_CAPS, runMaintenanceSweep } from './services/maintenance-sweep';
import {
  hiddenWebVaultServiceWorkerResponse,
  isBackendRequestPath,
  isServiceWorkerRequestPath,
  isWebVaultHidden,
  webVaultNotFoundResponse,
  WEBAUTHN_CONNECTOR_ASSET_PATHS,
} from './web-vault-visibility';

// Only settled state is cached at module level, never a promise:
// with handle_cross_request_promise_resolution, a promise created by
// a request that has since ended (e.g. an aborted bootstrap probe)
// can never settle, so every later request awaiting the cached
// promise hangs or throws "This promise was created by a request
// that has since ended". Each request runs the idempotent work
// itself until the settled flag below is set.
let dbInitialized = false;
let dbInitError: string | null = null;
let dbInitClaimedAt = 0;
const initializedVaults = new WeakSet<D1Database>();
let lastPasswordMigrationAt = Date.now();

function continuePasswordMigration(env: Env, ctx: ExecutionContext): void {
  if (Date.now() - lastPasswordMigrationAt < 60_000) return;
  // Never write legacy-password migrations on a dummy-secret instance
  // (the router refuses to serve it) or across a restore swap (the
  // writes would land in the restored database).
  if (knownDummyServerSecretName(env)) return;
  lastPasswordMigrationAt = Date.now();
  ctx.waitUntil(isRestoreQuiesceActive(env.DB).then(async (quiesced) => {
    if (quiesced) return;
    await Promise.all([
      migrateLegacyMasterPasswords(env.DB).catch(() => console.error('Master password migration failed, will retry')),
      migrateLegacySendPasswords(env.DB).catch(() => console.error('Send password migration failed, will retry')),
    ]);
  }));
}

function normalizeRequestUrl(request: Request): Request {
  const url = new URL(request.url);
  let pathnameEnd = url.pathname.length;
  while (pathnameEnd > 0 && url.pathname[pathnameEnd - 1] === '/') pathnameEnd -= 1;
  const normalizedPathname = url.pathname.length <= 1 ? url.pathname : url.pathname.slice(0, pathnameEnd);
  if (normalizedPathname === url.pathname) return request;

  url.pathname = normalizedPathname;
  return new Request(url.toString(), request);
}

function addSearchIndexHeaders(request: Request, response: Response): Response {
  const url = new URL(request.url);
  const contentType = String(response.headers.get('Content-Type') || '').toLowerCase();
  const shouldNoIndex =
    url.pathname === '/robots.txt' ||
    contentType.includes('text/html');

  if (!shouldNoIndex) return response;

  const headers = new Headers(response.headers);
  headers.set('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function maybeServeAsset(request: Request, env: Env): Promise<Response | null> {
  if (!env.ASSETS) return null;
  if (request.method !== 'GET' && request.method !== 'HEAD') return null;
  const url = new URL(request.url);
  // deep1800: connector pages/scripts are backend paths for the
  // HIDE_WEB_VAULT check but static assets on disk; serve exactly
  // those six files instead of falling through to the router 404.
  if (isBackendRequestPath(url.pathname)
    && !WEBAUTHN_CONNECTOR_ASSET_PATHS.has(url.pathname)) return null;

  const response = await env.ASSETS.fetch(request);
  return addSearchIndexHeaders(request, response);
}

async function ensureDatabaseInitialized(env: Env): Promise<void> {
  if (dbInitialized) return;
  // No cached in-flight promise (see module note). One request
  // claims initialization by timestamp; concurrent requests poll
  // the settled flag instead of duplicating the DDL stampede. If
  // the claimant's request ends mid-init, the claim expires and a
  // waiter takes over — worst case a duplicate idempotent run.
  const now = Date.now();
  // Short claim window: batched init settles well inside it, and a
  // waiter that outlives it runs the idempotent fast-path check
  // itself instead of parking for 5s behind a dead claimant (the
  // 9s two-factor request in the login waterfall).
  if (dbInitClaimedAt && now - dbInitClaimedAt < 1_500) {
    while (!dbInitialized && Date.now() - dbInitClaimedAt < 1_500) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    if (dbInitialized) return;
  }
  dbInitClaimedAt = Date.now();
  try {
    const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    await storage.initializeDatabase();
    // Schema bootstrap created the rate-limit and webauthn tables;
    // spare cold isolates their lazy DDL round trips on first login.
    RateLimitService.markTablesReady(env.DB);
    markAccountPasskeySchemaReady(env.DB);
    dbInitialized = true;
    dbInitError = null;
  } catch (error) {
    console.error('Failed to initialize database:', error);
    // deep4080: a duplicate init that fails late must not poison an
    // isolate a concurrent init already brought up — dbInitialized
    // short-circuits ensureDatabaseInitialized, so an error written
    // after success would 500 every later request until recycling.
    if (!dbInitialized) {
      dbInitError = error instanceof Error ? error.message : 'Unknown database initialization error';
    }
  }
}

/**
 * deep115440 batch9: the trash purge's due predicate (COALESCE over
 * the deleted_at column and two legacy JSON stamps, with GLOB/date/
 * unixepoch guards) cannot use an index, so every 5-minute tick
 * re-scanned the whole ciphers table to find rows trashed more than
 * TRASH_RETENTION_DAYS (30) ago. Rows only become due by ageing, so
 * the purge runs on the maintenance sweep's hourly (heavy) slot —
 * the first tick of the hour, decided from the cron scheduledTime
 * with the same slot arithmetic — instead of every tick. Semantics
 * are unchanged: the 30-day cutoff is untouched, a due row waits at
 * most one extra hour past it, and a skipped slot (quiesce, lease
 * held, deploy) simply defers the purge to the next hour's slot.
 * Exported for regression tests.
 */
export function isTrashPurgeSlot(scheduledTimeMs: number): boolean {
  // Same fallback as runMaintenanceSweep: a non-finite scheduled
  // time decides the slot from the real clock instead of never.
  const slotMs = Number.isFinite(scheduledTimeMs) ? scheduledTimeMs : Date.now();
  return slotMs % MAINTENANCE_CAPS.heavyIntervalMs < MAINTENANCE_CAPS.tickMs;
}

/**
 * One serialized scheduled-work chain (deep480 #4): the backup runs
 * to completion (or failure) before any purge starts, and purges run
 * only while holding the backup job lease. Exported for regression
 * tests; `scheduled` wires the real implementations.
 */
export async function runScheduledWorkChain(deps: {
  backup: () => Promise<void>;
  purges: Array<[string, () => Promise<unknown>]>;
  acquirePurgeLease: () => Promise<MaintenanceLeaseHandle | null>;
}): Promise<void> {
  try {
    await deps.backup();
  } catch (error) {
    console.error('Scheduled backup failed:', error);
  }
  let release: MaintenanceLeaseHandle | null = null;
  try {
    release = await deps.acquirePurgeLease();
  } catch (error) {
    console.error('Scheduled maintenance lease failed; skipping purges this tick:', error);
    return;
  }
  if (!release) {
    console.warn('Skipping scheduled purges: a backup/restore run holds the job lease');
    return;
  }
  try {
    // deep20640: purge groups run one at a time, re-checking the
    // lease between groups — a heartbeat that discovered the lease
    // is gone aborts the remaining groups instead of purging
    // unleased alongside a backup/restore. A single group's own
    // failure still does not block the rest.
    for (const [name, purge] of deps.purges) {
      try {
        release.assertLeaseHeld();
      } catch (error) {
        console.error('Scheduled purges aborted: maintenance lease lost:', error);
        break;
      }
      try {
        await purge();
      } catch (error) {
        console.error('Scheduled %s failed:', name, error);
      }
    }
  } finally {
    await release().catch(() => undefined);
  }
}

/**
 * Acquire the backup job lease for the purge phase via the runner
 * Durable Object (same instance/lease as backup and restore runs).
 * Returns a release handle, or null when a backup/restore is in
 * flight. A heartbeat keeps the lease alive during long purges; a
 * failed heartbeat is recorded on the handle (deep20640) and
 * runScheduledWorkChain aborts the remaining purge groups at the
 * next assertLeaseHeld() check.
 */
async function acquireScheduledMaintenanceLease(
  env: Env
): Promise<MaintenanceLeaseHandle | null> {
  const stub = env.BACKUP_TRANSFER_RUNNER.get(
    env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner'));
  const response = await stub.fetch(
    'https://backup-transfer/internal/acquire-maintenance-lease', { method: 'POST' });
  if (response.status === 409) return null;
  if (!response.ok) {
    throw new Error(`Maintenance lease request failed: ${response.status}`);
  }
  const { token } = await response.json<{ token: string }>();
  let leaseLost = false;
  // deep49440 G8: a successful heartbeat clears the latch — one
  // transient DO/network failure used to poison the handle for
  // the whole operation even though the lease was still held and
  // later heartbeats succeeded. The sequence guard keeps a slow
  // earlier response from overwriting a newer verdict.
  let heartbeatSeq = 0;
  const heartbeat = setInterval(() => {
    const seq = ++heartbeatSeq;
    void stub.fetch('https://backup-transfer/internal/touch-maintenance-lease', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    }).then((touchResponse) => {
      if (seq === heartbeatSeq) leaseLost = !touchResponse.ok;
    }).catch(() => { if (seq === heartbeatSeq) leaseLost = true; });
  }, 30_000);
  let released = false;
  const release = (async () => {
    if (released) return;
    released = true;
    clearInterval(heartbeat);
    await stub.fetch('https://backup-transfer/internal/release-maintenance-lease', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
  }) as MaintenanceLeaseHandle;
  release.assertLeaseHeld = () => {
    if (leaseLost) {
      throw new Error('Maintenance lease lost; aborting before further changes');
    }
  };
  return release;
}

async function fetchInner(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (new URL(request.url).protocol !== 'https:') {
      return new Response('HTTPS is required', {
        status: 403,
        headers: {
          'Cache-Control': 'no-store',
          'Content-Type': 'text/plain; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
        },
      });
    }
    const normalizedRequest = normalizeRequestUrl(request);
    const requestPath = new URL(normalizedRequest.url).pathname;

    if (isWebVaultHidden(env) && !isBackendRequestPath(requestPath)) {
      // A previously installed PWA worker would keep serving its
      // cached shell over this 404; /sw.js gets the self-destroying
      // worker so the next update check retires it (deep360 #20).
      if (isServiceWorkerRequestPath(requestPath)) {
        return hiddenWebVaultServiceWorkerResponse(normalizedRequest);
      }
      return webVaultNotFoundResponse(normalizedRequest);
    }

    const assetResponse = await maybeServeAsset(normalizedRequest, env);
    if (assetResponse) {
      return applyCors(normalizedRequest, assetResponse, env);
    }

    await ensureDatabaseInitialized(env);
    if (dbInitError && !dbInitialized) {
      // Log full error server-side, return generic message to client.
      console.error('DB init error (not forwarded to client):', dbInitError);
      const resp = jsonResponse(
        {
          message: 'Database initialization failed',
          error: 'Database not initialized',
          // Generic to unauthenticated callers: the verbatim init
          // failure (table/column/binding names) is logged above.
          error_description: 'Database initialization failed',
          ErrorModel: {
            Message: 'Database initialization failed',
            Object: 'error',
          },
        },
        500
      );
      return applyCors(normalizedRequest, resp, env);
    }

    // Only the setup form, bootstrap data and first registration are available before activation.
    if (!initializedVaults.has(env.DB)) {
      const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
      let userCount: number;
      try {
        userCount = await storage.getUserCount();
      } catch (error) {
        console.error('User count check failed:', error);
        return applyCors(normalizedRequest, jsonResponse({
          message: 'Database error',
          error: 'Database error',
          error_description: 'Database error',
          ErrorModel: { Message: 'Database error', Object: 'error' },
        }, 500), env);
      }
      if (userCount > 0) {
        initializedVaults.add(env.DB);
      } else {
        const method = normalizedRequest.method;
        const bootstrap = method === 'GET' && (requestPath === '/api/web-bootstrap' || requestPath === '/web-bootstrap');
        const registration = method === 'POST' && requestPath === '/api/accounts/register';
        // deep49440 H5: the public config/version probes official
        // clients run before login stay available pre-setup (they
        // carry no account data); everything else keeps the gate.
        const publicProbe = (method === 'GET' || method === 'HEAD')
          && (requestPath === '/config' || requestPath === '/api/config'
            || requestPath === '/api/version');
        if (!bootstrap && !registration && !publicProbe && method !== 'OPTIONS') {
          // Unified error shape (message/error/error_description/
          // ErrorModel), like every other API refusal.
          return applyCors(normalizedRequest, errorResponse('Administrator setup required', 403), env);
        }
      }
    }
    continuePasswordMigration(env, ctx);
    const resp = await handleRequest(normalizedRequest, env, ctx);
    return applyCors(normalizedRequest, resp, env);
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    // Top-level guard: an uncaught throw anywhere before/within routing
    // otherwise escapes as Cloudflare's HTML "Worker threw exception"
    // page, which the login UI can only render as a generic failure.
    // Return generic JSON; the verbatim reason stays in server logs
    // (error name/message can carry table/binding internals to
    // unauthenticated callers).
    try {
      return await fetchInner(request, env, ctx);
    } catch (error) {
      console.error('Unhandled fetch error:', error);
      const resp = jsonResponse({
        message: 'Internal server error',
        error: 'Internal server error',
        error_description: 'Internal server error',
        ErrorModel: { Message: 'Internal server error', Object: 'error' },
      }, 500);
      try { return applyCors(request, resp, env); } catch { return resp; }
    }
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const scheduledTimeMs = controller.scheduledTime;
    // The cron trigger goes live with the very first deploy, before the
    // operator has necessarily set the runtime Secrets, verified the
    // D1/KV/R2 bindings, or registered the first administrator. Deletion
    // class work (trash/expired-Send purges, maintenance caps, orphan
    // blob sweep, backup pruning) must never run against a database the
    // operator has not confirmed is theirs, so scheduled work is gated
    // on the same readiness the fetch path demands, in this order:
    // (1) no known dummy/placeholder secret, (2) JWT_SECRET present and
    // strong enough for the router to serve, (3) database initialized,
    // (4) first-administrator setup completed. Until then every tick is
    // a no-op; the first tick after setup drains any backlog.
    const dummySecretName = knownDummyServerSecretName(env);
    if (dummySecretName) {
      console.error('Skipping scheduled work: %s is a known public dummy/placeholder value', dummySecretName);
      return;
    }
    if ((env.JWT_SECRET || '').trim().length < LIMITS.auth.jwtSecretMinLength) {
      console.error('Skipping scheduled work: JWT_SECRET is not set or too weak (setup incomplete)');
      return;
    }
    await ensureDatabaseInitialized(env);
    if (dbInitError && !dbInitialized) {
      console.error('Skipping scheduled backup because DB init failed:', dbInitError);
      return;
    }
    const setupStorage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    if ((await setupStorage.getUserCount()) === 0) {
      console.warn('Skipping scheduled work: administrator setup not completed yet');
      return;
    }
    initializedVaults.add(env.DB);
    // Restore quiesce: purges, scheduled backup and maintenance sweeps
    // all write/delete; running them across the table swap would delete
    // or resurrect rows in the restored instance. The next cron tick
    // after the quiesce lifts drains the backlog.
    if (await isRestoreQuiesceActive(env.DB)) {
      console.warn('Skipping scheduled work: instance restore in progress');
      return;
    }
    continuePasswordMigration(env, ctx);
    // Serialized scheduled work (deep480 #4): backup first, then the
    // deletion-class purges/sweeps — never in parallel. Running them
    // concurrently let a purge delete ciphers/attachment blobs out
    // from under the in-flight backup, failing that run after its
    // schedule slot was already consumed (no retry for 24h). The
    // purge phase additionally holds the backup job lease (see
    // acquireScheduledMaintenanceLease), so overlapping cron ticks
    // cannot purge during another tick's backup either; a tick that
    // cannot get the lease skips purges and the next tick drains.
    ctx.waitUntil(runScheduledWorkChain({
      backup: () => runScheduledBackupIfDue(env, scheduledTimeMs),
      // Expired Sends (deletion date passed) are purged lazily on
      // access; the scheduled sweep drains ones nobody touches again.
      // Deterministic lifecycle caps and orphaned attachment-blob
      // reconciliation are bounded per run and re-check the quiesce
      // themselves, so a restore starting mid-sweep stops deletes.
      purges: [
        ['expired-send purge', () => purgeAllExpiredSends(env)],
        // deep1440: expired invites are cleaned on cron, not only
        // when an admin creates or deletes invites.
        // deep5280: cron clears expired ACTIVE invites only; used
        // invites are history and only the explicit admin
        // scope=invalid endpoint may delete them.
        ['expired-invite cleanup', () => new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY).deleteExpiredActiveInvites()],
        // deep115440 batch9: hourly slot only (see isTrashPurgeSlot);
        // the 30-day trash retention itself is unchanged.
        ...(isTrashPurgeSlot(scheduledTimeMs)
          ? [['trash purge', () => purgeExpiredTrash(env)] as [string, () => Promise<unknown>]]
          : []),
        ['maintenance sweep', () => runMaintenanceSweep(env, Date.now(), { scheduledTimeMs })],
        ['orphaned attachment sweep', () => sweepOrphanedAttachmentBlobs(env)],
      ],
      acquirePurgeLease: () => acquireScheduledMaintenanceLease(env),
    }));
  },
};

export { NotificationsHub };
export { BackupTransferRunner };
