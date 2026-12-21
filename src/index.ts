import { Env } from './types';
import { NotificationsHub } from './durable/notifications-hub';
import { BackupTransferRunner } from './durable/backup-transfer-runner';
import { handleRequest } from './router';
import { StorageService } from './services/storage';
import { migrateLegacySendPasswords } from './services/storage-send-repo';
import { migrateLegacyMasterPasswords } from './services/storage-user-repo';
import { applyCors, jsonResponse } from './utils/response';
import { runScheduledBackupIfDue } from './handlers/backup';
import { purgeAllExpiredSends } from './handlers/sends-shared';
import { purgeExpiredTrash } from './handlers/ciphers';
import {
  isBackendRequestPath,
  isWebVaultHidden,
  webVaultNotFoundResponse,
} from './web-vault-visibility';

let dbInitialized = false;
let dbInitError: string | null = null;
let dbInitPromise: Promise<void> | null = null;
const initializedVaults = new WeakSet<D1Database>();
let passwordMigration: Promise<void> | null = null;
let lastPasswordMigrationAt = 0;

function continuePasswordMigration(env: Env, ctx: ExecutionContext): void {
  if (passwordMigration || Date.now() - lastPasswordMigrationAt < 60_000) return;
  lastPasswordMigrationAt = Date.now();
  passwordMigration = Promise.all([
    migrateLegacyMasterPasswords(env.DB).catch(() => console.error('Master password migration failed, will retry')),
    migrateLegacySendPasswords(env.DB).catch(() => console.error('Send password migration failed, will retry')),
  ]).then(() => { passwordMigration = null; });
  ctx.waitUntil(passwordMigration);
}

function normalizeRequestUrl(request: Request): Request {
  const url = new URL(request.url);
  const normalizedPathname = url.pathname.length <= 1 ? url.pathname : url.pathname.replace(/\/+$/, '');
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
  if (isBackendRequestPath(url.pathname)) return null;

  const response = await env.ASSETS.fetch(request);
  return addSearchIndexHeaders(request, response);
}

async function ensureDatabaseInitialized(env: Env): Promise<void> {
  if (dbInitialized) return;

  if (!dbInitPromise) {
    dbInitPromise = (async () => {
      const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
      await storage.initializeDatabase();
      dbInitialized = true;
      dbInitError = null;
    })()
      .catch((error: unknown) => {
        console.error('Failed to initialize database:', error);
        dbInitError = error instanceof Error ? error.message : 'Unknown database initialization error';
      })
      .finally(() => {
        dbInitPromise = null;
      });
  }

  await dbInitPromise;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (new URL(request.url).protocol !== 'https:') {
      return new Response('HTTPS is required', { status: 403, headers: { 'Cache-Control': 'no-store' } });
    }
    const normalizedRequest = normalizeRequestUrl(request);
    const requestPath = new URL(normalizedRequest.url).pathname;

    if (isWebVaultHidden(env) && !isBackendRequestPath(requestPath)) {
      return webVaultNotFoundResponse(normalizedRequest);
    }

    const assetResponse = await maybeServeAsset(normalizedRequest, env);
    if (assetResponse) {
      return applyCors(normalizedRequest, assetResponse, env);
    }

    await ensureDatabaseInitialized(env);
    if (dbInitError) {
      // Log full error server-side, return generic message to client.
      console.error('DB init error (not forwarded to client):', dbInitError);
      const resp = jsonResponse(
        {
          error: 'Database not initialized',
          error_description: 'Database initialization failed. Check server logs for details.',
          ErrorModel: {
            Message: 'Service temporarily unavailable',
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
      if (await storage.isRegistered()) {
        initializedVaults.add(env.DB);
      } else {
        const method = normalizedRequest.method;
        const bootstrap = method === 'GET' && (requestPath === '/api/web-bootstrap' || requestPath === '/web-bootstrap');
        const registration = method === 'POST' && requestPath === '/api/accounts/register';
        if (!bootstrap && !registration && method !== 'OPTIONS') {
          return applyCors(normalizedRequest, jsonResponse({ error: 'Administrator setup required' }, 403), env);
        }
      }
    }
    continuePasswordMigration(env, ctx);
    const resp = await handleRequest(normalizedRequest, env);
    return applyCors(normalizedRequest, resp, env);
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    void controller;
    await ensureDatabaseInitialized(env);
    if (dbInitError) {
      console.error('Skipping scheduled backup because DB init failed:', dbInitError);
      return;
    }
    continuePasswordMigration(env, ctx);
    ctx.waitUntil(runScheduledBackupIfDue(env).catch((error) => {
      console.error('Scheduled backup failed:', error);
    }));
    // Expired Sends (deletion date passed) are purged lazily on access;
    // the scheduled sweep drains ones nobody touches again.
    ctx.waitUntil(purgeAllExpiredSends(env).catch((error) => {
      console.error('Scheduled expired-send purge failed:', error);
    }));
    ctx.waitUntil(purgeExpiredTrash(env).catch((error) => {
      console.error('Scheduled trash purge failed:', error);
    }));
  },
};

export { NotificationsHub };
export { BackupTransferRunner };
