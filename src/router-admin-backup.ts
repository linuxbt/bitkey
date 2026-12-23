import type { Env, User } from './types';
import {
  handleAdminExportBackup,
  handleDownloadAdminRemoteBackup,
  handleDeleteAdminRemoteBackup,
  handleDownloadAdminBackupAttachment,
  handleGetAdminBackupSettings,
  handleInspectAdminRemoteBackup,
  handleAdminImportBackup,
  handleListAdminRemoteBackups,
  handleRestoreAdminRemoteBackup,
  handleRunAdminConfiguredBackup,
  handleUpdateAdminBackupSettings,
} from './handlers/backup';
import {
  handleBackupPublicKeyPopChallenge,
  handleRegisterBackupPublicKey,
  handleResetBackupSignerKey,
  handleRetireBackupPublicKey,
  handleGetBackupPublicKeyExport,
  handleGetBackupSignerPublicKey,
  handleListTrustedBackupSignerKeys,
  handleAddTrustedBackupSignerKey,
  handleDeleteTrustedBackupSignerKey,
} from './handlers/backup';
import { errorResponse } from './utils/response';

export async function handleAdminBackupRoute(
  request: Request,
  env: Env,
  actorUser: User,
  path: string,
  method: string
): Promise<Response | null> {
  // Backup V4 public key management (before auth checks so we can require admin + MFA)
  if (path === '/api/admin/backup/public-key/challenge' && method === 'POST') {
    return handleBackupPublicKeyPopChallenge(request, env, actorUser);
  }
  if (path === '/api/admin/backup/public-key' && method === 'POST') {
    return handleRegisterBackupPublicKey(request, env, actorUser);
  }
  if (path === '/api/admin/backup/signer-key/reset' && method === 'POST') {
    return handleResetBackupSignerKey(request, env, actorUser);
  }
  if (path === '/api/admin/backup/public-key' && method === 'DELETE') {
    return handleRetireBackupPublicKey(request, env, actorUser);
  }
  if (path === '/api/admin/backup/public-key' && method === 'GET') {
    return handleGetBackupPublicKeyExport(request, env, actorUser);
  }
  if (path === '/api/admin/backup/signer-public-key' && method === 'GET') {
    return handleGetBackupSignerPublicKey(request, env, actorUser);
  }
  if (path === '/api/admin/backup/trusted-signer-keys' && method === 'GET') {
    return handleListTrustedBackupSignerKeys(request, env, actorUser);
  }
  if (path === '/api/admin/backup/trusted-signer-keys' && method === 'POST') {
    return handleAddTrustedBackupSignerKey(request, env, actorUser);
  }
  if (path === '/api/admin/backup/trusted-signer-keys' && method === 'DELETE') {
    return handleDeleteTrustedBackupSignerKey(request, env, actorUser);
  }

  if (path === '/api/admin/backup/export' && method === 'POST') {
    return handleAdminExportBackup(request, env, actorUser);
  }

  if (path === '/api/admin/backup/blob') {
    // POST only: this endpoint requires master-password verification, and a GET
    // could only carry that credential in the query string, where it would leak
    // into request logs, proxy logs, browser history and Referer headers.
    // The credential is the same value clients send to /identity/connect/token,
    // so a leaked copy is enough to sign in as this admin.
    if (method === 'POST') {
      return handleDownloadAdminBackupAttachment(request, env, actorUser);
    }
    if (method === 'GET') {
      return errorResponse(
        'Use POST with a JSON body for this endpoint. Credentials must not be sent in the URL.',
        405
      );
    }
    return errorResponse('Method not allowed', 405);
  }

  if (path === '/api/admin/backup/settings') {
    if (method === 'GET') return handleGetAdminBackupSettings(request, env, actorUser);
    if (method === 'PUT') return handleUpdateAdminBackupSettings(request, env, actorUser);
    return errorResponse('Method not allowed', 405);
  }

  if (path === '/api/admin/backup/run' && method === 'POST') {
    return handleRunAdminConfiguredBackup(request, env, actorUser);
  }

  if (path === '/api/admin/backup/remote') {
    // POST only: listing requires master-password verification, and a GET
    // could only carry that credential in the query string, where it would
    // leak into request logs, proxy logs, browser history and Referer
    // headers (same rule as /api/admin/backup/blob above).
    if (method === 'POST') {
      return handleListAdminRemoteBackups(request, env, actorUser);
    }
    if (method === 'GET') {
      return errorResponse(
        'Use POST with a JSON body for this endpoint. Credentials must not be sent in the URL.',
        405
      );
    }
    return errorResponse('Method not allowed', 405);
  }

  if (path === '/api/admin/backup/remote/download' && method === 'POST') {
    return handleDownloadAdminRemoteBackup(request, env, actorUser);
  }

  if (path === '/api/admin/backup/remote/integrity' && method === 'POST') {
    return handleInspectAdminRemoteBackup(request, env, actorUser);
  }

  if (path === '/api/admin/backup/remote/file' && method === 'DELETE') {
    return handleDeleteAdminRemoteBackup(request, env, actorUser);
  }

  if (path === '/api/admin/backup/remote/restore' && method === 'POST') {
    return handleRestoreAdminRemoteBackup(request, env, actorUser);
  }

  if (path === '/api/admin/backup/import' && method === 'POST') {
    return handleAdminImportBackup(request, env, actorUser);
  }

  // deep1080: known backup path, wrong method -> 405.
  const KNOWN_BACKUP_PATHS = new Set([
    '/api/admin/backup/public-key/challenge', '/api/admin/backup/public-key',
    '/api/admin/backup/signer-key/reset', '/api/admin/backup/signer-public-key',
    '/api/admin/backup/trusted-signer-keys', '/api/admin/backup/export',
    '/api/admin/backup/run', '/api/admin/backup/remote/download',
    '/api/admin/backup/remote/integrity', '/api/admin/backup/remote/file',
    '/api/admin/backup/remote/restore', '/api/admin/backup/import',
  ]);
  if (KNOWN_BACKUP_PATHS.has(path)) return errorResponse('Method not allowed', 405);
  return null;
}
