import type { Env, User } from './types';
import {
  handleAdminListUsers,
  handleAdminCreateInvite,
  handleAdminListInvites,
  handleAdminDeleteAllInvites,
  handleAdminDeleteInvite,
  handleAdminSetUserStatus,
  handleAdminDeleteUser,
  handleAdminListAuditLogs,
  handleAdminGetAuditLogSettings,
  handleAdminUpdateAuditLogSettings,
  handleAdminClearAuditLogs,
} from './handlers/admin';
import { handleAdminBackupRoute } from './router-admin-backup';
import { errorResponse } from './utils/response';
import { auditRequestMetadata, safeWriteAuditEventSampled } from './services/audit-events';
import { isInviteEnabled } from '../shared/features';

function isKnownAdminPath(path: string): boolean {
  return (
    path === '/api/admin/users' ||
    path === '/api/admin/logs' ||
    path === '/api/admin/logs/settings' ||
    path === '/api/admin/invites' ||
    path === '/api/admin/backup' || path.startsWith('/api/admin/backup/') ||
    /^\/api\/admin\/invites\/[^/]+$/i.test(path) ||
    /^\/api\/admin\/users\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/status)?$/i.test(path)
  );
}

function isActiveAdmin(user: User): boolean {
  return user.role === 'admin' && user.status === 'active';
}

export async function handleAdminRoute(
  request: Request,
  env: Env,
  actorUser: User,
  path: string,
  method: string
): Promise<Response | null> {
  if (!isKnownAdminPath(path)) {
    return null;
  }
  if (!isActiveAdmin(actorUser)) {
    // deep4320: a non-admin probing admin routes left no audit
    // trace. Sampled per actor so repeats coalesce into a count.
    await safeWriteAuditEventSampled(env, {
      actorUserId: actorUser.id,
      action: 'admin.access.forbidden',
      category: 'security',
      level: 'warn',
      targetType: 'user',
      targetId: actorUser.id,
      metadata: { reason: 'not_admin', ...auditRequestMetadata(request) },
    }, `admin.access.forbidden:${actorUser.id}`);
    return errorResponse('Forbidden', 403);
  }

  if (path === '/api/admin/users' && method === 'GET') {
    return handleAdminListUsers(request, env, actorUser);
  }

  if (path === '/api/admin/logs' && method === 'GET') {
    return handleAdminListAuditLogs(request, env, actorUser);
  }

  if (path === '/api/admin/logs' && method === 'DELETE') {
    return handleAdminClearAuditLogs(request, env, actorUser);
  }

  if (path === '/api/admin/logs/settings') {
    if (method === 'GET') return handleAdminGetAuditLogSettings(request, env, actorUser);
    if (method === 'PUT' || method === 'POST') return handleAdminUpdateAuditLogSettings(request, env, actorUser);
    return errorResponse('Method not allowed', 405);
  }

  const adminBackupResponse = await handleAdminBackupRoute(request, env, actorUser, path, method);
  if (adminBackupResponse) return adminBackupResponse;

  // deep2280: disabling invites stops creation only; existing invites
  // must stay listable/revocable instead of reviving on re-enable.
  if (!isInviteEnabled() && method === 'POST' && path === '/api/admin/invites') {
    return errorResponse('Not found', 404);
  }

  if (path === '/api/admin/invites') {
    if (method === 'GET') return handleAdminListInvites(request, env, actorUser);
    if (method === 'POST') return handleAdminCreateInvite(request, env, actorUser);
    if (method === 'DELETE') return handleAdminDeleteAllInvites(request, env, actorUser);
    return errorResponse('Method not allowed', 405);
  }

  const adminInviteMatch = path.match(/^\/api\/admin\/invites\/([^/]+)$/i);
  if (adminInviteMatch && method === 'DELETE') {
    let inviteCode: string;
    try {
      inviteCode = decodeURIComponent(adminInviteMatch[1]);
    } catch {
      return errorResponse('Invalid invite code encoding', 400);
    }
    return handleAdminDeleteInvite(request, env, actorUser, inviteCode);
  }

  const adminUserStatusMatch = path.match(/^\/api\/admin\/users\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/status$/i);
  if (adminUserStatusMatch && (method === 'PUT' || method === 'POST')) {
    return handleAdminSetUserStatus(request, env, actorUser, adminUserStatusMatch[1]);
  }

  const adminUserDeleteMatch = path.match(/^\/api\/admin\/users\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i);
  if (adminUserDeleteMatch && method === 'DELETE') {
    return handleAdminDeleteUser(request, env, actorUser, adminUserDeleteMatch[1]);
  }

  // deep1080: known admin path with a wrong method is 405, not 404.
  if (path === '/api/admin/users' || path === '/api/admin/logs'
    || adminInviteMatch || adminUserStatusMatch || adminUserDeleteMatch) {
    return errorResponse('Method not allowed', 405);
  }
  return null;
}
