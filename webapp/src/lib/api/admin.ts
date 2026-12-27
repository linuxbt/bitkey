import type { AdminInvite, AdminUser, AuditLogCategory, AuditLogEntry, AuditLogLevel, AuditLogListResult, AuditLogSettings, ListResponse } from '../types';
import { parseErrorMessage, parseJson, type AuthedFetch } from './shared';
import { t } from '../i18n';
import type { TwoFactorStepUpProof } from './auth';

export async function listAdminUsers(authedFetch: AuthedFetch): Promise<AdminUser[]> {
  const resp = await authedFetch('/api/admin/users');
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_load_users_failed')));
  const body = await parseJson<ListResponse<AdminUser>>(resp);
  return body?.data || [];
}

export async function listAdminInvites(authedFetch: AuthedFetch): Promise<AdminInvite[]> {
  // deep125040 F4: follow hasMore/continuationToken until the list
  // is complete — the first page (500) is not the whole history.
  // A non-advancing token or an absurd page count is surfaced as a
  // load failure instead of silently returning a truncated list.
  const invites: AdminInvite[] = [];
  let offset = 0;
  for (let page = 0; page < 100; page += 1) {
    const resp = await authedFetch(`/api/admin/invites?includeInactive=true&limit=500&offset=${offset}`);
    if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_load_invites_failed')));
    const body = await parseJson<ListResponse<AdminInvite>>(resp);
    const data = body?.data || [];
    invites.push(...data);
    if (!body?.hasMore && !body?.continuationToken) return invites;
    const tokenOffset = body?.continuationToken ? Number(body.continuationToken) : NaN;
    const nextOffset = Number.isInteger(tokenOffset) && tokenOffset > offset
      ? tokenOffset
      : offset + data.length;
    if (!data.length || nextOffset <= offset) break;
    offset = nextOffset;
  }
  throw new Error(t('txt_admin_load_invites_failed'));
}

export async function createInvite(authedFetch: AuthedFetch, hours: number, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<AdminInvite | null> {
  const resp = await authedFetch('/api/admin/invites', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ expiresInHours: hours, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_create_invite_failed')));
  // The create response is the one place the invite code/link is revealed;
  // the list endpoint only returns a masked code and an opaque id.
  return parseJson<AdminInvite>(resp);
}

export async function deleteInvite(authedFetch: AuthedFetch, code: string, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<void> {
  const resp = await authedFetch(`/api/admin/invites/${encodeURIComponent(code)}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_delete_invite_failed')));
}

export async function deleteInvalidInvites(authedFetch: AuthedFetch, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<void> {
  const resp = await authedFetch('/api/admin/invites?scope=invalid', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_delete_invalid_invites_failed')));
}

export async function deleteAllInvites(authedFetch: AuthedFetch, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<void> {
  const resp = await authedFetch('/api/admin/invites', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_delete_all_invites_failed')));
}

export async function setUserStatus(
  authedFetch: AuthedFetch,
  userId: string,
  status: 'active' | 'banned',
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<void> {
  const resp = await authedFetch(`/api/admin/users/${encodeURIComponent(userId)}/status`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_update_user_status_failed')));
}

export async function deleteUser(authedFetch: AuthedFetch, userId: string, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}, selfConfirm?: { confirmSelfDelete: true; confirmEmail: string }): Promise<void> {
  const resp = await authedFetch(`/api/admin/users/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp, ...(selfConfirm || {}) }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_delete_user_failed')));
}

export interface AuditLogFilters {
  limit?: number;
  offset?: number;
  category?: AuditLogCategory | 'all';
  level?: AuditLogLevel | 'all';
  q?: string;
  from?: string;
  to?: string;
}

export async function listAuditLogs(authedFetch: AuthedFetch, filters: AuditLogFilters = {}): Promise<AuditLogListResult> {
  const params = new URLSearchParams();
  params.set('limit', String(filters.limit || 50));
  params.set('offset', String(filters.offset || 0));
  if (filters.category && filters.category !== 'all') params.set('category', filters.category);
  if (filters.level && filters.level !== 'all') params.set('level', filters.level);
  if (filters.q?.trim()) params.set('q', filters.q.trim());
  if (filters.from) params.set('from', filters.from);
  if (filters.to) params.set('to', filters.to);

  const resp = await authedFetch(`/api/admin/logs?${params.toString()}`);
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_load_audit_logs_failed')));
  const body = await parseJson<ListResponse<AuditLogEntry>>(resp);
  return {
    logs: body?.data || [],
    total: body?.total || 0,
    limit: body?.limit || filters.limit || 50,
    offset: body?.offset || filters.offset || 0,
    hasMore: !!body?.hasMore,
  };
}

export async function getAuditLogSettings(authedFetch: AuthedFetch): Promise<AuditLogSettings> {
  const resp = await authedFetch('/api/admin/logs/settings');
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_load_audit_log_settings_failed')));
  const body = await parseJson<AuditLogSettings & { object?: string }>(resp);
  return {
    retentionDays: body?.retentionDays ?? null,
    maxEntries: body?.maxEntries ?? null,
  };
}

// deep125040 F3: the retention save also reports the immediate
// prune outcome; keep it instead of dropping it on the floor.
export type AuditLogSettingsSaveResult = AuditLogSettings & {
  pruned?: number;
  truncated?: boolean;
};

export async function saveAuditLogSettings(authedFetch: AuthedFetch, settings: AuditLogSettings, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<AuditLogSettingsSaveResult> {
  const resp = await authedFetch('/api/admin/logs/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...settings, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_save_audit_log_settings_failed')));
  const body = await parseJson<AuditLogSettingsSaveResult & { object?: string }>(resp);
  return {
    retentionDays: body?.retentionDays ?? null,
    maxEntries: body?.maxEntries ?? null,
    pruned: Number(body?.pruned || 0),
    truncated: body?.truncated === true,
  };
}

export async function clearAuditLogs(authedFetch: AuthedFetch, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<{ deleted: number; truncated: boolean }> {
  const resp = await authedFetch('/api/admin/logs', { method: 'DELETE',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ masterPasswordHash, ...stepUp }) });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_admin_clear_audit_logs_failed')));
  const body = await parseJson<{ deleted?: number; truncated?: boolean }>(resp);
  return { deleted: Number(body?.deleted || 0), truncated: body?.truncated === true };
}
