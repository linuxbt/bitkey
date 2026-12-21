import type { Env } from '../types';
import { errorResponse, jsonResponse } from '../utils/response';

// Login-approval auth requests exchanged the user key under a
// client-generated RSA public key (Bitwarden protocol). That RSA key
// exchange has been deleted from this codebase, so the feature is
// permanently disabled: creation/approval endpoints refuse, list
// endpoints answer empty so official-client polling stays quiet.
// The auth_requests table remains for schema compatibility; legacy rows
// are pruned and never read.

function disabledAuthRequestResponse(): Response {
  return errorResponse('Login approval key exchange is disabled for this instance.', 403);
}

function listResponse<T>(data: T[]) {
  return {
    data,
    Data: data,
    object: 'list',
    Object: 'list',
    continuationToken: null,
    ContinuationToken: null,
  };
}

export async function handleCreateAuthRequest(request: Request, env: Env): Promise<Response> {
  void request; void env;
  return disabledAuthRequestResponse();
}

export async function handleCreateAdminAuthRequest(
  request: Request,
  env: Env,
  userId: string,
  userEmail: string
): Promise<Response> {
  void request; void env; void userId; void userEmail;
  return disabledAuthRequestResponse();
}

export async function handleGetAuthRequest(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  void request; void env; void userId; void id;
  return disabledAuthRequestResponse();
}

export async function handleGetAuthRequestResponse(request: Request, env: Env, id: string): Promise<Response> {
  void request; void env; void id;
  return disabledAuthRequestResponse();
}

export async function handleListAuthRequests(request: Request, env: Env, userId: string): Promise<Response> {
  void request; void env; void userId;
  return jsonResponse(listResponse([]));
}

export async function handleListPendingAuthRequests(request: Request, env: Env, userId: string): Promise<Response> {
  void request; void env; void userId;
  return jsonResponse(listResponse([]));
}

export async function handleUpdateAuthRequest(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  void request; void env; void userId; void id;
  return disabledAuthRequestResponse();
}
