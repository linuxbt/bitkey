import type { Env } from './types';
import { errorResponse } from './utils/response';
import {
  handleGetAuthorizedDevices,
  handleGetDevice,
  handleGetDevices,
  handleGetDeviceByIdentifier,
  handleUpdateDeviceKeys,
  handleUpdateDeviceTrust,
  handleUntrustDevices,
  handleRetrieveDeviceKeys,
  handleDeactivateDevice,
  handleRevokeAllTrustedDevices,
  handleRevokeTrustedDevice,
  handleTrustDevicePermanently,
  handleDeleteAllDevices,
  handleDeleteDevice,
  handleUpdateDeviceName,
  handleUpdateDeviceToken,
  handleUpdateDeviceWebPushAuth,
  handleClearDeviceToken,
  handleRegisterDevice,
  handleReportLostTrust,
} from './handlers/devices';

// Static route patterns avoid Semgrep "non-literal regexp" noise; every
// pattern matches only internal route shapes, never user input.
const DEVICE_AUTHORIZED_ONE_RE = /^\/(?:api\/)?devices\/authorized\/([^/]+)$/i;
const DEVICE_AUTHORIZED_PERMANENT_RE = /^\/(?:api\/)?devices\/authorized\/([^/]+)\/permanent$/i;
const DEVICE_BY_ID_RE = /^\/(?:api\/)?devices\/([^/]+)$/i;
const DEVICE_NAME_RE = /^\/(?:api\/)?devices\/([^/]+)\/name$/i;
const DEVICE_IDENTIFIER_RE = /^\/(?:api\/)?devices\/identifier\/([^/]+)$/i;
const DEVICE_KEYS_RE = /^\/(?:api\/)?devices\/([^/]+)\/keys$/i;
const DEVICE_IDENTIFIER_KEYS_RE = /^\/(?:api\/)?devices\/identifier\/([^/]+)\/keys$/i;
const DEVICE_TOKEN_RE = /^\/(?:api\/)?devices\/identifier\/([^/]+)\/token$/i;
const DEVICE_WEB_PUSH_RE = /^\/(?:api\/)?devices\/identifier\/([^/]+)\/web-push-auth$/i;
const DEVICE_CLEAR_TOKEN_RE = /^\/(?:api\/)?devices\/identifier\/([^/]+)\/clear-token$/i;
const DEVICE_RETRIEVE_KEYS_RE = /^\/(?:api\/)?devices\/([^/]+)\/retrieve-keys$/i;
const DEVICE_DEACTIVATE_RE = /^\/(?:api\/)?devices\/([^/]+)\/deactivate$/i;

// deep2880: a malformed percent-escape in the path segment is a
// client error (400), not an uncaught URIError (500).
function decodeDeviceIdentifier(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

export async function handleAuthenticatedDeviceRoute(
  request: Request,
  env: Env,
  userId: string,
  path: string,
  method: string
): Promise<Response | null> {
  if (path === '/api/devices' || path === '/devices') {
    if (method === 'GET') return handleGetDevices(request, env, userId);
    if (method === 'POST') return handleRegisterDevice(request, env, userId);
    if (method === 'DELETE') return handleDeleteAllDevices(request, env, userId);
    return null;
  }

  if ((path === '/api/devices/lost-trust' || path === '/devices/lost-trust') && method === 'POST') {
    return handleReportLostTrust(request, env, userId);
  }

  if (path === '/api/devices/authorized' || path === '/devices/authorized') {
    if (method === 'GET') return handleGetAuthorizedDevices(request, env, userId);
    if (method === 'DELETE') return handleRevokeAllTrustedDevices(request, env, userId);
    return null;
  }

  const authorizedDeviceMatch = path.match(DEVICE_AUTHORIZED_ONE_RE);
  if (authorizedDeviceMatch && method === 'DELETE') {
    const deviceIdentifier = decodeDeviceIdentifier(authorizedDeviceMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleRevokeTrustedDevice(request, env, userId, deviceIdentifier);
  }

  const permanentAuthorizedDeviceMatch = path.match(DEVICE_AUTHORIZED_PERMANENT_RE);
  if (permanentAuthorizedDeviceMatch && method === 'POST') {
    const deviceIdentifier = decodeDeviceIdentifier(permanentAuthorizedDeviceMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleTrustDevicePermanently(request, env, userId, deviceIdentifier);
  }

  const deleteDeviceMatch = path.match(DEVICE_BY_ID_RE);
  if (deleteDeviceMatch && method === 'GET') {
    const deviceIdentifier = decodeDeviceIdentifier(deleteDeviceMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleGetDevice(request, env, userId, deviceIdentifier);
  }
  if (deleteDeviceMatch && method === 'DELETE') {
    const deviceIdentifier = decodeDeviceIdentifier(deleteDeviceMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleDeleteDevice(request, env, userId, deviceIdentifier);
  }

  const updateDeviceNameMatch = path.match(DEVICE_NAME_RE);
  if (updateDeviceNameMatch && method === 'PUT') {
    const deviceIdentifier = decodeDeviceIdentifier(updateDeviceNameMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleUpdateDeviceName(request, env, userId, deviceIdentifier);
  }

  const identifierMatch = path.match(DEVICE_IDENTIFIER_RE);
  if (identifierMatch && method === 'GET') {
    const deviceIdentifier = decodeDeviceIdentifier(identifierMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleGetDeviceByIdentifier(request, env, userId, deviceIdentifier);
  }

  const deviceKeysMatch = path.match(DEVICE_KEYS_RE) || path.match(DEVICE_IDENTIFIER_KEYS_RE);
  if (deviceKeysMatch && (method === 'PUT' || method === 'POST')) {
    const deviceIdentifier = decodeDeviceIdentifier(deviceKeysMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleUpdateDeviceKeys(request, env, userId, deviceIdentifier);
  }

  const identifierTokenMatch = path.match(DEVICE_TOKEN_RE);
  if (identifierTokenMatch && (method === 'PUT' || method === 'POST')) {
    const deviceIdentifier = decodeDeviceIdentifier(identifierTokenMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleUpdateDeviceToken(request, env, userId, deviceIdentifier);
  }

  const identifierWebPushMatch = path.match(DEVICE_WEB_PUSH_RE);
  if (identifierWebPushMatch && (method === 'PUT' || method === 'POST')) {
    const deviceIdentifier = decodeDeviceIdentifier(identifierWebPushMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleUpdateDeviceWebPushAuth(request, env, userId, deviceIdentifier);
  }

  const identifierClearTokenMatch = path.match(DEVICE_CLEAR_TOKEN_RE);
  if (identifierClearTokenMatch && (method === 'PUT' || method === 'POST')) {
    const deviceIdentifier = decodeDeviceIdentifier(identifierClearTokenMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleClearDeviceToken(request, env, userId, deviceIdentifier);
  }

  const identifierRetrieveKeysMatch = path.match(DEVICE_RETRIEVE_KEYS_RE);
  if (identifierRetrieveKeysMatch && method === 'POST') {
    const deviceIdentifier = decodeDeviceIdentifier(identifierRetrieveKeysMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleRetrieveDeviceKeys(request, env, userId, deviceIdentifier);
  }

  const identifierDeactivateMatch = path.match(DEVICE_DEACTIVATE_RE);
  if (identifierDeactivateMatch && (method === 'POST' || method === 'DELETE')) {
    const deviceIdentifier = decodeDeviceIdentifier(identifierDeactivateMatch[1]);
    if (deviceIdentifier === null) return errorResponse('Invalid device identifier', 400);
    return handleDeactivateDevice(request, env, userId, deviceIdentifier);
  }

  if ((path === '/api/devices/update-trust' || path === '/devices/update-trust') && method === 'POST') {
    return handleUpdateDeviceTrust(request, env, userId);
  }

  if ((path === '/api/devices/untrust' || path === '/devices/untrust') && method === 'POST') {
    return handleUntrustDevices(request, env, userId);
  }

  return null;
}
