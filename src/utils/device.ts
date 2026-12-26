import { LIMITS } from '../config/limits';

const DEFAULT_DEVICE_NAME = 'Unknown device';
const DEFAULT_DEVICE_TYPE = 14;

// Official clients use UUID device identifiers. Accept the UUID shape plus
// the separators other Bitwarden-compatible clients use, but never
// whitespace, slashes or control characters, and never silently truncate:
// two distinct over-long identifiers must not collapse onto one device row
// (and its trust material) by sharing a 128-char prefix.
const DEVICE_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

// deep2880: route segment names under /devices — a device registered
// under one of these identifiers would be shadowed by (or shadow)
// the static routes, so it can never be addressed reliably.
const RESERVED_DEVICE_IDENTIFIERS = new Set([
  'authorized', 'lost-trust', 'update-trust', 'untrust', 'identifier',
]);

export function isValidDeviceIdentifier(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && value.length <= LIMITS.device.maxIdentifierLength
    && DEVICE_IDENTIFIER_RE.test(value)
    && !RESERVED_DEVICE_IDENTIFIERS.has(value.toLowerCase());
}

function normalizeDeviceIdentifier(value: unknown): string | null {
  // deep6000: non-string JSON values (123, true, ["abc"]) used to
  // String()-coerce into device rows the registration endpoint
  // rejects with 400; treat them as missing, like the register
  // path (deep3120). Official clients always send a string.
  if (typeof value !== 'string' || !value) return null;
  const normalized = value.trim();
  return isValidDeviceIdentifier(normalized) ? normalized : null;
}

function normalizeDeviceName(value: unknown): string {
  const normalized = (typeof value === 'string' ? value : '').trim();
  if (!normalized) return DEFAULT_DEVICE_NAME;
  // deep3000: code-point slice — a UTF-16 slice can split a
  // surrogate pair and store a lone surrogate.
  return Array.from(normalized).slice(0, 128).join('');
}

function parseDeviceType(value: string | number | undefined | null): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const floored = Math.floor(value);
    return floored >= 0 && floored <= 64 ? floored : DEFAULT_DEVICE_TYPE;
  }
  // deep3120: all-digits only — parseInt accepted "1abc" / "1.5".
  if (typeof value !== 'string' || !/^\d+$/.test(value.trim())) return DEFAULT_DEVICE_TYPE;
  const parsed = Number.parseInt(value.trim(), 10);
  if (parsed >= 0 && parsed <= 64) return parsed;
  return DEFAULT_DEVICE_TYPE;
}

export interface AuthRequestDeviceInfo {
  deviceIdentifier: string | null;
  deviceName: string;
  deviceType: number;
}

export function readAuthRequestDeviceInfo(
  body: Record<string, string | undefined>,
  request: Request
): AuthRequestDeviceInfo {
  // deep25440 H6: PascalCase aliases (DeviceIdentifier/DeviceName/
  // DeviceType) like the other identity fields; existing camel/snake
  // precedence is unchanged and a blank alias never shadows a later
  // spelling. Numeric 0 is a real device type, not a missing value.
  const firstPresent = (...values: unknown[]) =>
    values.find((value) => value !== undefined && value !== null && value !== '');
  const bodyIdentifier = firstPresent(
    body.deviceIdentifier, body.device_identifier, body.DeviceIdentifier);
  const headerIdentifier = request.headers.get('X-Device-Identifier') || undefined;
  const bodyName = firstPresent(body.deviceName, body.device_name, body.DeviceName);
  const headerName = request.headers.get('X-Device-Name') || undefined;
  const bodyType = firstPresent(body.deviceType, body.device_type, body.DeviceType);
  const headerType = request.headers.get('Device-Type') || undefined;

  return {
    deviceIdentifier: normalizeDeviceIdentifier(bodyIdentifier || headerIdentifier),
    deviceName: normalizeDeviceName(bodyName || headerName),
    deviceType: parseDeviceType(
      (bodyType ?? headerType) as string | number | undefined),
  };
}

export function readActingDeviceIdentifier(request: Request): string | null {
  return normalizeDeviceIdentifier(request.headers.get('X-NodeWarden-Acting-Device-Id'));
}

