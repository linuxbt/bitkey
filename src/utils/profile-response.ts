import type { ProfileResponse, User } from '../types';
import { buildAccountKeys } from './user-decryption';
import { isYubiKeyEnabled } from './yubico-otp';
import { isTotpEnabled } from './totp';

// deep31440: profile creationDate gets the same date sanitation
// as cipher/folder responses — epoch stamps convert to ISO,
// non-canonical parseable stamps normalize, garbage falls back to
// the epoch placeholder instead of breaking strict clients' parse.
function sanitizeProfileDate(value: unknown): string {
  const placeholder = '1970-01-01T00:00:00.000Z';
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value >= 1e12 && value < 1e14) return new Date(Math.trunc(value)).toISOString();
    if (value >= 1e9 && value < 1e11) return new Date(Math.trunc(value) * 1000).toISOString();
    return placeholder;
  }
  if (typeof value !== 'string' || !value.trim()) return placeholder;
  const trimmed = value.trim();
  if (/^\d{13}$/.test(trimmed)) return new Date(Number(trimmed)).toISOString();
  if (/^\d{10}$/.test(trimmed)) return new Date(Number(trimmed) * 1000).toISOString();
  if (/^\d+$/.test(trimmed)) return placeholder;
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return placeholder;
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(trimmed)
    ? trimmed
    : new Date(parsed).toISOString();
}

export function buildProfileResponse(user: User, hasTwoFactorPasskey: boolean): ProfileResponse {
  const organizations: any[] = [];
  const accountKeys = buildAccountKeys(user);

  return {
    id: user.id,
    name: user.name,
    email: user.email,
    emailVerified: true,
    premium: true,
    premiumFromOrganization: false,
    usesKeyConnector: false,
    masterPasswordHint: user.masterPasswordHint,
    culture: 'en-US',
    // deep1320: same validity口径 as login (a stored but invalid
    // TOTP string is not an enabled factor).
    twoFactorEnabled: isTotpEnabled(user.totpSecret) || isYubiKeyEnabled(user) || hasTwoFactorPasskey,
    yubikeyEnabled: isYubiKeyEnabled(user),
    key: user.key,
    privateKey: user.privateKey,
    accountKeys,
    securityStamp: user.securityStamp || user.id,
    organizations,
    organizationsNew: organizations,
    providers: [],
    providerOrganizations: [],
    forcePasswordReset: false,
    avatarColor: null,
    creationDate: sanitizeProfileDate(user.createdAt),
    // New-device verification is not supported without an email delivery channel.
    // Always report disabled so clients do not present a false security posture.
    verifyDevices: false,
    role: user.role,
    status: user.status,
    object: 'profile',
  };
}
