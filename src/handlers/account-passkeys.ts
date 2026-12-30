import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type { AccountPasskeyChallengeScope, AccountPasskeyCredential, Env, User } from '../types';
import { StorageService } from '../services/storage';
import { AuthService } from '../services/auth';
import { errorResponse, jsonResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import { base64UrlToBytes, bytesToBase64Url, parseClientDataJSON } from '../utils/passkey';
import { isCanonicalBase64, isCanonicalEncString } from '../utils/canonical-base64';
import {
  accountPasskeyCredentialToResponse,
  accountPasskeyPrfStatus,
  accountPasskeyTokenTtlMs,
  buildWebAuthnPrfOption,
  createAccountPasskeyToken,
  getAccountPasskeyRpConfig,
  isSerializedEncString,
  normalizeAccountPasskeyName,
  normalizeAuthenticationResponse,
  normalizeRegistrationResponse,
  normalizeTransports,
  sha256Base64Url,
  toSimpleWebAuthnCredential,
  userHandleToUserId,
  userIdToWebAuthnUserId,
  verifyAccountPasskeyToken,
} from '../utils/account-passkeys';
import { auditRequestMetadata, safeWriteAuditEvent } from '../services/audit-events';
import { createRecoveryCode } from '../utils/recovery-code';
import { isTotpEnabled } from '../utils/totp';
import { isYubiKeyEnabled } from '../utils/yubico-otp';
import {
  attachRotatedRecoveryCode,
  recordMintedRecoveryCode,
  twoFactorStateFingerprint,
  verifyExistingTwoFactorStepUp,
  verifyPasskeyRegistrationStepUpRecheck,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { notifyUserLogout } from '../durable/notifications-hub';

const MAX_ACCOUNT_PASSKEYS = 5;
const MAX_TWO_FACTOR_PASSKEYS = 5;

// deep2880: the pre-insert duplicate check cannot close the race —
// two concurrent registrations of the same credential both pass it
// and the loser's INSERT hits the credential_id unique index. That
// is a 409 (already registered), not an uncaught 500.
function isPasskeyCredentialUniqueViolation(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error ?? '');
  return /unique constraint/i.test(message) || /SQLITE_CONSTRAINT_UNIQUE/.test(message);
}

// deep2880: only an integer number or a canonical decimal string
// ("1", "12") — Number() also accepted true, [1], "0x1", "1e0" and
// padded/whitespace forms for the 1-based key id.
function parseStrictKeyId(value: unknown): number | null {
  if (typeof value === 'number') return Number.isSafeInteger(value) ? value : null;
  if (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value)) {
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

function parseBodyObject(body: unknown): Record<string, any> {
  return body && typeof body === 'object' && !Array.isArray(body) ? body as Record<string, any> : {};
}

async function readJsonBody(request: Request): Promise<Record<string, any> | null> {
  try {
    return parseBodyObject(await request.json());
  } catch {
    return null;
  }
}

async function verifyUserSecret(
  env: Env,
  user: User,
  body: Record<string, any>
): Promise<boolean> {
  const secret = String(body.masterPasswordHash || body.master_password_hash || body.secret || body.password || '').trim();
  if (!secret) return false;
  const storedHash = String(user.masterPasswordHash || '').trim();
  if (!storedHash) return false;
  const auth = new AuthService(env);
  return auth.verifyPassword(secret, storedHash, user.email, user.id);
}

function logAccountPasskeyHandlerError(stage: string, error: unknown, details: Record<string, unknown> = {}): void {
  const err = error instanceof Error ? error : null;
  console.error('Account passkey handler failed', {
    stage,
    name: err?.name || typeof error,
    message: err?.message || String(error),
    stack: err?.stack,
    ...details,
  });
}

function passkeySetupStageMessage(stage: string): string {
  if (stage === 'verify_master_password') return 'verifying master password';
  if (stage === 'verify_step_up') return 'verifying two-factor step-up';
  if (stage === 'load_existing_credentials') return 'loading existing passkeys';
  if (stage === 'generate_options') return 'generating passkey options';
  if (stage === 'save_challenge') return 'saving passkey challenge';
  if (stage === 'create_token') return 'creating passkey challenge token';
  return 'preparing passkey setup';
}

function twoFactorWebAuthnResponse(credentials: AccountPasskeyCredential[]): Record<string, unknown> {
  return {
    Enabled: credentials.length > 0,
    enabled: credentials.length > 0,
    Keys: credentials.map((credential, index) => ({
      Id: index + 1,
      id: index + 1,
      Name: credential.name,
      name: credential.name,
      Migrated: false,
      migrated: false,
    })),
    keys: credentials.map((credential, index) => ({
      Id: index + 1,
      id: index + 1,
      Name: credential.name,
      name: credential.name,
      Migrated: false,
      migrated: false,
    })),
    Object: 'twoFactorWebAuthn',
    object: 'twoFactorWebAuthn',
  };
}

function readRegistrationChallenge(response: ReturnType<typeof normalizeRegistrationResponse>): string | null {
  if (!response) return null;
  const clientData = parseClientDataJSON(response.response.clientDataJSON);
  return String(clientData?.challenge || '').trim() || null;
}

function readAuthenticationChallenge(response: ReturnType<typeof normalizeAuthenticationResponse>): string | null {
  if (!response) return null;
  const clientData = parseClientDataJSON(response.response.clientDataJSON);
  return String(clientData?.challenge || '').trim() || null;
}

/**
 * Validate a stored ML-KEM passkey blob and return its version, or null.
 * Only v3 = ML-KEM-1024 + P-384 ECDH hybrid is accepted; the pre-v3
 * ML-KEM + RSA formats (v1/v2) are rejected. Component lengths must
 * match the declared version.
 */
function mlkemBlobVersion(value: unknown): 3 | null {
  if (typeof value !== 'string' || !value || value.length > 8192) return null;
  let blob: Record<string, any>;
  try {
    blob = JSON.parse(value);
  } catch {
    return null;
  }
  const base64Bytes = (input: unknown): number => {
    // deep43440 H2: PRF blob fields are canonical standard base64.
    if (typeof input !== 'string' || !isCanonicalBase64(input)) return -1;
    try {
      return base64UrlToBytes(input).length;
    } catch {
      return -1;
    }
  };
  // deep5040: write-side only (this validator's sole caller is
  // readPrfKeySet; stored blobs are never re-judged on read).
  // Exact key set — extra keys could smuggle plaintext into
  // storage/sync/backup; userKeyLabel is the exact label the real
  // producer writes; 7. fields must be long enough to be real
  // sealed material (a bare '7.AAAA' is not).
  const blobKeys = blob && typeof blob === 'object' ? Object.keys(blob).sort() : [];
  const expectedKeys = [
    'ecdhCt', 'ecdhEncryptedPrivateKey', 'ecdhPk', 'kem', 'mlkemCt',
    'mlkemPk', 'userKey', 'userKeyLabel', 'v',
  ];
  if (!blob || typeof blob !== 'object' || Array.isArray(blob) ||
      blobKeys.length !== expectedKeys.length ||
      blobKeys.some((key, index) => key !== expectedKeys[index]) ||
      typeof blob.kem !== 'string' || !blob.kem.startsWith('ML-KEM-') ||
      typeof blob.userKey !== 'string' || !blob.userKey.startsWith('7.') ||
      blob.userKey.length < 98 || !isSerializedEncString(blob.userKey) ||
      !isCanonicalEncString(blob.userKey) ||
      blob.userKeyLabel !== 'bitkey-passkey-userkey') {
    return null;
  }
  if (blob.v === 3) {
    const valid = blob.kem === 'ML-KEM-1024+P-384-ECDH' &&
      base64Bytes(blob.mlkemCt) === 1568 &&
      base64Bytes(blob.ecdhCt) === 120 &&
      base64Bytes(blob.mlkemPk) === 1568 &&
      base64Bytes(blob.ecdhPk) === 120 &&
      typeof blob.ecdhEncryptedPrivateKey === 'string' &&
      blob.ecdhEncryptedPrivateKey.startsWith('7.') &&
      blob.ecdhEncryptedPrivateKey.length >= 98 &&
      isSerializedEncString(blob.ecdhEncryptedPrivateKey) &&
      isCanonicalEncString(blob.ecdhEncryptedPrivateKey);
    return valid ? 3 : null;
  }
  return null;
}

function readPrfKeySet(body: Record<string, any>) {
  // deep1200: length-cap every PRF key field (the ML-KEM blob was
  // already capped at 8192 in mlkemBlobVersion). Real values:
  // direct wrap ~200 chars, ML-KEM-1024 public key ~2092 base64
  // chars, EncString-wrapped ML-KEM secret key ~4300 chars.
  const MAX_PRF_KEY_FIELD_LENGTH = 8192;
  const encryptedDirectUserKey = body.encryptedDirectUserKey ?? null;
  if (encryptedDirectUserKey !== null && (typeof encryptedDirectUserKey !== 'string' ||
      encryptedDirectUserKey.length > MAX_PRF_KEY_FIELD_LENGTH ||
      encryptedDirectUserKey.length < 98 ||
      !encryptedDirectUserKey.startsWith('7.') || !isSerializedEncString(encryptedDirectUserKey) ||
      !isCanonicalEncString(encryptedDirectUserKey))) {
    throw new Error('Invalid direct encrypted user key');
  }
  let mlkemEncryptedUserKey = body.mlkemEncryptedUserKey ?? null;
  if (mlkemEncryptedUserKey !== null && mlkemBlobVersion(mlkemEncryptedUserKey) === null) {
    throw new Error('Invalid ML-KEM encrypted user key');
  }
  if (mlkemEncryptedUserKey !== null) {
    // deep55440 H1: store the canonical spelling only — re-serialize
    // the exact validated field set in producer order. Duplicate
    // JSON keys (last-wins under JSON.parse), key reordering,
    // whitespace and \uXXXX escapes in the submitted blob can no
    // longer smuggle a second spelling of the same key material
    // past verbatim equality/dedupe checks; what is stored is
    // byte-identical to what the real producer writes.
    const blob = JSON.parse(mlkemEncryptedUserKey) as Record<string, unknown>;
    mlkemEncryptedUserKey = JSON.stringify({
      v: blob.v,
      kem: blob.kem,
      mlkemCt: blob.mlkemCt,
      ecdhCt: blob.ecdhCt,
      mlkemPk: blob.mlkemPk,
      ecdhPk: blob.ecdhPk,
      ecdhEncryptedPrivateKey: blob.ecdhEncryptedPrivateKey,
      userKey: blob.userKey,
      userKeyLabel: blob.userKeyLabel,
    });
  }
  const encryptedUserKey = String(body.encryptedUserKey || '').trim() || null;
  const encryptedPublicKey = String(body.encryptedPublicKey || '').trim() || null;
  const encryptedPrivateKey = String(body.encryptedPrivateKey || '').trim() || null;
  const mlkemPublicKey = String(body.mlkemPublicKey || '').trim() || null;
  const mlkemEncryptedPrivateKey = String(body.mlkemEncryptedPrivateKey || '').trim() || null;
  // deep5040: ML-KEM-1024 public key is exactly 1568 bytes
  // (2092 base64 chars with one pad); anything else is not a real
  // producer value.
  if (mlkemPublicKey !== null && (mlkemPublicKey.length !== 2092 ||
      !/^[A-Za-z0-9+/]{2091}=$/.test(mlkemPublicKey) || !isCanonicalBase64(mlkemPublicKey))) {
    throw new Error('Invalid ML-KEM public key');
  }
  if (mlkemEncryptedPrivateKey !== null &&
      (mlkemEncryptedPrivateKey.length > MAX_PRF_KEY_FIELD_LENGTH ||
      mlkemEncryptedPrivateKey.length < 98 ||
      !mlkemEncryptedPrivateKey.startsWith('7.') || !isSerializedEncString(mlkemEncryptedPrivateKey) ||
      !isCanonicalEncString(mlkemEncryptedPrivateKey))) {
    throw new Error('Invalid ML-KEM encrypted private key');
  }
  // The RSA-wrapped user-key copy was deleted outright: any legacy RSA
  // fields in the key set are rejected, never stored.
  if (encryptedUserKey || encryptedPublicKey || encryptedPrivateKey) {
    throw new Error('Invalid encrypted key set');
  }
  // deep25440 G1: the ML-KEM trio is all-or-none. A partial set (e.g.
  // blob without the wrapped secret key, or a public key with no
  // blob) can never unlock and only strands dead key material in
  // storage/sync; the real producer always writes all three. The
  // standalone public key must also be the blob's mlkemPk — a
  // mismatch means the stored pair does not belong together.
  const mlkemTrio = [mlkemPublicKey, mlkemEncryptedPrivateKey, mlkemEncryptedUserKey];
  const mlkemPresent = mlkemTrio.filter((value) => value !== null).length;
  if (mlkemPresent !== 0 && mlkemPresent !== 3) {
    throw new Error('Invalid ML-KEM key set');
  }
  if (mlkemPresent === 3) {
    let blobMlkemPk: unknown;
    try {
      blobMlkemPk = (JSON.parse(mlkemEncryptedUserKey as string) as Record<string, unknown>).mlkemPk;
    } catch {
      throw new Error('Invalid ML-KEM encrypted user key');
    }
    if (blobMlkemPk !== mlkemPublicKey) {
      throw new Error('ML-KEM public key does not match encrypted user key');
    }
  }
  return {
    encryptedUserKey,
    encryptedPublicKey,
    encryptedPrivateKey,
    encryptedDirectUserKey,
    mlkemPublicKey,
    mlkemEncryptedPrivateKey,
    mlkemEncryptedUserKey,
  };
}

// deep55440 J3: challenge-cap 429s carry Retry-After. In-flight
// challenges expire within their scope TTL (5-17 min) and the cap
// evicts oldest-first, so a short conservative hint is honest.
// (errorResponse grows an optional-headers parameter in batch7;
// setting the header on the built response is equivalent today.)
function challengeTooManyResponse(): Response {
  const response = errorResponse(
    'Too many passkey challenges in flight. Try again shortly.', 429);
  response.headers.set('Retry-After', '60');
  return response;
}

async function saveChallenge(
  storage: StorageService,
  scope: AccountPasskeyChallengeScope,
  challenge: string,
  userId: string | null,
  factorState?: string | null
): Promise<boolean> {
  const now = Date.now();
  return storage.saveAccountPasskeyChallenge({
    challengeHash: await sha256Base64Url(challenge),
    scope,
    userId,
    expiresAt: now + accountPasskeyTokenTtlMs(scope),
    usedAt: null,
    createdAt: now,
    factorState: factorState ?? null,
  });
}

// deep55440 J2: a login-passkey create / key-set update changes
// what sync must carry (PRF decryption options), so bump the user
// revision or cached sync bodies keep serving the old key set.
// The credential write already committed; a bump failure warns
// instead of reporting the committed change as failed.
async function bumpRevisionAfterLoginPasskeyChange(
  storage: StorageService,
  userId: string
): Promise<void> {
  try {
    await storage.updateRevisionDate(userId);
  } catch (error) {
    console.warn('Login passkey change committed but revision bump failed', {
      userId,
      error: error instanceof Error ? error.message : String(error),
    });
  }
}

export async function handleGetAccountPasskeyAssertionOptions(request: Request, env: Env): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const { rpId } = getAccountPasskeyRpConfig(request, env);
  const options = await generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: [],
    userVerification: 'required',
    timeout: 60000,
  });
  if (!await saveChallenge(storage, 'Authentication', options.challenge, null)) {
    return challengeTooManyResponse();
  }
  const token = await createAccountPasskeyToken(env, {
    scope: 'Authentication',
    challenge: options.challenge,
    userId: null,
    rpId,
  });
  return jsonResponse({ options, token, object: 'webAuthnLoginAssertionOptions', Object: 'webAuthnLoginAssertionOptions' });
}

export async function assertAccountPasskeyCredential(
  request: Request,
  env: Env,
  storage: StorageService,
  input: {
    token: string;
    deviceResponse: unknown;
    scope: 'Authentication' | 'UpdateKeySet';
    expectedUserId?: string | null;
  }
): Promise<{ user: User; credential: AccountPasskeyCredential }> {
  const payload = await verifyAccountPasskeyToken(env, input.token, input.scope);
  if (!payload) {
    throw new Error('Passkey challenge token is invalid or expired');
  }
  if (input.expectedUserId !== undefined && payload.userId !== input.expectedUserId) {
    throw new Error('Passkey challenge token does not match this user');
  }

  const response = normalizeAuthenticationResponse(input.deviceResponse);
  if (!response) {
    throw new Error('Invalid passkey assertion response');
  }

  const challengeHash = await sha256Base64Url(payload.challenge);
  const peeked = await storage.peekAccountPasskeyChallenge(
    challengeHash,
    input.scope,
    payload.userId,
    Date.now()
  );
  if (!peeked) {
    throw new Error('Passkey challenge has expired or was already used');
  }

  const credential = await storage.getAccountPasskeyCredentialByCredentialId(response.rawId);
  if (!credential) {
    throw new Error('Passkey is not registered for this server');
  }
  if (payload.userId && credential.userId !== payload.userId) {
    throw new Error('Passkey does not belong to this user');
  }
  if (credential.purpose !== 'login') {
    throw new Error('Passkey is not registered for login');
  }

  const userHandleUserId = userHandleToUserId(response.response.userHandle);
  const resolvedUserId = payload.userId || userHandleUserId || credential.userId;
  if (!resolvedUserId || resolvedUserId !== credential.userId) {
    throw new Error('Passkey user handle does not match this credential');
  }

  const user = await storage.getUserById(resolvedUserId);
  if (!user || user.status !== 'active') {
    throw new Error('Passkey user is not available');
  }

  const { origins } = getAccountPasskeyRpConfig(request, env);
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: payload.challenge,
    expectedOrigin: origins,
    expectedRPID: payload.rpId,
    credential: toSimpleWebAuthnCredential(credential),
    requireUserVerification: true,
    advancedFIDOConfig: { userVerification: 'required' },
  });
  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    throw new Error('Passkey assertion could not be verified');
  }
  // deep840 A10: consume only after successful verification.
  if (!await storage.consumeAccountPasskeyChallenge(challengeHash, input.scope, payload.userId, Date.now())) {
    throw new Error('Passkey challenge has expired or was already used');
  }

  await storage.updateAccountPasskeyCounter(
    credential.userId,
    credential.credentialId,
    verification.authenticationInfo.newCounter,
    new Date().toISOString()
  );
  credential.counter = verification.authenticationInfo.newCounter;
  return { user, credential };
}

export async function handleGetAccountPasskeyCredentials(_request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const credentials = await storage.getAccountPasskeyCredentialsByUserId(userId);
  const data = credentials.map(credential => accountPasskeyCredentialToResponse(credential));
  return jsonResponse({
    data,
    Data: data,
    object: 'list',
    Object: 'list',
    continuationToken: null,
    ContinuationToken: null,
  });
}

export async function buildTwoFactorPasskeyAssertionOptions(
  request: Request,
  env: Env,
  storage: StorageService,
  user: User,
  preloadedCredentials?: AccountPasskeyCredential[]
): Promise<Record<string, unknown> | null> {
  // Login already fetched these in its lookup batch; re-querying
  // would add a remote-D1 round trip to every 2FA challenge.
  const credentials = preloadedCredentials
    ?? await storage.getAccountPasskeyCredentialsByUserId(user.id, 'twoFactor');
  if (!credentials.length) return null;

  const { rpId } = getAccountPasskeyRpConfig(request, env);
  const options = await generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: credentials.map((credential) => ({
      id: credential.credentialId,
      transports: (credential.transports || undefined) as any,
    })),
    // Passkey 2FA requires user verification (PIN/biometric), not a
    // bare touch: a stolen authenticator alone must not pass 2FA.
    userVerification: 'required',
    timeout: 60000,
  });
  if (!await saveChallenge(storage, 'TwoFactorAuthentication', options.challenge, user.id)) {
    return null;
  }
  return options as unknown as Record<string, unknown>;
}

export async function assertTwoFactorPasskeyCredential(
  request: Request,
  env: Env,
  storage: StorageService,
  user: User,
  deviceResponse: unknown
): Promise<AccountPasskeyCredential> {
  const response = normalizeAuthenticationResponse(deviceResponse);
  if (!response) {
    throw new Error('Invalid passkey assertion response');
  }

  const credential = await storage.getAccountPasskeyCredentialByCredentialId(response.rawId);
  if (!credential || credential.userId !== user.id || credential.purpose !== 'twoFactor') {
    throw new Error('Passkey is not registered for two-step login');
  }

  const challenge = readAuthenticationChallenge(response);
  if (!challenge) {
    throw new Error('Passkey assertion challenge is missing');
  }
  const challengeHash = await sha256Base64Url(challenge);
  const peeked = await storage.peekAccountPasskeyChallenge(
    challengeHash,
    'TwoFactorAuthentication',
    user.id,
    Date.now()
  );
  if (!peeked) {
    throw new Error('Passkey challenge has expired or was already used');
  }

  const { origins, rpId } = getAccountPasskeyRpConfig(request, env);
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: origins,
    expectedRPID: rpId,
    credential: toSimpleWebAuthnCredential(credential),
    requireUserVerification: true,
    advancedFIDOConfig: { userVerification: 'required' },
  });
  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    throw new Error('Passkey assertion could not be verified');
  }
  if (!await storage.consumeAccountPasskeyChallenge(challengeHash, 'TwoFactorAuthentication', user.id, Date.now())) {
    throw new Error('Passkey challenge has expired or was already used');
  }

  await storage.updateAccountPasskeyCounter(
    credential.userId,
    credential.credentialId,
    verification.authenticationInfo.newCounter,
    new Date().toISOString()
  );
  credential.counter = verification.authenticationInfo.newCounter;
  return credential;
}

export async function handleGetTwoFactorWebAuthn(request: Request, env: Env, userId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);
  if (!(await verifyUserSecret(env, user, body))) {
    return errorResponse('User verification failed.', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const credentials = await storage.getAccountPasskeyCredentialsByUserId(userId, 'twoFactor');
  return jsonResponse(twoFactorWebAuthnResponse(credentials));
}

export async function handleGetTwoFactorWebAuthnChallenge(request: Request, env: Env, userId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);
  if (!(await verifyUserSecret(env, user, body))) {
    return errorResponse('User verification failed.', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const credentials = await storage.getAccountPasskeyCredentialsByUserId(userId, 'twoFactor');
  if (credentials.length >= MAX_TWO_FACTOR_PASSKEYS) {
    return errorResponse('Maximum WebAuthn credential count reached.', 400);
  }
  // Adding a 2FA passkey while a factor already exists needs proof of
  // that factor. Enforced here, at challenge issuance, and re-checked at
  // completion against the factor state bound into the challenge.
  // First factor is not blocked.
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }

  const { rpId, rpName } = getAccountPasskeyRpConfig(request, env);
  const options = await generateRegistrationOptions({
    rpID: rpId,
    rpName,
    userID: Uint8Array.from(userIdToWebAuthnUserId(user.id)),
    userName: user.email,
    userDisplayName: user.name || user.email,
    attestationType: 'none',
      // deep1440: Ed25519/ES256 only; no RS256 (-257) passkeys.
      supportedAlgorithmIDs: [-8, -7],
    timeout: 60000,
    excludeCredentials: credentials.map((credential) => ({
      id: credential.credentialId,
      transports: (credential.transports || undefined) as any,
    })),
    authenticatorSelection: {
      residentKey: 'discouraged',
      requireResidentKey: false,
      userVerification: 'required',
    },
  });
  if (!await saveChallenge(storage, 'TwoFactorCreate', options.challenge, userId, await twoFactorStateFingerprint(storage, user, env.JWT_SECRET))) {
    return attachRotatedRecoveryCode(challengeTooManyResponse(), stepUpResult);
  }
  return attachRotatedRecoveryCode(jsonResponse(options), stepUpResult);
}

// Step-up is proven at challenge issuance and re-checked at completion
// against the factor state bound into the challenge. Any change to
// that state during the challenge window (factor enrolled/replaced/
// removed, recovery code rotated, security stamp rotated by a
// password change) fails the registration outright and the user
// restarts — the same rule as login-passkey registration. Without it, a
// challenge issued while no factor existed completed on the
// no-factor step-up pass even after the owner changed the master
// password, planting an attacker 2FA passkey (and minting its
// recovery code) under the new stamp.
export async function handlePutTwoFactorWebAuthn(request: Request, env: Env, userId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);
  if (!(await verifyUserSecret(env, user, body))) {
    return errorResponse('User verification failed.', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const currentCount = await storage.countAccountPasskeyCredentialsByUserId(userId, 'twoFactor');
  if (currentCount >= MAX_TWO_FACTOR_PASSKEYS) {
    return errorResponse('Maximum WebAuthn credential count reached.', 400);
  }

  const registrationResponse = normalizeRegistrationResponse(body.deviceResponse);
  if (!registrationResponse) {
    return errorResponse('Invalid passkey registration response', 400);
  }
  const challenge = readRegistrationChallenge(registrationResponse);
  if (!challenge) {
    return errorResponse('Passkey challenge is missing', 400);
  }
  const challengeHash = await sha256Base64Url(challenge);
  const consumed = await storage.peekAccountPasskeyChallenge(
    challengeHash,
    'TwoFactorCreate',
    userId,
    Date.now()
  );
  if (!consumed) {
    return errorResponse('Passkey challenge has expired or was already used', 400);
  }
  // deep1080: every validation that can fail runs BEFORE step-up, so
  // a malformed/duplicate registration never burns a one-time code.
  const { origins, rpId } = getAccountPasskeyRpConfig(request, env);
  let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
  try {
    verification = await verifyRegistrationResponse({
      response: registrationResponse,
      expectedChallenge: challenge,
      expectedOrigin: origins,
      expectedRPID: rpId,
      requireUserPresence: true,
      requireUserVerification: true,
      supportedAlgorithmIDs: [-8, -7],
    });
  } catch {
    return errorResponse('Passkey registration could not be verified', 400);
  }
  if (!verification.verified) {
    return errorResponse('Passkey registration could not be verified', 400);
  }
  const existing = await storage.getAccountPasskeyCredentialByCredentialId(verification.registrationInfo.credential.id);
  if (existing) {
    return errorResponse('Passkey is already registered', 409);
  }
  const freshUser = await storage.getUserById(userId);
  if (!freshUser || freshUser.status !== 'active') {
    return errorResponse('Passkey challenge has expired or was already used', 400);
  }
  // Anchor completion to the account/factor state the challenge was
  // issued against (the fingerprint binds the security stamp, factor
  // secrets and enrolled 2FA passkeys): a password change or factor
  // change during the window must not let this in-flight request
  // plant a 2FA passkey on the old proof. Mirrors the login-passkey
  // completion check; unknown (pre-upgrade) state keeps the recheck
  // path below. Runs before step-up so a doomed completion never
  // burns a one-time code.
  if (consumed.factorState) {
    let currentFingerprint: string | null = null;
    try {
      currentFingerprint = await twoFactorStateFingerprint(storage, freshUser, env.JWT_SECRET);
    } catch { /* fail closed below */ }
    if (currentFingerprint !== consumed.factorState) {
      return errorResponse('Account security settings changed during passkey setup. Start passkey registration again.', 400);
    }
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyPasskeyRegistrationStepUpRecheck(env, storage, freshUser, body, consumed.factorState, stepUpResult)) {
    return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }
  if (!await storage.consumeAccountPasskeyChallenge(challengeHash, 'TwoFactorCreate', userId, Date.now())) {
    return attachRotatedRecoveryCode(errorResponse('Passkey challenge has expired or was already used', 400), stepUpResult);
  }

  const now = new Date().toISOString();
  const transports = normalizeTransports(registrationResponse.response.transports);
  // Mutate freshUser, not the pre-step-up `user` snapshot: a recovery-code
  // rotation was saved through freshUser, so saving the stale object would
  // CAS-conflict (and, absent CAS, resurrect the presented code).
  // First-factor enrollment always mints a fresh recovery code: a code
  // left on a factor-less account (e.g. minted by an older recovery
  // flow) must never be inherited by the factor being enrolled now,
  // however long it lingered or wherever it was shown. With a factor
  // already enrolled the existing code stands (minting only if somehow
  // missing). The minted code rides the step-up sink so the response
  // header surfaces it; it can also be re-read via the recovery-code
  // endpoint under master-password + step-up proof.
  const hadFactorBefore = isTotpEnabled(freshUser.totpSecret)
    || isYubiKeyEnabled(freshUser)
    || await storage.countAccountPasskeyCredentialsByUserId(userId, 'twoFactor') > 0;
  if (!hadFactorBefore || !freshUser.totpRecoveryCode) {
    freshUser.totpRecoveryCode = createRecoveryCode();
    stepUpResult.newRecoveryCode = freshUser.totpRecoveryCode;
  }
  freshUser.securityStamp = generateUUID();
  freshUser.apiKey = null;
  freshUser.updatedAt = now;
  // Rotate the stamp (CAS save) before inserting the credential row: a
  // write conflict then leaves no planted factor behind, and if the insert
  // fails the account is merely signed out everywhere (fail-closed) with
  // no half-enrolled factor.
  await storage.saveUser(freshUser);
  // deep1800: record the minted code for the router error path only
  // once it is persisted; recording before saveUser could surface a
  // code that was never stored when the CAS save failed.
  if (stepUpResult.newRecoveryCode) recordMintedRecoveryCode(stepUpResult.newRecoveryCode);
  let savedTwoFactorPasskey: boolean;
  try {
    savedTwoFactorPasskey = await storage.saveAccountPasskeyCredential({
      id: generateUUID(),
      userId,
      purpose: 'twoFactor',
      name: normalizeAccountPasskeyName(body.name || `Passkey ${currentCount + 1}`),
      publicKey: bytesToBase64Url(verification.registrationInfo.credential.publicKey),
      credentialId: verification.registrationInfo.credential.id,
      counter: verification.registrationInfo.credential.counter,
      type: verification.registrationInfo.credentialType || 'public-key',
      aaGuid: verification.registrationInfo.aaguid || null,
      transports,
      encryptedUserKey: null,
      encryptedPublicKey: null,
      encryptedPrivateKey: null,
      encryptedDirectUserKey: null,
      supportsPrf: false,
      createdAt: now,
      updatedAt: now,
      // deep3120: same stamp guard as login-passkey registration —
      // a concurrent factor change / recovery between the CAS save
      // above and this insert must not leave a planted 2FA factor.
      expectedSecurityStamp: freshUser.securityStamp,
    });
  } catch (error) {
    if (isPasskeyCredentialUniqueViolation(error)) {
      return attachRotatedRecoveryCode(errorResponse('Passkey is already registered', 409), stepUpResult);
    }
    throw error;
  }
  if (!savedTwoFactorPasskey) {
    // deep3120: false is cap, duplicate, or the stamp guard above —
    // distinguish instead of always blaming the cap. Nothing was
    // planted in any case; the stamp already rotated (fail-closed).
    const duplicate = await storage.getAccountPasskeyCredentialByCredentialId(
      verification.registrationInfo.credential.id).catch(() => null);
    if (duplicate) {
      return attachRotatedRecoveryCode(errorResponse('Passkey is already registered', 409), stepUpResult);
    }
    const count = await storage.countAccountPasskeyCredentialsByUserId(userId, 'twoFactor').catch(() => 0);
    if (count >= MAX_TWO_FACTOR_PASSKEYS) {
      return attachRotatedRecoveryCode(
        errorResponse('Maximum WebAuthn credential count reached.', 400), stepUpResult);
    }
    return attachRotatedRecoveryCode(
      errorResponse('Account changed concurrently; retry', 409), stepUpResult);
  }

  await storage.deleteRefreshTokensByUserId(userId);
  await storage.deleteTrustedTwoFactorTokensByUserId(userId);
  notifyUserLogout(env, userId);

  await safeWriteAuditEvent(env, {
    actorUserId: userId,
    action: 'account.webauthn_2fa.enable',
    category: 'security',
    level: 'security',
    targetType: 'accountPasskey',
    targetId: null,
    metadata: auditRequestMetadata(request),
  });

  const credentials = await storage.getAccountPasskeyCredentialsByUserId(userId, 'twoFactor');
  return attachRotatedRecoveryCode(jsonResponse(twoFactorWebAuthnResponse(credentials)), stepUpResult);
}

export async function handleDeleteTwoFactorWebAuthn(request: Request, env: Env, userId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);
  if (!(await verifyUserSecret(env, user, body))) {
    return errorResponse('User verification failed.', 400);
  }

  const requestedId = parseStrictKeyId(body.id ?? body.Id);
  if (requestedId === null || requestedId <= 0) {
    return errorResponse('Invalid key id', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const credentials = await storage.getAccountPasskeyCredentialsByUserId(userId, 'twoFactor');
  // deep3240: deleting the sole WebAuthn credential is allowed when
  // another factor (TOTP/YubiKey) remains — step-up below still
  // proves that factor. Sole-factor deletion stays refused here;
  // the provider-disable endpoint owns that path (recovery-code
  // clearing included).
  if (credentials.length < 2
    && !isTotpEnabled(user.totpSecret) && !isYubiKeyEnabled(user)) {
    return errorResponse('Unable to delete WebAuthn credential.', 400);
  }
  const credential = credentials[requestedId - 1];
  if (!credential) {
    return errorResponse('Unable to delete WebAuthn credential.', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }
  // deep37440 A1: the index-based id is positional — a concurrent
  // add/delete during step-up shifts the list, and deleting by the
  // stale position would remove a different credential than the
  // one the user named. Re-read and require the same credential
  // still sits at the requested index.
  const freshCredentials = await storage.getAccountPasskeyCredentialsByUserId(userId, 'twoFactor');
  if (freshCredentials[requestedId - 1]?.id !== credential.id) {
    return attachRotatedRecoveryCode(
      errorResponse('WebAuthn credential list changed concurrently; retry', 409), stepUpResult);
  }
  if (freshCredentials.length < 2
    && !isTotpEnabled(user.totpSecret) && !isYubiKeyEnabled(user)) {
    return attachRotatedRecoveryCode(
      errorResponse('Unable to delete WebAuthn credential.', 400), stepUpResult);
  }

  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  // Rotate the stamp (CAS save) before deleting the credential row: a write
  // conflict leaves the factor fully intact instead of deleted-but-not-
  // revoked. Deletion is idempotent — a concurrent delete that already
  // removed the row still counts as success.
  await storage.saveUser(user);
  await storage.deleteAccountPasskeyCredential(userId, credential.id, 'twoFactor');
  await storage.deleteRefreshTokensByUserId(userId);
  await storage.deleteTrustedTwoFactorTokensByUserId(userId);
  notifyUserLogout(env, userId);

  await safeWriteAuditEvent(env, {
    actorUserId: userId,
    action: 'account.webauthn_2fa.delete',
    category: 'security',
    level: 'security',
    targetType: 'accountPasskey',
    targetId: credential.id,
    metadata: auditRequestMetadata(request),
  });

  return attachRotatedRecoveryCode(jsonResponse(twoFactorWebAuthnResponse(await storage.getAccountPasskeyCredentialsByUserId(userId, 'twoFactor'))), stepUpResult);
}

export async function handleGetAccountPasskeyAttestationOptions(request: Request, env: Env, userId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);

  let stage = 'verify_master_password';
  const stepUpResult: TwoFactorStepUpResult = {};
  try {
    if (!(await verifyUserSecret(env, user, body))) {
      return errorResponse('Master password verification failed', 400);
    }

    const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    stage = 'load_existing_credentials';
    const credentials = await storage.getAccountPasskeyCredentialsByUserId(userId);
    if (credentials.length >= MAX_ACCOUNT_PASSKEYS) {
      return errorResponse('Maximum passkey count reached', 400);
    }
    // Registering a login passkey while a second factor exists needs
    // proof of that factor: a planted login passkey would otherwise
    // bypass 2FA entirely. Enforced here, at attestation issuance, and
    // re-checked at completion against the factor state bound into the
    // challenge, so enrolling a factor during the window does not let a
    // pre-enrollment challenge plant a login passkey. No second factor
    // enrolled: not blocked.
    stage = 'verify_step_up';
    if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
      return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
    }

    const { rpId, rpName } = getAccountPasskeyRpConfig(request, env);
    stage = 'generate_options';
    const options = await generateRegistrationOptions({
      rpID: rpId,
      rpName,
      userID: Uint8Array.from(userIdToWebAuthnUserId(user.id)),
      userName: user.email,
      userDisplayName: user.name || user.email,
      attestationType: 'none',
      // deep1440: Ed25519/ES256 only; no RS256 (-257) passkeys.
      supportedAlgorithmIDs: [-8, -7],
      timeout: 60000,
      excludeCredentials: credentials.map((credential) => ({
        id: credential.credentialId,
        transports: (credential.transports || undefined) as any,
      })),
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'required',
      },
    });
    // deep115440 batch11: the only extension on account-passkey
    // options is the prf probe added here; nothing the options
    // generator (or a future caller) put there rides along.
    (options as any).extensions = { prf: {} };
    stage = 'save_challenge';
    if (!await saveChallenge(storage, 'CreateCredential', options.challenge, userId, await twoFactorStateFingerprint(storage, user, env.JWT_SECRET))) {
      return attachRotatedRecoveryCode(challengeTooManyResponse(), stepUpResult);
    }
    stage = 'create_token';
    const token = await createAccountPasskeyToken(env, {
      scope: 'CreateCredential',
      challenge: options.challenge,
      userId,
      rpId,
    });
    return attachRotatedRecoveryCode(jsonResponse({ options, token, object: 'webauthnCredentialCreateOptions', Object: 'webauthnCredentialCreateOptions' }), stepUpResult);
  } catch (error) {
    logAccountPasskeyHandlerError(stage, error, { userId });
    return attachRotatedRecoveryCode(errorResponse(`Passkey setup failed while ${passkeySetupStageMessage(stage)}`, 500), stepUpResult);
  }
}

export async function handleGetAccountPasskeyUpdateAssertionOptions(request: Request, env: Env, userId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);
  if (!(await verifyUserSecret(env, user, body))) {
    return errorResponse('Master password verification failed', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  let credentials = await storage.getAccountPasskeyCredentialsByUserId(userId);
  const requestedId = String(body.credentialId || body.id || '').trim();
  if (requestedId) {
    credentials = credentials.filter((credential) => credential.id === requestedId);
    if (!credentials.length) return errorResponse('Account passkey not found', 404);
  }
  if (!credentials.length) return errorResponse('No account passkeys registered', 404);

  const { rpId } = getAccountPasskeyRpConfig(request, env);
  const options = await generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: credentials.map((credential) => ({
      id: credential.credentialId,
      transports: (credential.transports || undefined) as any,
    })),
    userVerification: 'required',
    timeout: 60000,
  });
  if (!await saveChallenge(storage, 'UpdateKeySet', options.challenge, userId)) {
    return challengeTooManyResponse();
  }
  const token = await createAccountPasskeyToken(env, {
    scope: 'UpdateKeySet',
    challenge: options.challenge,
    userId,
    rpId,
  });
  return jsonResponse({ options, token, object: 'webAuthnLoginAssertionOptions', Object: 'webAuthnLoginAssertionOptions' });
}

// Step-up is proven at attestation issuance and re-checked here against
// the factor state bound into the challenge: a factor enrolled during
// the challenge window requires fresh proof in this body.
export async function handleCreateAccountPasskeyCredential(request: Request, env: Env, userId: string): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const payload = await verifyAccountPasskeyToken(env, String(body.token || ''), 'CreateCredential');
  if (!payload || payload.userId !== userId) {
    return errorResponse('Passkey challenge token is invalid or expired', 400);
  }

  const challengeHash = await sha256Base64Url(payload.challenge);
  const consumed = await storage.peekAccountPasskeyChallenge(challengeHash, 'CreateCredential', userId, Date.now());
  if (!consumed) {
    return errorResponse('Passkey challenge has expired or was already used', 400);
  }
  const freshUser = await storage.getUserById(userId);
  if (!freshUser) {
    return errorResponse('Passkey challenge token is invalid or expired', 400);
  }
  // deep1080: count/key-set/registration validation BEFORE step-up.
  const currentCount = await storage.countAccountPasskeyCredentialsByUserId(userId);
  if (currentCount >= MAX_ACCOUNT_PASSKEYS) {
    return errorResponse('Maximum passkey count reached', 400);
  }
  let prfKeySet: ReturnType<typeof readPrfKeySet>;
  try {
    prfKeySet = readPrfKeySet(body);
  } catch {
    return errorResponse('Invalid encrypted passkey key set', 400);
  }
  const registrationResponse = normalizeRegistrationResponse(body.deviceResponse);
  if (!registrationResponse) {
    return errorResponse('Invalid passkey registration response', 400);
  }
  const { origins } = getAccountPasskeyRpConfig(request, env);
  let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
  try {
    verification = await verifyRegistrationResponse({
      response: registrationResponse,
      expectedChallenge: payload.challenge,
      expectedOrigin: origins,
      expectedRPID: payload.rpId,
      requireUserPresence: true,
      requireUserVerification: true,
      supportedAlgorithmIDs: [-8, -7],
    });
  } catch {
    return errorResponse('Passkey registration could not be verified', 400);
  }
  if (!verification.verified) {
    return errorResponse('Passkey registration could not be verified', 400);
  }
  const existing = await storage.getAccountPasskeyCredentialByCredentialId(verification.registrationInfo.credential.id);
  if (existing) {
    return errorResponse('Passkey is already registered', 409);
  }
  // deep3240: a login passkey bypasses 2FA, so any factor-state
  // change since issuance fails the registration outright and the
  // user restarts (fresh issuance step-up) instead of completing
  // on a proof presented in this body. Unknown (pre-upgrade)
  // state keeps the recheck path below.
  if (consumed.factorState) {
    let currentFingerprint: string | null = null;
    try {
      currentFingerprint = await twoFactorStateFingerprint(storage, freshUser, env.JWT_SECRET);
    } catch { /* fail closed below */ }
    if (currentFingerprint !== consumed.factorState) {
      return errorResponse('Account security settings changed during passkey setup. Start passkey registration again.', 400);
    }
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyPasskeyRegistrationStepUpRecheck(env, storage, freshUser, body, consumed.factorState, stepUpResult)) {
    return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }
  if (!await storage.consumeAccountPasskeyChallenge(challengeHash, 'CreateCredential', userId, Date.now())) {
    return attachRotatedRecoveryCode(errorResponse('Passkey challenge has expired or was already used', 400), stepUpResult);
  }

  const now = new Date().toISOString();
  const supportsPrf = body.supportsPrf === true || !!(prfKeySet.encryptedDirectUserKey || prfKeySet.mlkemEncryptedUserKey);
  const transports = normalizeTransports(registrationResponse.response.transports);
  // deep2760: bind the INSERT to the account state step-up was
  // verified against — still active, security stamp unchanged.
  const credential: AccountPasskeyCredential & { expectedSecurityStamp: string } = {
    id: generateUUID(),
    userId,
    purpose: 'login',
    expectedSecurityStamp: freshUser.securityStamp,
    name: normalizeAccountPasskeyName(body.name),
    publicKey: bytesToBase64Url(verification.registrationInfo.credential.publicKey),
    credentialId: verification.registrationInfo.credential.id,
    counter: verification.registrationInfo.credential.counter,
    type: verification.registrationInfo.credentialType || 'public-key',
    aaGuid: verification.registrationInfo.aaguid || null,
    transports,
    encryptedUserKey: prfKeySet.encryptedUserKey,
    encryptedPublicKey: prfKeySet.encryptedPublicKey,
    encryptedPrivateKey: prfKeySet.encryptedPrivateKey,
    encryptedDirectUserKey: prfKeySet.encryptedDirectUserKey,
    mlkemPublicKey: prfKeySet.mlkemPublicKey,
    mlkemEncryptedPrivateKey: prfKeySet.mlkemEncryptedPrivateKey,
    mlkemEncryptedUserKey: prfKeySet.mlkemEncryptedUserKey,
    supportsPrf,
    createdAt: now,
    updatedAt: now,
  };

  let savedLoginPasskey = false;
  try {
    savedLoginPasskey = freshUser.status === 'active'
      && await storage.saveAccountPasskeyCredential(credential);
  } catch (error) {
    if (isPasskeyCredentialUniqueViolation(error)) {
      return attachRotatedRecoveryCode(errorResponse('Passkey is already registered', 409), stepUpResult);
    }
    throw error;
  }
  if (!savedLoginPasskey) {
    // deep2760: tell a lost account-state race apart from the cap.
    const currentUser = await storage.getUserById(userId).catch(() => null);
    if (!currentUser || currentUser.status !== 'active'
      || currentUser.securityStamp !== freshUser.securityStamp) {
      return attachRotatedRecoveryCode(
        errorResponse('Account state changed; retry passkey registration', 409), stepUpResult);
    }
    return attachRotatedRecoveryCode(
      errorResponse('Maximum passkey count reached', 400), stepUpResult);
  }
  await bumpRevisionAfterLoginPasskeyChange(storage, userId);
  await safeWriteAuditEvent(env, {
    actorUserId: userId,
    action: 'account.passkey.create',
    category: 'security',
    level: 'info',
    targetType: 'accountPasskey',
    targetId: credential.id,
    metadata: {
      prfStatus: accountPasskeyPrfStatus(credential),
      ...auditRequestMetadata(request),
    },
  });

  return attachRotatedRecoveryCode(jsonResponse(accountPasskeyCredentialToResponse(credential)), stepUpResult);
}

export async function handleUpdateAccountPasskeyEncryption(request: Request, env: Env, userId: string): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);

  let prfKeySet: ReturnType<typeof readPrfKeySet>;
  try {
    prfKeySet = readPrfKeySet(body);
  } catch {
    return errorResponse('Invalid encrypted passkey key set', 400);
  }
  if (!prfKeySet.encryptedDirectUserKey && !prfKeySet.mlkemEncryptedUserKey) {
    return errorResponse('Encrypted passkey key set is required', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  let assertion: Awaited<ReturnType<typeof assertAccountPasskeyCredential>>;
  try {
    assertion = await assertAccountPasskeyCredential(request, env, storage, {
      token: String(body.token || ''),
      deviceResponse: body.deviceResponse,
      scope: 'UpdateKeySet',
      expectedUserId: userId,
    });
  } catch {
    // deep31440: one message for every assertion failure — the
    // distinct internal reasons (token vs challenge vs unknown
    // credential vs user mismatch) were an oracle for probing
    // which stage a forged assertion reached.
    return errorResponse('Passkey assertion failed', 400);
  }

  // deep2520: re-read after the assertion (which bumps counter/
  // updated_at) and CAS the key-set write on that version; a
  // concurrent update/delete in between is a 409, not a silent
  // overwrite of the newer key set with this stale one.
  const currentCredential = await storage.getAccountPasskeyCredentialByCredentialId(
    assertion.credential.credentialId);
  if (!currentCredential || currentCredential.userId !== userId
    || currentCredential.purpose !== 'login') {
    return errorResponse('Passkey not found', 404);
  }
  // deep37440 A2: official Bitwarden only updates the PRF key set
  // of a credential registered with PRF support. Without this, a
  // non-PRF credential could be silently upgraded to carry key
  // material its authenticator never proved it can unwrap.
  if (!currentCredential.supportsPrf) {
    return errorResponse('Passkey does not support PRF encryption', 400);
  }
  const updated = await storage.updateAccountPasskeyEncryption(
    userId,
    assertion.credential.credentialId,
    prfKeySet.encryptedUserKey,
    prfKeySet.encryptedPublicKey,
    prfKeySet.encryptedPrivateKey,
    prfKeySet.encryptedDirectUserKey,
    prfKeySet.mlkemPublicKey,
    prfKeySet.mlkemEncryptedPrivateKey,
    prfKeySet.mlkemEncryptedUserKey,
    new Date().toISOString(),
    currentCredential.updatedAt
  );
  if (!updated) return errorResponse('Passkey was changed concurrently; retry', 409);

  await bumpRevisionAfterLoginPasskeyChange(storage, userId);
  await safeWriteAuditEvent(env, {
    actorUserId: userId,
    action: 'account.passkey.encryption.enable',
    category: 'security',
    level: 'info',
    targetType: 'accountPasskey',
    targetId: assertion.credential.id,
    metadata: auditRequestMetadata(request),
  });
  return jsonResponse({ success: true });
}

export async function handleDeleteAccountPasskeyCredential(request: Request, env: Env, userId: string, credentialId: string, user: User): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid request payload', 400);
  if (!(await verifyUserSecret(env, user, body))) {
    return errorResponse('Master password verification failed', 400);
  }
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // deep3120: idempotent delete is checked before step-up — an
  // already-removed credential is success and must not burn a
  // one-time code. Nothing to revoke in that case; the delete that
  // removed it already rotated the stamp.
  const existing = await storage.getAccountPasskeyCredentialById(userId, credentialId);
  if (!existing) {
    return jsonResponse({ success: true });
  }
  // deep5280: an existing credential of another purpose (e.g. a 2FA
  // passkey id passed to the login-passkey delete) is not an
  // already-removed login passkey — reporting success hid that the
  // named credential still exists and was not deleted here.
  if (existing.purpose !== 'login') {
    return errorResponse('Passkey not found', 404);
  }
  // Deleting a login passkey while a second factor exists needs proof of
  // that factor, not just the master password.
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedRecoveryCode(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult);
  }

  // Removing a login credential revokes existing sessions, aligned with
  // the 2FA-factor paths: rotate the security stamp (kills access tokens)
  // and clear refresh + trusted-device tokens, so a session established
  // through the deleted passkey cannot outlive it. The stamp rotation
  // (CAS save) goes first: a write conflict leaves the credential fully
  // intact instead of deleted-but-not-revoked, and the row deletion that
  // follows is idempotent.
  user.securityStamp = generateUUID();
  // deep2520: clear the API key too, as the 2FA-factor delete does;
  // a client_credentials key minted before the passkey removal must
  // not outlive the credential revocation.
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  await storage.deleteAccountPasskeyCredential(userId, credentialId);
  await storage.deleteRefreshTokensByUserId(userId);
  await storage.deleteTrustedTwoFactorTokensByUserId(userId);
  notifyUserLogout(env, userId);

  await safeWriteAuditEvent(env, {
    actorUserId: userId,
    action: 'account.passkey.delete',
    category: 'security',
    level: 'security',
    targetType: 'accountPasskey',
    targetId: credentialId,
    metadata: auditRequestMetadata(request),
  });
  return attachRotatedRecoveryCode(jsonResponse({ success: true }), stepUpResult);
}

export function buildAccountPasskeyTokenUserDecryptionOption(credential: AccountPasskeyCredential, bitkeyWeb: boolean) {
  return buildWebAuthnPrfOption(credential, bitkeyWeb);
}
