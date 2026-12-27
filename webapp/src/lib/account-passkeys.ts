import { base64ToBytes, bytesToBase64, concatBytes, decryptBw, encodeXaesKey, encryptBw, hkdfExpand, parseXaesKey, toBufferSource } from './crypto';
import { t } from './i18n';
import type { AccountPasskeyPrfOption } from './types';
import { buildMlkemUserKeyBlob, unlockUserKeyWithMlkem } from './hybrid-kem-passkey';

const LOGIN_WITH_PRF_SALT = 'passwordless-login';
// HKDF context labels for PRF-derived keys. Different labels ensure keys
// derived for different purposes cannot be substituted for each other.
const PRF_KEY_CONTEXT = 'bitkey-passkey-prf';
const PRF_KEY_LABELS = {
  vaultUnlock: 'vault-unlock',
  backupEnc: 'backup-enc',
} as const;

export interface AccountPasskeyAssertion {
  token: string;
  deviceResponse: Record<string, unknown>;
  prfKey?: Uint8Array;
}

export interface PendingAccountPasskeyCredential {
  token: string;
  createOptions: PublicKeyCredentialCreationOptions;
  deviceResponse: PublicKeyCredential;
  request: Record<string, unknown>;
  supportsPrf: boolean;
  prfKey?: Uint8Array;
}

export interface AccountPasskeyPrfKeySet {
  encryptedDirectUserKey: string;
  mlkemPublicKey?: string;
  mlkemEncryptedPrivateKey?: string;
  mlkemEncryptedUserKey?: string;
}

export class AccountPasskeyPrfUnavailableError extends Error {
  constructor() {
    super(t('txt_account_passkey_direct_unlock_unavailable_error'));
    this.name = 'AccountPasskeyPrfUnavailableError';
  }
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return stripTrailingEquals(bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_'));
}

function base64UrlToBytes(value: string): Uint8Array {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4 || 4)) % 4);
  return base64ToBytes(padded);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return toBufferSource(bytes);
}

function cloneCreationOptions(options: any): PublicKeyCredentialCreationOptions {
  if (!options || typeof options !== 'object') throw new Error(t('txt_invalid_passkey_creation_options'));
  return {
    ...options,
    challenge: toArrayBuffer(base64UrlToBytes(options.challenge)),
    user: {
      ...options.user,
      id: toArrayBuffer(base64UrlToBytes(options.user?.id)),
    },
    excludeCredentials: Array.isArray(options.excludeCredentials)
      ? options.excludeCredentials.map((credential: any) => ({
          ...credential,
          id: toArrayBuffer(base64UrlToBytes(credential.id)),
        }))
      : undefined,
  };
}

function cloneRequestOptions(options: any): PublicKeyCredentialRequestOptions {
  if (!options || typeof options !== 'object') throw new Error(t('txt_invalid_passkey_assertion_options'));
  return {
    ...options,
    challenge: toArrayBuffer(base64UrlToBytes(options.challenge)),
    allowCredentials: Array.isArray(options.allowCredentials)
      ? options.allowCredentials.map((credential: any) => ({
          ...credential,
          id: toArrayBuffer(base64UrlToBytes(credential.id)),
        }))
      : options.allowCredentials,
  };
}

async function getLoginWithPrfSalt(): Promise<Uint8Array> {
  const hash = await crypto.subtle.digest('SHA-256', toBufferSource(new TextEncoder().encode(LOGIN_WITH_PRF_SALT)));
  return new Uint8Array(hash);
}

type PrfEvalInput = { first: Uint8Array };

function buildPrfExtension(salt: Uint8Array): Record<string, unknown> {
  const evalInput: PrfEvalInput = { first: salt };
  return {
    prf: {
      eval: evalInput,
    },
  };
}

function withPrfExtension(
  options: PublicKeyCredentialCreationOptions,
  salt: Uint8Array
): PublicKeyCredentialCreationOptions;
function withPrfExtension(
  options: PublicKeyCredentialRequestOptions,
  salt: Uint8Array
): PublicKeyCredentialRequestOptions;
function withPrfExtension(
  options: PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions,
  salt: Uint8Array
): PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions {
  // deep115440 batch11: only the PRF extension this client adds
  // itself reaches the authenticator. Server-supplied extensions
  // (largeBlob write/read, credBlob, ...) are stripped, not merged.
  return {
    ...options,
    extensions: buildPrfExtension(salt) as any,
  };
}

function withoutServerExtensions<T extends PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions>(
  options: T
): T {
  // deep115440 batch11: strip every server-supplied extension, not
  // just prf — the ceremony runs with no extensions, or with only
  // the client's own PRF added back by withPrfExtension.
  // deep117840 G2: the 2FA ceremonies below use this too, aligning
  // them with the account-passkey path.
  const { extensions: _extensions, ...rest } = options as any;
  return rest as T;
}

function readPrfFirstResult(credential: PublicKeyCredential): ArrayBuffer | undefined {
  const result = (credential.getClientExtensionResults() as any).prf?.results?.first;
  return result instanceof ArrayBuffer ? result : undefined;
}

async function getPublicKeyCredentialWithPrf(
  options: PublicKeyCredentialRequestOptions,
  salt: Uint8Array
): Promise<PublicKeyCredential> {
  const credential = await navigator.credentials.get({
    publicKey: withPrfExtension(options, salt),
  });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error(t('txt_no_passkey_selected'));
  }
  return credential;
}

// deep31440: a PRF output shorter than 32 bytes does not carry the
// entropy this wrap assumes; refuse it instead of HKDF-stretching a
// short secret into a vault-unlock key.
const MIN_PRF_OUTPUT_BYTES = 32;
// deep43440 H9: an over-long PRF output is not a real authenticator
// PRF result (32 bytes by spec); treat it as no PRF instead of
// HKDF-ing arbitrary-length material into an unlock key.
const MAX_PRF_OUTPUT_BYTES = 128;

async function prfOutputToKey(prfOutput: ArrayBuffer): Promise<Uint8Array | undefined> {
  if (!prfOutput || prfOutput.byteLength < MIN_PRF_OUTPUT_BYTES
      || prfOutput.byteLength > MAX_PRF_OUTPUT_BYTES) {
    return undefined;
  }
  const prf = new Uint8Array(prfOutput);
  let master: Uint8Array | null = null;
  let enc: Uint8Array | null = null;
  let kid: Uint8Array | null = null;
  try {
    // Derive purpose-specific subkeys via HKDF-SHA256 with domain-separated labels.
    // First derive a master key from the PRF output, then expand for each purpose.
    master = await hkdfExpand(prf, PRF_KEY_CONTEXT, 64);
    enc = await hkdfExpand(master, PRF_KEY_LABELS.vaultUnlock, 32);
    kid = await hkdfExpand(master, PRF_KEY_LABELS.backupEnc, 16);
    return concatBytes(enc, kid);
  } finally {
    prf.fill(0);
    master?.fill(0);
    enc?.fill(0);
    kid?.fill(0);
  }
}

function publicKeyCredentialBase(credential: PublicKeyCredential): Record<string, unknown> {
  return {
    id: credential.id,
    rawId: bytesToBase64Url(new Uint8Array(credential.rawId)),
    type: credential.type,
    extensions: {},
  };
}

function assertionRequest(credential: PublicKeyCredential): Record<string, unknown> {
  if (!(credential.response instanceof AuthenticatorAssertionResponse)) {
    throw new Error(t('txt_invalid_passkey_assertion_response'));
  }
  return {
    ...publicKeyCredentialBase(credential),
    response: {
      authenticatorData: bytesToBase64Url(new Uint8Array(credential.response.authenticatorData)),
      signature: bytesToBase64Url(new Uint8Array(credential.response.signature)),
      clientDataJSON: bytesToBase64Url(new Uint8Array(credential.response.clientDataJSON)),
      userHandle: credential.response.userHandle
        ? bytesToBase64Url(new Uint8Array(credential.response.userHandle))
        : undefined,
    },
  };
}

function attestationRequest(credential: PublicKeyCredential): Record<string, unknown> {
  if (!(credential.response instanceof AuthenticatorAttestationResponse)) {
    throw new Error(t('txt_invalid_passkey_registration_response'));
  }
  const transports = typeof credential.response.getTransports === 'function'
    ? credential.response.getTransports()
    : undefined;
  return {
    ...publicKeyCredentialBase(credential),
    response: {
      attestationObject: bytesToBase64Url(new Uint8Array(credential.response.attestationObject)),
      clientDataJson: bytesToBase64Url(new Uint8Array(credential.response.clientDataJSON)),
      transports,
    },
  };
}

export async function assertAccountPasskey(
  response: { options: unknown; token: string }
): Promise<AccountPasskeyAssertion> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error(t('txt_passkey_browser_not_supported'));
  }
  const nativeOptions = cloneRequestOptions(response.options);
  const credential = await getPublicKeyCredentialWithPrf(
    nativeOptions,
    await getLoginWithPrfSalt()
  );
  const prfResult = readPrfFirstResult(credential);
  return {
    token: response.token,
    deviceResponse: assertionRequest(credential),
    prfKey: prfResult ? await prfOutputToKey(prfResult) : undefined,
  };
}

export async function createAccountPasskeyCredential(
  response: { options: unknown; token: string },
  requestPrf: boolean = false
): Promise<PendingAccountPasskeyCredential> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error(t('txt_passkey_browser_not_supported'));
  }
  const nativeOptions = cloneCreationOptions(response.options);
  const noPrfOptions = withoutServerExtensions(nativeOptions);
  const createWithOptions = async (options: PublicKeyCredentialCreationOptions): Promise<PublicKeyCredential> => {
    const credential = await navigator.credentials.create({ publicKey: options });
    if (!(credential instanceof PublicKeyCredential)) {
      throw new Error(t('txt_no_passkey_created'));
    }
    return credential;
  };
  const prfSalt = requestPrf ? await getLoginWithPrfSalt() : null;
  const credential = await createWithOptions(
    prfSalt ? withPrfExtension(noPrfOptions, prfSalt) : noPrfOptions
  );
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error(t('txt_no_passkey_created'));
  }
  const prfResult = readPrfFirstResult(credential);
  const supportsPrf = (prfResult !== undefined && prfResult.byteLength >= MIN_PRF_OUTPUT_BYTES
      && prfResult.byteLength <= MAX_PRF_OUTPUT_BYTES)
    || (credential.getClientExtensionResults() as any).prf?.enabled === true;
  return {
    token: response.token,
    createOptions: nativeOptions,
    deviceResponse: credential,
    request: attestationRequest(credential),
    supportsPrf,
    prfKey: prfResult ? await prfOutputToKey(prfResult) : undefined,
  };
}

export async function createTwoFactorPasskeyCredential(options: unknown): Promise<Record<string, unknown>> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error(t('txt_passkey_browser_not_supported'));
  }
  const credential = await navigator.credentials.create({ publicKey: withoutServerExtensions(cloneCreationOptions(options)) });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error(t('txt_no_passkey_created'));
  }
  return attestationRequest(credential);
}

export async function assertTwoFactorPasskey(options: unknown): Promise<string> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error(t('txt_passkey_browser_not_supported'));
  }
  const credential = await navigator.credentials.get({ publicKey: withoutServerExtensions(cloneRequestOptions(options)) });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error(t('txt_invalid_passkey_assertion_response'));
  }
  return JSON.stringify(assertionRequest(credential));
}

export async function buildAccountPasskeyPrfKeySet(
  pending: PendingAccountPasskeyCredential,
  userKey: { symEncKey: string; symMacKey: string }
): Promise<AccountPasskeyPrfKeySet> {
  if (pending.prfKey) {
    return buildAccountPasskeyPrfKeySetFromPrfKey(pending.prfKey, userKey);
  }
  const rawId = new Uint8Array(pending.deviceResponse.rawId);
  const assertionOptions: PublicKeyCredentialRequestOptions = {
    challenge: pending.createOptions?.challenge!,
    rpId: pending.createOptions?.rp?.id,
    allowCredentials: [{ id: toArrayBuffer(rawId), type: 'public-key' }],
    timeout: pending.createOptions?.timeout,
    userVerification: pending.createOptions?.authenticatorSelection?.userVerification,
  };
  const assertion = await getPublicKeyCredentialWithPrf(
    assertionOptions,
    await getLoginWithPrfSalt()
  );
  const prfResult = readPrfFirstResult(assertion);
  const prfKey = prfResult ? await prfOutputToKey(prfResult) : undefined;
  if (!prfKey) {
    throw new AccountPasskeyPrfUnavailableError();
  }
  return buildAccountPasskeyPrfKeySetFromPrfKey(prfKey, userKey);
}

export async function buildAccountPasskeyPrfKeySetFromPrfKey(
  prfKey: Uint8Array,
  userKey: { symEncKey: string; symMacKey: string }
): Promise<AccountPasskeyPrfKeySet> {
  // deep43440 H9: prfOutputToKey always yields enc(32)+kid(16);
  // anything else sliced below would silently wrap under a
  // truncated/padded key.
  if (prfKey.length !== 48) throw new AccountPasskeyPrfUnavailableError();
  const userEnc = base64ToBytes(userKey.symEncKey);
  const userKid = base64ToBytes(userKey.symMacKey);
  const userKeyBytes = encodeXaesKey(userEnc, userKid);
  const prfEnc = prfKey.slice(0, 32);
  const prfKid = prfKey.slice(32, 48);
  try {
    // Two wraps, no RSA: the direct PRF/XAES wrap and the ML-KEM-1024 +
    // P-384 hybrid blob. The legacy RSA-OAEP copy was deleted outright.
    const encryptedDirectUserKey = await encryptBw(userKeyBytes, prfEnc, prfKid, 'coseKey');
    const mlkem = await buildMlkemUserKeyBlob(prfKey, userKeyBytes);
    return {
      encryptedDirectUserKey,
      ...mlkem,
    };
  } finally {
    // prfKey itself is caller-owned; only this function's copies go.
    userEnc.fill(0);
    userKid.fill(0);
    userKeyBytes.fill(0);
    prfEnc.fill(0);
    prfKid.fill(0);
  }
}

export async function unlockVaultKeyWithAccountPasskeyPrf(
  prfKey: Uint8Array,
  option: AccountPasskeyPrfOption
): Promise<{ symEncKey: string; symMacKey: string }> {
  if (prfKey.length !== 48) throw new AccountPasskeyPrfUnavailableError();
  const mlkemEncryptedUserKey = option.MlkemEncryptedUserKey || option.mlkemEncryptedUserKey;
  const mlkemEncryptedPrivateKey = option.MlkemEncryptedPrivateKey || option.mlkemEncryptedPrivateKey;
  if (mlkemEncryptedUserKey && mlkemEncryptedPrivateKey) {
    try {
      return await unlockUserKeyWithMlkem(prfKey, option);
    } catch {
      // Fall back to the direct PRF/XAES wrap.
    }
  }
  const encryptedDirectUserKey = option.BitkeyEncryptedUserKey || option.bitkeyEncryptedUserKey;
  if (!encryptedDirectUserKey) {
    throw new Error(t('txt_passkey_cannot_unlock_vault'));
  }
  const prfEnc = prfKey.slice(0, 32);
  const prfKid = prfKey.slice(32, 48);
  let userKeyBytes: Uint8Array | null = null;
  try {
    userKeyBytes = await decryptBw(encryptedDirectUserKey, prfEnc, prfKid, 'coseKey');
    const userKey = parseXaesKey(userKeyBytes);
    try {
      return {
        symEncKey: bytesToBase64(userKey.enc),
        symMacKey: bytesToBase64(userKey.kid),
      };
    } finally {
      userKey.enc.fill(0);
      userKey.kid.fill(0);
    }
  } finally {
    prfEnc.fill(0);
    prfKid.fill(0);
    userKeyBytes?.fill(0);
  }
}
