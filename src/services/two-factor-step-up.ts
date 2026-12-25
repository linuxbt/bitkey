// @ts-ignore -- tsconfig types are Workers-only; node:async_hooks resolves
// at runtime in Node tests and in Workers under nodejs_compat.
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Env, User } from '../types';
import type { StorageService } from './storage';
import { RateLimitService } from './ratelimit';
import { writeAuditEvent } from './audit-events';
import { findMatchingTotpCounter, isTotpEnabled } from '../utils/totp';
import { createRecoveryCode, recoveryCodeEquals } from '../utils/recovery-code';
import { isYubiKeyEnabled } from '../utils/yubico-otp';
import { LIMITS } from '../config/limits';

// Recovery-code step-up is one-time: a code presented as step-up proof is
// rotated immediately after it verifies, so a copy captured from one request
// (log, proxy, shoulder-surf) cannot be replayed for the next sensitive
// operation. Rotation only happens when the caller passes a result sink:
// the caller MUST surface sink.newRecoveryCode to the user (response field
// or the X-NodeWarden-New-Recovery-Code header via
// attachRotatedRecoveryCode). Rotating without surfacing the replacement
// would silently destroy the user's only recovery path, so rotation is
// opt-in per caller via the sink. Every handler that runs step-up
// (accounts, backup, admin, devices, domains, account-passkeys) wires it
// and attaches the header to success and failure responses alike.

export interface TwoFactorStepUpResult {
  /** Set when a recovery code was consumed and rotated; show it to the user. */
  newRecoveryCode?: string;
}

export const ROTATED_RECOVERY_CODE_HEADER = 'X-NodeWarden-New-Recovery-Code';

// Request-scoped tracking of a rotated recovery code, so a handler that
// throws AFTER step-up consumed the old code cannot lose the replacement
// in a generic 500: the router enters tracking at dispatch and its catch
// attaches the tracked code to the error response. Rotation records into
// both the caller's sink and, when present, this context. Without the
// router entering tracking this is inert and the per-handler sink/header
// remains the delivery path.
const rotatedCodeContext = new AsyncLocalStorage<TwoFactorStepUpResult>();

// NOTE: never use AsyncLocalStorage enterWith here — workerd (the
// Cloudflare Workers runtime) does not implement it and throws on every
// request, while Node tests pass. Always enter via .run() below.

// Record a freshly minted (not rotated) recovery code into the same
// tracking, for first-factor enrollment paths that surface the code via
// the response header: if a later step throws, the router catch can
// still deliver it instead of leaving a persisted code unsurfaced.
export function recordMintedRecoveryCode(code: string): void {
  const tracked = rotatedCodeContext.getStore();
  if (tracked) tracked.newRecoveryCode = code;
}

export function runWithRotatedRecoveryCodeTracking<T>(
  result: TwoFactorStepUpResult,
  fn: () => Promise<T>
): Promise<T> {
  return rotatedCodeContext.run(result, fn);
}

/** Attach a rotated recovery code to any response (JSON or binary). */
export function attachRotatedRecoveryCode(
  response: Response,
  result: TwoFactorStepUpResult | undefined
): Response {
  if (!result?.newRecoveryCode) return response;
  const headers = new Headers(response.headers);
  headers.set(ROTATED_RECOVERY_CODE_HEADER, result.newRecoveryCode);
  headers.set('Cache-Control', 'no-store');
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// Step-up for factor management: when a second factor already exists, the
// master password alone must not be enough to add/replace/delete a factor,
// disable one, or reveal the recovery code (a leaked master password +
// session could otherwise plant an attacker factor or strip 2FA). Require
// proof of the existing factor: a current TOTP code when TOTP is enrolled,
// otherwise the recovery code (YubiKey-only and passkey-only 2FA have no
// code to present in these request bodies). With no existing factor
// (first-time enable) there is nothing to step up from, so master-password
// verification stands alone. An account login passkey is not a second
// factor and does not trigger step-up on its own.
//
// Proof attempts reserve a slot in the cross-IP per-account budget (the same
// mechanism as failed logins, under a step-up-specific key) so the 6-digit
// code cannot be guessed online by rotating source IPs: progressive delay
// first, then a 5/hour cap (totpMaxAttemptsPerHour, same as the
// 5/hour master-password budget; recovery-code proof shares this row). Fail-closed (deep1200): if a
// verification step throws (factor lookup, TOTP consumption,
// fingerprint), the proof is refused rather than waved through on
// the remaining checks or surfaced as a generic 500. The budget
// reservation itself stays best-effort as before: the proof is
// still fully verified without it, the TOTP path still needs its
// DB-backed counter consumption, and refusing every sensitive
// operation because only the limiter tables are broken would lock
// the owner out for no practical guessing gain. Post-verification
// bookkeeping (refund, audit) is likewise best-effort, because
// failing there would burn an already-consumed one-time code.

function readBodyString(body: Record<string, unknown>, names: string[]): string {
  for (const name of names) {
    const value = body[name];
    // deep3240: an empty/whitespace earlier alias must not shadow a
    // valid later field (clients that always send currentTotpToken:''
    // plus recoveryCode could never step up).
    if (typeof value === 'string' && value.trim() !== '') return value;
  }
  return '';
}

async function stepUpBudgetKey(userId: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(userId));
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `account:stepup:${hex}`;
}

// Fingerprint of everything that counts as an existing second factor.
// Registration challenges bind this at issuance (after step-up proof) and
// completion compares it against the then-current state: if a factor was
// enrolled, replaced, or removed during the challenge window, the issuance
// proof no longer covers the current factor set. Only the hash is stored.
export async function twoFactorStateFingerprint(
  storage: StorageService,
  user: User,
  secret?: string
): Promise<string> {
  const twoFactorPasskeys = await storage.getAccountPasskeyCredentialsByUserId(user.id, 'twoFactor');
  const state = JSON.stringify([
    // deep2520: bind the security stamp too — a password change /
    // stamp rotation between challenge issuance and credential
    // insert must force fresh step-up proof, not plant a login
    // passkey under the new stamp on the old session's authority.
    user.securityStamp || '',
    user.totpSecret || '',
    user.totpRecoveryCode || '',
    user.yubikeyKey1 || '',
    user.yubikeyKey2 || '',
    user.yubikeyKey3 || '',
    user.yubikeyKey4 || '',
    user.yubikeyKey5 || '',
    user.yubikeyNfc ? 1 : 0,
    twoFactorPasskeys.map((credential) => credential.credentialId).sort(),
  ]);
  // deep1440: keyed HMAC, not a bare hash of factor secrets: the
  // fingerprint is stored in the challenge row and must not be an
  // offline oracle for the TOTP/recovery values it binds.
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(String(secret || '')),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const digest = await crypto.subtle.sign(
    'HMAC', key, new TextEncoder().encode(`bitkey:two-factor-state:v1:${state}`));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Completion-time re-check for passkey registration. Unchanged factor
// state: the issuance step-up proof stands (re-presenting the same TOTP
// code would fail replay consumption anyway). Changed or unknown
// (pre-upgrade challenge) state: require fresh step-up proof against the
// current factor set in the completion body; with no factor enrolled
// verifyExistingTwoFactorStepUp passes, so first-factor registration and
// factor removal during the window are not blocked.
export async function verifyPasskeyRegistrationStepUpRecheck(
  env: Env,
  storage: StorageService,
  user: User,
  body: Record<string, unknown>,
  issuanceFactorState: string | null | undefined,
  result?: TwoFactorStepUpResult
): Promise<boolean> {
  try {
    if (issuanceFactorState) {
      const current = await twoFactorStateFingerprint(storage, user, env.JWT_SECRET);
      if (current === issuanceFactorState) return true;
    }
    return await verifyExistingTwoFactorStepUp(env, storage, user, body, result);
  } catch {
    // Fail closed (deep1200): a fingerprint/lookup error must not
    // turn into a pass or a generic 500 that callers might retry
    // around; refuse and let the user retry the whole operation.
    return false;
  }
}

/**
 * deep2160: reserve one slot of the same cross-IP per-account
 * step-up budget for a proof path that bypasses step-up itself
 * (legacy TOTP re-enable with the same secret: the presented token
 * is the only proof, so guessing it must draw on the same hourly
 * cap). Returns null when the limiter is unavailable (proof still
 * verified, matching step-up's best-effort reservation), otherwise
 * whether the attempt may proceed plus a success refund.
 */
export async function reserveStepUpProofBudget(
  env: Env,
  userId: string
): Promise<{ allowed: boolean; refund: () => Promise<void> } | null> {
  const rateLimit = new RateLimitService(env.DB);
  const budgetKey = await stepUpBudgetKey(userId);
  let budget: Awaited<ReturnType<RateLimitService['reserveAccountLoginAttempt']>>;
  try {
    budget = await rateLimit.reserveAccountLoginAttempt(budgetKey, { authenticated: true, maxAttempts: LIMITS.rateLimit.totpMaxAttemptsPerHour });
  } catch {
    return null;
  }
  return {
    allowed: budget.allowed,
    refund: async () => {
      try {
        await rateLimit.refundAccountLoginAttempt(budgetKey, {
          authenticated: true,
          windowAnchor: budget.windowAnchor,
        });
      } catch {
        // Limiter unavailable: the proof result still stands.
      }
    },
  };
}

export async function verifyExistingTwoFactorStepUp(
  env: Env,
  storage: StorageService,
  user: User,
  body: Record<string, unknown>,
  result?: TwoFactorStepUpResult
): Promise<boolean> {
  try {
    return await verifyExistingTwoFactorStepUpInner(env, storage, user, body, result);
  } catch {
    // Fail closed (deep1200): any verification-step error (factor
    // lookup, TOTP consumption, ...) refuses the proof. If a
    // recovery code was already rotated before the error, the
    // replacement is in the caller's sink/tracked context and
    // callers attach it to the refusal response, so it is not lost.
    return false;
  }
}

async function verifyExistingTwoFactorStepUpInner(
  env: Env,
  storage: StorageService,
  user: User,
  body: Record<string, unknown>,
  result?: TwoFactorStepUpResult
): Promise<boolean> {
  const totpEnabled = isTotpEnabled(user.totpSecret);
  const yubiKeyEnabled = isYubiKeyEnabled(user);
  const passkeyCount = totpEnabled || yubiKeyEnabled
    ? 0
    : await storage.countAccountPasskeyCredentialsByUserId(user.id, 'twoFactor');
  if (!totpEnabled && !yubiKeyEnabled && passkeyCount === 0) {
    return true;
  }

  const totpCode = totpEnabled
    ? readBodyString(body, [
      'currentTotpToken', 'CurrentTotpToken',
      'twoFactorToken', 'TwoFactorToken',
      'totpToken', 'TotpToken',
    ]).trim()
    : '';
  const recoveryCode = readBodyString(body, ['recoveryCode', 'RecoveryCode']);
  // deep4320: no proof presented at all is not a guess — refuse
  // without reserving budget or writing a failure audit, so an
  // empty-body probe (or a client that simply omits the fields)
  // cannot burn the owner's hourly step-up budget or flood the log.
  if (!totpCode && !recoveryCode.trim()) return false;

  const rateLimit = new RateLimitService(env.DB);
  const budgetKey = await stepUpBudgetKey(user.id);
  let reserved = false;
  let reservedWindowAnchor: number | undefined;
  let delayMs = 0;
  try {
    // Reserve before proof verification so concurrent guesses cannot
    // burst past the hourly cap before failures are recorded.
    // Authenticated row (deep360 #33): step-up proof attempts are
    // made with a live session, so unauthenticated guessing must not
    // be able to exhaust this budget and lock the owner out.
    const budget = await rateLimit.reserveAccountLoginAttempt(budgetKey, { authenticated: true, maxAttempts: LIMITS.rateLimit.totpMaxAttemptsPerHour });
    if (!budget.allowed) return false;
    reserved = true;
    reservedWindowAnchor = budget.windowAnchor;
    delayMs = budget.delayMs;
  } catch {
    // Limiter unavailable: fall through to proof verification
    // (see the fail-closed note above; the proof itself and its
    // DB-backed one-time consumption are never skipped).
  }

  let verified = false;
  if (totpEnabled) {
    // deep3240: cap candidate length before any TOTP work.
    if (totpCode && totpCode.length <= 64) {
      const matchedCounter = await findMatchingTotpCounter(user.totpSecret || '', totpCode);
      verified = matchedCounter != null
        && await storage.consumeTotpLoginCounter(user.id, matchedCounter);
    }
  }
  let verifiedViaRecoveryCode = false;
  if (!verified) {
    verifiedViaRecoveryCode = !!recoveryCode.trim()
      && recoveryCode.length <= 256
      && recoveryCodeEquals(recoveryCode, user.totpRecoveryCode);
    verified = verifiedViaRecoveryCode;
  }

  if (verified && verifiedViaRecoveryCode && result) {
    // One-time use: rotate before the protected operation runs so the
    // presented code is dead even if that operation later fails. The new
    // code is persisted first; only then is it handed to the caller sink.
    // A persistence failure fails the step-up closed rather than leaving
    // the presented code reusable.
    const previousCode = user.totpRecoveryCode;
    const nextCode = createRecoveryCode();
    user.totpRecoveryCode = nextCode;
    user.updatedAt = new Date().toISOString();
    try {
      await storage.saveUser(user);
    } catch {
      user.totpRecoveryCode = previousCode;
      // The proof was correct; only rotation persistence failed.
      // Refund this attempt's reservation (best-effort) so a correct
      // proof is not counted against the failure budget.
      if (reserved) {
        try {
          await rateLimit.refundAccountLoginAttempt(budgetKey, { authenticated: true, windowAnchor: reservedWindowAnchor });
        } catch {
          // Limiter unavailable: the refusal below still stands.
        }
      }
      return false;
    }
    result.newRecoveryCode = nextCode;
    const tracked = rotatedCodeContext.getStore();
    if (tracked) tracked.newRecoveryCode = nextCode;
    // The presented code is already dead and the replacement only exists
    // in the caller's sink from here on: an audit-write failure must not
    // throw past this point, or the router's generic 500 would drop the
    // sink and the new code would be lost with the old one already
    // consumed. Audit is best-effort once rotation has persisted.
    try {
      await writeAuditEvent(storage, {
        actorUserId: user.id,
        action: 'account.two_factor.recovery_code.rotated',
        category: 'security',
        level: 'security',
        targetType: 'user',
        targetId: user.id,
        metadata: { reason: 'step_up_one_time_use' },
      });
    } catch {
      // Best-effort: never lose a persisted rotation to an audit error.
    }
  }

  try {
    // Success refunds this attempt's reservation; failure keeps it
    // counted against the hourly cap.
    if (verified && reserved) {
      await rateLimit.refundAccountLoginAttempt(budgetKey, { authenticated: true, windowAnchor: reservedWindowAnchor });
    }
  } catch {
    // Limiter unavailable: the proof result above still stands.
  }
  if (!verified) {
    // Progressive delay is paid on failure only (guessing throttle);
    // a correct proof never waits out retained failures.
    if (delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
    // Audit every failed proof (bounded by the hourly budget above, so
    // this cannot become an unbounded D1-write amplifier; budget-exhausted
    // rejections return earlier and are not logged per attempt).
    // Best-effort for the same reason: an audit failure must turn a
    // refused proof into a 400, not a generic 500.
    try {
      await writeAuditEvent(storage, {
        actorUserId: user.id,
        action: 'account.two_factor.step_up.failed',
        category: 'security',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: { reason: 'proof_failed' },
      });
    } catch {
      // Best-effort audit; the refusal below still stands.
    }
  }
  return verified;
}
