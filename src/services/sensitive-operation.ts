import type { Env, User } from '../types';
import { AuthService } from './auth';
import type { StorageService } from './storage';
import {
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from './two-factor-step-up';
import { errorResponse } from '../utils/response';

// Destructive / protection-removing vault operations (permanent delete,
// attachment delete, changing an existing attachment's encrypted
// fileName/key, folder deletion single or bulk, removing an item's
// master-password reprompt, rewriting a cipher or Send key, revealing
// a Send's hidden creator email, Send deletion, moving a Send deletion
// date earlier, Send password/auth removal or change, re-enabling a
// Send or widening its access limits — higher/unlimited
// maxAccessCount, later or cleared expirationDate)
// require fresh proof on top of the session: the master password hash plus, when a
// second factor is enrolled, a step-up code (current TOTP or the one-time
// recovery code, rotated on use — callers must attach
// attachRotatedRecoveryCode to every response after this check).
//
// A stolen session alone must not be able to irreversibly destroy vault
// data, wipe folder organization, strip an item's reprompt gate,
// schedule a Send's destruction, strip a Send's password, un-hide its
// creator email, revive or widen a Send the owner had fenced in, or
// rewrite a cipher/Send/attachment key so stored content can no longer
// be decrypted under its recorded key. Round-tripping stored values
// unchanged, and tightening a Send's limits, stays session-only.
// Official Bitwarden clients cannot
// present this proof on these endpoints, so they are refused with
// guidance to use the Web Vault; login, sync, autofill, soft delete and
// ordinary edits are unaffected.

export interface SensitiveOperationWording {
  /** Sentence subject, e.g. "Permanent deletion". */
  action: string;
  /** Web Vault instruction, e.g. "permanently delete items from the trash". */
  webVaultHint: string;
}

function guidance(wording: SensitiveOperationWording, problem: string): string {
  return `${wording.action} ${problem}. Official Bitwarden clients cannot provide this proof; ` +
    `use the Web Vault to ${wording.webVaultHint}.`;
}

/** Parse a JSON object body; an absent/invalid body reads as {} (official
 * clients send no body on DELETE), which then fails the proof check with
 * guidance instead of a bare JSON error. */
export async function readOptionalJsonBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const body = await request.clone().json();
    return body && typeof body === 'object' && !Array.isArray(body)
      ? body as Record<string, unknown>
      : {};
  } catch {
    return {};
  }
}

/**
 * deep5040: proof (password verify + step-up, incl. online Yubico
 * checks) takes time; the actor row read before it can be stale by
 * the time the write lands — disabled, demoted, password-rotated
 * (stamp/hash moved) in between. Re-read after proof, before the
 * write, and refuse if the actor no longer matches the snapshot
 * the proof was verified against. Recovery-code rotation during
 * step-up does not move stamp/hash/role/status, so it never trips
 * this. Returns the fresh row, or null when stale/inactive.
 */
export async function freshActorAfterProof(
  storage: StorageService,
  snapshot: Pick<User, 'id' | 'status' | 'role' | 'securityStamp' | 'masterPasswordHash'>
): Promise<User | null> {
  // deep19440: primary-anchored re-read — a lagging replica would
  // hand back the pre-proof row and defeat the freshness check.
  const fresh = await storage.getUserById(snapshot.id, { primaryConsistent: true });
  if (!fresh || fresh.status !== 'active' || snapshot.status !== 'active') return null;
  if (fresh.role !== snapshot.role
    || fresh.securityStamp !== snapshot.securityStamp
    || fresh.masterPasswordHash !== snapshot.masterPasswordHash) return null;
  return fresh;
}

/**
 * Verify master-password + step-up proof from the request body
 * ({ masterPasswordHash, currentTotpToken? | recoveryCode? }).
 * Returns null when the proof passes, or the refusal Response.
 * Validate the target/state BEFORE calling this so a no-op or invalid
 * request never burns a one-time step-up code.
 */
export async function verifySensitiveOperationProof(
  env: Env,
  storage: StorageService,
  userId: string,
  body: Record<string, unknown>,
  wording: SensitiveOperationWording,
  stepUpResult: TwoFactorStepUpResult
): Promise<Response | null> {
  const rawHash = body?.masterPasswordHash ?? body?.MasterPasswordHash;
  const masterPasswordHash = typeof rawHash === 'string' ? rawHash.trim() : '';
  if (!masterPasswordHash) {
    return errorResponse(
      guidance(wording, 'requires master password and two-factor step-up verification'),
      400
    );
  }
  const user = await storage.getUserById(userId);
  if (!user || user.status !== 'active') return errorResponse('User not found', 404);
  if (!await new AuthService(env).verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id)) {
    return errorResponse(guidance(wording, 'requires a valid master password'), 400);
  }
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body ?? {}, stepUpResult)) {
    return errorResponse(
      guidance(wording, 'requires two-factor step-up verification (current TOTP code or recovery code)'),
      400
    );
  }
  if (!await freshActorAfterProof(storage, user)) {
    return errorResponse(guidance(wording, 'requires re-verification because the account changed during verification'), 409);
  }
  return null;
}
