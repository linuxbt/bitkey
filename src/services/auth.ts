import { Env, JWTPayload, User } from '../types';
import { validateKdfConfig } from '../../shared/kdf';
import { verifyJWT, createJWT, createRefreshToken } from '../utils/jwt';
import { getRefreshTokenSlidingTtlMs, LIMITS } from '../config/limits';
import { StorageService } from './storage';
import { RateLimitService } from './ratelimit';
import { safeWriteAuditEventSampled } from './audit-events';
import {
  createPasswordVerifier,
  needsPasswordVerifierUpgrade,
  performDummyPasswordWork,
  verifyPasswordVerifier,
} from './password-verifier';

export interface VerifiedAccessContext {
  payload: JWTPayload;
  user: User;
}

export type RefreshAccessTokenFailureReason =
  | 'token_not_found_or_expired'
  | 'refresh_in_progress'
  | 'token_reused'
  | 'user_missing'
  | 'user_inactive'
  | 'security_stamp_mismatch'
  | 'device_missing'
  | 'device_session_mismatch'
  | 'device_banned';

export type RefreshAccessTokenResult =
  | { ok: true; accessToken: string; refreshToken: string; user: User; device: { identifier: string; sessionStamp: string } | null; expiresAt: number }
  | {
      ok: false;
      reason: RefreshAccessTokenFailureReason;
      userId?: string | null;
      deviceIdentifier?: string | null;
    };

export class AuthService {
  private storage: StorageService;

  constructor(private env: Env) {
    this.storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  }

  async hashPasswordServer(clientHash: string): Promise<string> {
    return createPasswordVerifier(clientHash);
  }

  async verifyPassword(inputHash: string, storedHash: string | null, email: string, userId?: string): Promise<boolean> {
    // deep13440: an authenticated check (userId present) that fails
    // or is budget-refused leaves a sampled audit trace at this one
    // choke point, covering every caller; reason only, never the
    // submitted value. The admin path additionally writes its own
    // admin.password.failed (sampled separately), so an admin
    // failure can land two rows in a window — accepted: the pair
    // distinguishes "admin action" from the generic proof failure,
    // and sampling bounds both. Unauthenticated callers (login,
    // public recovery) keep their own failure auditing.
    const auditFailure = async (reason: string): Promise<void> => {
      if (!userId) return;
      await safeWriteAuditEventSampled(this.env, {
        actorUserId: userId,
        action: 'auth.password.failed',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: userId,
        metadata: { reason },
      }, `auth.password.failed:${userId}`);
    };
    // deep1320: credential length cap at the single choke point, so
    // every master-password check rejects oversized input before any
    // hashing/KDF work. Real client hashes are ~44 chars.
    if (typeof inputHash !== 'string' || inputHash.length > 1024) {
      await auditFailure('invalid_input');
      return false;
    }
    // Authenticated master-password checks are a guessing oracle for a
    // stolen session, so they draw on a cross-IP per-account budget
    // (5 retained failures/hour) instead of a
    // separate 10-per-2-minutes bucket (300/hour). The bucket key
    // matches identity's accountRateLimitKey('password', email), but
    // the authenticated flag puts these attempts on their own row
    // (deep360 #33): unauthenticated login guessing can no longer
    // exhaust the budget and lock the owner out of step-up proof, and
    // vice versa. Reserve before hashing so simultaneous guesses are
    // bounded; success refunds only this attempt's reservation.
    // Callers without userId (login itself, public recovery) already
    // reserve their own budgets.
    const limiter = userId ? new RateLimitService(this.env.DB) : null;
    let budgetKey: string | null = null;
    let budgetWindowAnchor: number | undefined;
    if (limiter) {
      const subject = String(email || '').trim().toLowerCase() || 'unknown';
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`password:${subject}`));
      const subjectHash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
      budgetKey = `account:login:password:${subjectHash}`;
      let budget: Awaited<ReturnType<RateLimitService['reserveAccountLoginAttempt']>>;
      try {
        budget = await limiter.reserveAccountLoginAttempt(budgetKey, { authenticated: true });
      } catch {
        // deep23040: a limiter failure must fail closed in the same
        // shape as budget_exceeded (audit + false) — never a 500,
        // and never proceed to verify unbudgeted.
        await auditFailure('budget_exceeded');
        return false;
      }
      if (!budget.allowed) {
        await auditFailure('budget_exceeded');
        return false;
      }
      budgetWindowAnchor = budget.windowAnchor;
    }
    const valid = await verifyPasswordVerifier(inputHash, storedHash, email);
    if (!valid) await auditFailure('invalid_password');
    if (valid && limiter && budgetKey) {
      try {
        await limiter.refundAccountLoginAttempt(budgetKey, { authenticated: true, windowAnchor: budgetWindowAnchor });
      } catch {
        // Best-effort refund: a limiter failure must not turn a
        // correct password into a 500.
      }
    }
    return valid;
  }

  async performDummyPasswordWork(inputHash: string): Promise<void> {
    await performDummyPasswordWork(inputHash);
  }

  // Call only after a password login and all required second factors succeed.
  // Auth-request access codes are not password hashes and must never migrate rows.
  async upgradePasswordVerifier(user: User, inputHash: string): Promise<void> {
    if (!needsPasswordVerifierUpgrade(user.masterPasswordHash)) return;
    try {
      const upgraded = await this.hashPasswordServer(inputHash);
      if (await this.storage.upgradePasswordVerifier(user.id, user.masterPasswordHash, user.securityStamp, upgraded)) {
        user.masterPasswordHash = upgraded;
      }
    } catch {
      // Opportunistic migration must not prevent an existing user from logging in.
      // Retry at the next fully authenticated password login; never log credentials.
      console.warn('Password verifier upgrade deferred');
    }
  }

  // Generate access token
  async generateAccessToken(user: User, device?: { identifier: string; sessionStamp: string } | null): Promise<string> {
    return createJWT(
      {
        sub: user.id,
        email: user.email,
        name: user.name,
        sstamp: user.securityStamp,
        ...(device?.identifier ? { did: device.identifier, dstamp: device.sessionStamp } : {}),
      },
      this.env.JWT_SECRET
    );
  }

  // Generate refresh token
  async generateRefreshToken(
    user: User,
    device?: { identifier: string; sessionStamp: string } | null,
    clientType: string = 'other'
  ): Promise<string> {
    const { token, statement } = await this.prepareRefreshToken(user, device, clientType);
    await statement.run();
    return token;
  }

  // Token + insert statement, so login can ride the insert in its
  // final D1 batch (one round trip for device + clears + refresh).
  async prepareRefreshToken(
    user: User,
    device?: { identifier: string; sessionStamp: string } | null,
    clientType: string = 'other'
  ): Promise<{ token: string; statement: D1PreparedStatement }> {
    const token = createRefreshToken();
    const now = Date.now();
    const statement = await this.storage.refreshTokenStatement(
      token,
      user.id,
      now + getRefreshTokenSlidingTtlMs(clientType),
      device?.identifier ?? null,
      device?.sessionStamp ?? null,
      user.securityStamp,
      clientType,
      now + LIMITS.auth.refreshTokenAbsoluteTtlMs
    );
    return { token, statement };
  }

  async verifyAccessTokenWithUser(authHeader: string | null): Promise<VerifiedAccessContext | null> {
    if (!authHeader) return null;

    const parts = authHeader.split(' ');
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
      return null;
    }

    const payload = await verifyJWT(parts[1], this.env.JWT_SECRET);
    if (!payload) return null;

    // Revocations can be written by another Worker isolate between requests.
    // User and device rows ride one D1 batch: every authenticated
    // request pays one round trip, not two separate queries.
    const { user, device } = await this.storage.getAuthContext(
      payload.sub,
      payload.did ? String(payload.did) : null
    );
    if (!user) return null;
    if (user.status !== 'active' || validateKdfConfig(user)) return null;

    if (payload.sstamp !== user.securityStamp) {
      return null;
    }

    if (payload.did) {
      if (!device) return null;
      // deep1680: a banned device loses access immediately, not only
      // at next login.
      if (device.banned) return null;
      if (!payload.dstamp || payload.dstamp !== device.sessionStamp) return null;
    }

    return { payload, user };
  }

  // Verify access token from Authorization header
  async verifyAccessToken(authHeader: string | null): Promise<JWTPayload | null> {
    const verified = await this.verifyAccessTokenWithUser(authHeader);
    return verified?.payload ?? null;
  }

  // Refresh access token
  async refreshAccessTokenDetailed(refreshToken: string): Promise<RefreshAccessTokenResult> {
    const record = await this.storage.getRefreshTokenRecord(refreshToken);
    if (!record?.userId) {
      const rejected = await this.storage.rejectSpentRefreshTokenDetailed(refreshToken);
      return { ok: false, reason: rejected.reason, userId: rejected.userId ?? undefined, deviceIdentifier: rejected.deviceIdentifier };
    }
    if (!record.securityStamp || !record.absoluteExpiresAt || record.absoluteExpiresAt <= Date.now() ||
        (record.deviceIdentifier && !record.deviceSessionStamp)) {
      await this.storage.deleteRefreshToken(refreshToken);
      return { ok: false, reason: 'token_not_found_or_expired' };
    }

    const user = await this.storage.getUserById(record.userId);
    if (!user) {
      await this.storage.deleteRefreshToken(refreshToken);
      return { ok: false, reason: 'user_missing', userId: record.userId, deviceIdentifier: record.deviceIdentifier };
    }
    if (user.status !== 'active' || validateKdfConfig(user)) {
      await this.storage.deleteRefreshToken(refreshToken);
      return { ok: false, reason: 'user_inactive', userId: user.id, deviceIdentifier: record.deviceIdentifier };
    }

    if (record.securityStamp && record.securityStamp !== user.securityStamp) {
      await this.storage.deleteRefreshToken(refreshToken);
      return { ok: false, reason: 'security_stamp_mismatch', userId: user.id, deviceIdentifier: record.deviceIdentifier };
    }

    let device: { identifier: string; sessionStamp: string } | null = null;
    if (record.deviceIdentifier) {
      const boundDevice = await this.storage.getDevice(user.id, record.deviceIdentifier);
      if (!boundDevice) {
        await this.storage.deleteRefreshToken(refreshToken);
        return { ok: false, reason: 'device_missing', userId: user.id, deviceIdentifier: record.deviceIdentifier };
      }
      if (boundDevice.banned) {
        await this.storage.deleteRefreshToken(refreshToken);
        return { ok: false, reason: 'device_banned', userId: user.id, deviceIdentifier: record.deviceIdentifier };
      }
      if (record.deviceSessionStamp && boundDevice.sessionStamp !== record.deviceSessionStamp) {
        await this.storage.deleteRefreshToken(refreshToken);
        return { ok: false, reason: 'device_session_mismatch', userId: user.id, deviceIdentifier: record.deviceIdentifier };
      }
      device = { identifier: boundDevice.deviceIdentifier, sessionStamp: boundDevice.sessionStamp };
    }

    const now = Date.now();
    const expiresAt = Math.min(
      now + getRefreshTokenSlidingTtlMs(record.clientType),
      record.absoluteExpiresAt
    );
    const accessToken = await this.generateAccessToken(user, device);
    const next = createRefreshToken();
    if (!await this.storage.rotateRefreshToken(refreshToken, next, expiresAt, now)) {
      const rejected = await this.storage.rejectSpentRefreshTokenDetailed(refreshToken);
      return { ok: false, reason: rejected.reason, userId: user.id, deviceIdentifier: record.deviceIdentifier };
    }
    return { ok: true, accessToken, refreshToken: next, user, device, expiresAt };
  }

  async refreshAccessToken(
    refreshToken: string
  ): Promise<Extract<RefreshAccessTokenResult, { ok: true }> | null> {
    const result = await this.refreshAccessTokenDetailed(refreshToken);
    return result.ok ? result : null;
  }
}
