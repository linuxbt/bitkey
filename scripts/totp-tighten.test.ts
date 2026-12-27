import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { LIMITS } from '../src/config/limits';
import { RateLimitService } from '../src/services/ratelimit';
import { findMatchingTotpCounter } from '../src/utils/totp';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// RFC 4226 public test vector "12345678901234567890". The base32
// form the verifier takes is derived from those bytes at runtime
// instead of written as a secret-shaped literal.
const SECRET_BYTES = new TextEncoder().encode('12345678901234567890');
function base32Encode(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}
const SECRET = base32Encode(SECRET_BYTES);
assert.match(SECRET, /^[A-Z2-7]{32}$/);

async function hotp(counter: number): Promise<string> {
  const counterBytes = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const key = await crypto.subtle.importKey(
    'raw', SECRET_BYTES, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary = ((signature[offset] & 0x7f) << 24)
    | ((signature[offset + 1] & 0xff) << 16)
    | ((signature[offset + 2] & 0xff) << 8)
    | (signature[offset + 3] & 0xff);
  return (binary % 1_000_000).toString().padStart(6, '0');
}

test('totp-tighten: current step ±1 verifies, ±2 refused', async () => {
  const counter = 1_000_000;
  const nowMs = counter * 30_000 + 15_000;
  assert.equal(await findMatchingTotpCounter(SECRET, await hotp(counter), nowMs), counter);
  assert.equal(await findMatchingTotpCounter(SECRET, await hotp(counter - 1), nowMs), counter - 1,
    'previous-step code accepted for clock drift');
  assert.equal(await findMatchingTotpCounter(SECRET, await hotp(counter + 1), nowMs), counter + 1,
    'next-step code accepted for clock drift');
  assert.equal(await findMatchingTotpCounter(SECRET, await hotp(counter - 2), nowMs), null,
    'two steps back refused');
  assert.equal(await findMatchingTotpCounter(SECRET, await hotp(counter + 2), nowMs), null,
    'two steps ahead refused');
});

function database() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const stmt = {
        bind(...args: any[]) { values = args; return stmt; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { results: sqlite.prepare(sql).all(...values) }; },
        async run() { return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
      };
      return stmt;
    },
  };
  return { sqlite, db };
}

test('totp-tighten: TOTP budget caps at 5/hour, master-password budget also 5', async (ctx) => {
  assert.equal(LIMITS.rateLimit.totpMaxAttemptsPerHour, 5);
  assert.equal(LIMITS.rateLimit.accountLoginMaxAttemptsPerHour, 5);
  const { sqlite, db } = database();
  ctx.after(() => sqlite.close());
  const limiter = new RateLimitService(db);
  const totp = await Promise.all(Array.from({ length: 15 }, () =>
    limiter.reserveAccountLoginAttempt('account:totp:test', {
      maxAttempts: LIMITS.rateLimit.totpMaxAttemptsPerHour,
    })));
  assert.equal(totp.filter((r) => r.allowed).length, 5);
  assert.equal(totp.filter((r) => !r.allowed).length, 10);
  // Success refunds exactly one TOTP slot.
  await limiter.refundAccountLoginAttempt('account:totp:test');
  assert.equal((await limiter.reserveAccountLoginAttempt('account:totp:test', {
    maxAttempts: LIMITS.rateLimit.totpMaxAttemptsPerHour,
  })).allowed, true);
  // The default (master-password) budget is a separate row at 5.
  const login = await Promise.all(Array.from({ length: 10 }, () =>
    limiter.reserveAccountLoginAttempt('account:login:test')));
  assert.equal(login.filter((r) => r.allowed).length, 5);
});

test('totp-tighten: login and step-up reserves use the TOTP cap', () => {
  const identity = read('src/handlers/identity.ts');
  const branch = identity.slice(identity.indexOf("normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_AUTHENTICATOR)"));
  assert.ok(branch.indexOf('account:totp:') >= 0
    && branch.indexOf('account:totp:') < branch.indexOf('findMatchingTotpCounter'),
  'login reserves the TOTP budget before verifying the code');
  assert.match(branch, /maxAttempts: LIMITS\.rateLimit\.totpMaxAttemptsPerHour/);
  const stepUp = read('src/services/two-factor-step-up.ts');
  assert.equal(
    stepUp.split('maxAttempts: LIMITS.rateLimit.totpMaxAttemptsPerHour').length - 1, 2,
    'step-up proof and reserveStepUpProofBudget both cap at the TOTP budget');
});
