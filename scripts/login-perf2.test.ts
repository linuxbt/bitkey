import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

// Login took ~25s: retained budget failures taxed every correct
// login with the 5s progressive delay twice (challenge + TOTP), and
// init waiters parked 5s behind the claim. Delay must be paid on
// failure only, full success clears the budget, claim window short.
test('progressive delay is failure-only and success clears budget', () => {
  const identity = readFileSync('src/handlers/identity.ts', 'utf8');
  // Success clears both budgets in the final D1 batch (perf4).
  assert.ok(identity.includes('loginSuccessClearStatements(loginIdentifier, loginCheck.reservationKey, accountIdentifier)'));
  const invalidAt = identity.indexOf('if (!valid || !user || validateKdfConfig(user))');
  const delayAt = identity.indexOf('if (accountDelay) await accountDelay;', invalidAt);
  assert.ok(invalidAt >= 0 && delayAt > invalidAt, 'delay awaited inside failure branch');
  assert.equal(identity.split('if (accountDelay) await accountDelay;').length - 1, 2, 'failure + bad-2FA only');

  const auth = readFileSync('src/services/auth.ts', 'utf8');
  assert.ok(auth.includes('if (!valid && delayMs > 0)'));

  const stepUp = readFileSync('src/services/two-factor-step-up.ts', 'utf8');
  assert.ok(stepUp.indexOf('if (!verified)') < stepUp.indexOf('await new Promise((resolve) => setTimeout(resolve, delayMs))'));

  const index = readFileSync('src/index.ts', 'utf8');
  assert.ok(!index.includes('dbInitClaimedAt < 5_000'), 'claim window must stay short');
  assert.ok(index.includes('dbInitClaimedAt < 1_500'));
});
