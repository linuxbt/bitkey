import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

// Login took ~25s: retained budget failures taxed every correct
// login with a progressive delay, and init waiters parked behind
// the claim. The delay is removed (5/hour cap is the control);
// full success clears the budget, claim window short.
test('no progressive delay and success clears budget', () => {
  const identity = readFileSync('src/handlers/identity.ts', 'utf8');
  // Success clears both budgets in the final D1 batch (perf4).
  assert.ok(identity.includes('loginSuccessClearStatements(loginIdentifier, loginCheck.reservationKey, accountIdentifier'));
  assert.ok(!identity.includes('accountDelay'), 'no login delay plumbing');

  const auth = readFileSync('src/services/auth.ts', 'utf8');
  assert.ok(!auth.includes('delayMs'), 'no password-check delay plumbing');

  const stepUp = readFileSync('src/services/two-factor-step-up.ts', 'utf8');
  assert.ok(!stepUp.includes('delayMs'), 'no step-up delay plumbing');

  const index = readFileSync('src/index.ts', 'utf8');
  assert.ok(!index.includes('dbInitClaimedAt < 5_000'), 'claim window must stay short');
  assert.ok(index.includes('dbInitClaimedAt < 1_500'));
});
