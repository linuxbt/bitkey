import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('build/deploy stay fast; full gates live in CI', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.scripts['build:ci'], 'npm run build');
  for (const name of ['deploy:kv', 'deploy:local', 'deploy:demo']) {
    assert.doesNotMatch(pkg.scripts[name], /test:all|tsc|lockfile-registry|npm ci/);
    assert.match(pkg.scripts[name], /--lockfile/);
  }
  const ci = read('.github/workflows/security-extra.yml');
  assert.match(ci, /--lockfile-registry/);
  assert.match(ci, /npm run test:all/);
});

test('bootstrap stays readable under dummy-secret guard', () => {
  const router = read('src/router.ts');
  assert.match(router, /dummySecretName && method !== 'OPTIONS' && !\(method === 'GET'/);
});

test('first setup lands on register even before JWT_SECRET is set', () => {
  const appAuth = read('webapp/src/lib/app-auth.ts');
  assert.match(appAuth, /resolveUnauthenticatedPhase\(registrationInviteRequired, jwtWarning \? 'login'/);
  assert.match(appAuth, /phase: resolveUnauthenticatedPhase\(registrationInviteRequired, 'login'\)/);
  const app = read('webapp/src/App.tsx');
  assert.match(app, /manualAuthPhase && !boot\.session && \(boot\.phase === 'login'/);
  assert.match(app, /jwtWarning && phase !== 'register'/);
});
