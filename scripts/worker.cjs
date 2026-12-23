const { spawnSync } = require('node:child_process');
const path = require('node:path');

// deep1320: feature-flag values are exactly '1'/'0'/unset; a typo
// like 'true' must fail the build instead of silently disabling.
for (const flag of ['ENABLE_API_KEY', 'ENABLE_SEND', 'ENABLE_INVITES']) {
  const value = process.env[flag];
  if (value !== undefined && value !== '0' && value !== '1') {
    throw new Error(`${flag} must be '1', '0' or unset, got ${JSON.stringify(value)}`);
  }
}
const result = spawnSync(process.execPath, [
  path.resolve(__dirname, '../node_modules/wrangler/bin/wrangler.js'),
  ...process.argv.slice(2),
  '--define', `__BITKEY_ENABLE_API_KEY__:${process.env.ENABLE_API_KEY === '1'}`,
  '--define', `__BITKEY_ENABLE_SEND__:${process.env.ENABLE_SEND === '1'}`,
  '--define', `__BITKEY_ENABLE_INVITES__:${process.env.ENABLE_INVITES === '1'}`,
], { stdio: 'inherit' });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
