const { spawnSync } = require('node:child_process');
const path = require('node:path');

const result = spawnSync(process.execPath, [
  path.resolve(__dirname, '../node_modules/wrangler/bin/wrangler.js'),
  ...process.argv.slice(2),
  '--define', `__BITKEY_ENABLE_API_KEY__:${process.env.ENABLE_API_KEY === '1'}`,
  '--define', `__BITKEY_ENABLE_SEND__:${process.env.ENABLE_SEND === '1'}`,
  '--define', `__BITKEY_ENABLE_INVITES__:${process.env.ENABLE_INVITES === '1'}`,
], { stdio: 'inherit' });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
