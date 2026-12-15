const { execFileSync } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const path = require('node:path');
const SETUP_KEY_MINUTES = 10;

function execute(sql) {
  const local = process.argv.includes('--local');
  const output = execFileSync(process.execPath, [
    path.resolve(__dirname, '../node_modules/wrangler/bin/wrangler.js'),
    'd1', 'execute', 'DB', '-c', local ? 'wrangler.toml' : 'wrangler.kv.toml',
    local ? '--local' : '--remote', '--yes', '--json', '--command', sql,
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  const results = JSON.parse(output);
  if (results.length !== 1 || !results[0].success || !Array.isArray(results[0].results)) {
    throw new Error('Cannot confirm D1 setup state');
  }
  return results[0].results;
}

function issueSetupKey(query) {
  // Wrangler provisions D1 on deploy. The first HTTP request may not have created the schema yet.
  const tables = query("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('config','users')");
  if (!tables.some(row => row.name === 'config')) {
    query('CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
  }
  const noUsers = tables.some(row => row.name === 'users') ? 'AND NOT EXISTS (SELECT 1 FROM users)' : '';
  const key = randomBytes(32).toString('hex');
  const digest = createHash('sha256').update(key).digest('hex');
  const issued = query(`INSERT INTO config(key, value)
    SELECT 'admin_setup_v1', json_object('hash', 'sha256:${digest}', 'expires', unixepoch() + ${SETUP_KEY_MINUTES * 60})
    WHERE NOT EXISTS (SELECT 1 FROM config WHERE key = 'registered' AND value = 'true') ${noUsers}
    ON CONFLICT(key) DO UPDATE SET value = excluded.value RETURNING 1 AS issued`);
  return issued[0]?.issued === 1 ? key : null;
}

if (require.main === module) {
  if (process.env.WORKERS_CI === '1' || (process.stdout.isTTY && !process.env.CI)) {
    const key = issueSetupKey(execute);
    if (key) console.log(`[Bitkey] Private, one use, expires in ${SETUP_KEY_MINUTES} minutes. ADMIN_SETUP_KEY=${key}`);
  } else {
    console.log('[Bitkey] Setup key issuance skipped outside Workers Builds or a private interactive terminal.');
  }
}

module.exports = { issueSetupKey };
