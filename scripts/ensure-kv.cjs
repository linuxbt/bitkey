#!/usr/bin/env node
/**
 * Make `deploy:kv` idempotent across repeated builds.
 *
 * KV namespaces are referenced in wrangler config by account-scoped `id`, not
 * by name. The template ships without an id so fresh accounts can provision one
 * on first deploy. In non-interactive builds, wrangler may try to create the
 * same namespace again on later builds and fail with code 10014.
 *
 * Name-based resolution is only a first-deploy bootstrap. After the first
 * successful deployment, pin `database_id` and the KV `id` in your LOCAL,
 * gitignored config (wrangler.my.toml, a copy of wrangler.kv.toml; see
 * section 9 of the deployment guides) and deploy with
 * `npm run deploy:local`: production resource IDs must not be forced into
 * the tracked templates. Renaming the Worker without a pinned id
 * provisions a brand-new EMPTY namespace (attachments stay behind in the
 * old one), and a second instance reusing the default names silently
 * reuses the production KV namespace (and, via database_name, the
 * production D1 database).
 *
 * Usage: node scripts/ensure-kv.cjs [config-path]
 * The resolved id is written back into that config file only.
 */
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const CONFIG = path.resolve(
  __dirname,
  '..',
  (process.argv && process.argv[2]) ||
    (process.env && process.env.BITKEY_WRANGLER_CONFIG) ||
    'wrangler.kv.toml'
);
const CONFIG_NAME = path.basename(CONFIG);
const BINDING = 'ATTACHMENTS_KV';
const WRANGLER_CLI = path.resolve(__dirname, '../node_modules/wrangler/bin/wrangler.js');

const wrangler = (args) =>
  execFileSync(process.execPath, [WRANGLER_CLI, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });

const warn = (message) => (typeof console.warn === 'function' ? console.warn(message) : console.log(message));

function bindingBlockHasId(toml) {
  const blocks = toml.match(/\[\[kv_namespaces\]\][^[]*/g) || [];
  const block = blocks.find((entry) => new RegExp(`binding\\s*=\\s*"${BINDING}"`).test(entry));
  return block ? /^\s*id\s*=/m.test(block) : false;
}

function expectedTitle(toml) {
  const name = (toml.match(/^\s*name\s*=\s*"([^"]+)"/m) || [])[1] || 'worker';
  return name;
}

function resolveId(title) {
  const list = JSON.parse(wrangler(['kv', 'namespace', 'list']));
  const hit =
    list.find((namespace) => namespace.title === title) ||
    list.find((namespace) => namespace.title === `${title}-${BINDING.toLowerCase().replace(/_/g, '-')}`);
  if (hit) {
    console.log(`[ensure-kv] reusing existing namespace "${hit.title}" (${hit.id})`);
    warn(
      '[ensure-kv] WARNING: KV was resolved by NAME because no id is pinned in ' + CONFIG_NAME + '.\n' +
        '[ensure-kv] If this deploy is a SECOND instance, it is about to share the existing\n' +
        '[ensure-kv] (production?) namespace above. Stop and give the new instance its own\n' +
        '[ensure-kv] Worker name, database_name/database_id and KV id first.\n' +
        '[ensure-kv] Otherwise pin this id (and database_id) in your local gitignored\n' +
        '[ensure-kv] wrangler.my.toml after deploying, so later renames cannot detach\n' +
        '[ensure-kv] the Worker from its attachments. See guide section 9.'
    );
    return hit.id;
  }

  const out = wrangler(['kv', 'namespace', 'create', title]);
  const id = (out.match(/id\s*=\s*"([0-9a-fA-F]{32})"/) || [])[1];
  if (!id) throw new Error(`[ensure-kv] could not parse new namespace id from:\n${out}`);
  console.log(`[ensure-kv] created namespace "${title}" (${id})`);
  warn(
    '[ensure-kv] WARNING: a brand-new EMPTY KV namespace was created. That is expected on\n' +
      '[ensure-kv] a first deployment. If you RENAMED an existing Worker, your attachments\n' +
      '[ensure-kv] are still in the old namespace and will appear missing: pin the old\n' +
      '[ensure-kv] namespace id in your local gitignored wrangler.my.toml and redeploy\n' +
      '[ensure-kv] instead of using this empty one. See guide section 9.'
  );
  return id;
}

function main() {
  let toml = fs.readFileSync(CONFIG, 'utf8');
  if (bindingBlockHasId(toml)) {
    console.log(`[ensure-kv] ${BINDING} already pinned in ${CONFIG_NAME}; nothing to do`);
    return;
  }

  const id = resolveId(expectedTitle(toml));
  toml = toml.replace(
    new RegExp(`(\\[\\[kv_namespaces\\]\\]\\s*\\n\\s*binding\\s*=\\s*"${BINDING}")`),
    `$1\nid = "${id}"`
  );
  if (CONFIG_NAME === 'wrangler.toml' || CONFIG_NAME === 'wrangler.kv.toml') {
    warn(
      '[ensure-kv] NOTE: the resolved id was written into the tracked template ' +
        CONFIG_NAME + '.\n[ensure-kv] Move it to the gitignored wrangler.my.toml ' +
        '(copy of wrangler.kv.toml) and deploy with `npm run deploy:local` ' +
        'instead of committing production IDs.'
    );
  }
  fs.writeFileSync(CONFIG, toml);
  console.log(`[ensure-kv] pinned id into ${CONFIG_NAME} for this build`);
}

main();
