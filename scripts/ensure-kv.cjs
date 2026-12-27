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
 * R2-only configs (an [[r2_buckets]] binding named ATTACHMENTS and no
 * ATTACHMENTS_KV namespace — e.g. after migrating attachments to R2 and
 * deleting the KV namespace) must not have a KV namespace recreated
 * behind their back: this script detects that shape and does nothing.
 * A config with neither binding is a mistake and fails loudly instead
 * of provisioning an unbound namespace. Likewise, pinning the resolved
 * id is verified: if the id cannot be written into the binding block,
 * the script throws rather than reporting success and letting the
 * deploy proceed unpinned.
 *
 * Usage: node scripts/ensure-kv.cjs <config-path>
 * The config path is required and its basename is allowlisted
 * (case-insensitively) to a gitignored local copy
 * (wrangler.deploy.toml on the `npm run deploy` path,
 * wrangler.my.toml for `npm run deploy:local`): with no argument
 * this script used to default to the tracked wrangler.kv.toml
 * template and pin the production KV id straight into it, and an
 * explicit tracked-template path did the same. Both are refused
 * (deep55440 G4); there is no environment-variable fallback.
 * The resolved id is written back into that config file only.
 */
const { Buffer } = require('node:buffer');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const REPO_ROOT = path.resolve(__dirname, '..');
// deep3600: strict argv — exactly one config-path argument. Extra
// arguments used to be silently ignored, so a typo'd deploy command
// pinned the KV id into a different config than the operator named.
// deep55440 G4: zero arguments are refused too — the old default
// was the tracked wrangler.kv.toml template, so a bare invocation
// pinned the production KV id into a tracked file. The former
// BITKEY_WRANGLER_CONFIG env fallback is deleted for the same
// reason (an ambient variable must not redirect the pin-write);
// the path comes from argv or not at all. A real Node CLI always
// has argv[0]/argv[1]; only an embedded harness with no argv at
// all falls back, and then to the gitignored deploy copy, never
// to a tracked template.
const rawArgv = Array.isArray(process.argv) ? process.argv : [];
const cliArgs = rawArgv.slice(2);
if (cliArgs.length > 1 || (cliArgs.length === 1 && !String(cliArgs[0]).trim())
  || (cliArgs.length === 0 && rawArgv.length >= 2)) {
  throw new Error(
    '[ensure-kv] usage: node scripts/ensure-kv.cjs <config-path> (exactly one argument; ' +
    'use wrangler.deploy.toml via `npm run deploy` or wrangler.my.toml via `npm run deploy:local`)');
}
const CONFIG = path.resolve(REPO_ROOT, cliArgs[0] || 'wrangler.deploy.toml');
// deep1080: config path is confined to a file in the repo root;
// an argument must not point the pin-write elsewhere.
if (path.dirname(CONFIG) !== REPO_ROOT) {
  throw new Error('[ensure-kv] config path must be a .toml file in the repository root');
}
const CONFIG_NAME = path.basename(CONFIG);
// deep55440 G4: the tracked templates must never receive the pin,
// however the path was spelled (./wrangler.kv.toml, an absolute
// path into the repo root, ...). Production IDs belong in the
// gitignored wrangler.deploy.toml / wrangler.my.toml copies.
// deep115440 batch3: that denylist only named the two templates,
// so any other repo-root .toml (wrangler.prod.toml, a renamed
// template copy, ...) still received the production KV id — and
// a renamed copy is not covered by the gitignore anchors for the
// two known names. The basename is therefore allowlisted to
// exactly the two gitignored copies, case-insensitively (on a
// case-insensitive filesystem WRANGLER.MY.TOML is the same file,
// and the tracked templates stay refused under any spelling).
const ALLOWED_CONFIG_NAMES = new Set(['wrangler.deploy.toml', 'wrangler.my.toml']);
if (!ALLOWED_CONFIG_NAMES.has(CONFIG_NAME.toLowerCase())) {
  throw new Error(
    `[ensure-kv] refusing to pin the KV id into ${CONFIG_NAME}; ` +
    'the config basename must be wrangler.deploy.toml (`npm run deploy`) or the ' +
    'gitignored wrangler.my.toml (`npm run deploy:local`)');
}
const BINDING = 'ATTACHMENTS_KV';
const R2_BINDING = 'ATTACHMENTS';
const WRANGLER_CLI = path.resolve(__dirname, '../node_modules/wrangler/bin/wrangler.js');

const MANUAL_STEPS =
  '[ensure-kv] Create it manually instead: Cloudflare dashboard -> Storage & databases -> KV -> ' +
  'Create a namespace named after the Worker (default "bitkey"), then Worker -> Settings -> Bindings -> ' +
  'add KV namespace binding ATTACHMENTS_KV pointing at it, and redeploy with deploy command `npm run deploy`. ' +
  'See the deployment guide, "No KV namespace was created".';

const wrangler = (args) => {
  try {
    return execFileSync(process.execPath, [WRANGLER_CLI, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'inherit'],
      // deep25440 F8: default maxBuffer is 1 MiB; an account with
      // many KV namespaces overflows `kv namespace list` and the
      // overflow surfaced as a generic wrangler failure.
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch (error) {
    // Workers Builds tokens may lack Workers KV Storage Edit permission,
    // or the deploy command may not be `npm run deploy` at all. Never
    // swallow this: deploying without ATTACHMENTS_KV silently breaks
    // attachments, so fail the build with the manual fallback spelled out.
    throw new Error(
      `[ensure-kv] FAILED: wrangler ${args.join(' ')} exited with ${error.status ?? 'an error'}. ` +
        'The ATTACHMENTS_KV namespace was NOT created/bound; deploy stopped instead of ' +
        'shipping a Worker without attachment storage. Check the Workers Builds API token ' +
        'has Workers KV Storage Edit permission.\n' + MANUAL_STEPS
    );
  }
};

const warn = (message) => (typeof console.warn === 'function' ? console.warn(message) : console.log(message));

// Split the config into [[section]] blocks with their byte offsets so
// the binding block can be located and edited precisely, whatever
// order its keys are in and whichever quote style it uses.
function tomlBlocks(toml, section) {
  const blocks = [];
  // deep43440 G5: TOML allows whitespace inside the header
  // ([[ kv_namespaces ]], leading indent); wrangler accepts it, so
  // the block finder must too or it refuses to pin a valid config.
  const headerRe = section === 'r2_buckets'
    ? /^\s*\[\[\s*r2_buckets\s*\]\][^\n]*$/gm
    : /^\s*\[\[\s*kv_namespaces\s*\]\][^\n]*$/gm;
  let match;
  while ((match = headerRe.exec(toml)) !== null) {
    const start = match.index;
    const rest = toml.slice(start + match[0].length);
    const nextHeader = rest.search(/^\s*\[\[?\s*[A-Za-z0-9_.-]+\s*\]\]?[^\n]*$/m);
    const end = nextHeader === -1 ? toml.length : start + match[0].length + nextHeader;
    blocks.push({ start, end, text: toml.slice(start, end) });
  }
  return blocks;
}

function blockBinding(blockText) {
  const match = blockText.match(/^\s*binding\s*=\s*["']([^"']+)["']/m);
  return match ? match[1] : null;
}

function findBindingBlock(toml, section, binding) {
  return tomlBlocks(toml, section).find((block) => blockBinding(block.text) === binding) || null;
}

function bindingBlockId(blockText) {
  const match = blockText.match(/^\s*id\s*=\s*["']([^"']*)["']/m);
  return match ? match[1] : null;
}

function expectedTitle(toml) {
  // Top-level `name` only (before the first [section]), either TOML
  // string quote style. Guessing 'worker' on a parse miss resolved KV
  // to the wrong namespace and pinned it, orphaning attachments:
  // fail closed instead (deep480).
  for (const line of toml.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) break;
    const m = line.match(/^\s*name\s*=\s*(?:"([^"\\]+)"|'([^']+)')\s*(?:#.*)?$/);
    if (m) {
      const name = m[1] || m[2];
      if (/^[a-z0-9][a-z0-9-]*$/.test(name)) return name;
      throw new Error(`[ensure-kv] invalid Worker name in ${CONFIG_NAME}: ${JSON.stringify(name)}; refusing to resolve KV by name`);
    }
    if (/^\s*name\s*=/.test(line)) {
      throw new Error(`[ensure-kv] could not parse top-level name in ${CONFIG_NAME}; refusing to resolve KV by name`);
    }
  }
  throw new Error(`[ensure-kv] no top-level name in ${CONFIG_NAME}; refusing to resolve KV by name`);
}

// deep25440 F8: wrangler output is not trusted to be JSON (update
// notices, partial output) — a bare JSON.parse threw a raw
// SyntaxError with no recovery steps. Parse defensively and
// require the array shape resolveId relies on.
function parseNamespaceList(out) {
  let list;
  try {
    list = JSON.parse(out);
  } catch {
    throw new Error(
      '[ensure-kv] FAILED: could not parse `wrangler kv namespace list` output as JSON; ' +
        'deploy stopped instead of guessing the namespace.\n' + MANUAL_STEPS
    );
  }
  if (!Array.isArray(list)) {
    throw new Error(
      '[ensure-kv] FAILED: `wrangler kv namespace list` did not return a JSON array; ' +
        'deploy stopped instead of guessing the namespace.\n' + MANUAL_STEPS
    );
  }
  return list;
}

function resolveId(title) {
  const list = parseNamespaceList(wrangler(['kv', 'namespace', 'list']));
  // deep840: duplicate titles are ambiguous — never guess which
  // namespace holds the attachments.
  for (const candidate of [title, `${title}-${BINDING.toLowerCase().replace(/_/g, '-')}`]) {
    const matches = list.filter((namespace) => namespace.title === candidate);
    if (matches.length > 1) {
      throw new Error(
        `[ensure-kv] ${matches.length} KV namespaces share the title "${candidate}"; ` +
          'refusing to guess. Pin the correct id in your local gitignored wrangler.my.toml.'
      );
    }
  }
  // deep49440 E2: BOTH candidate titles existing is ambiguous —
  // the bare title and the binding-suffixed title are different
  // namespaces, and preferring one silently orphans the other's
  // attachments. Fail instead of guessing.
  const bareHit = list.find((namespace) => namespace.title === title);
  const suffixedHit = list.find(
    (namespace) => namespace.title === `${title}-${BINDING.toLowerCase().replace(/_/g, '-')}`);
  if (bareHit && suffixedHit && String(bareHit.id) !== String(suffixedHit.id)) {
    throw new Error(
      `[ensure-kv] both "${title}" and "${suffixedHit.title}" KV namespaces exist; ` +
        'refusing to guess which one holds the attachments. ' +
        'Pin the correct id in your local gitignored wrangler.my.toml.'
    );
  }
  const hit = bareHit || suffixedHit;
  if (hit && !/^[0-9a-fA-F]{32}$/.test(String(hit.id || ''))) {
    throw new Error(`[ensure-kv] namespace "${hit.title}" has a malformed id; refusing to pin it`);
  }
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
  const parsedId = (out.match(/id\s*=\s*"([0-9a-fA-F]{32})"/) || [])[1];
  // deep37440 F8: do not trust the id scraped from create output
  // (it can quote an example or another namespace); re-resolve by
  // title from a fresh list and pin only that namespace. A create
  // that reported success without producing the titled namespace,
  // duplicate titles, or a scraped id that disagrees with the
  // titled namespace all fail here, not after deploy.
  const after = parseNamespaceList(wrangler(['kv', 'namespace', 'list']));
  const titled = after.filter((namespace) => namespace.title === title);
  if (titled.length !== 1) {
    throw new Error(
      `[ensure-kv] FAILED: created namespace "${title}" appears ${titled.length} times in kv namespace list; ` +
        'deploy stopped instead of guessing.\n' + MANUAL_STEPS
    );
  }
  const id = titled[0].id;
  if (!/^[0-9a-fA-F]{32}$/.test(String(id || ''))) {
    throw new Error(`[ensure-kv] namespace "${title}" has a malformed id; refusing to pin it`);
  }
  if (parsedId && parsedId.toLowerCase() !== String(id).toLowerCase()) {
    throw new Error(
      `[ensure-kv] FAILED: create output id does not match the namespace titled "${title}" in kv namespace list; ` +
        'deploy stopped instead of pinning a guessed id.\n' + MANUAL_STEPS
    );
  }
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

// Insert `id = "<id>"` right after the binding line of the
// ATTACHMENTS_KV block and verify it landed. Any failure throws:
// silently deploying unpinned (the old regex-replace no-op) recreates
// exactly the rename/second-instance hazards this script exists to
// prevent, so a pin failure must stop the deploy, not be logged past.
function pinId(toml, id) {
  const block = findBindingBlock(toml, 'kv_namespaces', BINDING);
  if (!block) {
    throw new Error(`[ensure-kv] no [[kv_namespaces]] block with binding "${BINDING}" in ${CONFIG_NAME}; refusing to pin`);
  }
  // deep1800: an existing empty id = "" line is replaced in place;
  // inserting a second id key would make the TOML invalid (duplicate
  // key) and fail the deploy after provisioning.
  // deep37440 F8: anchor at line start (after indent) — the old
  // unanchored match also rewrote a comment or another key's line
  // that merely contained `id = ""`.
  const emptyIdLine = block.text.match(/^\s*id\s*=\s*(["'])\1[^\n]*\n?/m);
  let updated;
  if (emptyIdLine) {
    const at = block.start + emptyIdLine.index;
    const eol = emptyIdLine[0].endsWith('\n') ? '\n' : '';
    updated = `${toml.slice(0, at)}id = "${id}"${eol}${toml.slice(at + emptyIdLine[0].length)}`;
  } else {
    const bindingLine = block.text.match(/^[^\n]*\bbinding\s*=\s*["'][^"']+["'][^\n]*\n?/m);
    if (!bindingLine) {
      throw new Error(`[ensure-kv] could not locate the binding line in ${CONFIG_NAME}; refusing to pin`);
    }
    const insertAt = block.start + bindingLine.index + bindingLine[0].length;
    const separator = bindingLine[0].endsWith('\n') ? '' : '\n';
    updated = `${toml.slice(0, insertAt)}${separator}id = "${id}"\n${toml.slice(insertAt)}`;
  }
  const verifyBlock = findBindingBlock(updated, 'kv_namespaces', BINDING);
  if (!verifyBlock || bindingBlockId(verifyBlock.text) !== id) {
    throw new Error(`[ensure-kv] failed to pin namespace id into ${CONFIG_NAME}; deploy stopped instead of proceeding unpinned`);
  }
  return updated;
}

function main() {
  // CodeQL js/file-system-race (#164): the config pathname is opened
  // exactly once, here, with no preceding path-based check; every
  // later read / re-check / mode lookup goes through this descriptor
  // (the previous shape read CONFIG by path, then re-opened it by
  // path twice more — each re-open was a check/use pair).
  const configFd = fs.openSync(CONFIG, 'r');
  try {
    runWithConfigFd(configFd);
  } finally {
    fs.closeSync(configFd);
  }
}

function readConfigFd(configFd) {
  const size = fs.fstatSync(configFd).size;
  const buffer = Buffer.alloc(size);
  let read = 0;
  while (read < size) {
    const chunk = fs.readSync(configFd, buffer, read, size - read, read);
    if (chunk === 0) break;
    read += chunk;
  }
  return buffer.subarray(0, read).toString('utf8');
}

function runWithConfigFd(configFd) {
  const toml = readConfigFd(configFd);
  const kvBlock = findBindingBlock(toml, 'kv_namespaces', BINDING);
  if (!kvBlock) {
    // No KV binding: either an R2-only deployment (attachments live in
    // R2, the KV namespace may have been deleted after migration —
    // recreating it would resurrect a namespace nobody reads and mask
    // the config shape) or a broken config. Only the former may pass.
    if (findBindingBlock(toml, 'r2_buckets', R2_BINDING)) {
      console.log(
        `[ensure-kv] ${CONFIG_NAME} is R2-only (${R2_BINDING} bucket, no ${BINDING}); not creating a KV namespace`
      );
      return;
    }
    throw new Error(
      `[ensure-kv] ${CONFIG_NAME} binds neither ${BINDING} ([[kv_namespaces]]) nor ${R2_BINDING} ([[r2_buckets]]); ` +
        'refusing to provision an unbound KV namespace. Fix the config (see guide section 9).'
    );
  }

  const pinnedId = bindingBlockId(kvBlock.text);
  if (pinnedId) {
    if (!/^[0-9a-fA-F]{32}$/.test(pinnedId)) {
      throw new Error(
        `[ensure-kv] ${BINDING} id in ${CONFIG_NAME} is not a 32-hex KV namespace id: "${pinnedId}"; ` +
          'fill in the real namespace id (or remove the id line to resolve by name on first deploy).'
      );
    }
    if (/REPLACE|PLACEHOLDER|YOUR_/i.test(pinnedId)) {
      throw new Error(
        `[ensure-kv] ${BINDING} id in ${CONFIG_NAME} is still the placeholder "${pinnedId}"; ` +
          'fill in the real namespace id (or remove the id line to resolve by name on first deploy).'
      );
    }
    console.log(`[ensure-kv] ${BINDING} already pinned in ${CONFIG_NAME}; nothing to do`);
    return;
  }

  const id = resolveId(expectedTitle(toml));
  // deep4560: resolveId can take seconds over the network; if the
  // config changed meanwhile, pinning into the stale text and
  // renaming over it would silently roll back the user's edit.
  // Re-read through the same descriptor: in-place edits show up in
  // the content compare, and an atomic replace/delete drops the
  // held inode's link count to 0.
  if (fs.fstatSync(configFd).nlink === 0 || readConfigFd(configFd) !== toml) {
    throw new Error(
      `[ensure-kv] ${CONFIG_NAME} changed while resolving the namespace id; ` +
        'refusing to overwrite the newer edit — re-run the deploy.'
    );
  }
  const updated = pinId(toml, id);
  // Tracked templates were refused up front (deep55440 G4), so the
  // pin can only land in a gitignored local/deploy copy here.
  // deep840: atomic write so an interrupted build cannot leave a
  // truncated config behind.
  const tmpConfig = `${CONFIG}.tmp-${process.pid}`;
  // deep25440 F8: preserve the config's file mode across the atomic
  // rename — a 0600 local config must not come back 0644. Mode comes
  // from fstat on the descriptor held since main(), not a re-open.
  const configMode = fs.fstatSync(configFd).mode & 0o777;
  // deep1080: O_EXCL ('wx') so a pre-planted symlink at the tmp path
  // cannot redirect the write. CodeQL js/file-system-race: write,
  // chmod, fsync and verify through the tmp descriptor itself; the
  // rename then moves that same verified inode over CONFIG, so no
  // path is re-read after a check.
  const tmpFd = fs.openSync(tmpConfig, 'wx+', configMode);
  try {
    fs.writeFileSync(tmpFd, updated);
    // openSync mode is masked by umask; fchmod makes it exact.
    fs.fchmodSync(tmpFd, configMode);
    fs.fsyncSync(tmpFd);
    // Verify what is actually on disk (the tmp inode that the rename
    // will install): a write that did not persist the pin must fail
    // the deploy, not be reported as pinned.
    const tmpSize = fs.fstatSync(tmpFd).size;
    const tmpBuffer = Buffer.alloc(tmpSize);
    let tmpRead = 0;
    while (tmpRead < tmpSize) {
      tmpRead += fs.readSync(tmpFd, tmpBuffer, tmpRead, tmpSize - tmpRead, tmpRead);
    }
    const onDisk = findBindingBlock(tmpBuffer.toString('utf8'), 'kv_namespaces', BINDING);
    if (!onDisk || bindingBlockId(onDisk.text) !== id) {
      throw new Error(`[ensure-kv] pinning ${BINDING} into ${CONFIG_NAME} did not persist; deploy stopped`);
    }
  } catch (error) {
    try { fs.unlinkSync(tmpConfig); } catch { /* already gone */ }
    throw error;
  } finally {
    fs.closeSync(tmpFd);
  }
  fs.renameSync(tmpConfig, CONFIG);
  console.log(`[ensure-kv] pinned id into ${CONFIG_NAME} for this build`);
}

main();
