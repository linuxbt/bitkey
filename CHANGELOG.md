# Changelog

All notable changes to Bitkey are recorded here. Version history before
2.2 lives in the [README version history](./README.md#version-history).

## [2.2.0] - Unreleased

### Fixed

- Remote backup to S3-compatible stores that answer 403 (not 404) for
  HEAD on a missing key (e.g. Tigris) no longer aborts with "S3
  existence check failed: 403": the pre-upload archive existence
  check confirms via the root listing, and only fails when the
  listing fails too (real credential/permission error).
- Audit closeout (6 mediums + grandfather anchor): concurrent
  cipher/folder/send/attachment creation can no longer land old-key
  rows across a user-key rotation (entry-captured security-stamp
  predicates + pre-insert revision bump); legacy PascalCase typed
  containers (Card/Identity/SshKey/Fields/…) fold into sync responses
  instead of reading as empty; backup build validation now rejects
  rows a restore insert would refuse, so an unrestorable archive is
  never built or pruned over; restore signature precheck runs whole
  in a Durable Object instead of unzipping twice in the plain Worker;
  remote orphan-blob pruning is chunked across DO calls under the
  free-plan subrequest cap; the oldest registered remote archive is
  kept permanently as an anchor on top of the retention count
  (retention + 1); instance daily budgets are re-sized to D1 free
  row-write math (vault writes 10000 → 1000/day, import items
  20000 → 5000/day; vault capacity unchanged, large imports chunk
  through the Web Vault across days).
- Supply chain/CI hardening: `ws` is pinned via override to 8.23.4;
  SARIF gates (CodeQL/Semgrep/Scorecard) now skip a result only when
  it carries at least one suppression and every suppression stands
  (absent/accepted), and CodeQL/Semgrep results whose rule metadata
  is missing fail the gate at any level instead of being classified
  by a guessed default level.

- Passkey 2FA registration no longer always fails (challenge scope
  mix-up), login-passkey registration now consumes its challenge,
  recovery-code sign-in lands in the vault instead of a 404 page,
  Send remove-auth also clears the password, deleting invites with a
  mistyped scope no longer deletes all invites, the Web Vault camera
  permission allows TOTP QR scanning again, and logout clears backup/
  generator caches and the vault snapshot. New TOTP bindings show the
  Bitkey issuer name.
- SSRF address classification is now one shared fail-closed classifier
  for backup destinations, the icon proxy, WebAuthn allowed origins and
  DNS-resolved backup addresses: special-purpose IPv4/IPv6 ranges and
  embedded-IPv4 forms (mapped/compatible/NAT64/6to4) are refused, IPv6
  passes only for ordinary global-unicast addresses, and unparseable IP
  forms fail closed. Passkey two-step login now requires user
  verification (PIN/biometric) at registration and assertion, with the
  server checking `userVerified`; touch-only legacy FIDO keys can no
  longer serve as passkey 2FA. The unused NodeWarden logo files were
  removed.
- First sign-in is faster and no longer triggers a clipboard
  permission prompt: the Web Vault derives the fixed account KDF
  locally instead of waiting on a prelogin round trip, Argon2id yields
  less often (same parameters/output), independent sign-in database
  steps run concurrently, the profile fetch overlaps vault unlock,
  and first PWA install precaches sequentially without every locale
  (the used locale is runtime-cached; opening offline right after the
  very first visit may show English until opened online once). The
  timed clipboard clear of a copied secret only reads the clipboard
  when read permission is already granted — it never prompts — and
  otherwise defers to the unconditional lock/logout/page-close clear.
- First-administrator setup no longer deadlocks when a reused D1 database
  still carries the stale `registered` flag but has zero accounts: setup
  opens again, gated by `ADMIN_SETUP_KEY` as before. The create-account
  form also shows the setup-key field whenever bootstrap state is unknown,
  instead of claiming registration is disabled. Footer version now reads
  2.2.

- Every API request no longer fails in the Workers runtime: request
  context now enters via `AsyncLocalStorage.run()` instead of
  `enterWith()` (unimplemented in workerd), which had made
  `/api/web-bootstrap` return 500 and left fresh deployments stuck on
  the login page. Cold-start database initialization and the bootstrap
  queries also run concurrently instead of sequentially.

- Fresh deployments land on the administrator registration form on first
  visit (and via Create account) even before the runtime Secrets are set;
  submitting stays refused server-side until they are configured.
- Build/deploy are fast again: `build:ci` runs the local lockfile/domain
  checks, then builds the web assets; the deploy scripts likewise only
  run the local checks.
  Type-checks, the full test suite and registry validation run in
  GitHub Actions CI instead of on every deployment.

### Security

- Bitkey's own crypto surfaces are fixed at the highest NIST category:
  ML-KEM-1024 hybrid with P-384, ML-DSA-87 and SLH-DSA-SHA2-256f.
  There is no downgrade configuration, and legacy/RSA-wrapped unlock
  copies and cross-device login approvals are deleted rather than
  disabled. RSA remains only in the account key-pair fields the
  Bitwarden client protocol requires.
- Instance backups use the Backup V4 hybrid format
  (ML-KEM-1024 + P-384 + XAES-256-GCM), container formatVersion 3
  with HKDF-SHA512 key derivation, dual-signed with ML-DSA-87 +
  SLH-DSA-SHA2-256f (both legs must verify; legacy single-signed
  archives are refused outright as a downgrade on every restore
  path, and a single-signed remote attachment index is refused
  once an SLH signer/pin exists). Signer private-key
  seals and the backup-settings envelope are AAD-bound. The Worker
  holds only backup public keys, and recovery private keys stay
  offline with the operator.
- True user-key rotation (emergency containment): Settings →
  Master password → "Rotate vault encryption key" generates a fresh
  vault key in the browser, re-encrypts the whole vault, and commits
  atomically with session revocation and old-key wrapping clearance
  in the same batch. All devices sign out; old backups become
  invalid and must be recreated. A legacy attachment encrypted
  directly under the old key blocks rotation with instructions
  instead of being stranded.
- Remote backups gained an optional inner encryption layer:
  `BACKUP_ENCRYPTION_KEY` (another independent random 32-byte value in
  standard Base64, set as a Secret) XAES-256-GCM-encrypts the backup
  inside the outer recovery-key layer, so a restore uploads only
  ciphertext and plaintext never crosses the network. Unset keeps
  single-layer backups (restore uploads the plaintext archive, with a
  warning); once inner-layer backups exist the key is permanent —
  losing it makes them unrestorable. It is distinct from
  `BACKUP_SETTINGS_ENCRYPTION_KEY`, which encrypts the stored
  WebDAV/S3 destination credentials.
- Security audit fixes across authentication, session handling, backup
  import/export, sync, Sends, attachments and the web vault, each with
  regression tests in `scripts/`.
- A known dummy/placeholder value in any of `JWT_SECRET`,
  `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`,
  `BACKUP_ENCRYPTION_KEY` or `ADMIN_SETUP_KEY` fails closed site-wide (`500`) and skips all cron
  work, including scheduled backups; replace placeholders with real
  random values (or delete/not set the variable).
- Deep600 audit batch: archive-duplicate retention guard, trust-anchor
  epoch anti-replay, offline snapshot MAC key unification, import
  overlong-folder skip, orphan sweep coverage, registry gate on
  deploy/CI paths, Yubico https-only, public-suffix equivalent domains,
  and GitHub code-scanning alert cleanup.
- Deleting a YubiKey disables only that YubiKey. Bulk
  move/archive/soft-delete affecting more than 20 items/hour and
  text-Send overwrite/deletion-deferral beyond 20/hour require step-up
  (official clients are refused past the limit; use the Web Vault).
- Missing i18n keys fall back to English instead of rendering blank or
  the raw key.
- Deep480 audit follow-up: signer/recovery-key rows MAC-authenticated
  (re-register recovery key once after upgrade); archive registry
  rebuilds from the destination; external blobs hash-verified;
  chunked import keeps folders; offline snapshot MAC always keyed;
  temp-table hard cap protecting attempt budgets; lockfile edges
  bound to registry metadata; account signing anchor pinned in the
  Web Vault; pending file Sends do not consume access counts; push
  relay credentials atomic with self-healing. See guides section 12.
- Deep360 audit follow-up: external-attachment archives restore via
  destination-selected import or CLI blob merge; signer pins are
  MAC-authenticated (legacy pins re-pin); per-user vault row caps with
  a derived usage counter; offline-unlock expiry bound in the
  encrypted profile and an integrity-chained offline snapshot;
  `HIDE_WEB_VAULT` retires installed service workers; reprompt items
  excluded from password-health/duplicate oracles; relaxing auto-lock
  requires master-password proof. See the guides' section 12.

### CI and supply chain

- CodeQL, Semgrep and OpenSSF Scorecard are now blocking gates with
  explicit thresholds (see `.github/CI.md`), not upload-only scans:
  CodeQL fails on unsuppressed high/critical results, Semgrep on
  unsuppressed ERROR-level findings, and Scorecard on regressions of its
  binary high-signal checks. Reviewed false positives are suppressed in
  source and registered, so dismissed findings do not re-block.
- All security scanners also run on a weekly schedule against the
  default branch, so new advisories and rules surface on unchanged code.
- CI packages the Worker itself with a credential-free
  `wrangler deploy --dry-run` for both shipped configs, including the
  `ENABLE_*` build-define injection. CI still never deploys and holds no
  Cloudflare credentials; deployment happens through Workers Builds
  (build `npm run build:ci`, deploy `npm run deploy`) or a manual
  `npm run deploy` / `deploy:local`.
- Dependabot version updates for GitHub Actions are re-enabled
  (`open-pull-requests-limit` restored above 0, grouped).
- Supply-chain validation (`scripts/validate-supply-chain.mjs`) runs in
  CI before `npm ci`: lockfile tarballs must resolve to
  registry.npmjs.org with sha512 integrity, global equivalent-domain
  rules must be structurally sane, and `.gitignore` anchors must ignore
  plaintext backup credentials/exports without ignoring source files.
- The global-domain sync resolves the upstream ref to an immutable
  commit SHA, validates every upstream rule, refuses implausibly large
  changes, and runs the regression suite before opening its PR (a
  token-created PR does not trigger pull_request workflows).
- Production D1/KV IDs are pinned in the local, gitignored
  `wrangler.my.toml` (`npm run deploy:local` / `dev:local`), not forced
  into the tracked Wrangler templates. A `.dev.vars.example` template
  documents local development secrets.
- Deploy and build commands (`deploy`/`deploy:kv`/`deploy:local`,
  `npm run build:ci`) run only the local lockfile/domain supply-chain
  checks before building/deploying; `npm ci`, both TypeScript checks,
  registry validation and the full test suite run in GitHub Actions CI,
  not on every deployment.
- The global-domain sync uploads its generated files as an artifact
  before the gate checks run, and meta `resolvedSha` is mandatory and
  pins the exact upstream commit.
- `deploy:local`/`dev:local` check `wrangler.my.toml` for structural
  drift against the template (R2 binding, `workers_dev`, …) and abort
  on drift or a missing file; mirror structural changes in both.
- Deep360 (config/CI/auth residue): scheduled cron work is a no-op
  until Secrets are set and first-administrator setup completes
  (the trigger itself is live from the first deploy); the config-drift
  check compares `workers_dev`/`preview_urls`, enforces pinned
  `database_id`/KV `id` in `wrangler.my.toml`, and allows the dual
  KV+R2 migration binding with a warning; lockfile peer dependencies
  are bound to their declared ranges (peer-only packages cannot enter
  at an arbitrary version); backup-restore rehearsals belong in an
  isolated instance, not restored back into production over freshly
  created trust anchors; signed account key pairs rotate atomically
  with fresh account signatures and stale trusted-device/passkey-PRF
  wrappings of the old key are cleared; bad second factors and
  recovery-code factor stripping are audit-logged without secret
  material.

### Deployment

- Default deployment is Workers + D1 + KV; R2 (`ATTACHMENTS`) is
  optional and not required. `package.json` Cloudflare binding
  descriptions now say so, and document `ADMIN_SETUP_KEY`,
  `WEBAUTHN_ALLOWED_ORIGINS` and `WEBAUTHN_RP_ID`, with Secret (not plain
  Text) recommended for every key and WebAuthn variable.
- Upgrading keeps the existing D1 database, KV or R2 file storage and
  the permanent runtime secrets. Back up D1, file storage and
  configuration before upgrading, and verify a restore before relying on
  the new backup format.
- KV→R2 migration: dual binding writes to R2, reads fall back to KV and
  deletes remove both. Keep the KV binding until objects are copied to
  R2 under identical keys and verified; removing it first orphans old
  attachments. The guides document the full order.
- Remote backups extracting past 64 MiB store attachment bytes as
  external blobs on the destination; the archive alone is not
  self-contained, restores must come from that destination, and the V4
  recovery CLI merges external blobs with `--external-blobs-dir` (deep360). Local exports over the
  limit fail with an error. Long-running writes landing inside a
  restore window return `503` for retry. Session/audit/trusted tables
  have hard caps and orphaned attachment blobs are swept by cron.
- Imports chunk by bytes; NodeWarden JSON import is capped at 256 MiB
  (use ZIP beyond that); attachments of skipped exact duplicates attach
  to the kept copy; overlong folder names warn at preflight; ~8 KB
  notes no longer false-positive the size limit.
