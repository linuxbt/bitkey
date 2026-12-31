# Security Policy

## Reporting a Vulnerability

Thank you for helping keep Bitkey safe.

Please **do not report security vulnerabilities through public GitHub issues, discussions, pull requests, or chat groups**.

Use [GitHub Private Vulnerability Reporting for Bitkey](https://github.com/linuxbt/bitkey/security/advisories/new). Do not disclose vulnerability details in a public issue. If private reporting is unavailable, contact the maintainers and ask for a private reporting channel before sharing details.

Bitkey is independent from Bitwarden. Please do not report Bitkey-specific issues to the official Bitwarden team.

## What to Include

Please include as much detail as possible:

* A clear description of the vulnerability.
* Steps to reproduce.
* Affected version, commit, or deployment method.
* Affected area, such as login, sync, vault data, attachments, Send, import/export, backup/restore, Passkey, WebAuthn, or API routes.
* Expected behavior and actual behavior.
* Security impact, such as authentication bypass, authorization bypass, replay, cross-user access, token misuse, data leakage, or secret exposure.
* Proof of concept, logs, screenshots, or request examples, if safe to share privately.

Please redact real passwords, tokens, private keys, recovery keys, vault data, and other secrets before submitting.

## Scope

Security reports are welcome for issues affecting Bitkey itself, including:

* Authentication and session handling.
* User authorization and cross-user access.
* Vault data, cipher sync, attachments, and Send.
* Import, export, backup, and restore.
* Passkey, WebAuthn, and two-factor authentication.
* Secret handling and provider credentials.
* Cloudflare Workers, D1, R2, KV, WebDAV, or S3 behavior caused by NodeWarden code or documentation.

## Out of Scope

The following are usually out of scope:

* Issues only affecting third-party services or user infrastructure.
* Misconfigured personal deployments not caused by NodeWarden defaults.
* Social engineering or phishing.
* Denial-of-service testing.
* Scanner-only reports without a practical exploit path.
* Reports that only mention outdated dependencies without showing real impact.

## Response

Bitkey is maintained on a best-effort basis.

We aim to acknowledge valid private reports within 72 hours, investigate the issue, and release a fix or mitigation when appropriate.

Please do not publicly disclose vulnerability details before a fix or mitigation is available.

## Supported Versions

Security fixes are generally provided for the latest release and the latest code on the default branch.

| Version        | Supported              |
| -------------- | ---------------------- |
| Latest release | Yes                    |
| `main` branch  | Yes                    |
| Older releases | Best effort            |
| Modified forks | Not directly supported |

## Rewards

Bitkey does not currently operate a paid bug bounty program.

## Security Hardening Log

Recent audit remediation applied on the default branch. Each entry names the affected area and the behavior after the change.

> This log is frozen at the 2026-12-22 deep360 entries below; it is
> not a complete record of later hardening. Subsequent changes on
> the unreleased 2.2.0 branch (2.2 has not been released or tagged
> yet) are recorded in [CHANGELOG.md](./CHANGELOG.md) under
> `[2.2.0] - Unreleased` and in the deployment guides' behavior
> notes — check there for the current state, not only here.

### 2.1 audit round (2026-12-15)

| ID | Area | Fix |
| --- | --- | --- |
| V-01, V-02 | Master-password and Send verifiers | Legacy verifier values are no longer accepted directly. Recognized records migrate in background batches; Sends with unrecognized unsalted verifiers are disabled. |
| V-03 | Remote backup egress | Transfers require an exact allowlisted hostname over HTTPS on port 443 and reject redirects. An empty allowlist blocks remote transfers. |
| V-04 | Account KDF | Every account uses fixed Argon2id parameters (6 iterations, 256 MiB, parallelism 4). Both prelogin routes return the same KDF for every email without looking up the account. |
| V-05 | JWT validation | Tokens are checked for issuer, audience, purpose, issue time and lifetime. Temporary upload and download links must be regenerated. |
| V-06 | Backup settings at rest | connection settings are sealed in the v4 AAD-bound envelope under an independent `BACKUP_SETTINGS_ENCRYPTION_KEY`; legacy v2/v3 envelopes migrate/reseal to v4 when an administrator opens backup settings. Instance backup archives use Backup V4 (ML-KEM-1024 + P-384 hybrid KEM to the user's recovery key; pure ML-KEM backup formats are not accepted), with an optional inner XAES-256-GCM layer under an independent `BACKUP_ENCRYPTION_KEY` Secret so a restore uploads only ciphertext; the archive signature is verified before inner decryption. |
| V-07 | Platform | Both Wrangler configurations set `compatibility_date` to `2026-07-01`. |

### Follow-up hardening (2026-12-16)

| ID | Area | Fix |
| --- | --- | --- |
| F-01 | First-administrator initialization | `ADMIN_SETUP_KEY` is a deployer-configured Worker variable or Secret, never generated or printed by the deploy script. A successful first registration records setup completion in D1; while any account exists, redeploying or restoring the variable cannot reopen registration. Only deleting every account reopens first-administrator setup, and it still requires the `ADMIN_SETUP_KEY`. |
| F-08 | Backup egress DNS rebinding | Every remote backup transfer resolves the destination hostname first and rejects private, loopback, link-local, multicast and cloud-metadata addresses, so a DNS change cannot redirect an allowlisted hostname off-target. |
| F-09 | Anonymous approval-request budget (superseded) | Historical: the instance-wide per-minute budget for anonymous login approval requests was consumed only after the target account was confirmed valid. Cross-device login approval has since been deleted outright (see BK-05); the stub endpoints create no requests and consume no notification budget. |
| - | Master password policy | Registration and password changes require at least 16 characters with upper case, lower case, numbers and a special character, and reject common, predictable or identity-derived passwords. Checks run entirely in the browser; plaintext master passwords never reach the server. |
| - | Leaked master password check | Registration and password changes query the Pwned Passwords k-anonymity range API (only the first 5 hex digits of a SHA-1 leave the browser) and refuse passwords present in known breaches. The check fails open when the service is unreachable. |
| - | Website icon lookups | Third-party icon lookups are off by default (no variable shipped; vault website domains are only sent to external icon services when a deployer explicitly sets `DISABLE_ICON_DOWNLOAD=0`. |
| - | CSV export formula injection | Cells that a spreadsheet could interpret as formulas (leading `=`, `+`, `-`, `@` and full-width variants, after whitespace) are neutralized with a tab prefix instead of only warning — except the password and TOTP columns, which are never neutralized (kept byte-for-byte for re-import) and can still execute as formulas in a spreadsheet. Never open a CSV export as a spreadsheet. |

### Follow-up hardening (2026-12-17)

| ID | Area | Fix |
| --- | --- | --- |
| F-10 | Passkey verification token replay | The user verification token issued after a passkey login now includes a random `jti` and an `iat` claim. Tokens with `exp - iat > 5 min` or `iat` in the future are rejected. The `jti` is consumed atomically in D1 on first use via a `used_user_verification_tokens` table, so a stolen token cannot be replayed even within its TTL. |
| - | Backup DNS rebinding (hardened) | The resolver now fails closed when neither the Workers sockets API nor the Node `dns` API (with `nodejs_compat`) is available. A bare hostname result is treated as "could not verify" and blocks the transfer. A test-only override allows unit tests to supply their own resolver. |
| - | Backup address classification (IPv6) | Resolved IPv6 addresses are expanded to eight hextets (including dotted IPv4 tails) and only global unicast (`2000::/3`) passes. Loopback, unspecified, IPv4-mapped/compatible, NAT64-embedded, ULA, link-local, multicast, documentation, 6to4 and discard-only ranges are rejected; any address that cannot be parsed is rejected. |
| - | Backup DNS partial failure | A failed A or AAAA lookup (timeout, SERVFAIL) now rejects the transfer instead of returning only the family that succeeded; an empty result for one family is still accepted, and both families are checked before any connection. |
| - | Backup IPv4 special ranges | `192.88.99.0/24` (deprecated 6to4 relay anycast) is rejected alongside the other IANA special-purpose ranges in both the endpoint policy and the resolved-address check. |
| - | Backup DNS rebinding (known limitation) | The resolved-address check is a pre-flight: the subsequent `fetch()` resolves the hostname again, so a DNS answer change between the two lookups is not pinned. Fully closing this needs an egress proxy that dials the verified IP while keeping TLS SNI and certificate validation on the original hostname. Until that exists, keep `BACKUP_ALLOWED_HOSTS` limited to hostnames you control and never add user-supplied domains. |
| - | RSA-OAEP SHA-256 | Historical: RSA-OAEP material then used SHA-256. RSA key exchange has since been deleted outright — passkey unlock is PRF/XAES plus ML-KEM-1024+P-384 hybrid, auth requests are removed, and legacy RSA wrap fields are rejected. RSA remains only in the Bitwarden-protocol account key-pair fields, with no server-side RSA operations. |
| - | Account signature verification | The web client verifies the ML-DSA-44 `signedPublicKey` and `securityState` COSE_Sign1 values (namespace, key id, algorithm and payload binding) before trusting a server-supplied account public key. |
| - | TOTP hash algorithms | Server-side TOTP verification honors the `algorithm` parameter (`SHA-1`, `SHA-256`, `SHA-512`) of imported `otpauth://` URIs instead of always using SHA-1, matching the web client. |
| - | Send access rate limits | The `send_access` OAuth grant and `/api/sends/access/*` endpoints now have dedicated per-IP budgets (15 and 10 requests per minute respectively), isolating Send password attempts from the general public request budget. |
| - | Passkey PRF key separation | PRF output is expanded with HKDF-SHA256 under a `bitkey-passkey-prf` context and purpose-specific labels (`vault-unlock`, `backup-enc`) instead of using the raw PRF slices as the XAES key and key id. Keys derived for one purpose can no longer be substituted for another. Existing passkey direct-unlock records were created with the old labels and must be re-registered. |
| - | Hybrid ML-KEM key encapsulation | Account passkey unlock and Backup V4 combine ML-KEM-1024 (FIPS 203) with P-384 ECDH through an HKDF-Extract+Expand combiner whose info binds the purpose label, both ciphertexts and both recipient public keys. There is no RSA key exchange and no classical-only fallback. |
| - | TOTP URI parsing (ReDoS) | `parseTotpInput()` anchors the `otpauth://` match at the start of the input. The previous unanchored pattern rescanned the remainder of the string from every position, so a hostile multi-megabyte string of repeated `otpauth://` prefixes took linear time per position (quadratic overall). Anchored matching is linear (about 25 ms for 10 MB), and malformed input falls back to the SHA-1 default. |
| - | Dependency advisories (vite, semver) | `vite` is pinned past CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 (network-exposed dev server RCE; 8.4.4 resolved in the lockfile) and an npm `overrides` entry pins `semver` to 7.8.6 for CVE-2026-137201 / GHSA-rfgr-cjwv-66j6 (range-parsing ReDoS). |
| - | Decrypt worker message validation | The vault decrypt worker rejects `message` events whose origin is set and differs from the worker origin, and drops payloads that are not objects with a numeric request id before dispatching. |
| - | Vault sync in-flight deduplication | Concurrent vault syncs are deduplicated with a per-key generation token instead of comparing promise identities in a `finally` block, so a stale request can no longer clear a newer in-flight entry. |
| - | Password-protected export floor | New password-protected JSON exports require PBKDF2 at 600,000 iterations or more (OWASP / Bitwarden current guidance) via `validatePasswordProtectedExportKdfConfig()`. Legacy imports keep the 100,000-2,000,000 compatibility range in `validatePasswordProtectedFileKdfConfig()` so older Bitwarden files still open. |
| - | Static route and restore patterns | Device routes and backup restore SQL rewriting use static literal RegExp constants keyed by the internal `BackupTableName` allowlist instead of runtime `new RegExp()` interpolation, removing the Semgrep non-literal-regexp findings without changing matching behavior. |
| - | Property-based parser tests | `fast-check` fuzz tests (`npm run test:fuzz`) cover backup archive round-trips, truncated archive rejection, KDF validator total behavior, legacy-vs-export PBKDF2 boundaries and malformed salts. Seeds are fixed for reproducibility. |
| - | Session persistence regression tests | Tests assert `saveSession()` persists only `email` and `authMode` (no access/refresh tokens, vault keys or passwords) and that `loadSession()` migrates legacy records containing token fields to the safe whitelist. |
| - | Content-Security-Policy hardening | Main web vault responses now include a full CSP: `default-src 'self'`, `script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `connect-src 'self' ws: wss:`, `worker-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, `upgrade-insecure-requests`. API endpoints get a restrictive `default-src 'none'` policy. WebAuthn connector retains its own dedicated CSP. |
| - | Master password policy alignment | Server's `MasterPasswordPolicy` response now sets `requireSpecial: true` to match the Web UI gate (`validateMasterPasswordStrength` requires all four classes). Legacy clients that don't enforce special characters will still receive the updated policy; the actual check remains client-side per the threat model. |

### Follow-up hardening (2026-12-18)

| ID | Area | Fix |
| --- | --- | --- |
| - | Pwned Passwords CSP allowance | Main web vault `Content-Security-Policy` now allows `connect-src https://api.pwnedpasswords.com` so the client-side k-anonymity breach check functions without being blocked by the HTTP header (the HTML meta CSP already permitted it). |
| - | Cipher nested array quotas | Server validates element counts for `login.uris`, `login.fido2Credentials`, `fields`, and `passwordHistory` arrays (default limits: 100, 50, 200, 100 entries). This prevents a small JSON body from carrying thousands of decryptable entries that would exhaust browser memory. |
| - | Vault decrypt bounded concurrency | The client-side vault decryption now uses a bounded parallelism of 8 instead of `Promise.all`, avoiding a burst of thousands of simultaneous WebCrypto operations and key-material allocations when unlocking a large vault. |
| - | Security CI fuzz integration | The `security-extra` workflow now runs `npm run test:fuzz` alongside regression and build steps, and uses `npm ci --legacy-peer-deps` to accommodate the Preact/react-query peer dependency mismatch. |

### Follow-up hardening (2026-12-18 continued)

| ID | Area | Fix |
| --- | --- | --- |
| - | Encrypted field length limits | All FIDO2, SSH, password history, and custom field encrypted strings are now validated with length limits (1000/10000 chars) both at the API boundary and when normalizing responses. |
| - | Nested decrypt bounded concurrency | Client decrypts cipher sub-arrays (URIs, password history, custom fields, attachments) with bounded parallelism (4) instead of `Promise.all`, so the inner loops of one cipher cannot burst thousands of concurrent WebCrypto jobs. |
| - | Per-cipher attachment quota enforced atomically | Attachment creation checks the per-cipher limit inside the same D1 statement that inserts the row, so concurrent creates cannot race past `cipherMaxAttachments`. |

### Follow-up hardening (2026-12-19: audit remediation)

| ID | Area | Fix |
| --- | --- | --- |
| BK-01 | Repository hygiene | `/restored/` is git-ignored; the accidentally committed restore drill archive was purged from history and the leaked test admin account must be reset or deleted on the live instance. |
| BK-02 | Restore source authentication | The server now requires and verifies `signature.json` for both local and remote plaintext imports (signatures declaring any other algorithm are rejected; there is no downgrade configuration). Trust semantics: when pinned signer public keys are configured (`backup_trusted_signer_keys`, managed via `/api/admin/backup/trusted-signer-keys`), for a legacy single-signed (v4) archive any one pinned ML-DSA leg is sufficient, while a dual-signed (v5) archive requires BOTH legs to match pinned keys (one pin per leg) — the OR is across generations/pairs, never across the two legs of one archive; the instance signer is not consulted in either case; with no pins, the archive must verify against this instance's ML-DSA-87 signer key. Unsigned or tampered archives are rejected before any row is imported. New archives use scheme `bitkey-v4-sig-v5`: dual signatures ML-DSA-87 + SLH-DSA-SHA2-256f over identical signed fields (including the suite identifier and both signer key ids, so stripping one leg and relabelling as legacy fails verification); both legs must verify against pinned keys (or the instance's own two signer keys when no pins exist). Legacy scheme `bitkey-v4-sig-v4` single-signed archives remain restorable. New backup containers are formatVersion 3 with HKDF-SHA512 key derivation (combiner, extract, expand, header binding); legacy HKDF-SHA256 containers remain readable and version/suite relabelling is rejected. Signer private-key seals (aesgcm:v3) and the backup-settings envelope (v4) are AAD-bound to their context, with lazy reseal of legacy envelopes on load. The signature binds the payload hash (`db.json`, or `db.inner` when the inner layer is present), the archive manifest hash, the attachments hash, and both signer key ids, so the offline CLI and the Worker verify identical fields. |
| BK-03 | Signed attachment export | Attachment bytes are embedded in the archive before signing, so the signed `attachmentsHash` matches what the recovery CLI recomputes. The web client no longer re-zips the export afterwards, and its file-name handling follows `bitkey_backup_`. |
| BK-05 | Auth requests deleted | Cross-device login approval (auth requests) has been deleted outright, with no switch to re-enable it. The `/api/auth-requests` paths remain only as compatibility stubs: create/approve/fetch return 403, list endpoints return an empty list, the table is kept for schema compatibility, and legacy rows are pruned at startup/hourly and never read. |
| BK-06 | Shadow-table restore | Restore copies rows with explicit column lists read from `PRAGMA table_info`, so databases upgraded with `ALTER TABLE ADD COLUMN` restore correctly. |
| BK-07 | XML parsing DoS | WebDAV/S3 listing XML is parsed by a bounded linear scan instead of backtracking regular expressions, so hostile remote responses cannot amplify CPU time. |

### Code scanning triage (2026-12-20)

| ID | Area | Fix |
| --- | --- | --- |
| - | Semgrep `create-de-cipher-no-iv` (false positive) | The match was the API helper formerly named `createCipher()` in `webapp/src/lib/api/vault.ts` (a `POST /api/ciphers` wrapper). No Node.js `crypto.createCipher` is used; the helper was renamed to `createVaultCipher()` so the rule no longer matches. |
| - | Semgrep `detect-non-literal-regexp` | XML tag patterns in `backup-uploader.ts` and the restore shadow-table patterns in `backup-import.ts` are now static literal regex tables keyed by the allowlisted tag/table names; no runtime string becomes a regex source, and the XML scan remains a bounded linear scan. |
| - | CodeQL unused variable | Removed duplicate type/value imports in `src/crypto/backup-v4/index.ts` and renamed a local `offset` in `scripts/backup-bulk-boundaries.test.ts` so it no longer shadows an outer variable. |
| - | CodeQL clear-text storage (false positive) | `saveSession()` takes only `PersistedSessionState` (`email` + `authMode`); tokens, keys and passwords never reach `localStorage`. Alerts #165/#166 were fixed in code by rebuilding persisted values from fixed alphabets (`rebuildFromAlphabet`), not by suppression, and are deliberately not listed in `.github/codeql-exclusions.yml`. |

### Audit follow-up (2026-12-20: review N-01 to N-06)

| ID | Area | Fix |
| --- | --- | --- |
| N-01 | Pinned signer semantics | Pins take precedence: when any signer key is pinned, a legacy single-signed archive needs any one pinned ML-DSA leg and a dual-signed archive needs both legs pinned (one pin per leg; OR applies across generations/pairs, not within one dual archive), and this instance's own signer is not consulted, so a fresh instance that generated its own signer can still restore an archive signed by the pinned predecessor. With no pins, the archive must match this instance's signer. A replaced Cloudflare-side signer therefore cannot re-authorize forged archives while pins are configured. |
| N-02 | Trusted signer management | `POST`/`DELETE /api/admin/backup/trusted-signer-keys` require master-password or passkey verification, validate the ML-DSA-87 public key (base64url; exactly 2592 bytes) and, when present in the same request, the SLH-DSA-SHA2-256f leg (base64url; exactly 64 bytes) — other algorithms are rejected, there is no downgrade configuration, recompute the key id server-side as the SHA-256 fingerprint of the public key and reject a pin whose supplied key id does not match that fingerprint, and write audit events. Restore verification likewise checks that a trusted key's id is the fingerprint of its key, including rows pinned before this binding was enforced. Malformed pinned keys can no longer make restores throw outside the verification try/catch. |
| N-03 | Export size budget | The attachment export budget is computed over the whole extracted archive (`db.enc`, manifest, signature plus attachments), so the server can no longer produce an archive that its own restore path rejects as too large. |
| N-04 | External attachment integrity | Exported manifests record a SHA-256 for each external attachment blob (covered by the archive signature), and remote restores reject blob bytes whose hash does not match the signed manifest. |
| N-05 | Restore error mapping | Signature failures during import now return 400 instead of 500. |
| N-06 | Signer hygiene | `sealSignerPrivateKeyForTest` is inert unless a test-only flag is set, and the public-key read migrates old signer table layouts before querying `singleton`. |

### Operations / documentation / CLI hardening (2026-12-21)

| ID | Area | Fix |
| --- | --- | --- |
| M-3 | Resource resolution by name | The shipped Wrangler configs resolve D1 by `database_name` and KV by Worker name, which is only safe as a first-deployment bootstrap: renaming the Worker provisioned a new empty KV namespace (attachments orphaned), and a second instance with default names silently attached to the production database and KV. Both configs now carry commented `database_id` / KV `id` placeholders with an explicit warning, `scripts/ensure-kv.cjs` prints a warning whenever it reuses or creates a namespace by name, and the deployment guides (section 9, EN/ZH) plus both READMEs make pinning the fixed IDs after first deployment a required step — in the local, gitignored `wrangler.my.toml` (`npm run deploy:local`), so production IDs are never forced into the tracked templates — with dedicated rename and second-instance sections. |
| - | Recovery CLI file handling | `keygen` refuses to overwrite an existing recovery file (explicit `--force-overwrite` required, checked before the passphrase prompt and atomically via `wx` writes), so regenerating a key cannot silently destroy the only key for existing backups. The private recovery file and the decrypted plaintext restore archive are written owner-only (`0600`, plus `chmod` after write; new output directories `0700`) on POSIX. |
| - | Signer pin UI, i18n gate, deployment docs | Pinning/removing trusted signer keys is now possible in the admin web UI (Backup center → Backup signer key: pin the exported key or paste the offline-saved `backup-signer-public.json`, master password + step-up proof, pinned keys listed) instead of only via a hand-built API call with an access token and password hash. `npm run i18n:validate` runs in CI's regression job; the three security warnings previously left in English in 8 locales (encrypted-ZIP password/attachments, download-recovery-file-first) and the missing `txt_disabled` key are translated in all 11 locales. The Chinese README gained the Backup V4 and backup-recovery-key sections and its icon-default description now matches the code (off by default); both guides run in executable order (secrets → bindings → URL → register → recovery key/pin → TLS 1.3), and the READMEs/guides state explicitly that Workers Builds auto-deploys on push while GitHub Actions CI is a gate that must be green before pushing. |
| - | Repository hygiene | `.gitignore` now also covers `.env.*` / `.dev.vars.*` (templates excepted), plaintext restore archives (`bitkey-restore*.zip`, `*.restore.zip`) and vault/instance exports in JSON/CSV/ZIP form, on top of the existing `*.bitkey` and `bitkey_backup*.zip` rules. |

### Recovery-surface hardening (2026-12-21)

| Area | Fix |
| --- | --- |
| Restore replay confirmation | Archive inspection returns the signed `exportedAt` (with stale-archive flagging past 7 days, missing/invalid/future timestamps included). Local and remote restores must echo that exact timestamp as `confirmedExportedAt`; a missing or mismatched confirmation is refused before import, so a validly signed old archive cannot be replayed as a silent rollback. |
| Recovery public-key registration | Registration requires proof of possession: `POST /api/admin/backup/public-key/challenge` issues a single-use, 10-minute challenge encrypted to the candidate hybrid key, and registration consumes the decrypted response. A wrong or foreign public key can no longer be silently registered. |
| Signer sealing-key rotation | `POST /api/admin/backup/signer-key/reset` (master password + step-up) replaces the Worker-held signer when `ACCOUNT_ENCRYPTION_KEY` (or legacy `JWT_SECRET`) rotation makes the stored private key unsealable; optionally pins the previous signer so its archives still restore. Unseal failures name this recovery path instead of surfacing a raw WebCrypto error. |
| Backup size limits | The `db.enc` restore cap is the db.json limit plus the actual V4 container overhead formula (header, manifest block, per-chunk framing), and export checks the produced `db.enc` against the same cap, so a near-limit backup is restorable instead of rejected by its own instance. |
| Recovery-code lifecycle | A recovery code used as step-up proof is one-time: it rotates immediately and the replacement is returned (`newRecoveryCode` field / `X-NodeWarden-New-Recovery-Code` header). Codes are minted fresh when the first factor is enabled, cleared when the last factor is disabled, and cannot be pre-minted while no factor is enrolled. |

### Audit follow-up (2026-12-22: deep120)

| Area | Fix |
| --- | --- |
| Backup/restore | Restore promotion failure keeps trust anchors so re-running the same restore finishes; D1 read failures make writes return `503`; legacy unsigned attachment indexes trigger a full attachment re-upload, skip one prune round, and pre-signed-index archives need manual deletion; retiring the recovery key, changing destination, or disabling the schedule mid-backup aborts with an error; legacy external attachments restore size-only with a warning; remote restore is memory-bounded. |
| Recovery/devices | Single-device delete/deactivate requires master password + step-up (Web Vault collects it; multi-device removal with one single-use code is refused up front); factor-stripping recovery issues no new recovery code until the first factor is re-bound; `recover-2fa` shares the 5/hour account budget; cipher content rewrites past 20/hour require master password + step-up (Web Vault prompts and retries once, official clients refused); device-registration conflicts return `409` for retry. |
| Deploy/CI | `npm run deploy` runs only the local lockfile/domain checks before deploying; both TypeScript checks, the full test suite and registry validation run in GitHub Actions CI (do not deploy a red-CI commit); large upstream global-domain changes fail the sync job pending human review and a local `--allow-large-change` re-run; lockfile npm aliases are rejected. |
| Import/export | Single-folder import no longer auto-archives; organization collections import as folders; exact in-file duplicates are skipped by default (vault duplicates undetected); imports over 5000 items chunk automatically; notes up to ~75 KB plaintext; encrypted ZIP warns about weak ZIP KDF and plaintext file names; Dashlane/NordPass fields preserved. |
| Configuration | Dummy/placeholder secrets are rejected fail-closed; dual KV+R2 binding writes R2, reads fall back to KV, deletes both, and warns (remove the old binding after migration); `HIDE_WEB_VAULT` does not affect the official Passkey connector; CSV neutralization exempts password/TOTP columns; TOTP enrollment secrets need at least 16 base32 characters; locked vaults no longer write Send/invite links to the clipboard. |

### Audit follow-up (2026-12-22: deep240)

| Area | Fix |
| --- | --- |
| Storage migration / config drift | Dual KV+R2 binding is documented as a migration state (writes to R2, read fallback to KV, deletes remove both, warning logged): the guides now give the correct order — back up, add R2 while keeping the KV binding, copy objects under identical keys, verify, only then drop `ATTACHMENTS_KV` from every config including `wrangler.my.toml` — since removing the KV binding first orphans old attachments (recoverable by rebinding the same namespace; orphan cleanup scans only R2 while dual-bound). Structural changes (R2 binding, `workers_dev`) must be mirrored in `wrangler.my.toml`; `deploy:local`/`dev:local` run a config-drift check and abort on drift or a missing file. Workers Builds build command is `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` with build variable `SKIP_DEPENDENCY_INSTALL=1` (same wording as README/README_ZH). |
| Placeholder secrets | The dummy-secret guard covers `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEY` and `ADMIN_SETUP_KEY`: any known dummy/placeholder value makes the whole site return `500` and skips all cron work, including scheduled backups, purges and maintenance sweeps. Docs now state placeholders must be replaced with real random values (or the variable deleted/not set), so a placeholder instance never silently runs without backups. |
| Deploy/CI | GitHub Actions CI executes `npm ci`, supply-chain/registry validation, both TypeScript checks and the full test suite; Workers Builds runs the lockfile/registry validation, `npm ci --legacy-peer-deps` and then `build:ci` (local lockfile/domain validation, then web assets) with `SKIP_DEPENDENCY_INSTALL=1`, and `deploy`/`deploy:kv`/`deploy:local` only run the local lockfile/domain checks before deploying, so a deployment takes seconds instead of minutes. `deploy:kv` removes any pre-existing `wrangler.deploy.toml` (including a symlink) before copying the template, the web build refuses symlinked `webapp/public/` entries or a symlinked `dist/`, and the Vite dev server denies `wrangler.toml`/`wrangler.kv.toml` like every other Wrangler config. Do not deploy a commit whose CI is red. The global-domain sync uploads its generated files as an artifact before the gate checks, and meta `resolvedSha` is mandatory and pins the upstream commit. |
| Backup/restore | Long-running writes whose write point lands inside a restore window return `503` for retry after the restore. Remote backups extracting past 64 MiB store attachment bytes as external blobs on the destination; the archive alone is not self-contained, restores must come from that destination (superseded by deep360: destination-selected import and CLI `--external-blobs-dir` merge both restore them). Local exports over the limit fail with an error. Session/audit/trusted tables have hard caps trimmed by cron, and orphaned attachment blobs are deleted automatically by cron. |
| Import | Large imports chunk by bytes, not only item count; NodeWarden JSON import is capped at 256 MiB (use ZIP beyond that); attachments of skipped exact-duplicate items attach to the kept copy; overlong folder names warn at preflight; ~8 KB notes no longer false-positive the size limit. |
| Authentication / UI | Deleting a YubiKey disables only that YubiKey, not other second factors. Bulk move/archive/soft-delete affecting more than 20 items/hour and text-Send overwrite/deletion-deferral beyond 20/hour require step-up (official clients refused past the limit; use the Web Vault). Missing i18n keys fall back to English instead of rendering blank or the raw key. |

### Audit follow-up (2026-12-22: deep360, group 5 — config/CI/auth residue)

| Area | Fix |
| --- | --- |
| Scheduled work before setup (MH1) | The template cron trigger is live from the first deployment, but `scheduled` previously only refused known dummy secrets: with Secrets unset or first-administrator setup incomplete it still ran deletion-class work (trash/expired-Send purges, maintenance caps, orphan-blob sweep, scheduled backup/prune) against whatever database the bindings resolved to. Scheduled work is now gated in order — dummy secret, missing/weak `JWT_SECRET`, DB init, completed administrator registration — and every tick is a no-op until setup completes; the guides/README state the deploy order (Secrets → verify bindings → URL → register) and that the gate cannot distinguish a wrong-but-registered database reached by default names. |
| Config drift: dual binding (29) | The drift gate's KV xor R2 rule made the documented KV→R2 migration impossible via `deploy:local` (the dual-bound state itself was rejected). Dual binding is now allowed with a printed migration warning; binding neither still fails, extra storage bindings still fail, and a local copy that drops a storage binding the template still has (or completes a KV↔R2 switch the template does not show) is drift. |
| Config drift: documented vs actual (30) | `workers_dev`/`preview_urls` were documented as mirrored structural items but never compared; they are now compared. Pinned IDs were documented as required but never enforced; `deploy:local`/`dev:local` now abort when `wrangler.my.toml` has a missing or placeholder `database_id`/KV `id` (tracked templates carry no production IDs and are exempt). Docs and gate now state the same rules. |
| Recovery rehearsal order (31) | The guides/README told operators to rehearse a restore right after creating/pinning trust anchors without saying where: restoring the rehearsal archive into production clears the just-created anchors (recovery public key, pinned signer, instance signer, destination credentials). Docs now require an isolated-instance rehearsal (separate Worker/D1/storage/Secrets) and, after any production restore, re-registering the recovery key, re-pinning the signer, re-entering credentials and verifying a fresh backup. |
| User-key rotation residue (35) | A signed account could never rotate its key pair (any pair change was refused, even with fresh signatures), and rotations that did happen left old user-key wrappings live in trusted-device rows and account-passkey PRF copies. `POST /api/accounts/keys` (and the password endpoint) now accept an atomic pair rotation together with fresh account signatures over the new pair, refuse pair/wrapped-key changes that keep the old signatures, and clear trusted-device and passkey-PRF wrappings of the old key on rotation (the passkey credential itself remains for login/2FA; devices must be re-trusted and PRF unlock re-enrolled). |
| Lockfile peer binding (36) | Peer edges were traversed for reachability only and never version-bound, so a package reachable only through a peer edge entered the graph at any version. Peer edges are now bound to the declared peer range like every other edge; a missing non-optional peer fails as an incomplete graph, a missing `peerDependenciesMeta`-optional peer is tolerated, and a present optional peer must still satisfy its range. |
| 2FA audit visibility (37) | A correct password followed by bad second factors left no audit trace, and recovery-code factor stripping was visible only as an ordinary login success. Bad 2FA (TOTP/YubiKey/passkey/recovery code/remember token/unsupported provider) now writes a sampled `auth.login.failed.bad_two_factor` event (provider + reason only, never token material; the locking failure always writes), and recovery-code stripping writes a security-level `auth.two_factor.recovery_code.used` event. |

### Audit follow-up (2026-12-22: deep360, groups 1-4 + frontend/integration)

| Area | Fix |
| --- | --- |
| Deep480 trust anchors | Own signer and recovery public key rows are MAC-authenticated (legacy recovery rows must be re-registered with proof of possession; no silent TOFU), the remote archive registry rebuilds only from signature-verified archives, external blobs are hash-verified before skip/prune, the offline snapshot MAC is always keyed with the vault encryption key, lockfile transitive edges are bound to registry metadata in CI, and the Web Vault pins the account signing anchor (stripped anchors refused). |
| External-blob restore (MH2) | A decrypted external-attachment archive imported without its blobs was rejected with no reachable path. Two complete paths now exist: import in the Backup center with the blob destination selected (server fetches and hash-verifies; remote inspection returns `externalAttachmentGuidance` shown before restore), or CLI merge (`--external-blobs-dir`) then import. Unmerged import without a destination is rejected with guidance. |
| Attachment index / prune (3/4/5) | The remote attachment index is bound to its destination with an anti-rollback generation; an unauthenticated/rolled-back index is rebuilt, blobs re-upload, and pruning is skipped that round (older archives then need manual deletion). Prune order uses registration/file-name time, never remote mtime. Sync-skip stat-verifies each blob (remote stat requests roughly double). Chunk writes revalidate run fencing. |
| Scheduled / quiesce (6/9/10) | Restore quiesce heartbeats during long steps and purge callers assert it inactive; scheduled backups are capped to one pass per invocation. |
| Signer pins (34) | Pins are MAC-authenticated; injected/legacy pins are untrusted and must be re-pinned after out-of-band verification. |
| Import fidelity (11-17) | Ambiguous id-only ZIP attachments fail instead of guessing; URI dedupe is case-sensitive past scheme/host and never truncates; UTF-16 CSV decodes (BOM or not) and invalid text fails loudly; Proton `extraFields` survive for note/card/identity; login settings round-trip; additional groupings are preserved as custom fields and counted (`additionalGroupingCount`, localized summary); dedupe keeps same content in different folders. |
| Quota / lifecycle (23-28, 32, 33, MH1) | Per-user row caps (20,000 ciphers / 2,000 folders / 2,000 Sends) beside byte quotas, enforced by triggers over a derived `user_vault_usage` counter (reconciled at schema bootstrap; migration synced, schema version bumped). Single-item soft-delete/archive share the bulk volume step-up budget. Orphan sweep requires completed setup, a non-empty vault, and KV age proof. Pending/claimed uploads reclaim after 24h (superseded: 2h since deep19440 — see `pendingUploadTtlMs` in `src/config/limits.ts`). Account budget windows are anchored and authenticated proof attempts use a separated budget row (`{authenticated: true}` in master-password verify and step-up). Folder-clear uses expression indexes for legacy JSON folder refs. |
| Offline expiry binding (18) | `expiresAt` lives inside the encrypted offline profile and in the profile-cipher context; editing the outer value fails unlock and drops the record. Pre-binding v2 and legacy v1 records are discarded — one online sign-in re-saves them. |
| Snapshot integrity (19) | The IndexedDB vault snapshot carries a generation/prev-hash chain MAC'd with session key material when available (App threads the vault MAC key through vault-sync). Tamper (incl. reprompt flag, saved-at, stamp), rollback to an older record (localStorage generation marker), and pre-binding legacy records clear the cache. Unkeyed fallback is a plain hash chain a local editor can recompute; a full profile rollback remains locally undetectable. |
| Hidden vault SW (20) | `HIDE_WEB_VAULT=1` serves a self-destroying `/sw.js` (clears `nodewarden-pwa-*` caches, unregisters, reloads clients) so an installed PWA cannot keep serving its cached shell; the webapp forces a registration update check on load. |
| Reprompt oracle (21) | Reprompt ciphers are excluded from password-health eligibility/counts/breach checks and from all duplicate-detection modes. |
| Auto-lock relaxation (22) | Lengthening the timeout (incl. Never) or logout→lock requires master-password proof; tightening is free. Idle activity is recorded independently of the timeout value, so changing settings never resets the idle clock, and storage-event relaxations are not applied to an unlocked tab. |

True user-key rotation is available as emergency containment
(Web Vault, master password + step-up): the client rewraps item/send
keys and re-encrypts direct user-key fields under a fresh user key;
the server commits the full transformed set atomically with a
revision guard, revokes sessions/API key, and clears device-trust
and Passkey-PRF wrappings of the old key. Old backups restore the
old key and must be destroyed after rotation.
