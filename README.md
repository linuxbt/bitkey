<p align="center">
  <img src="./Bitkey.svg" alt="Bitkey Logo" width="380" />
</p>

<p align="center">
  Personal password manager running on Cloudflare Workers
</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/linuxbt/bitkey">Deploy to Cloudflare</a>
</p>

<p align="center">
  <a href="https://workers.cloudflare.com/"><img src="https://img.shields.io/badge/Powered%20by-Cloudflare-F38020?logo=cloudflare&logoColor=white" alt="Powered by Cloudflare" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-LGPL--3.0-2ea44f" alt="License: LGPL-3.0" /></a>
  <a href="https://github.com/linuxbt/bitkey/tags"><img src="https://img.shields.io/github/v/tag/linuxbt/bitkey" alt="Bitkey version" /></a>
</p>

<p align="center">
  <a href="#version-history">Version history</a> |
  <a href="https://github.com/linuxbt/bitkey/issues">Issues</a>
</p>

<p align="center">
  <a href="./README_ZH.md">中文</a> |
  <a href="./Bitkey-Beginners-Guide.md">Beginner guide</a> |
  <a href="#client-compatibility">Client compatibility</a> |
  <a href="./CONTRIBUTING.md">Contributing</a> |
  <a href="./SECURITY.md">Security policy</a>
</p>

> **Disclaimer**  
> This project is for learning and discussion purposes only. Please back up your vault regularly.  
> Bitkey is a secondary development based on NodeWarden. Thanks to NodeWarden for providing the open-source framework and to Bitwarden for providing client support. Bitkey is not affiliated with Bitwarden. Report Bitkey issues to this repository rather than to the Bitwarden or upstream NodeWarden teams.

---

## Version history

> The entries below are the released history (latest: 2.1). The
> default branch carries unreleased 2.2.0 development
> (`package.json` / footer already read 2.2); 2.2 has **not** been
> released or tagged yet. Unreleased changes are tracked in
> [CHANGELOG.md](./CHANGELOG.md) under `[2.2.0] - Unreleased`, and
> behavior notes in the guides that say "since 2.2" describe that
> unreleased branch state, not a published release.

### 2.1 post-quantum instance backups (Backup V4) - 2026-12-19

Instance backups now use **ML-KEM-1024 + P-384 hybrid KEM + XAES-256-GCM** end-to-end encryption (Backup V4). The Worker only ever holds your backup **public** keys; the recovery **private** keys stay on your device. A stolen backup object, or a read-only copy of D1/KV/R2, cannot be decrypted without the recovery file and its passphrase.

**Before deploying**, register a backup public key. Until one is active, exports fail with `No active backup public key`. See [backup recovery keys](#backup-recovery-keys).

- The archive is still a ZIP with `manifest.json`, `db.enc` and attachment blobs. `db.enc` is now a V4 container: a fixed header, an authenticated manifest encrypted under an HKDF-SHA512-derived key (container formatVersion 3; legacy HKDF-SHA256 containers still decrypt), and XAES-256-GCM chunks.
- The manifest is bound to the archive's readable `manifest.json` hash, so swapping the encrypted payload between archives is rejected on decrypt.
- The server cannot restore an encrypted V4 archive. Decrypt it locally with the recovery CLI, then import the resulting plaintext archive. The recovery private key and passphrase never leave your device; the Worker only accepts the resulting plaintext archive.
- Old symmetric backups cannot be decrypted by this version. Restore them with the matching older release first if you still need them.

### 2.1 security audit fixes - 2026-12-15

**Personal API keys and Send now default to off.** Enable each with a [build variable](#optional-build-features) and redeploy. **Third-party website icon lookups also default to off**, but they are not a build feature: enable them at runtime by setting the Worker Secret `DISABLE_ICON_DOWNLOAD=0` (type **Secret**, not Text; no rebuild needed), and only if you accept sending vault website domains to third-party icon services. The first administrator now registers with an `ADMIN_SETUP_KEY` you configure yourself as a Worker Secret (type **Secret**, not Text), instead of a key printed to the deployment log.

**Before deploying with WebDAV or S3**, configure an independent `BACKUP_SETTINGS_ENCRYPTION_KEY` and set `BACKUP_ALLOWED_HOSTS`. Keep the original `JWT_SECRET` until you verify the settings migration and test a restore. Follow the [remote backup upgrade steps](#security-upgrade-and-backup-compatibility).

- **V-01 and V-02** Master-password and Send checks no longer accept legacy verifier values directly. Background batches migrate recognized records and disable Sends with unrecognized unsalted verifiers. [Check migration progress in D1](#legacy-credential-checks) after deployment.
- **V-03** Remote backup transfers require an exact allowlisted hostname and HTTPS on port 443. Redirects are rejected. An empty list blocks remote transfers. This reduces DNS rebinding risk but does not pin connection IPs.
- **V-04 and account privacy** All accounts use fixed Argon2id parameters (6 iterations, 256 MiB, parallelism 4). Both prelogin routes return the same KDF for every email without looking up the account. Custom account KDFs are no longer supported.
- **Device privacy** Removed the public email and device lookup. Anonymous requests to `GET /api/devices/knowndevice` now receive `401` regardless of the supplied headers. Signed-in users can still manage their own devices.
- **V-05** JWT checks cover issuer, audience, purpose, issue time and lifetime. Clients may need to refresh sessions or sign in again. Regenerate temporary upload and download links.
- **V-06** Opening backup settings as an administrator migrates v2 connection settings to v3 using an independent key. Since Backup V4, archives are encrypted to your ML-KEM-1024 + P-384 hybrid recovery key (see [backup recovery keys](#backup-recovery-keys)).
- **V-07** Both Wrangler configurations now set `compatibility_date` to `2026-07-01`.
- **Cross-device login approval (auth requests) is deleted.** The old `/api/auth-requests` paths remain only as compatibility stubs: create/approve/fetch return 403, list endpoints return an empty list, and legacy rows are pruned at startup/hourly. Sign in on each device with the master password or an account passkey.
- **Send password attempts** are limited: the `send_access` OAuth grant and the `/api/sends/access/*` endpoints each have dedicated per-IP budgets (15 and 10 requests per minute respectively), so a leaked Send link cannot be brute-forced.
- **Remote backup destinations** are resolved before each transfer and rejected if the hostname points at a private, loopback, link-local or metadata address, so a DNS change cannot bypass the allowlist.
- **Master password policy** The web vault now requires at least 16 characters with upper case, lower case, numbers and a special character when registering or changing the master password. Common and predictable passwords (for example `Admin...` or `123456...`) are rejected. Registration and password changes also check against the public Pwned Passwords k-anonymity range API (only the first 5 hex digits of a SHA-1 leave the browser) and refuse passwords known to have leaked. All checks run in the browser; the plaintext password is never sent to the server.
- **Website icon lookups** are off by default. Set the runtime Worker Secret `DISABLE_ICON_DOWNLOAD=0` (not a build variable) only if you accept sending vault website domains to third-party icon services.
- **CSV exports** now neutralize formula-triggering cells (leading `=`, `+`, `-`, `@`, tab, CR) instead of only warning — except the password and TOTP columns, which are never neutralized (kept byte-for-byte for re-import) and can still execute as formulas in a spreadsheet. Never open a CSV export as a spreadsheet; use encrypted JSON when unsure.

**Local verification** passed all 230 tests, frontend and backend TypeScript checks and validation for 11 languages. We checked the web and Worker builds with each feature enabled separately, both enabled, both unset and invalid values. Switching Send on or off forces a fresh sync on the next connection while keeping cached vault items available offline. Migration checks used local D1 test data. Administrators still need to verify production D1 migration and test a remote backup restore after deployment.

### 2.1 password-protected JSON imports and exports - 2026-12-15

- Bitkey uses Bitwarden's Argon2id salt handling and preserves leading and trailing spaces in the file password. It no longer retries with the old Bitkey salt or a trimmed password.
- Fixed imports and sync for Bitwarden clients that encrypt the name inside the item. The web vault can read, edit and re-export these imported items. A rejected item no longer leaves newly created folders behind during validation.
- **Argon2id file limits** Password-protected JSON, including JSON inside ZIP archives, requires 6–10 iterations, 32–256 MiB of memory and parallelism of 4–16. Files outside these limits or using the old Bitkey salt must be re-exported from their source. Editing the KDF fields cannot convert an encrypted file.

### 2.1 deployment update - 2026-12-15

Both `workers.dev` and Version URLs are disabled by default. **If you rely on `workers.dev`, verify a custom domain before updating or keep `workers_dev = true` in your deployment.** See [Worker URLs](#worker-urls).

### 2.1 - 2026-12-14

**Upgrading from 2.0 preserves accounts. Keep the current D1 database, KV/R2 storage and permanent secrets.**

- New Bitkey web passkey unlock stores a PRF-derived, authenticated XAES-256-GCM envelope for direct vault unlock. No RSA-wrapped copy is stored: submitting legacy RSA wrap fields is rejected, and older RSA-only passkeys must re-enable direct unlock in the web vault.
- Cross-device login approval (auth requests) and the legacy RSA-wrapped passkey unlock copy have been deleted outright; there is no switch to re-enable them. Account passkeys unlock via PRF/XAES direct wrapping plus the ML-KEM-1024+P-384 hybrid wrap. RSA account-key fields required by the Bitwarden-compatible protocol remain.
- The web vault masks login passwords, TOTP secrets, card numbers, security codes, identity numbers, bank details, PINs and passport and license numbers during creation and editing. SSH private keys and hidden custom fields retain multiline formatting. API secrets, Yubico secrets, recovery codes and TOTP QR codes are hidden by default in settings.
- See the deployment guide for the Cloudflare steps to require TLS 1.3 on a custom domain.

### Updates since 2.0 - 2026-12-14

- **Settings → Domain Rules → Submit PR** now opens Bitkey's [custom domain rules](./src/static/global_domains.custom.json) for editing on GitHub. The web vault and issue templates now link to Bitkey's project resources.
The Chrome and Firefox extension and CLI tests predate the removal of the public device lookup. See [client compatibility](#client-compatibility) for test coverage.

- Fixed an unexpected error during vault initialization after successful password verification in Bitwarden clients. The web vault signs the account public key and security state with ML-DSA-44 and encrypts the signing key with XAES-256-GCM.
- New accounts get V2 signatures at registration. For an existing 2.0 account, **sign in once with your master password in the updated web vault**. The browser checks the existing key pair and adds missing signatures. Keep D1, KV or R2 and all permanent Secrets (`JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`, and `BACKUP_ENCRYPTION_KEY` if set; the first two are always required, the third before remote backup settings are saved, the fourth once inner-layer backups exist). You can continue using your existing account.
- D1 adds the signature column automatically. Instance backups and restores preserve account signatures. If the connection drops during setup, the web vault stays usable and retries on the next password sign-in.
- The web vault leaves “Trust this device for 30 days” unchecked by default. When you opt in, the server sets a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. The web vault no longer receives the trust token in login JSON or stores it in `localStorage`. Web trust lasts at most 30 days. Only Bitwarden clients are eligible for permanent trust. Signing out online revokes trust for that browser. Offline unlock remains a separate option.
- The server verifies web and Bitwarden client trust separately. The upgrade invalidates all old remember tokens because the old records did not distinguish the two. **Before upgrading, make sure each team member has access to their second factor or recovery code.** They can opt in again at their next two-step login.
- Signed and authenticated attachment uploads share a single-use D1 write permit for both KV and R2. D1 updates automatically. Existing and restored attachments stay intact. Finish uploads before deploying or start any unfinished uploads again afterward.
- Added [instance quotas](#instance-quotas) shared across accounts on the same D1 database. Upgrades count existing files automatically and require no new Worker variables.
- The web vault now encrypts the user ID, display name and role in offline unlock records with XAES-256-GCM. Startup removes the separate plaintext profile snapshot. Offline records saved before the expiry binding (including legacy v1 records) are discarded rather than upgraded: sign in online once to re-save them.

### 2.0 - 2026-12-14

**Upgrades from versions before 2.0 require a new vault.** Register with a separate, empty D1 database and empty KV or R2 storage. Earlier accounts, ciphertext and instance backups cannot be migrated directly. Deployment does not delete resources. Retain any old environment and backups you need.

- The web vault uses XAES-256-GCM for items, folders, attachments, Sends and account private keys. All account master keys use Argon2id with 6 iterations, 256 MiB and parallelism 4.
- The master key still wraps the (XAES-256-GCM) user key with AES-256-CBC and HMAC-SHA256, as the Bitwarden client protocol requires for that field. PBKDF2 remains in login verification, Send passwords and external encrypted files. RSA remains only in the Bitwarden-protocol account key-pair fields; Bitkey's own surfaces are ML-KEM-1024+P-384 / ML-DSA-87 (see below).
- Configure `ADMIN_SETUP_KEY` as a Worker Secret in Cloudflare before the first registration (type **Secret**, not Text). Generate a strong random string (64 hex characters recommended) and set it once. The first administrator must submit this exact value when registering. While any account exists, first-administrator registration stays closed: redeploying or changing the Secret never reopens it. Only if every account is deleted does setup open again, still requiring the `ADMIN_SETUP_KEY`. See the [beginner guide](./Bitkey-Beginners-Guide.md).

### 1.0 - 2026-12-13

Bitkey's first named release consolidates the security audit fixes and deployment improvements below. The application displays `1.0`; npm package metadata uses `1.0.0`. The earlier Bitkey branding, default D1 + KV deployment and KDF settings remain part of this release; the upstream comparison below describes that foundation separately.

| Area | Fixes and improvements in 1.0 |
|---|---|
| Concurrent rate limits | Reserve verification budgets atomically before checking credentials, refund only the successful request's reservation, and apply budgets to token and signed public upload/download routes. Anonymous 2FA recovery cannot consume an authenticated user's sensitive-operation budget. |
| Trusted client IP | Remove `X-Real-IP` / `X-Forwarded-For` fallbacks. Production rate limits use only `CF-Connecting-IP`; a forged `Host` header cannot enable the local development fallback. |
| Account secrets and API keys | Encrypt stored TOTP secrets and recovery codes with an independent account key. Migrate old credentials; store API keys as hashes, show new keys once, and distinguish creation from rotation. Password/related 2FA changes and bans invalidate keys; rotation also revokes sessions. |
| First administrator setup | Require a deployer-configured `ADMIN_SETUP_KEY` Worker Secret and record setup in D1 (delete the key after registering; if every account is later deleted, setup reopens with the key). The key is never printed to deployment logs. |
| Session invalidation | Read user and device security state from D1 when authorizing each access token, removing the per-isolate stale-state window. |
| Signed tokens and refresh sessions | Require HS256/JWT headers and a finite, unexpired numeric expiration. Reject legacy refresh records missing security/device stamps or an absolute deadline. Rotate every refresh token atomically; replay of a spent token after the concurrent-request grace period revokes that login's token family. |
| Login requests | Deleted outright (no switch to re-enable): cross-device login approval is not offered; sign in with the master password or an account passkey on each device. |
| Devices and privileged actions | The web vault requires fresh master-password + step-up proof to trust, deactivate or delete a device and to clear audit logs. Only active administrators can initialize global Yubico credentials, including through implicit setup. Binding a new YubiKey requires an OTP. |
| Backup transport and icons | Require HTTPS backup destinations. WebDAV/S3 requests reject redirects; icon downloads also refuse redirects and private host targets. External domain icon queries are off by default and only run with an explicit `DISABLE_ICON_DOWNLOAD=0`. |
| Backup encryption and configuration | Introduce format 3: AES-GCM encrypted `db.enc` with an authenticated manifest and an independent backup key. Export only allowed configuration and exclude runtime provider secrets; restore 2FA data using the destination account key. |
| Backup and restore execution | Bound actual response bytes, transfer time and S3 pagination. Local restore, remote restore and export share a task lease. Restore rotates user security stamps, leaves outbound schedules disabled until administrator reactivation, and explicitly warns about records excluded from replacement restore. |
| File capacity and uploads | Reserve attachment and file-Send capacity atomically: 256 MiB and 1,000 objects combined per user. Enforce actual uploaded bytes for both R2 and KV, and remove partial objects after failed writes. |
| Imports and bulk operations | Limit bulk ID arrays to 20,000 before database work; check ID types/lengths. Filter ZIP entries before decompression and bound declared and actual decompressed sizes. |
| Client cryptography | Reject legacy CBC ciphertext without a MAC and reject missing MAC keys or tampering. Validate KDF parameters in derivation, account changes, imports, exports and offline records. |
| Offline privacy and caches | Make persistent offline unlock opt-in, discard old automatically saved records without consent, and clean relevant state on logout. Version runtime caches with the build and remove old caches so offline connectors cannot fall back to an earlier build. |
| Notifications | Bound WebSocket connections and message sizes; logout closes established and unhandshaken connections, and banning a user sends a logout notification. |
| Response caching | Default JSON API responses use `Cache-Control: no-store` to reduce unintended caching of sensitive responses. |
| Send and export behavior | Preserve leading/trailing spaces in Send passwords. Protect CSV export by detecting formula-like cells and requiring an explicit, localized acknowledgement before preserving those values. |
| Deployment and CI | Invoke the locally installed Wrangler without shell interpolation and preserve dashboard text variables with `keep_vars = true`. Add type checks, security/compatibility regression tests and a production build to CI; npm audit and Semgrep failures are no longer silently ignored. |
| Documentation | Add an [English beginner guide](./Bitkey-Beginners-Guide.md) alongside the [Chinese guide](./Bitkey-新手部署教程.md), and document keys, migration, backup exclusions, storage switching and rollback requirements. |

**Upgrade requirements:** configure and preserve an independent `ACCOUNT_ENCRYPTION_KEY` alongside `JWT_SECRET`, and register a hybrid ML-KEM-1024 + P-384 backup recovery key. Existing live refresh sessions are retained and rotate on their next refresh. Legacy plaintext instance archives cannot be directly restored by 1.0. Back up D1, file storage and configuration before upgrading: rolling back Git code alone does not reverse credential migration. See [security upgrade and backup compatibility](#security-upgrade-and-backup-compatibility) before deployment.

**Verification:** the release was checked locally with 64 audit-boundary tests, related authentication/concurrency/vault/KDF/notification regressions, backend and frontend TypeScript checks, 11-language validation and a production build. Local workerd/Miniflare checks covered R2/KV upload lengths and D1 quota enforcement. This does not mean that production migration, every official client, or hosted security scans have been verified.

**Remaining boundaries in 1.0** included account-specific KDF and known-device responses. See the [2.1 changes](#version-history) for the current controls. Anonymous approval spam, DNS rebinding and offline password guessing remain limitations. A user who explicitly acknowledges the CSV warning may still export formula-like values. Use encrypted JSON when unsure. When enabled, API-key login remains noninteractive. New proof requirements can affect third-party clients, and production proxy/WAF rules still require deployment-specific checks.

## Legacy credential checks

Background batches migrate recognized legacy master-password and Send verifiers. Retry sign-in after migration. Unrecognized master-password formats require account recovery. Reading a legacy Send also triggers migration. Reset the password or recreate any Send disabled due to an unrecognized unsalted format. Migration cannot revoke previously exposed credentials. Change affected passwords if exposure is suspected.

Run these read-only counts in D1 and check migration warnings. The first two counts should reach `0`. The third identifies Sends requiring attention. Keep verifier values private.

```sql
SELECT COUNT(*) AS raw_legacy_master_hashes
FROM users
WHERE master_password_hash IS NOT NULL
  AND master_password_hash <> ''
  AND master_password_hash NOT LIKE '$%';

SELECT COUNT(*) AS remaining_legacy_send_passwords
FROM sends
WHERE password_hash IS NOT NULL
  AND password_hash <> ''
  AND password_hash NOT LIKE '$%'
  AND COALESCE(password_salt, '') = ''
  AND (password_iterations IS NULL OR password_iterations = 0);

SELECT COUNT(*) AS sends_requiring_password_reset
FROM sends WHERE password_hash = '$invalid$';
```

---

## About Bitkey: differences from upstream NodeWarden

[Bitkey](https://github.com/linuxbt/bitkey) is based on `shuaiplus/NodeWarden`. It retains upstream features while integrating security fixes, changing deployment defaults and improving usability. Upstream authorship, contributor attribution and the LGPL-3.0 license are preserved.

This describes the upstream code integrated into this branch and the current implementation; **it is not a live vulnerability assessment of the latest upstream release**. The web vault, TOTP, Passkeys, push sync and backup center originate upstream. The changes below are branch-specific adjustments and hardening, rather than a claim that all these features are new.

### Feature and deployment improvements

| Area | Changes in Bitkey |
|---|---|
| Default storage | D1 + KV by default. `npm run deploy` runs the KV deployment flow without requiring R2 activation. R2 remains available by adding its binding as documented. |
| Repeated deployments | The deployment script finds and reuses a KV namespace matching the project name, or uses its pinned ID, reducing duplicate namespace creation errors. |
| Resource names | Defaults: Worker `bitkey`, D1 `bitkey-db`, KV namespace `bitkey`. |
| KDF settings | The web vault shows a read-only Argon2id profile shared by registration, sign-in, offline unlock and master password changes. |
| Branding and UI | Bitkey branding across login, authenticated pages, the 404 page, browser/PWA icons and README; refined icon proportions, text alignment and removal of obsolete wordmark mask styling. |
| Documentation | One-click deployment links and beginner deployment guides in [English](./Bitkey-Beginners-Guide.md) and [Chinese](./Bitkey-新手部署教程.md), covering KV, R2, client connections, automatic updates and rollback preparation. |

### Implemented security improvements

- **Less public information exposure:** the login page no longer provides master-password hints, and public Send responses omit creator emails. This protection does not rely solely on spoofable Origin/Referer headers.
- **Hardened Send password storage:** client-submitted password hashes receive a random salt and a server-side KDF before storage. Reads and resumable background tasks migrate legacy records. Password changes invalidate existing Send access and download tokens.
- **Shared, atomic rate limits:** request budgets use atomic D1 counters shared across Cloudflare locations. Imports have a separate finite budget; an import header cannot grant unlimited requests.
- **Master-password and TOTP guessing budgets** are 5 attempts per hour each per account (master-password checks after sign-in share the master-password budget; successful verification refunds). Password sign-in has a separate limit per IP and account combination.
- **Token and device-trust revocation:** master-password and relevant 2FA/Passkey changes revoke remembered-device tokens. Banning rotates the security stamp and revokes refresh tokens and device trust, preventing old tokens from becoming valid again after unbanning.
- **Destructive-operation proof:** permanent deletion (single or bulk), completed-attachment deletion, changing an existing attachment's encrypted file name/key (via the metadata endpoint or embedded in a cipher update; echoing the stored values unchanged stays session-only), Send deletion (single or bulk), moving a Send deletion date earlier, Send password/auth removal or change, re-enabling a disabled Send or widening its access limits (raising maxAccessCount or clearing it to unlimited, extending or clearing expirationDate), deleting a folder (single or bulk), removing an item's master-password reprompt, rewriting a cipher or Send key, and revealing a Send's hidden creator email (hideEmail true to false/null) require the master password plus step-up when 2FA is on, collected by the Web Vault (one proof per bulk batch; an empty batch is a no-op). Official clients cannot present this proof and are refused with Web Vault guidance; soft delete, restore, ordinary edits, pending-upload rollback, login, sync and autofill are unaffected. Attachment deletion removes the row before the blob. When a Web Vault download finds a legacy attachment format, it asks for that proof before repairing the metadata; cancelling downloads the file without repairing and shows a notice, so a later download can finish the repair. A Send deletion date must be in the future on create and update alike; extending it (or creating a Send with a near date) stays session-only, while moving an existing Send's date earlier takes the destructive-operation proof above. Tightening a Send's limits (disabling it, lowering maxAccessCount, shortening or first setting expirationDate), echoing the stored values unchanged, or omitting those fields also stays session-only; the Web Vault editor asks for proof only when an edit actually widens access, and an untouched expiration is echoed back verbatim so it is never mistaken for an extension. Turning reprompt or hideEmail on, echoing the stored reprompt/hideEmail/key values, or omitting those fields also stays session-only; the Web Vault echoes the stored hideEmail verbatim on Send edits, and asks for proof when you turn reprompt off or first save an expanded sealed legacy item (which rewrites its key) — that save and deleting attachments each need a one-time proof, so save them separately. Send file uploads consume a one-time D1 claim shared by the authenticated and signed-token routes (KV and R2 alike), so concurrent uploads cannot overwrite each other and a completed or pre-upgrade file Send can never be re-uploaded over its stored blob; finish any in-flight file Send upload before upgrading, as a cross-version pending upload must be recreated. Listing remote backups requires master-password proof over POST (never in the URL; step-up is still enforced on download/delete/restore), and invite audit entries record only the SHA-256 invite id, never the code.
- **Internal identity isolation:** client-supplied internal device headers and notification routing parameters are stripped; trusted values are set from verified identity.
- **Validation and error handling:** sensitive checks including TOTP token signatures and login-request access codes use constant-time comparisons; empty access codes are rejected. Malformed identity requests return 400 instead of unhandled 500 errors.
- **Download and browser protections:** unsafe or malformed download MIME types are sanitized and `nosniff` is applied. HTTPS responses include HSTS without forcing subdomains. Production pages disallow inline scripts while retaining required inline styles. Token endpoints require HTTPS, and unsafe custom WebAuthn origins are restricted.
- **Credential form cleanup:** successful login, locking and logout clear relevant email, plaintext password and verification form state; entering 2FA clears plaintext passwords. A browser password manager may independently store or refill credentials; that is distinct from retained application form state.
- **Regression coverage:** additional security-fix, security-hardening, KDF and auth-form cleanup tests accompany existing audit scripts. Tests verify reproducible behavior, not the absence of all vulnerabilities or production deployment issues.
- **Deep31440 behavior changes:** clicking an in-app link with unsaved vault/Send edits now asks before discarding them, and a background sync can no longer clear an open editor draft; an edit-conflict retry is abandoned when the draft baseline revision disagrees or when a passkey/password-history change intervened. When a new service worker takes over, a persistent toast asks you to refresh, and a page chunk that fails to load shows a refresh button instead of a blank page. TOTP entries are clamped to 6–8 digits and a 10–300 second period (Steam codes stay 5 characters/30 s), a passkey PRF output shorter than 32 bytes is no longer used for direct unlock, and non-canonical base64 key/envelope encodings are rejected. Backup restore warnings and the remote-backup browser are localized, restore confirmations show the archive export time in local time, import options are fixed at submit time (form controls disable while importing), and backup destinations cannot be switched mid-operation. `HEAD /config`, `HEAD /api/config` and `HEAD /api/version` mirror the GET status/headers with an empty body. Login, sync and autofill are otherwise unchanged.

### Remaining constraints

- Third-party clients that require a successful public device lookup may fail to sign in. Test the client version you plan to deploy.
- The first account in an empty database requires the deployer-configured `ADMIN_SETUP_KEY` Worker Secret (delete it after registering — if every account is later deleted, first-admin setup reopens to whoever holds the key). Later accounts can only register via invite codes when `ENABLE_INVITES=1` was set at build time (off by default — with it off, registration returns 403).
- Refresh tokens rotate on each refresh. Reusing a spent token during the 10-second concurrency grace period returns a retryable error; later replay revokes only that login's token family.
- Unconverted legacy Send records retain the old storage risk until migration completes. Previously leaked or downloaded backups cannot be retroactively protected.
- D1-backed limits add writes and latency; monitor quotas. KV and R2 have platform limits, and switching storage does not automatically migrate existing files.

These changes reduce identified risks; they do not guarantee zero vulnerabilities or replace regular backups, restore testing and protecting your master password.

---

## Feature comparison with the official Bitwarden server

| Feature | Bitwarden Free | Bitkey | Notes |
|---|---|---|---|
| Web vault | ✅ | ✅ | **Original Web Vault UI** |
| TOTP | ❌ | ✅ | Includes `steam://` support |
| **PWA / offline** | ❌ | ✅ | **Installable, offline** |
| **Passkey login** | ✅ | ✅ | **passwordless auth** |
| API keys | ✅ | Off by default | `ENABLE_API_KEY=1` enables personal CLI keys |
| Login 2FA | ✅ | ✅ | TOTP, YubiKey, Passkey |
| 2FA recovery codes | ✅ | ✅ | One-time 2FA disable codes |
| Real-time push sync | ✅ | Off by default | Mobile push relay is off by default; set the `ENABLE_PUSH_RELAY=1` Secret and redeploy to enable it. Login, sync and autofill are unaffected. See [client compatibility](#client-compatibility) for test coverage. |
| Attachments / Send | ✅ | Attachments enabled, Send off by default | R2 or KV. Enable Send with `ENABLE_SEND=1` |
| Import / export | ✅ | ✅ | Bitwarden JSON / CSV / **ZIP** |
| **Cloud backup center** | ❌ | ✅ | **Scheduled WebDAV / S3 incrementals** |
| Device management | ✅ | ✅ | **Remove devices; trust controls** |
| Login requests | ✅ | ❌ | Deleted; no cross-device login approval |
| **Multi-user** | ✅ | ✅ | Invite-code registration (off by default, enable with `ENABLE_INVITES=1`) |
| Domain rules | ✅ | ✅ | Equivalent domains, global exclusions |
| Fill-assist | ✅ | ✅ | `GET /fill-assist/manifest.json` and `GET /fill-assist/<domain>`; cannot bypass vault unlock |
| Organizations / collections / roles | ✅ | ❌ | Not implemented |
| SSO / SCIM / directory | ✅ | ❌ | Not implemented |

---

## Optional build features

These features are **off by default**. In Cloudflare Workers Builds, open **Settings > Builds** and add only the build variables you need. Keep `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` and `npm run deploy` as the build and deploy commands, with build variable `SKIP_DEPENDENCY_INSTALL=1` set so dependencies are not installed before the lockfile/registry validation (the deploy command only runs the local lockfile/domain checks; type-check and tests run in GitHub Actions CI). Rebuild and deploy after each change. Worker runtime variables and secrets cannot enable these features. Website icon lookups are not one of these build features: they stay off unless the runtime Worker Secret `DISABLE_ICON_DOWNLOAD=0` is set. These three `ENABLE_*` build variables plus `SKIP_DEPENDENCY_INSTALL=1` are the only plain variables: every Worker **runtime** variable (including `ENABLE_PUSH_RELAY`, despite the prefix) is configured as a Cloudflare **Secret**, never dashboard Text and never plaintext `[vars]` in a Wrangler config.

| Build variable | Behavior while off |
|---|---|
| `ENABLE_API_KEY=1` | The web vault hides personal API key settings. Creation and rotation are unavailable, and `client_credentials` sign-in is rejected even for existing keys. |
| `ENABLE_SEND=1` | The Send page, public links and file transfers are unavailable. `/api/sends` and its subpaths return 404, `send_access` is rejected and `/api/sync` returns `sends: []`. Regular vault attachments still work. |
| `ENABLE_INVITES=1` | Invite-code registration and the admin invite panel are unavailable. Invite creation returns 404 and registration returns 403 (listing/revoking existing codes stays available so they can be cleaned up). The first administrator is still created with the configured `ADMIN_SETUP_KEY`. |

With invites enabled, an administrator creates single-use invite codes in the admin panel (default expiry 7 days, configurable from 1 hour to 30 days, at most 100 active codes); each code registers exactly one account and is shown only at creation. Only the exact value `1` enables a feature. For local deployments, set the chosen variables in the shell running `npm run deploy`. Direct `wrangler deploy` skips the project's Worker flag handling. To turn a feature off, remove its variable or set it to `0` and rebuild and deploy. Disabling a feature does not delete stored keys or Sends, revoke active sessions or erase downloaded copies. Still-valid keys and links can work again after re-enabling. See the [beginner guide](./Bitkey-Beginners-Guide.md#44-optional-build-features).

## Account key derivation (KDF)

**Account Settings > Master Password > Key derivation (KDF)** shows the fixed Argon2id profile (6 iterations, 256 MiB, parallelism 4). Both prelogin endpoints use this profile regardless of whether an email is registered. Registration, login, offline unlock and instance restore reject other account profiles. Editing database values alone cannot rewrap the vault key. Password-protected JSON keeps separate Argon2id minimums (6 iterations, 32 MiB, parallelism 4) so existing exports remain importable. Changing the fixed account profile means existing accounts cannot sign in; delete the vault and register again, then re-import. On iOS, entering the master password in the autofill extension may crash from the extension memory limit; Face ID unlock does not run Argon2id and is unaffected. External PBKDF2 files retain their separate iteration limits.

For offline unlock, opt in on a trusted device, sign in again online and finish syncing. Use your master password to unlock cached items while disconnected. After signing out or clearing site data, sign in online again.

The offline record and opt-in preference use a randomly salted account hash to avoid duplicating the email address. The lock screen still reads the email from the separate session record. The Argon2id parameters needed for offline unlock remain visible. Older records without the expiry binding are discarded on sight, never migrated. Disabling offline unlock removes the record and preference. Locking the vault preserves offline access.

## Security upgrade and backup compatibility

Variable count, in one place: without remote backups there are five variables — `ADMIN_SETUP_KEY`, `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY` and `WEBAUTHN_RP_ID` (or `WEBAUTHN_ALLOWED_ORIGINS` instead, or both — with both set there are six variables and five remain after registration; the RP ID then comes from `WEBAUTHN_RP_ID` and the allowed origins are the union of both) as runtime Secrets, plus the `SKIP_DEPENDENCY_INSTALL=1` build variable; delete `ADMIN_SETUP_KEY` after registering the first administrator, leaving four. Remote backups add two more Secrets (`BACKUP_SETTINGS_ENCRYPTION_KEY`, `BACKUP_ALLOWED_HOSTS`); `BACKUP_ENCRYPTION_KEY` is the optional inner-layer key for any backup, local or remote. `JWT_SECRET` is a strong random string of at least 32 characters and `ACCOUNT_ENCRYPTION_KEY` a 32-byte random value encoded as standard Base64 (44 characters ending in `=`), each generated independently. Keep these outside the repository and build variables. Preserve the account key to read existing 2FA data. Instance backups use the hybrid ML-KEM-1024 + P-384 recovery key described in [backup recovery keys](#backup-recovery-keys) instead of a server-held symmetric backup key.

**Remote backup upgrade**

1. Back up D1, file storage and existing keys. Keep the original `JWT_SECRET`. Saving or migrating WebDAV/S3 settings requires a new independent `BACKUP_SETTINGS_ENCRYPTION_KEY` Secret in the same 32-byte Base64 format. Set the Worker runtime variable `BACKUP_ALLOWED_HOSTS` to exact trusted hostnames, such as `dav.example.com,vault.s3.example.com`. Include the bucket for virtual-hosted S3. Transfers require HTTPS on port 443 and reject wildcards, IPs, redirects and unlisted hosts. An empty list blocks all remote transfers. Re-enter credentials when changing hosts.

   Configure `BACKUP_ALLOWED_HOSTS` as a `Secret` (like every runtime variable; not dashboard `Text`, not plaintext `[vars]` — the config validator rejects it there) so the Cloudflare dashboard hides the allowlist after you save it. Bitkey administrators with access to backup settings can still see configured backup addresses.

2. After deployment, open backup settings as an administrator to migrate existing settings. Check that the query below returns `3` and `1`, then test backup and restore. It returns no row if settings were never saved. If decryption fails, check the original keys; there is no recovery layer for backup settings, so provider credentials must be re-entered manually (they are also not included in instance backups).
3. First complete one backup export or read the signer public key (this triggers the signer private key's v1→v2 re-seal); once migration and recovery checks succeed, you can rotate `JWT_SECRET` independently. Preserve the settings key. Older JWTs lack required claims, so clients may need to refresh or sign in again. Regenerate temporary upload and download links.

```sql
SELECT json_extract(value, '$.version') AS settings_version,
       length(json_extract(value, '$.runtime.ciphertext')) > 0 AS has_runtime
FROM config WHERE key = 'backup.settings.v1';
```

The allowlist does not pin connection IPs. Only authorize hosts with trusted DNS. Use a controlled egress proxy if you require IP validation and pinning.

## Backup recovery keys

Backup V4 encrypts to a hybrid ML-KEM-1024 + P-384 recipient key. Generate the key pair once, import the public key into Bitkey, and keep the recovery file offline. Pure ML-KEM backup keys and archives are not accepted.

Bitkey's own crypto surfaces use only the highest NIST category: ML-KEM-1024 (hybrid with P-384) + ML-DSA-87, and backup archives are dual-signed ML-DSA-87 + SLH-DSA-SHA2-256f (both legs must verify; legacy single-signed archives are refused outright as a downgrade — take a fresh dual-signed backup). There is no downgrade configuration; backup signatures declaring any other algorithm are rejected. Bitwarden's official client protocol (RSA account keys, COSE ML-DSA-44 account signatures) is defined by the clients and is a separate surface.

**Beginner path (admin web UI):** sign in as an administrator, open **Administration settings → Backup center → Backup Recovery Key**, set a recovery passphrase (at least 16 characters with uppercase, lowercase, digit and special character) and generate the key. Everything runs locally in the browser: the private key is never uploaded, is shown only once, and must be downloaded and stored offline. Then re-select the downloaded `backup-private-<first-8-of-keyId>.json` file in the panel, re-enter the recovery passphrase (registration is gated on this read-back check and the proof-of-possession challenge is answered from the re-selected file), and confirm with your master password. There is no paste-a-public-key registration path. The registered key is stored server-side in D1 (`backup_public_keys`), not in a Cloudflare Secret, so it can be rotated and retired from the UI.

The CLI below is the equivalent power-user path and produces the same compatible recovery-file format.

**Generate (repo checkout, PowerShell or any shell with Node.js matching `engines`):** install the pinned dependencies first, then use the local `tsx` (`--no-install` prevents fetching an unpinned copy from the registry):

```powershell
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
npx --no-install tsx scripts/bitkey-recovery.ts keygen --out-dir $HOME\BitkeyRecovery
```

You are prompted for a hidden passphrase (at least 16 characters with uppercase, lowercase, digit and special character) and write:

- `backup-private.bitkey`: the passphrase-protected recovery file, written owner-only (`0600` on POSIX). Store it offline. Anyone with this file and its passphrase can decrypt your backups. `keygen` refuses to overwrite an existing recovery file in the output directory; use a new `--out-dir`, or pass `--force-overwrite` only when deliberately retiring the old key.
- `backup-public.json`: the public key, for reference/fingerprint checking only — registration imports the recovery file, never a pasted public key.
- `fingerprint.txt`: the hybrid key ID (SHA-256 over length-prefixed ML-KEM-1024 and P-384 public keys).

**Register:** in the web vault, open Administration settings → Backup center → Backup Recovery Key → Register an existing recovery key, select `$HOME\BitkeyRecovery\backup-private.bitkey`, enter its passphrase to verify it locally, then confirm with your master password (plus a step-up code if 2FA is on). A bare public key alone cannot register — do not paste `backup-public.json` anywhere. Only one key can be active. Retire the old key before registering a replacement — retiring warns first and turns off all remote backup schedules, while existing backups stay restorable.

**Verify a copy:**

```powershell
npx --no-install tsx scripts/bitkey-recovery.ts verify --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey
```

**Restore a downloaded V4 archive:**

First export the backup signer public key. Every new V4 archive is dual-signed with ML-DSA-87 + SLH-DSA-SHA2-256f, and the recovery CLI refuses to decrypt one without the pinned signer key file carrying both legs (re-export it after upgrading; legacy single-signed archives are refused outright; take a fresh dual-signed backup):

1. In the web vault, open **Administration settings → Backup center → Backup signer key** and export the signer public key (`GET /api/admin/backup/signer-public-key`), then choose **Pin exported key** in the same panel — or paste the offline-saved `backup-signer-public.json` into the pin box and choose **Pin signer key** — confirming with your master password (plus a step-up code if 2FA is on). Save the file as `$HOME\BitkeyRecovery\backup-signer-public.json`, offline together with its key ID and the recovery file.
2. Use the copy you saved when the backup was first configured, not one downloaded on the day of the restore from the possibly compromised server.

```powershell
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
npx --no-install tsx scripts/bitkey-recovery.ts decrypt --backup-file .\bitkey_backup_YYYYMMDD_HHMMSS_abcde.zip --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey --signer-key $HOME\BitkeyRecovery\backup-signer-public.json --out-dir .\restored
```

Import the produced `bitkey-restore-*.zip` under Administration settings, Backup, Restore backup. The server never sees the recovery private key. When `BACKUP_ENCRYPTION_KEY` was set at backup time, the CLI removes only the outer ML-KEM-1024 + P-384 layer: the produced archive still carries the inner `db.inner` ciphertext, the server decrypts that inner layer in memory, and plaintext never crosses the network. Without the inner layer, the decrypted archive is plaintext vault data. Either way the CLI writes it owner-only (`0600` on POSIX), and it must be deleted as soon as the restore completes.

Initialization migrates plaintext 2FA secrets/recovery codes to authenticated encryption and existing API keys to hashes. Missing account encryption keys block migration instead of discarding credentials. Existing API keys work only when enabled and cannot be read back. Newly created keys are shown once. Password/related 2FA changes invalidate API keys, and key rotation revokes sessions. Legacy refresh sessions lacking security stamps or absolute expiry require login again.

**Personal API keys allow noninteractive sign-in without a separate two-step challenge.** Unlocking the vault still requires a master password or another unlock method. Migration changes how credentials are stored. Rotate any credentials you suspect were exposed.

Instance backup format 4 encrypts `db.enc` with ML-KEM-1024 + P-384 hybrid KEM + XAES-256-GCM and authenticates `manifest.json`. The manifest is readable and can reveal attachment IDs, sizes and counts. Attachments retain their client-side encryption. Remote backups can store them separately from the ZIP. Download and decrypt attachments as part of a restore test.

Instance backup restore takes the archive the recovery CLI produces after local decryption: with `BACKUP_ENCRYPTION_KEY` set it still contains the inner `db.inner` ciphertext (the server decrypts the inner layer in memory, so plaintext never crosses the network); without it, it is a plaintext archive. Decrypt the format 4 archive locally with your recovery file and passphrase first. Keep the original instance and trusted backups before upgrading, then create a format 4 backup and test a full decrypt-and-restore. The recovery private key is required for any restore; it never leaves your device. The destination instance re-encrypts restored 2FA secrets with its `ACCOUNT_ENCRYPTION_KEY`.

Instance backups exclude Sends, devices, refresh sessions, API keys, push credentials and global Yubico credentials. **Replacement restore clears these existing records**, so preserve Sends separately. Restored outbound backup schedules require administrator reactivation. Scheduled-backup intervals run 1–720 hours: at ≤24 hours a schedule starts at the selected time in the selected timezone, repeats every chosen number of hours and resets from that start time each day; above 24 hours it repeats on a fixed anchor-date grid (48 hours means every other day at the start time) with no daily reset. Backup destinations require HTTPS and cannot redirect. Restores check account and attachment quotas before writing files.

The web vault requires fresh master-password + step-up proof to trust, deactivate or delete a device. Third-party clients that omit the proof may have those operations rejected. Offline unlock is opt-in and its encrypted local copy remains subject to offline password guessing. Rate limits trust only `CF-Connecting-IP`. Other deployments must supply it through a trusted ingress that overwrites client input. Website icon lookups are off by default (no variable is shipped; the code queries third-party icon services only when `DISABLE_ICON_DOWNLOAD` is explicitly set to `0`). Both Wrangler configurations preserve dashboard text variables with `keep_vars = true`. Store sensitive values in Secrets.

Cross-device login approvals and legacy RSA passkey unlock are deleted, not switchable. New direct unlock credentials created in the web vault store a PRF/XAES direct wrap plus an ML-KEM-1024+P-384 hybrid wrap; submitting legacy RSA wrap fields is rejected. Users with older passkeys can sign in with their master password and enable direct unlock again in the web vault. Offline unlock settings are unchanged. RSA remains only in the account key-pair fields required by the Bitwarden-compatible protocol.

## Worker URLs

Bitkey defaults to `workers_dev = false` and `preview_urls = false`. After the first deployment, add a custom domain under **Settings → Domains & Routes → Add → Custom Domain** in your Worker. Without a custom domain or another route, a successful deployment has no public URL.

`npm run deploy` copies [wrangler.kv.toml](./wrangler.kv.toml) to the gitignored `wrangler.deploy.toml` (any pre-existing `wrangler.deploy.toml`, including a symlink, is removed first so the copy can never write through a link; the web build likewise refuses a symlinked `webapp/public/` entry or `dist/`), `ensure-kv` writes the resolved KV namespace ID only into that copy, and the deploy reads the copy (the tracked template is never modified); a direct `npx --no-install wrangler deploy` uses [wrangler.toml](./wrangler.toml). Change the same setting above `[build]` in **both** templates — the config validator compares the two templates and fails on drift — and mirror it in your local `wrangler.my.toml` if you have one, then redeploy.

- To enable the default hostname, set `workers_dev = true` in both templates (and `wrangler.my.toml` if present) and leave `preview_urls = false` in all of them.
- To request Version URLs, set `preview_urls = true`. Cloudflare does not generate Version URLs for Workers that implement Durable Objects, including the current Bitkey Worker.

See [section 5.3 of the deployment guide](./Bitkey-Beginners-Guide.md#53-choose-a-worker-url).

## Require TLS 1.3

Verify sign-in and sync on your Worker's custom domain. Under **SSL/TLS → Edge Certificates** in that zone, enable TLS 1.3 and set **Minimum TLS Version** to **TLS 1.3**. This affects all proxied hostnames in the zone and excludes older clients. Keep `workers.dev` and Version URLs disabled and check any other production routes. See [section 5.6 of the deployment guide](./Bitkey-Beginners-Guide.md#56-require-tls-13-on-a-custom-domain).

## Instance quotas

All accounts on the same D1 database share these defaults. Per-user limits still apply. Keep the existing database, file storage and keys when updating a 2.0 instance.

| Resource | Instance limit |
| --- | --- |
| Accounts | 50, including administrators and disabled accounts |
| Attachments and file Sends combined | 768 MiB and 3,000 objects, subject to 256 MiB and 1,000 objects per user |
| Invited registrations (only with `ENABLE_INVITES=1`; off by default) | 20 per day, separate from initial administrator setup |
| Regular vault item, folder and Send writes | 1,000 requests per day |
| Attachment and file Send uploads | 800 per day combined |
| Bulk vault imports | 100 requests and 5,000 folders and items combined per day |
| Administrator restores from local and remote backups | 10 per day combined |

Daily budgets reset at 00:00 UTC. The Worker logs `Instance daily quota threshold` at 80% and 100% of each daily budget. Requests may count even if they fail after reservation. Requests exceeding a daily limit receive `429` with `Retry-After`. Imports reserve the whole batch before writing. Reads, sync downloads and deletions do not consume the regular write budget.

These daily budgets are sized for the D1 free plan (100,000 rows written/day; D1 counts index rows too, so one imported item costs about 11 rows written and one regular create about 18). Normal single-user use stays inside the free plan. Importing a large vault goes through the Web Vault, which splits the file into chunks of at most 1,000 items: at most 5,000 items land per day, and re-running the same import on a later day resumes where it left off — items already stored are not charged against the daily import budget again. An official client sends an import as one request, so a single official-client import of more than 5,000 items is rejected as a whole batch; use the Web Vault chunked import for vaults that large instead. (Vault capacity is unchanged: a vault may still hold up to 20,000 ciphers.) Whole-vault restores, bulk deletions and hostile request floods are not covered by the free-plan sizing: if the D1 daily rows-written cap is hit anyway, writes return errors for the rest of that UTC day and recover at 00:00 UTC.

Creating file metadata reserves capacity and deleting it releases capacity. Upgrades keep existing data above the limits. Clean up excess usage before adding more. Monitor Cloudflare storage, D1 row operations, traffic and costs separately from these application counters. See [limits.ts](./src/config/limits.ts) for defaults. Changing account or file capacity limits also requires updating the migration and replacing the corresponding D1 triggers on existing databases.

## Client compatibility

These results were recorded before the public device lookup was removed and the file KDF limits changed. The official clients have not been retested with these changes.

| Client | Verified behavior | Test environment |
|---|---|---|
| Bitkey web vault | Sign in and open the vault | Self-hosted instance |
| Bitwarden Chrome extension | Sign in | Self-hosted instance |
| Bitwarden Firefox extension | Sign in | Self-hosted instance |
| Bitwarden CLI `2026.11.2` | Sign in, sync and read a test item on new and upgraded accounts. On a new account, import the CLI's own password-protected JSON, exchange files in both directions with the web vault and verify the synced login | Local integration test |

Select **Self-hosted** and enter your Bitkey HTTPS root URL. For an existing 2.0 account missing signatures, sign in to the updated web vault in a private window with your email and master password first. Unlocking an existing session skips signature setup. See [section 6.2 of the beginner guide](./Bitkey-Beginners-Guide.md#62-connect-an-official-bitwarden-client).

Android, iOS and desktop apps still need testing. Two-way edits, autofill, offline unlock and attachment transfers on the extensions also need separate checks.

---

## Visual quick deploy

This section is self-contained for a first deployment. The [beginner guide](./Bitkey-Beginners-Guide.md) has the same steps with screenshots-level detail.

**CI note:** GitHub Actions in this repository are a gate only (no Cloudflare credentials, never deploys; see `.github/CI.md`). Cloudflare Workers Builds deploys automatically on push to the production branch without waiting for CI, so check CI is green on the commit before pushing or syncing your fork.

1. Fork the [Bitkey repository](https://github.com/linuxbt/bitkey) to your GitHub account (rename it if Cloudflare cannot see it; see FAQ).
2. Open [Cloudflare Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages/create), choose **Continue with GitHub**, and select your fork. Use project name `bitkey`; create/select D1 `bitkey-db` and KV namespace `bitkey` if prompted. R2 is not required.
3. Set **build command** `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`, **deploy command** `npm run deploy` (KV default; `npm run deploy:kv` is equivalent), root directory `/`, production branch `main`, and build variable `SKIP_DEPENDENCY_INSTALL=1` so Workers Builds does not install dependencies before the lockfile/registry validation. If the wizard does not expose build variables during the first installation, add `SKIP_DEPENDENCY_INSTALL=1` (and confirm the build command) under **Settings > Builds** immediately after that first installation/deployment, **before syncing or pushing any update**. Deploy once so the Worker exists. Note the cron trigger goes live with this first deployment; scheduled backups/purges stay no-ops until Secrets are set (no dummy values, `JWT_SECRET` strong) and first-administrator registration completes, but verify bindings (step 6) before registering and finish steps 4–7 promptly.
4. Open the Worker → **Settings → Variables and Secrets** and add these **runtime Secrets** (type **Secret**, not build variables; generate each independently, never reuse your master password, keep offline copies). Without remote backups you need only the ones marked **Required** below (plus the `SKIP_DEPENDENCY_INSTALL=1` build variable from step 3; delete `ADMIN_SETUP_KEY` after registration, leaving four); the three marked **Remote backup only** are added only if you use remote (WebDAV/S3) backups:
   - **Required:** `JWT_SECRET` — strong random string, at least 32 characters (64 hex chars recommended).
   - **Required:** `ACCOUNT_ENCRYPTION_KEY` — 32 random bytes as standard Base64 (44 characters ending in `=`).
   - **Remote backup only:** `BACKUP_SETTINGS_ENCRYPTION_KEY` — needed only for remote backups; another independent 32-byte standard-Base64 value, required before saving WebDAV/S3 backup settings. Do not set it if you do not use remote backups.
   - **Backup inner layer (recommended for any backup, local or remote):** `BACKUP_ENCRYPTION_KEY` — another independent 32-byte standard-Base64 value; inner XAES-256-GCM layer applied to every backup archive (local downloads included, not remote-only) so a restore uploads only ciphertext (unset keeps single-layer backups whose restore uploads the plaintext archive). Once inner-layer backups exist, losing it makes them unrestorable.
   - **Required (temporary):** `ADMIN_SETUP_KEY` — one-time first-administrator key you choose (strong random string; type **Secret**, not Text); delete it after registration.
   - **Required:** `WEBAUTHN_RP_ID` — bare hostname of your domain (no protocol), required for web-vault passkeys; alternatively `WEBAUTHN_ALLOWED_ORIGINS` with `https://<your-domain>` (no trailing slash). Either one or both may be set; with both, the RP ID is `WEBAUTHN_RP_ID` and the allowed origins are the union of both variables.
   - **Remote backup only:** `BACKUP_ALLOWED_HOSTS` — comma-separated exact trusted hostnames (type **Secret**).
   Apply/deploy the configuration if the dashboard prompts.
5. Give the Worker a URL: **Settings → Domains & Routes → Add → Custom Domain**, or set `workers_dev = true` in both Wrangler templates (`wrangler.kv.toml` and `wrangler.toml`, mirrored in `wrangler.my.toml` if you have one) and redeploy (see [Worker URLs](#worker-urls)). Without one, a successful deployment has no public address.
6. Verify **Bindings**: `DB` → D1 `bitkey-db`, `ATTACHMENTS_KV` → KV `bitkey` (Durable Objects and `ASSETS` come from the config). Then pin the D1/KV IDs in your local gitignored `wrangler.my.toml` (see CLI deploy note below).
7. Open the HTTPS URL, register the first administrator with the `ADMIN_SETUP_KEY` value, sign in, and create/save/reopen a test item. Enable 2FA and store recovery codes.
8. Before adding real data or enabling backup schedules: **Administration settings → Backup center → Backup Recovery Key** — generate the recovery key, download the private file offline, register the public key. Run one backup, then in **Backup signer key** export the signer public key, save it offline, and **Pin exported key**. Rehearse a decrypt-and-restore in an **isolated instance** (separate Worker/D1/storage/Secrets, never production bindings) before relying on backups — restoring a rehearsal archive into production clears the trust anchors you just created (recovery public key, pinned signer, destination credentials), so if that happens re-register/re-pin/re-enter them and verify a fresh backup (see [backup recovery keys](#backup-recovery-keys)).

- If the site reports a missing `JWT_SECRET`, it was probably added as a build variable; runtime Secrets live under **Workers → Settings → Variables and Secrets**. Secrets persist across deployments, and both Wrangler templates set `keep_vars = true`, so dashboard plain-text variables persist too; set values as Secrets anyway (type **Secret**, not Text) so they are not readable in the dashboard.
- To hide the Web Vault, add `HIDE_WEB_VAULT=1` as a **Secret** (not a plain-text variable) under **Workers settings → Variables and Secrets**. Server-hosted frontend pages/assets then return `404`, while client APIs (login, sync, attachments, icons, notifications) and the official-client Passkey connector keep working; an already-installed PWA service worker is retired by a self-destroying worker that clears its caches and reloads clients onto the 404. Delete the variable (or set it to `0`/`false`) to restore it; any other non-empty value fails closed and keeps the vault hidden.
- Complete initial administrator setup before sharing a new instance URL: whoever registers first with the `ADMIN_SETUP_KEY` becomes administrator, and registration then stays closed while any account exists.

> [!TIP]
> Default KV vs optional R2 (see the beginner guide for setup and migration):
>   | Storage | Card required | Max single attachment / Send file | Free tier |
>   |---|---|---|---|
>   | R2 | Yes | 100 MiB (project default; platform limits also apply) | 10 GB |
>   | KV | No | 25 MiB (Cloudflare limit) | 1 GB |

## FAQ

- **After forking the repository, why can't I see my repository when connecting GitHub to Cloudflare, or why do I get a 404 after selecting it?**  
  This is usually related to how the GitHub fork is identified or how Cloudflare handles repository authorization and synchronization. If the fork keeps a repository name, description, or other information that is very similar to the upstream project, it may be more likely to trigger related restrictions or issues. It is recommended to rename the repository to something different from the upstream project when creating the fork, and change the repository description as well. For example, you can rename it to `2233warden`. If you have already created the fork, you can rename the repository and update its description in the GitHub repository settings, then try connecting it to Cloudflare again.

- **I deleted my deployment and redeployed it. Why does registration require an invite code again?**  
  Deleting the Worker or redeploying it does not automatically delete the persistent data that was already created. The users, invite codes, and related configuration stored in the D1 database and KV namespace are still there, so the newly deployed Worker continues to read the existing data. Invite-code registration itself is off by default (`ENABLE_INVITES=1` at build time enables it); with it off, later registration returns 403, and with it on, an administrator-issued invite code is required.  
  If you want to start completely from scratch, you need to delete the corresponding **D1 database and KV namespace** as well.

- **I configured `JWT_SECRET`, but the page still says it is missing. Why?**  
  Make sure `JWT_SECRET` is configured under **Workers → Settings → Variables and Secrets**, specifically as a **Runtime variable or Secret**, rather than under **Build variables**.  
  Build-time variables are only available during the build process. They are not available to the Worker at runtime, so the build may succeed while the application still reports that `JWT_SECRET` is missing.

- **Why does `JWT_SECRET` seem to disappear after an upgrade or redeployment?**  
  It is recommended to store `JWT_SECRET` as a **Secret** rather than as a plain-text variable. `JWT_SECRET` is a sensitive runtime credential and should not be committed to the repository.  
  If your deployment process recreates or overwrites the Worker variable configuration, ordinary variables may be affected. Secrets are more appropriate for sensitive configuration that needs to remain available across multiple deployments. If the application still reports that `JWT_SECRET` is missing after a redeployment, check **Variables and Secrets** for the current Worker and make sure the Secret is still configured.

---

## How to update

- First check GitHub Actions CI is green on the commit you will deploy (CodeQL/Semgrep/Scorecard gates, `npm run i18n:validate`, tests, Worker bundle dry-run; thresholds in `.github/CI.md`). CI never deploys and merging to `main` deploys nothing by itself — but Cloudflare Workers Builds deploys on push to the production branch without waiting for CI, so pushing/syncing first and checking later bypasses the gate. Triage a red scheduled CI run before the next deployment.
- Manual: open your fork on GitHub; when the sync banner appears, review the changes, then click **Sync fork** → **Update branch**. Preserve your local `wrangler.my.toml` with its pinned resource IDs (it is gitignored, so syncing the fork does not touch it) and any R2 configuration.
- After deployment, verify bindings, sign-in, sync and an attachment upload; CI green does not prove your account's bindings or secrets are correct.
- Rolling back: a code-only rollback (Cloudflare version rollback or Git revert) does not undo data/schema changes — see the rollback matrix in [guide section 8.4](./Bitkey-Beginners-Guide.md#84-rollback-matrix-current-behavior) before rolling back an update that touched data, bindings or Secrets.
- Behavior notes: with KV and R2 both bound, writes go to R2, reads fall back to KV and deletes remove both — keep the KV binding until objects are copied to R2 and verified, or old attachments are orphaned; the config-drift check allows this dual binding with a migration warning instead of aborting `deploy:local`. Structural config changes (R2 binding, `workers_dev`, `preview_urls`) must be mirrored in `wrangler.my.toml`; `deploy:local`/`dev:local` abort on drift, a missing file, or missing/placeholder pinned `database_id`/KV `id`. Cron goes live at first deploy but scheduled work is a no-op until Secrets are set and administrator setup completes. A bad second factor after a correct password is audit-logged (sampled, no token material), recovery-code factor stripping writes a security audit event, and a signed account key pair rotates only together with fresh account signatures, clearing trusted-device/passkey-PRF wrappings of the old key. Remote backups extracting past 64 MiB store attachment bytes as external blobs on the destination (the archive alone is not self-contained; restore from that destination), local exports over the limit fail, and bulk move/archive/soft-delete or text-Send overwrite/deferral past 20/hour requires step-up in the Web Vault. Deep360: external-attachment archives restore either by selecting the blob destination at import (server fetches/hash-verifies) or by CLI merge (`--external-blobs-dir`); legacy signer pins must be re-pinned; per-user row caps (20,000/2,000/2,000) and a derived usage counter apply; offline-unlock expiry is bound in the encrypted profile (pre-binding records need one online sign-in), the offline snapshot is integrity-chained, reprompt items are excluded from password-health/duplicate oracles, and relaxing auto-lock requires master-password proof without resetting the idle timer. Deep480: signer/recovery-key rows are MAC-authenticated (re-register the recovery key once after upgrading; backups fail closed until then), the archive registry rebuilds from the destination, external blobs are hash-verified, chunked imports keep folders, the offline snapshot MAC is always keyed, temp tables have a hard cap that protects attempt budgets, lockfile edges are bound to registry metadata, the Web Vault pins the account signing anchor, pending file Sends do not consume access counts, and push-relay credentials are atomic/self-healing. See [section 12 of the deployment guide](./Bitkey-Beginners-Guide.md#12-everyday-maintenance).

## CLI deploy

Prerequisites: Node.js matching `engines` in `package.json`, a Cloudflare account, and this repository checked out. `npm run deploy` only runs the local lockfile/domain checks before deploying (seconds); `npm ci`, both TypeScript checks (server + webapp), the full test suite and registry validation run in GitHub Actions CI — do not deploy a commit whose CI is red. If any of `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEY` or `ADMIN_SETUP_KEY` holds a known dummy/placeholder value, the whole site returns `500` and cron (including scheduled backups) is skipped entirely; cron is likewise a no-op while `JWT_SECRET` is missing/weak or first-administrator setup is incomplete, even though the trigger is live from the first deploy. Always generate real random secrets, and delete `ADMIN_SETUP_KEY` after registration instead of leaving a placeholder. The sequence below is complete for a first deployment; secrets are set with Wrangler so nothing sensitive enters the repository.

```powershell
git clone https://github.com/linuxbt/bitkey.git
cd bitkey
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
npx --no-install wrangler login

# First deploy (KV default; creates/reuses D1 bitkey-db and KV bitkey).
# workers_dev/preview_urls default to false: add a custom domain in the
# dashboard afterwards, or set workers_dev = true in both wrangler.kv.toml
# and wrangler.toml (mirrored in wrangler.my.toml if present); the
# config validator compares the two templates.
npm run deploy
```

Then set the runtime Secrets (each command prompts for the value; generate independently and keep offline copies). `JWT_SECRET` is a strong random string of at least 32 characters; the encryption keys below are each 32 random bytes in standard Base64 (44 characters ending in `=`):

```powershell
npx --no-install wrangler secret put JWT_SECRET -c wrangler.kv.toml
npx --no-install wrangler secret put ACCOUNT_ENCRYPTION_KEY -c wrangler.kv.toml
# Remote backup only; required before saving WebDAV/S3 backup settings:
npx --no-install wrangler secret put BACKUP_SETTINGS_ENCRYPTION_KEY -c wrangler.kv.toml
# Optional, recommended for any backup (local or remote); inner backup layer,
# keep permanently once inner-layer backups exist:
npx --no-install wrangler secret put BACKUP_ENCRYPTION_KEY -c wrangler.kv.toml
# One-time first-administrator key you choose; delete after registration:
npx --no-install wrangler secret put ADMIN_SETUP_KEY -c wrangler.kv.toml
# Web-vault passkeys: WEBAUTHN_RP_ID is the bare hostname; or set
# WEBAUTHN_ALLOWED_ORIGINS=https://<your-domain> instead (either, or
# both — with both, allowed origins are the union):
npx --no-install wrangler secret put WEBAUTHN_RP_ID -c wrangler.kv.toml
# Only for remote backups, exact trusted hostnames, comma-separated:
npx --no-install wrangler secret put BACKUP_ALLOWED_HOSTS -c wrangler.kv.toml
```

Redeploy (`npm run deploy`), verify the bindings and URL in the dashboard, register the first administrator with `ADMIN_SETUP_KEY`, then create/register the backup recovery key and pin the signer key in the admin UI before enabling backup schedules (see [backup recovery keys](#backup-recovery-keys)). Optional build features are enabled by setting `ENABLE_API_KEY` / `ENABLE_SEND` / `ENABLE_INVITES` to `1` in the shell running `npm run deploy` (see [optional build features](#optional-build-features)); direct `wrangler deploy` skips that flag handling.

```powershell
# Equivalent explicit KV command
npm run deploy:kv
```

### Local development

Local development runs the Worker with simulated D1/KV via Wrangler; no Cloudflare account is needed. Secrets come from a gitignored `.dev.vars` file (production uses Cloudflare Secrets instead — never copy production values into it):

```powershell
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
Copy-Item .dev.vars.example .dev.vars   # POSIX: cp .dev.vars.example .dev.vars
# Edit .dev.vars: replace every dummy value with a local throwaway one.
npm run dev:kv
```

Then open `https://localhost:8787` (the dev scripts pass `--local-protocol https` because the Worker refuses plain HTTP; accept the browser's self-signed-certificate warning for localhost), register the first administrator with the `ADMIN_SETUP_KEY` from `.dev.vars`, and sign in. `npm run dev` is the same against `wrangler.toml`; `npm run dev:local` uses your gitignored `wrangler.my.toml` (see the pinning note below). Feature flags work as in deployment, e.g. `$env:ENABLE_SEND = '1'; npm run dev:kv` (invite registration likewise needs `ENABLE_INVITES=1`; it is off by default). Web Vault passkeys in local dev need the exact dev origin in `.dev.vars`: `WEBAUTHN_ALLOWED_ORIGINS=https://localhost:8787` (no trailing slash; the shipped `.dev.vars.example` already carries it) — a production origin value will not match localhost and passkey ceremonies will fail.

> **Required after the first successful deployment (enforced for local deploys):** pin the fixed `database_id` and KV namespace `id` in a **local, gitignored** config — `deploy:local`/`dev:local` abort when either ID is missing or still a placeholder — — copy `wrangler.kv.toml` to `wrangler.my.toml`, fill in the placeholder ID lines there, and deploy with `npm run deploy:local`. Production IDs must not be forced into the tracked templates or a public fork. Until pinned, resources resolve by name: renaming the Worker provisions a brand-new empty KV namespace (attachments appear missing), and a second instance in the same account with the default names silently connects to the production database and KV namespace. A second instance needs its own Worker name, `database_name`/`database_id`, KV `id`, runtime secrets and recovery key — never copy pinned production IDs (or `wrangler.my.toml`) into it. Git-integration (Workers Builds) deployments cannot pin IDs — the supply-chain validator rejects pinned production IDs in the tracked templates, private fork or not — and resolve resources by name; for a rename or a second instance, switch to local `npm run deploy:local` deploys or explicitly accept the by-name resolution risk. See [section 9 of the deployment guide](./Bitkey-Beginners-Guide.md#9-pin-resource-ids-required-renaming-and-second-instances).

---

## License

LGPL-3.0 License

---

## Credits

- `shuaiplus/NodeWarden` - Upstream project, original implementation and contributors
- [Bitwarden](https://bitwarden.com/) - Original design and clients
- [Vaultwarden](https://github.com/dani-garcia/vaultwarden) - Server implementation reference
- [Cloudflare Workers](https://workers.cloudflare.com/) - Serverless platform

---

## Contributors

<a href="https://github.com/linuxbt/bitkey/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=linuxbt/bitkey" alt="Bitkey contributors" />
</a>

## Star History

<a href="https://www.star-history.com/?repos=linuxbt%2Fbitkey&type=timeline&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=linuxbt/bitkey&type=timeline&theme=dark&legend=top-left" />
   <img alt="Bitkey Star History" src="https://api.star-history.com/chart?repos=linuxbt/bitkey&type=timeline&legend=top-left" />
 </picture>
</a>

User-key rotation: Settings → Master password → "Rotate vault
encryption key" (emergency containment only) re-encrypts the vault
under a fresh user key client-side and commits atomically via
`POST /api/accounts/key-management/rotate-user-key`. All sessions are
revoked, device/Passkey wrappings cleared, and old backups must be
deleted and recreated.
