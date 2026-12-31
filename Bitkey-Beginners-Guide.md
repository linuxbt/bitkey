# Bitkey Beginner's Deployment and User Guide

> For linuxbt/bitkey 2.1 (latest release), based on the repository configuration on December 15, 2026, plus behavior notes for the unreleased 2.2.0 default branch where marked. 2.2 has not been released or tagged yet; unreleased changes are tracked in [CHANGELOG.md](./CHANGELOG.md).
> The default setup uses **Cloudflare Workers + D1 + KV**. R2 is optional.
> Cloudflare dashboard labels can change. Use the English option names below to find the corresponding settings.

[中文教程](./Bitkey-新手部署教程.md) | [README and 2.1 release notes](./README.md#version-history)

## 1. Choose your storage setup

Bitkey is a self-hosted password manager. The web vault uses Argon2id and XAES-256-GCM. See [client compatibility](./README.md#client-compatibility) for previous extension and CLI test results.

For a new instance or a move from a version before 2.0, start with a fresh D1 database and empty KV or R2 storage. Earlier accounts and ciphertext do not migrate automatically. **When updating an existing 2.0 instance to 2.1, keep your database, file storage and your permanent Secrets (without remote backups, the two long-term Secrets `JWT_SECRET` and `ACCOUNT_ENCRYPTION_KEY`; remote backups add two more, `BACKUP_SETTINGS_ENCRYPTION_KEY` required before remote backup settings are saved and `BACKUP_ENCRYPTION_KEY` recommended for the inner backup layer and permanent once inner-layer backups exist).** The new passkey column is added automatically; no manual SQL or account reset is needed.

Both setups store accounts and vault entries in D1. The choice below concerns attachments and file Sends.

| | Default: KV | Optional: R2 |
|---|---|---|
| Recommended for | First deployments and a small number of small files | Instances that need larger files or more file storage |
| R2 activation | Not required | Required; follow Cloudflare's subscription and payment prompts |
| File storage | Workers KV | R2 bucket |
| Single-file limit | KV has a 25 MiB value limit; leave room for encryption overhead | Project default: 100 MiB for attachments/file Sends; upload and platform limits also apply |
| Deployment command | `npm run deploy` | The same command after adding the R2 binding in section 7 |

**Start with KV, then verify login and synchronization before adding real data.**

Personal and team deployments automatically use [instance quotas](./README.md#instance-quotas) without extra variables. A D1 database allows up to 50 accounts. Attachments and file Sends share 768 MiB and 3,000 objects across the instance, with up to 256 MiB and 1,000 objects per account. Regular writes are limited to 1,000 requests per day and bulk imports to 100 requests and 5,000 folders and items combined per day; uploads, registrations and restores have their own daily limits, all resetting at 00:00 UTC. For `429` responses, wait as indicated by `Retry-After`. To free file capacity, delete unneeded attachments or file Sends.

Workers, D1, KV and R2 have their own quotas and billing rules. Check the official references in section 13 before choosing a plan. Imports, file transfers, backups and D1-backed rate limits all consume resources.

Free-plan reference (Cloudflare limits change; verify in section 13 links). The daily application quotas are sized against the D1 free plan's 100,000 rows written/day (D1 counts index rows too: one imported item costs about 11 rows written and one regular create about 18, so consuming every daily budget costs roughly 78,000 rows written, leaving headroom for rate limiting, cron and audit logs), and normal single-user use stays inside the free plan. Importing a large vault goes through the Web Vault, which splits the file into chunks of at most 1,000 items: at most 5,000 items land per day, and re-running the same import on a later day resumes where it left off — items already stored are not charged against the daily import budget again. An official client sends an import as one request, so a single official-client import of more than 5,000 items is rejected as a whole batch; use the Web Vault chunked import for vaults that large instead. (Vault capacity is unchanged: a vault may still hold up to 20,000 ciphers.) Whole-vault restores, bulk deletions and hostile request floods are not covered by the free-plan sizing: if the D1 daily rows-written cap is hit anyway, writes return errors for the rest of that UTC day and recover at 00:00 UTC.

| Service | Free-plan allowance (reference) | What consumes it here |
|---|---|---|
| Workers | 100,000 requests/day, 10 ms CPU per request | Every API call and cron tick; heavy crypto runs in Durable Objects instead |
| Durable Objects | 100,000 requests/day, 30 s CPU per request | Backup signing/transfer and restore promotion |
| D1 | 5 million rows read/day, 100,000 rows written/day, 5 GB storage | Vault data, rate-limit budgets, audit logs |
| KV | 100,000 reads/day, 1,000 writes/day, 1 GB storage, 25 MiB per value | Attachment/file-Send blobs (default storage) |
| Cron triggers | Included; template runs every 5 minutes | Scheduled backups, purges, maintenance sweeps |

## 2. Prepare your accounts and records

**Choose a URL before deployment.** Bitkey disables `workers.dev` and Version URLs by default. Add your own domain after the first deployment or enable `workers.dev` as described in [section 5.3](#53-choose-a-worker-url). If you currently rely on `workers.dev`, verify your custom domain before updating or keep `workers_dev = true` in the deployment.

You need:

1. A GitHub account.
2. A Cloudflare account.
3. A browser.
4. A secure place to keep resource IDs, the server URL, the permanent Secrets (without remote backups, the two long-term Secrets `JWT_SECRET` and `ACCOUNT_ENCRYPTION_KEY`; remote backups add `BACKUP_SETTINGS_ENCRYPTION_KEY` and `BACKUP_ENCRYPTION_KEY`), your offline backup recovery file, and the one-time `ADMIN_SETUP_KEY` you choose for the first administrator.

The default dashboard deployment does not require you to install Git or Node.js locally. Cloudflare installs dependencies during its build; do not upload `node_modules`.

### Default names

| Resource | Default name or binding | Purpose |
|---|---|---|
| Worker | `bitkey` | Runs the application |
| D1 database | `bitkey-db` | Stores accounts and vault data |
| KV namespace | `bitkey` | Stores attachments and file Sends |
| D1 binding | `DB` | Name the application uses to access D1 |
| KV binding | `ATTACHMENTS_KV` | Name the application uses to access KV |
| Optional R2 bucket | `bitkey-attachments` | File storage when R2 is enabled |
| R2 binding | `ATTACHMENTS` | Name the application uses to access R2 |

Resource names and binding names are different. Keep `DB`, `ATTACHMENTS_KV` and `ATTACHMENTS` exactly as shown. If you rename the Worker, update `name` in both `wrangler.toml` and `wrangler.kv.toml` and check the related resource names.

## 3. Option A: use Deploy to Cloudflare

1. Open the [Bitkey repository](https://github.com/linuxbt/bitkey).
2. Select **Deploy to Cloudflare** near the top of its README.
3. Sign in to Cloudflare and authorize the GitHub connection when prompted.
4. If the wizard offers to create a repository, put it in your own GitHub account so you can maintain your deployment.
5. Use `bitkey` as the project name.
6. Create or select D1 database `bitkey-db` and KV namespace `bitkey` if prompted.
7. The default setup does not require R2. If R2 is mandatory in the wizard, check that you imported the current Bitkey repository rather than a different template.
8. Check the build settings below and deploy.

| Setting | Value |
|---|---|
| Build command | `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` |
| Build variable | `SKIP_DEPENDENCY_INSTALL` = `1` |
| Deploy command | `npm run deploy` |
| Root directory | `/` |
| Production branch | `main` |
| Preview builds | Leave disabled for the initial setup |
| Cloudflare Access | An extra interactive login page can block Bitwarden APIs; leave it disabled for the basic client setup |

**Set `SKIP_DEPENDENCY_INSTALL=1` as a build variable** so Workers Builds does not install dependencies before the build command runs: the build command above first validates the lockfile locally and against the registry, only then runs `npm ci`, and finally `npm run build:ci`. If the Deploy to Cloudflare wizard does not expose build variables during the first installation, add `SKIP_DEPENDENCY_INSTALL=1` (and confirm the build command above) under **Settings > Builds** immediately after that first installation/deployment, **before syncing or pushing any update**.

The dashboard may suggest `npx wrangler deploy`. Change it to **`npm run deploy`** so the project's KV lookup/creation script runs. In this repository, `npm run deploy` invokes `npm run deploy:kv`; either command selects the default flow.

If the wizard hides some settings, review them afterward under the Worker's **Settings > Builds**. After deployment, configure all runtime secrets in section 5 before registering an account or calling APIs.

**CI gate vs. automatic deployment:** this repository's GitHub Actions are a gate only — they hold no Cloudflare credentials and never deploy (see `.github/CI.md`). Cloudflare Workers Builds, by contrast, deploys automatically on every push to the production branch, without waiting for CI. Before you push, sync your fork, or accept an upstream update, check that CI is green on that commit; a red CI run means do not deploy that commit yet.

The deployment button starts a guided setup. You still need to authorize accounts, select resources and configure secrets. Personal API keys and Send are off by default. See [section 4.4](#44-optional-build-features) to enable either feature.

## 4. Option B: connect your own GitHub fork

Use this option instead of section 3 if you prefer to create your fork first. You do not need two Workers.

### 4.1 Fork the repository

1. Open the [Bitkey repository](https://github.com/linuxbt/bitkey).
2. Select **Fork**, choose your GitHub account and create the fork.
3. Connect Cloudflare to your fork in the next step.

### 4.2 Create a Worker from the repository

1. In Cloudflare, open **Workers & Pages > Create application**.
2. Choose the Worker/GitHub import flow, rather than creating a Pages project.
3. Install or authorize Cloudflare's GitHub app and allow access to your fork.
4. Select the repository and use the build settings from section 3.
5. Create or select the D1 and KV resources and deploy.

If the repository list is empty, check the GitHub app's repository permissions. Renaming a repository does not replace granting access.

### 4.3 Connect an existing Worker

1. Open **Workers & Pages > your Worker > Settings > Builds**.
2. Find the Git repository section, select **Connect**, and choose your fork.
3. Set the production branch to `main`.
4. Keep **Disable builds** off: builds should remain enabled.
5. Set the build command to `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`, the deploy command to `npm run deploy`, and the root directory to `/`. Add the build variable `SKIP_DEPENDENCY_INSTALL=1` so dependencies are not installed before the lockfile/registry validation in the build command.
6. Save and check the connection status.

If the page says the project is disconnected from your Git account, use its **Manage** option to repair GitHub authorization. Keep the existing Worker, D1 and KV resources; do not delete them to reconnect a repository.

### 4.4 Optional build features

This applies to both deployment methods. Leave all three variables unset to keep personal API keys, Send and invite registration disabled. Ordinary sign-in, vault sync and attachments still work.

| Build variable | Value | Enables |
|---|---|---|
| `ENABLE_API_KEY` | `1` | Personal API key settings, creation, rotation and CLI sign-in with `client_credentials`. This sign-in method skips the separate two-step challenge. |
| `ENABLE_SEND` | `1` | Text and file Sends, public links and Send sync. |
| `ENABLE_INVITES` | `1` | Invite-code registration for additional users. Off by default; the first administrator is still created with the configured `ADMIN_SETUP_KEY`. |

1. In **Workers & Pages > your Worker > Settings > Builds**, add the desired **build variables**. Enter each name and value separately. Worker runtime variables and secrets cannot turn on these features. These three feature build variables, plus `SKIP_DEPENDENCY_INSTALL=1` from section 3, are the only plain variables in the whole setup: every runtime variable in section 5.1 is a Secret.
2. Keep `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` as the build command (with `SKIP_DEPENDENCY_INSTALL=1` set) and `npm run deploy` as the deploy command. Save, then trigger a new production build and deployment. Direct `wrangler deploy` skips the project's Worker flag handling.
3. Refresh the web vault. Check for the Keys tab in Account Settings or the Send navigation item, depending on what you enabled.

For a local PowerShell deployment, the following example enables only Send. To enable personal API keys, change the first value to `1`.

```powershell
$env:ENABLE_API_KEY = '0'
$env:ENABLE_SEND = '1'
$env:ENABLE_INVITES = '0'
npm run deploy
```

To turn a feature off again, remove its variable or set it to `0` and rebuild and deploy. Only `1` enables it. The build strictly validates these three flags: only `1`, `0`, or unset are accepted; any other value such as `true` fails the build instead of silently disabling the feature. With Send off, links stop working, `/api/sends` returns 404 and sync returns an empty Send list. With personal API keys off, existing keys cannot start new sessions. Disabling either feature preserves stored data and active sessions. Still-valid keys and links may work again after re-enabling.

## 5. Configure runtime secrets and sign in

**Order matters — the cron trigger goes live with the first deployment.** The template's `*/5 * * * *` schedule is active as soon as the Worker exists, before you have set Secrets, verified bindings, or registered the administrator. Scheduled work (scheduled backups, trash/expired-Send purges, maintenance caps, orphan-blob sweep) is therefore gated in the Worker: every tick is a no-op until no server secret holds a dummy/placeholder value, `JWT_SECRET` is set and strong enough, the database is initialized, and first-administrator registration has completed; the first tick after setup drains any backlog. The gate cannot tell your correct database from a wrong-but-already-registered one reached through the default resource names, so still verify the bindings in section 5.2 **before** registering, and complete sections 5.1–5.4 promptly instead of leaving a half-configured instance bound to production-named resources.

### 5.1 Add the runtime Secrets

Open **Workers & Pages > bitkey > Settings > Variables and Secrets**. Add each value with the type **Secret**, then apply/deploy the configuration as requested by the dashboard.

These are **Worker runtime Secrets**, not variables under **Settings > Builds**. The rule is uniform: **every** Worker runtime variable is a Secret (type **Secret**, never dashboard Text, never plaintext `[vars]` in a Wrangler config — the config validator rejects the known runtime names there); the only plain variables are the three `ENABLE_API_KEY`/`ENABLE_SEND`/`ENABLE_INVITES` **build** variables in section 4.4 plus `SKIP_DEPENDENCY_INSTALL=1` from section 3 (`ENABLE_PUSH_RELAY` is a runtime variable despite the prefix, so it is a Secret too). Do not put their values in your repository, screenshots, chat messages or this guide.

| Name | Required value and purpose |
|---|---|
| `JWT_SECRET` | **Required.** A strong random string of at least 32 characters. Signs tokens and allows migration of old backup settings. |
| `ACCOUNT_ENCRYPTION_KEY` | **Required.** An independently generated 32-byte value in standard Base64: 44 characters ending in `=`. Encrypts stored 2FA secrets and recovery codes. |
| `BACKUP_SETTINGS_ENCRYPTION_KEY` | **Remote backup only** — needed only if you use remote backups; do not set it otherwise. Required before saving WebDAV/S3 backup settings: another independent 32-byte standard-Base64 value. Encrypts backup destination credentials. |
| `ADMIN_SETUP_KEY` | **Required (temporary).** One-time first-administrator key you choose yourself (see below). Not permanent: delete it after registration. |
| `WEBAUTHN_RP_ID` (recommended) and/or `WEBAUTHN_ALLOWED_ORIGINS` | **Required** for web-vault passkeys — set either or both; with both, accepted origins are the union of the two (see below). |
| `BACKUP_ALLOWED_HOSTS` | **Remote backup only.** Required before remote (WebDAV/S3) backups: exact trusted hostnames (see below). |
| `BACKUP_ENCRYPTION_KEY` | **Backup inner layer (recommended for any backup, local or remote):** another independent 32-byte standard-Base64 value. Inner XAES-256-GCM layer applied to every backup archive (local downloads included, not remote-only) so restore uploads only ciphertext; unset keeps single-layer backups (see below). |
| `WEBAUTHN_RP_NAME` | Optional: display name shown by passkey prompts (default `Bitkey`). Set as a Secret like the other WebAuthn variables. |
| `YUBICO_VALIDATION_URLS` | Optional: comma-separated HTTPS Yubico validation endpoints (self-hosted mirrors); unset uses Yubico's default endpoint. Credentials saved in Settings take precedence over the legacy `YUBICO_VALIDATION_URLS` variable, which is only a fallback when nothing is saved. Non-HTTPS/private/loopback URLs are ignored. Replacing the Yubico client credentials in Settings first verifies the new pair against these endpoints (unverifiable credentials are refused and the previous pair is kept), then signs out existing sessions like other credential changes — sign in again afterwards. |
| `HIDE_WEB_VAULT` | Optional: `1`/`true`/`yes`/`on` hides the server-hosted Web Vault UI/assets (client APIs and the Passkey connector stay up); unset/`0`/`false`/`no`/`off` shows it. Any other non-empty value fails closed (hidden). |
| `DISABLE_ICON_DOWNLOAD` | Optional: website icon lookups are off by default; only the exact value `0` enables sending vault website domains to third-party icon services. |
| `ENABLE_PUSH_RELAY` | Optional: mobile push relay is off by default; `1` enables registration with Bitwarden's push service (a runtime Secret despite the `ENABLE_` prefix, not a build variable). |

Without remote backups, the required set is five variables: `ADMIN_SETUP_KEY` (temporary, delete after registration), `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `WEBAUTHN_RP_ID` (or `WEBAUTHN_ALLOWED_ORIGINS` instead, or both — with both set there are six variables and five remain after registration; the RP ID then comes from `WEBAUTHN_RP_ID` and the allowed origins are the union of both), and the `SKIP_DEPENDENCY_INSTALL=1` build variable from section 3 — with either WebAuthn variable alone, four remain after registration. Remote backups add two more, both **remote backup only**: `BACKUP_SETTINGS_ENCRYPTION_KEY` (required before saving WebDAV/S3 backup settings) and `BACKUP_ALLOWED_HOSTS`. `BACKUP_ENCRYPTION_KEY` is the optional inner-layer key for any backup, local or remote (recommended; permanent once inner-layer backups exist). Preserve the permanent Secrets for the life of the instance and keep offline copies.

**No RSA compatibility switch**

There is no compatibility variable to set. The web vault creates a PRF/XAES direct wrap plus an ML-KEM-1024+P-384 hybrid wrap when enabling direct unlock with a PRF-capable passkey. RSA-based device approval and the legacy RSA passkey unlock copy have been deleted outright, with no switch to restore them.

The server rejects legacy passkey key sets and stops returning those fields. Existing wraps in D1 and past backups are not rewritten. Backups no longer package backup-provider credentials; re-enter them once after a restore. The only remaining RSA material is the Bitwarden protocol account key pair field.

Generate each secret independently. Do not use example strings or reuse your master password.

On Windows, this PowerShell command generates a 64-character hexadecimal value suitable for `JWT_SECRET`:

```powershell
$secretBytes = New-Object byte[] 32
$secretRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $secretRng.GetBytes($secretBytes)
    -join ($secretBytes | ForEach-Object { $_.ToString('x2') })
} finally {
    $secretRng.Dispose()
}
```

Run the following for `ACCOUNT_ENCRYPTION_KEY`:

```powershell
$encryptionBytes = New-Object byte[] 32
$encryptionRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $encryptionRng.GetBytes($encryptionBytes)
    [Convert]::ToBase64String($encryptionBytes)
} finally {
    $encryptionRng.Dispose()
}
```

With Node.js installed, you can also run this short command for the encryption key. Keep the trailing `=`.

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
```

The 32 random bytes provide 256 bits of randomness. Standard Base64 represents them with 44 characters. The 64-character hexadecimal JWT example above uses the same number of random bytes. The encryption key requires standard Base64. A 32-character string or 64 hexadecimal characters will fail validation.

Keep secure copies of the values and their names. Normal code updates do not require changing them. Changing the account key without a migration makes existing encrypted 2FA data unreadable. Losing the backup recovery file prevents restoring its archives. Changing `JWT_SECRET` only invalidates already-signed tokens; it does not by itself force clients to sign in again. To force re-login, delete all devices to revoke their sessions.

**For remote backups**, generate a separate 32-byte Base64 Secret named `BACKUP_SETTINGS_ENCRYPTION_KEY` using the same command. Keep the original `JWT_SECRET` until the [settings migration checks](./README.md#security-upgrade-and-backup-compatibility) pass.

**Backup inner encryption (any backup, local or remote; recommended):** generate one more independent 32-byte Base64 Secret named `BACKUP_ENCRYPTION_KEY`. When set, backup creation first encrypts the database plaintext with it using XAES-256-GCM (inner layer), then encrypts that with your recovery key ML-KEM-1024+P-384 (outer layer). On restore the local CLI decrypts only the outer layer and uploads inner ciphertext (`db.inner`); the server decrypts the inner layer in memory, so plaintext never crosses the network. When unset, backups keep the previous single layer and restore uploads the plaintext archive, with a warning in the backup manifest. An inner-layer backup refuses to restore while `BACKUP_ENCRYPTION_KEY` is unset or wrong, and losing the key makes inner-layer backups unrestorable — keep an offline copy with the other permanent Secrets. Older backups without the inner layer restore as before.

Under the Worker's **Settings → Variables and Secrets**, add the runtime variable `BACKUP_ALLOWED_HOSTS` as a `Secret` (not `Text`). Enter a comma-separated list of trusted final hostnames, such as `dav.example.com,vault.s3.example.com`. Include the bucket name for virtual-hosted S3.

As a `Secret`, the Cloudflare dashboard hides the allowlist after you save it. Bitkey administrators with access to backup settings can still see configured backup addresses.

#### Set your own one-time `ADMIN_SETUP_KEY`

The first administrator proves deployment ownership with a key you choose yourself. Nothing is generated during the build, so deployment logs never contain it.

1. In a private terminal, generate a strong random value. On Windows PowerShell:

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes); -join ($bytes | ForEach-Object { $_.ToString('x2') }) } finally { $rng.Dispose() }
```

With Node.js installed, the equivalent one-liner is `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.

2. Open **Workers & Pages > your Worker > Settings > Variables and Secrets**, add `ADMIN_SETUP_KEY`, paste the value and choose **Secret** so the dashboard hides it after saving. Deploy if prompted.
3. Keep it private until you register. Anyone who knows the value before the first account exists can claim the first administrator account.

There is no expiry and no reissue step: the value stays in the Worker configuration until you change or delete it. Registration itself is the one-time event. After the first administrator is created, registration closes because an account exists; redeploying or restoring the variable cannot reopen it. If every account is deleted (or a fresh deploy reuses a D1 database whose accounts were wiped), first-administrator setup opens again and still requires this key. You can delete `ADMIN_SETUP_KEY` from the Worker afterwards.

If registration is already complete, the key is ignored. If you lost the value before registering, set a new `ADMIN_SETUP_KEY` under Variables and Secrets and deploy again.

#### Web Vault passkey origins (`WEBAUTHN_RP_ID` or `WEBAUTHN_ALLOWED_ORIGINS`)

On the unreleased 2.2 branch the server no longer trusts the request's own origin: passkey ceremonies in the web vault verify against the configured origin list plus the official-client constants only. With neither variable set, browser passkeys in the web vault fail to verify (official Bitwarden clients, extensions and desktop are unaffected).

Set one (or both) under **Settings → Variables and Secrets**, type **Secret** (so the dashboard hides your domain; do not use **Text**). Do not put your real domain in a public repository's `wrangler.toml`. If you already set it as Text it keeps working; to convert, delete the Text entry first, then re-add the same name as Secret (both types cannot share a name).

**Option 1 (recommended): `WEBAUTHN_RP_ID`** — value: the full host name without a protocol, e.g. `vault.example.com` (not a parent domain). The server derives `https://vault.example.com` and fixes the passkey RP ID to the same value.

**Option 2 (alternative): `WEBAUTHN_ALLOWED_ORIGINS`** — value: the exact origin(s) you open the web vault with, `https://<your-domain>` (protocol prefix, no trailing `/`), comma-separated for multiple domains. Non-HTTPS and private/loopback entries are ignored.

Save and redeploy if prompted, then verify by registering a passkey in the web vault.

**Placeholder values are refused site-wide:** if any of `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEY` or `ADMIN_SETUP_KEY` still holds a known dummy/placeholder value (including the `.dev.vars.example` values), the whole site returns `500` and cron is skipped entirely — scheduled backups, purges and maintenance sweeps do not run, so the instance does not back itself up. All configured keys must be real random values; if you are not using remote backups yet, do not set `BACKUP_SETTINGS_ENCRYPTION_KEY`/`BACKUP_ENCRYPTION_KEY` at all, and delete `ADMIN_SETUP_KEY` after registration instead of leaving a placeholder.

**Order checkpoint:** everything above is configured before registration. Continue with 5.2 (bindings), 5.3 (URL) and 5.4 (register the administrator) in order. The backup recovery key needs a signed-in administrator, so it comes after registration, in 5.5 — do not skip it, and do not enable remote backup schedules before it is done.

### 5.2 Verify bindings

Check the Worker's **Bindings** page:

| Binding | Type | Expected target |
|---|---|---|
| `DB` | D1 | `bitkey-db` |
| `ATTACHMENTS_KV` | KV | `bitkey` |
| `NOTIFICATIONS_HUB` | Durable Object | `NotificationsHub` |
| `BACKUP_TRANSFER_RUNNER` | Durable Object | `BackupTransferRunner` |
| `ASSETS` | Static assets | The built web application |

The deployment configuration defines the Durable Objects and static assets; do not create KV namespaces with those names. The application initializes the database schema on its first API request. You do not need to upload SQL manually.

**Pin the resource IDs now** (section 9): write the D1/KV IDs into your local, gitignored `wrangler.my.toml` before first real use, so a rename or second instance can never silently attach to the production database. This is enforced, not just advised: `npm run deploy:local` / `dev:local` refuse a `wrangler.my.toml` whose `database_id` or KV `id` is missing or still a placeholder.

If you already have data, make sure `DB` and file storage still point to those resources. Do not replace a populated database with an empty one to clear a deployment error.

### 5.3 Choose a Worker URL

Both Wrangler files use the following defaults. Without a custom domain or another route, a successful deployment has no public URL.

```toml
workers_dev = false
preview_urls = false
```

**Use a custom domain** by opening **Settings → Domains & Routes → Add → Custom Domain** in your Worker and adding a hostname you manage. Wait for HTTPS to work. Leave both settings at `false`.

**Use the default hostname** by enabling `workers.dev` on its own.

1. In your own GitHub repository, open both Wrangler templates, [wrangler.kv.toml](./wrangler.kv.toml) (the template `npm run deploy` copies to the gitignored `wrangler.deploy.toml`) and [wrangler.toml](./wrangler.toml) (used by a direct `npx wrangler deploy`), and select Edit on each. The config validator compares the two templates, so the same setting must carry the same value in both.
2. In **both** templates, above `[build]`, change the existing `workers_dev = false` to `workers_dev = true`, and mirror the same change in your local `wrangler.my.toml` if you have one. Keep `preview_urls = false` in all of them. These are Wrangler settings. No Worker environment variables are needed.
3. Commit to your production branch and wait for automatic deployment, or run `npm run deploy` locally. Under **Settings → Domains & Routes**, verify that `workers.dev` is enabled and open the listed HTTPS address. To switch to a custom domain later, verify the new URL first, then change `workers_dev` back to `false` in both templates (and `wrangler.my.toml` if present) and redeploy.

When you change `workers_dev` / `preview_urls` (or other structural items such as the R2 binding), make the same change in both Wrangler templates (`wrangler.kv.toml` and `wrangler.toml` — the validator compares the two templates) and mirror it in your local `wrangler.my.toml` (section 9); `npm run deploy:local` / `dev:local` run a config-drift check that compares `workers_dev` and `preview_urls` too, and abort with an error if `wrangler.my.toml` is missing, structurally out of sync with the template, or missing its pinned resource IDs.

**Version URLs** can be enabled on supported Workers by setting `preview_urls = true` and redeploying. Cloudflare does not generate Version URLs for Workers that implement Durable Objects, including the current Bitkey Worker. Preview builds under **Settings → Builds** have a separate setting.

### 5.4 Register the administrator

1. Open the HTTPS URL from section 5.3.
2. Open the registration form, enter your email and master password, then paste the `ADMIN_SETUP_KEY` value you configured into its field and submit the form.
3. Sign in, create a test vault entry, save it and open it again.

Before setup, only static assets, bootstrap data, registration, CORS preflight and the public config/version probes official clients run before login (`GET`/`HEAD /config`, `/api/config` and `/api/version` — static responses with no account data) are available. Other API calls return 403 (`Administrator setup required`), so a 200 from `/api/version` alone does not mean setup is complete. A successful registration creates the administrator and marks setup complete in one D1 transaction. While any account exists, first-administrator setup stays closed and redeploying never reopens it; only if every account is deleted does setup open again, and then it still requires the `ADMIN_SETUP_KEY` (set a fresh one first if you deleted it after registration, as recommended). Master passwords must be at least 16 characters with lowercase, uppercase, digit and symbol classes, enough character variety, and no common fragments or identity substrings; registration and password change also run an optional Pwned Passwords breach check in the browser (k-anonymity: only the first 5 hex characters of the SHA-1 leave the device) and reject known-leaked passwords. Additional users can only register if you enabled invite-code registration (`ENABLE_INVITES=1` at build time; it is off by default, and with it off registration returns 403 and no invite panel exists).

Your master password unlocks the vault. It is separate from the server secrets and your backup recovery file; remember it and keep recovery information securely.

### 5.5 Create your backup recovery key and pin the signer key

> You should now be signed in as the administrator registered in 5.4. Do not enable remote backup schedules before the recovery key is registered and downloaded — the server refuses to enable them without an active key. Registration requires a proof-of-possession challenge answered locally with the private key (re-enter the recovery passphrase when prompted), so a mistyped public key cannot silently strand every backup.

Instance backups use ML-KEM-1024 + P-384 hybrid encryption (Backup V4). The Worker only receives the backup **public** key; the private recovery key stays on your device.

You can create the recovery key in either of two ways:

**Method 1: In the admin web UI (recommended for beginners, no command line)**

1. After deployment, sign in to the Bitkey admin console as an administrator.
2. Open **Administration settings → Backup center → Backup Recovery Key** and click "Show Recovery Key".
3. Set a recovery passphrase (at least 16 characters, including an uppercase letter, a lowercase letter, a digit, and a special character; it must not start or end with whitespace), confirm it, and click **Generate Recovery Key**.
   - Everything runs locally in your browser. The private key is **never uploaded** to the server or Cloudflare.
   - The private-key file (`backup-private-<first-8-of-keyId>.json`) is shown only once. **Download it immediately and store it offline.**
4. **Re-select the file you just downloaded** in the panel and **re-enter the recovery passphrase**: registration is gated on this read-back check, and the proof-of-possession challenge is answered from the re-selected file, never from in-memory material — a download that silently failed cannot register a key nobody holds. Then enter your master password (plus a step-up code if 2FA is on) in the **Register Public Key** section and confirm. There is no paste-a-public-key path.
5. After registration the panel shows the active key ID.

> ⚠ **Important**: keep the private-key file and the passphrase in separate places. You need both. The private key is shown once and cannot be recovered.

**Method 2: CLI (for power users and developers)**

1. In a private terminal with Node.js matching `engines` in `package.json`, run this from a checkout of this repository. `npm ci` installs the pinned dependencies first; `npx --no-install` then uses that local `tsx` instead of fetching an unpinned copy from the registry:

   ```powershell
   node scripts/validate-supply-chain.mjs --lockfile
   node scripts/validate-supply-chain.mjs --lockfile-registry
   npm ci --legacy-peer-deps
   npx --no-install tsx scripts/bitkey-recovery.ts keygen --out-dir $HOME\BitkeyRecovery
   npx --no-install tsx scripts/bitkey-recovery.ts verify --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey
   ```

2. You will be asked for a passphrase that protects the recovery file. It must be at least 16 characters and include an uppercase letter, a lowercase letter, a digit and a special character, and must not start or end with whitespace. Use a long, unique passphrase and store it separately from the file.
3. Keep `backup-private.bitkey` offline in a safe place. Anyone with this file and its passphrase can decrypt your backups. The CLI refuses to overwrite an existing recovery file in the output directory (overwriting it would destroy the only key for backups made to the old public key); use a new `--out-dir`, or pass `--force-overwrite` only when deliberately retiring the old key. On POSIX systems the private file is written owner-only (`0600`).
4. After deployment, sign in as an administrator, open **Administration settings → Backup center → Backup Recovery Key → Register an existing recovery key**, select `$HOME\BitkeyRecovery\backup-private.bitkey`, enter its passphrase to verify it locally, then confirm with your master password (plus a step-up code if 2FA is on). Do **not** paste `backup-public.json` anywhere: a bare public key cannot register, by design. Only one key can be active. Retire the old key before registering a replacement.

**Registering an existing recovery file:** if you already hold a recovery file (for example from the CLI, or from a previous instance), import it in the same **Backup Recovery Key** panel and enter its passphrase. The browser derives the public key and answers the proof-of-possession challenge locally; the private key and passphrase never leave your device. Pasting a bare public key without the recovery file cannot register — that is deliberate.

**Retiring a key:** retiring the active recovery key turns off all remote backup schedules, and the panel warns you before you confirm. Existing backups stay restorable with the retired key's recovery file, but no new backup can run until a replacement key is registered and schedules are re-enabled. Keep the retired recovery file for as long as backups made to it exist.

Both methods produce compatible recovery files (same `bitkey-recovery-private` format and Argon2id `argon2id-v1-64m-t3-p4` profile), so either file verifies against either workflow. Files created with the older `p1` profile must be regenerated.

Until a public key is registered, instance exports fail with `No active backup public key`.

**Rehearse restores in isolation, in this order:** register the recovery key → run one backup → export the signer public key, save it offline and pin it → rehearse decrypt-and-restore in an **isolated instance** (separate Worker, D1 database, KV/R2 storage and runtime Secrets — never the production bindings; see section 9.2 for second-instance isolation). Do not rehearse by restoring the archive back into the production instance you just anchored: a restore clears the backup trust anchors (registered recovery public key, pinned signer keys, instance signer, destination credentials), including the ones you created minutes earlier, and exports then fail closed until you redo them. If a production restore is unavoidable (real recovery, or a rehearsal already done there), afterwards re-register the recovery public key, re-pin the signer key, re-enter destination credentials, then run and verify a fresh backup before relying on the instance again.

#### Restore a remote backup (local decryption)

A remote backup (WebDAV / S3) is a V4 archive encrypted to the hybrid ML-KEM-1024 + P-384 recovery key. The server cannot decrypt that outer layer, so you must decrypt it on your own device with the recovery private key and then import the produced archive. When `BACKUP_ENCRYPTION_KEY` was set at backup time, the produced archive still carries the inner `db.inner` ciphertext and the server decrypts the inner layer in memory, so plaintext never crosses the network; without the inner layer, the produced archive is plaintext.

1. Download the remote backup ZIP from **Backup center** in the admin console (named like `bitkey_backup_20261219_030000_xxxx.zip`), or take the same file directly from WebDAV / S3.
2. Export the signer public key in the admin console (**Backup center → Backup signer key → Export signer public key**; run one backup first if it says no signer exists yet) and save the downloaded file as `$HOME\BitkeyRecovery\backup-signer-public.json`, next to the recovery file. The same data is available from `GET /api/admin/backup/signer-public-key`. Signature verification is mandatory: without it a V4 archive cannot be decrypted. Keep it offline with the recovery private key and pin it to the instance in the same panel (see "Pin the signer public key" below).
3. Run this from the project folder:

   ~~~powershell
   node scripts/validate-supply-chain.mjs --lockfile
   node scripts/validate-supply-chain.mjs --lockfile-registry
   npm ci --legacy-peer-deps
   npx --no-install tsx scripts/bitkey-recovery.ts decrypt --backup-file .\bitkey_backup_xxx.zip --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey --signer-key $HOME\BitkeyRecovery\backup-signer-public.json --out-dir .\restored
   ~~~

4. Enter the recovery passphrase. On success, `restored` contains `bitkey-restore-<timestamp>.zip`, written owner-only (`0600` on POSIX): with the inner layer it still holds `db.inner` ciphertext, without it it is plaintext vault data.
5. Back in the admin console, open **Backup center → Restore** and upload that ZIP. Delete the produced archive as soon as the restore completes; never commit it (`.gitignore` covers `bitkey-restore*.zip`, but that is a safety net, not storage).

Archives without a signature, or without the pinned `--signer-key`, are rejected outright; legacy unsigned backups must be re-exported on the new version.

The server verifies `signature.json` again when the produced ZIP is uploaded. Trust is AND logic across signature legs with pins taking precedence: if signer public keys are pinned, **every** signature leg of the archive must verify against its pinned key (the ML-DSA-87 leg against the pinned ML-DSA key **and** the SLH-DSA leg against the pinned SLH-DSA key) and this instance's own signer is not consulted — so a fresh instance that generated its own signer can still restore an archive signed by the pinned key, and a replaced Cloudflare-side signer cannot re-authorize forged archives while pins exist. With **no pins**, the archive must verify against this instance's own signer key. Unsigned or tampered archives are rejected before any row is written.

**Dual signature (ML-DSA-87 + SLH-DSA-SHA2-256f):** new backups are signed by two independent signer keys — the existing ML-DSA-87 key plus a hash-based SLH-DSA-SHA2-256f key (different algorithm family, so one family breaking does not forge backups). Both signatures must verify; an archive missing either leg, or with either leg tampered with, is rejected. The SLH-DSA key is generated automatically on the first backup after upgrading — no manual reset and no new settings. The exported signer file now carries both legs (`keyId`/`publicKey` plus `slhKeyId`/`slhPublicKey`); pinning from the panel pins both legs in one step, and the recovery CLI requires the dual file for new archives (re-export it after upgrading). **Existing single-signed backups are no longer restorable**: they are refused outright on every restore path (server import, remote restore, precheck, and the recovery CLI), because accepting them would let a forged ML-DSA leg bypass the second signature. Take a fresh dual-signed backup and keep that instead. If you already pinned the ML-DSA leg before upgrading, the first dual backup will ask you to also pin the new SLH-DSA leg (export + pin once) before it proceeds — this prevents producing archives that could never restore under pins-only verification. Rolling back to older code makes new dual-signed backups unreadable there (fail-closed). Signer reset rotates both legs.

**Remote backup configuration checklist:** a new destination starts with the schedule **off** and **attachments excluded** — a backup without attachments cannot restore attachment files. To rely on remote backups: (1) register the recovery key and download the recovery file (5.5); (2) set `BACKUP_SETTINGS_ENCRYPTION_KEY` and `BACKUP_ALLOWED_HOSTS`, and set `BACKUP_ENCRYPTION_KEY` for the inner layer; (3) add the destination and explicitly enable **include attachments** if you need attachment files restored; (4) enable the schedule and set interval, start time, **timezone** and retention count (default 30; the oldest registered archive is always kept as a permanent anchor on top of the retention count, so actual retention = count + 1 — the anchor lives past 90 days, do not delete it manually, deleting it makes the next-oldest archive the new anchor with its age reset to zero; keep the old signer pin and recovery file that match the anchor); (5) run one manual backup, then rehearse a full restore on an isolated instance before trusting the schedule. Pinning is trust-on-first-use (TOFU): the first pinned signer key becomes the trust anchor, so pin the copy you exported and saved offline at setup time and compare its fingerprint out of band — never pin a key first presented on restore day by a possibly compromised server.

**Signer reset (only when the signer can no longer be unsealed, e.g. after rotating `ACCOUNT_ENCRYPTION_KEY`):** open **Administration settings → Backup center → Backup signer key**, choose reset, and confirm with master password plus step-up. Reset generates fresh ML-DSA-87 **and** SLH-DSA legs; it does not auto-pin the old signer. Afterwards export and pin the new signer file, keep the old pinned key if old archives must still verify, and run a fresh backup plus a restore rehearsal. Old archives keep verifying against their original pinned keys.

**Backup key derivation (HKDF-SHA512) and seal context binding:** new backup containers (formatVersion 3, suite `ML-KEM-1024+P-384+XAES-256-GCM+HKDF-SHA512`) derive all keys with HKDF-SHA512; existing HKDF-SHA256 backups still restore, and relabelling a container as the other format is rejected. Rolling back to older code makes new containers unreadable there. Server-side seals (signer private keys, backup settings) are additionally AAD-bound to their context and migrate lazily on next read/write — no action needed, no settings change. P-384 is the classical half of the hybrid KEM; per NIST's transition timeline it will be migrated before its planned disallowance (after end of 2032) — the versioned suite identifiers exist for exactly that upgrade.

**Pin the signer public key (recommended), in the web UI:** open **Administration settings → Backup center → Backup signer key**. Either export the signer public key there and choose **Pin exported key**, or paste the contents of the `backup-signer-public.json` you saved offline into the pin box and choose **Pin signer key**. Enter your master password (plus a step-up code if 2FA is on) to confirm. Pinned keys are listed in the same panel; **Remove pin** deletes one after the same proof. Pin the copy you saved offline when the backup was first configured, not one downloaded on restore day from a possibly compromised server. The equivalent admin API is `POST /api/admin/backup/trusted-signer-keys` with `{ keyId, publicKey, slhKeyId, slhPublicKey, masterPasswordHash }` (the `slh*` fields pin the SLH-DSA leg in the same request); the UI is the supported path and needs no access token or password hash handling.

Adding or removing a pin requires fresh proof: include `masterPasswordHash` (as above, plus a step-up code if 2FA is on) or a `userVerificationToken` from a passkey step-up; both operations are audit-logged. `keyId` must be the 64-hex SHA-256 fingerprint of the public key, and `publicKey` must be a valid ML-DSA-87 public key (base64url, 2592 bytes) and `slhPublicKey`, when present, a valid SLH-DSA-SHA2-256f public key (base64url, 64 bytes); other parameter sets are rejected. `GET /api/admin/backup/trusted-signer-keys` lists pinned keys; `DELETE` on the same path with `{ "keyId": "...", "masterPasswordHash": "..." }` (or `userVerificationToken`) removes one.

#### Behavior notes (recent hardening)

- Scheduled backups that miss their slot (cron delay, a long manual backup or restore holding the lease) now catch up on the next tick instead of being silently skipped; each slot is still attempted only once.
- Imported passwords are preserved exactly, including leading/trailing spaces; an import that yields zero items, or skips some, now says so explicitly instead of reporting plain success. Check the skipped count before deleting the source file.
- Locking or logging out in one browser tab locks the other tabs too. Offline unlock records and offline vault snapshots expire after 30 days; after that, sign in online once to renew.
- Concurrent edits are version-checked: a stale edit that would roll back a newer change is rejected (409) — reload and retry.
- Deleting an item is always a soft delete into the trash, including `DELETE` calls from official clients; permanent deletion is only possible for items already in the trash. Trashed items are purged automatically after 30 days — restore anything you still need before then.
- Restoring a backup clears existing devices and pending invites (along with Sends, sessions and API keys): after a restore, sign in again on each device and re-issue any invitations.
- Export has a readiness gate: an export will not start until the vault data has finished loading/syncing and every item is ready to decrypt, so a partial vault is never exported as if it were complete. Wait for sync to finish and retry.
- Locking the vault cancels in-flight asynchronous operations: results that arrive after lock are discarded and never written back or used to resurrect an unlocked state. Re-run the operation after unlocking.
- Backup integrity: every archive manifest now carries each attachment's SHA-256 (bound by the archive signature), and a remote upload is downloaded back and hash-verified before older backups are pruned — a same-size corrupted upload can no longer replace the last good backup. This costs one extra full download per remote backup. Remote attachment blobs no longer referenced by any retained archive are pruned too (archives created before this change carry no reference record, so blob pruning starts once they rotate out).
- Restoring also rolls back backup trust anchors: the instance signer, pinned signer keys and registered recovery public keys are cleared, because archives do not contain them (exception: if restore promotion fails partway, the anchors are kept so re-running the same restore can finish). After a restore, re-register the recovery public key (exports fail closed until you do), re-pin the signer key, and re-enter backup destination credentials.
- Backup destination paths containing `..` segments are rejected; use a dedicated folder/prefix inside the bucket.
- Permanent deletion and trash purge are conditional: if an item was restored in the meantime, the delete is refused (409) instead of deleting the live item. Legacy auth-request rows are pruned automatically at startup/hourly.
- An admin can delete their own account (master password + step-up + typing the account email). This is destruction, not a reset: if it was the last account, first-admin setup reopens for whoever presents the `ADMIN_SETUP_KEY` (another reason to delete that variable after registration and only re-set it when you intend to re-register); the sole admin cannot self-delete while other users exist. Changing account keys via setKeys now revokes sessions and trusted devices. Exports do not contain Sends or trash — Sends must be recreated after migration, and existing Send links keep working until deleted or expired.
- Import fidelity: CSV passwords/TOTP are preserved byte-for-byte (formula neutralization applies only to non-secret columns; do not open CSV exports in a spreadsheet). Deleted/archived source items stay deleted/archived or are skipped with a count — they are not revived. A second password field is kept as a hidden custom field, history truncation and dropped passkey/history/attachment counts are reported, and long hidden fields stay hidden instead of moving into plaintext notes.
- Locking in any tab wins even while another tab is mid-unlock; a 401 forced logout clears confirm dialogs, caches and offline records. The 30-day offline clock is renewed only by a full online validation, not by incremental patches.
- CI is a gate, not a deployment pipeline: GitHub Actions holds no Cloudflare credentials and never deploys; merging to `main` does not deploy. Deploy manually only after CI is green (CodeQL/Semgrep/Scorecard gates, tests, Worker bundle dry-run) and keep the post-deploy binding/sign-in/sync checks. Scanners rescan weekly; triage a red scheduled run before the next deployment. Gate thresholds: `.github/CI.md`. Default deployment is Workers + D1 + KV; R2 is optional.
- Recovery-file import registration: an existing recovery file can be imported in the Backup Recovery Key panel; the passphrase is entered locally to answer the proof-of-possession challenge, and the private key never leaves the device. A bare public key alone cannot be registered.
- Download-back verification: after a remote backup upload, the archive is downloaded back and its hash verified before older backups are pruned, so a corrupted same-size upload cannot replace the last good backup (one extra full download per remote backup).
- Retiring the active recovery key warns first and turns off all remote backup schedules; existing backups remain restorable, new backups wait for a replacement key.
- V4 remote restore is local-decrypt-then-import: the server cannot decrypt a V4 archive's outer ML-KEM-1024 + P-384 layer. Download it, decrypt with the recovery CLI using the recovery file and the pinned signer key, then import the produced archive and delete it immediately. With `BACKUP_ENCRYPTION_KEY` set, that archive still carries the inner `db.inner` ciphertext and the server decrypts the inner layer in memory (plaintext never crosses the network); without it, the archive is plaintext.
- Backup interval semantics: intervals run 1–720 hours. At ≤24 hours a schedule starts at the selected time in the selected timezone, repeats every chosen number of hours, and resets from that start time each day; above 24 hours it repeats on a fixed anchor-date grid (48 hours means every other day at the start time) with no daily reset. Missed slots catch up on the next tick, each slot attempted once.
- CSV fidelity: CSV passwords/TOTP are preserved byte-for-byte and formula neutralization applies only to non-secret columns; do not open CSV exports in a spreadsheet.
- bfcache lock re-read: returning to a tab via back/forward cache (or unfreeze/visibility change) re-reads the stored lock state, so a vault locked in another tab does not reappear unlocked from the cached page.
- CI gate: GitHub Actions (including `npm run i18n:validate`) is a gate, not a deployment pipeline — it holds no Cloudflare credentials and merging to `main` deploys nothing. Cloudflare Workers Builds deploys on push to the production branch, which bypasses that gate unless you check it: before pushing or syncing your fork, confirm CI is green on the commit, and triage a red scheduled run before the next deployment (see `.github/CI.md`).
- Offline lock: locking the vault (manually, by timeout, or in another tab) also locks the offline copy — a locked vault cannot be reopened offline without the master password, and the locked state survives reload and back/forward-cache restore. Offline unlock records still expire 30 days after the last full online validation; after expiry, sign in online once to renew. Signing out clears the offline record entirely.
- Export defaults to encrypted: vault export starts as a password-encrypted export; plaintext JSON/CSV requires explicitly choosing it and confirming the warning. Treat any plaintext export as the vault itself — store it offline and delete it after use (`.gitignore` covers the usual export filenames, but that is a safety net, not storage).
- Quotas are pre-deducted and pre-checked: daily write/upload/import/restore budgets are reserved before the work runs (a failed request may still count), over-limit requests return `429` with `Retry-After`, and bulk import/restore check the whole batch against account and instance quotas before writing anything. Wait for the indicated retry time instead of hammering; deleting unneeded attachments/file Sends frees file capacity. Vault-data quota (24 MiB per account, 1 MiB per row) is separate: exceeding it returns `413`, and an import that would exceed it is rejected as a whole batch before anything is written or any daily import budget is spent — shrink or delete vault items first, then retry.
- Recovery precheck: registering a recovery key verifies the re-selected recovery file and passphrase locally before anything is sent, and restoring an archive prechecks signature, manifest and quotas before any row is written — a failed precheck changes nothing. Fix the reported cause (wrong file/passphrase, unpinned signer, quota) and retry; do not work around a failed precheck by disabling verification.
- Prune registration: remote backup pruning only deletes archives/blobs that are registered as superseded after the replacement upload has been downloaded back and hash-verified; unregistered or still-referenced blobs are kept. If the remote attachment index cannot be read or is corrupt (for example a 403 from the destination, or damaged JSON), pruning is skipped entirely for that run and reported as a prune error, and the index file is left untouched — it is never treated as empty, so attachment blobs referenced by retained older archives cannot be deleted as orphans. The backup archive still uploads (attachment blobs are re-uploaded), but nothing is pruned until the index is readable again: fix the destination permissions or repair/remove the damaged index file, then run the backup again. Only a confirmed-absent index (first backup to a destination) starts empty. Legacy auth-request rows are pruned at startup/hourly, and trashed items after 30 days — anything you still need must be restored before then.

### 5.6 Require TLS 1.3 on a custom domain

1. Under **Settings → Domains & Routes → Add → Custom Domain**, bind a domain you control. Verify web and client sign-in and sync using its HTTPS root URL. Have your master password and second factor available. A domain change may require registering passkeys again and enabling offline unlock on the new origin.
2. Open that site's **SSL/TLS → Edge Certificates** in Cloudflare. Turn on **TLS 1.3** and set **Minimum TLS Version** to **TLS 1.3**. The toggle alone still allows older versions. Zone-wide configuration is available on the Free plan and affects all proxied hostnames in that zone. Per-hostname settings require Advanced Certificate Manager and the hostname settings API.
3. Your zone's TLS minimum does not apply to `workers.dev`. Once the custom domain works, keep both settings in section 5.3 at `false`. If you enabled either one, restore the defaults and redeploy. Under **Settings → Domains & Routes**, disable unused production routes and enforce the same minimum on all remaining hostnames.

On a device with TLS 1.3 support, replace the sample hostname with yours and check both versions in PowerShell.

```powershell
curl.exe -I --tlsv1.3 --tls-max 1.3 https://vault.example.com/
curl.exe -I --tlsv1.2 --tls-max 1.2 https://vault.example.com/
```

Expect an HTTP response for the first request and a TLS handshake failure for the second. Even an HTTP 403 on the second request indicates a successful handshake. A local tool that lacks the requested protocol cannot verify this policy. This setting applies to client connections to Cloudflare. External backup destinations negotiate TLS separately.

See Cloudflare's documentation on [minimum TLS version](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/), [TLS 1.3](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/tls-13/), [workers.dev](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/) and [Version URLs](https://developers.cloudflare.com/workers/versions-and-deployments/version-urls/).

## 6. Connect and use the vault

### 6.1 Use the web vault

Open your deployed HTTPS address and sign in, for example:

```text
https://vault.example.com
```

Supported browsers can install the site as a PWA or add it to the home screen. Persistent offline unlock is opt-in. An encrypted offline copy can still be subjected to offline password guessing, so enable it only on a device you trust.

Website icon lookups are off by default (no variable needed); only an explicit `DISABLE_ICON_DOWNLOAD=0` sends vault website domains to third-party icon services (favicon.im first, then icons.bitwarden.net). The separate option `HIDE_WEB_VAULT=1` (set as a Secret, not plain Text) hides server-hosted frontend pages/assets while preserving client APIs; an already-installed PWA service worker is retired by a self-destroying worker that clears its caches and reloads clients onto the 404.

### 6.2 Connect an official Bitwarden client

The public device lookup has been removed. Anonymous requests to `GET /api/devices/knowndevice` receive `401`. You can still manage your own devices after signing in. If a client requires this check, sign in through the web vault instead. [Previous client tests](./README.md#client-compatibility) predate this change.

**After updating an existing 2.0 account**, open the updated Bitkey web vault in a private window and sign in once with your email and master password to add any missing V2 account signatures. Unlocking an existing session skips this step. New accounts can connect immediately.

1. Install a Bitwarden browser extension, mobile app or desktop client.
2. Before signing in, find its server/environment selector, often called **Logging in on** or **Server**.
3. Select **Self-hosted**.
4. Set the **Server URL** to your Bitkey HTTPS root address.
5. Save the server setting, then sign in with the account registered on your own Bitkey instance.
6. Create a test item in the client, sync and open it in the web vault. Edit it in the web vault, sync again and check that the client shows the change.

Use the root URL shown above. Do not enter the GitHub URL, Cloudflare dashboard URL or add `/login`, `/vault` or `/api`. Normally the client derives advanced endpoint URLs from the server root.

Device-based login approval is unavailable (deleted, no switch to re-enable). The old `/api/auth-requests` paths remain only as stubs for official-client compatibility: creating/approving/fetching a request returns 403 and the list endpoints return an empty list, so a client offering "approve from another device" will simply fail — sign in with the master password or an account passkey instead. Existing RSA-only passkey direct-unlock records will require master-password login until direct unlock is re-enabled from the account settings using the updated Bitkey web vault.

An account on Bitwarden's hosted service is separate from your self-hosted account, even if the email address is identical. Invite-code registration is off by default (`ENABLE_INVITES=1` at build time enables it). If you enabled it and registration requires an invitation, register on the Bitkey website first.

The 2.0 web client supplies fresh master-password proof for device trust/deletion. Third-party clients that omit the proof may have those operations rejected. Test these operations separately from login and sync.

## 7. Optional: use R2 for file storage

Skip this section if you are staying with KV. The repository does not ship a `deploy:r2` command or `wrangler.r2.toml`. The approach below keeps the default deployment command and adds an R2 binding to the existing configurations.

### 7.1 Check whether you already have files

- For a fresh instance with no attachments/file Sends, proceed with the setup.
- If KV already contains files, read section 7.5 and plan a migration before enabling R2.

### 7.2 Activate R2 and create a private bucket

1. Sign in to the same Cloudflare account that owns the Worker.
2. Open **Storage & databases > R2 Object Storage > Overview**.
3. Complete any subscription/payment setup requested by Cloudflare.
4. Select **Create bucket** and name it `bitkey-attachments`.
5. Choose an appropriate location and the Standard storage class unless you have a specific reason to choose otherwise.

Keep the bucket private. Do not enable a public `r2.dev` URL or public custom domain: Bitkey serves files through its authenticated/signed endpoints. Native Worker bindings do not require an S3 access key.

Review R2 pricing before activating it. A free allowance does not mean unlimited free storage or operations.

### 7.3 Update both Wrangler configuration files

In your own repository, append this independent block to **`wrangler.kv.toml`** and **`wrangler.toml`**:

```toml
[[r2_buckets]]
binding = "ATTACHMENTS"
bucket_name = "bitkey-attachments"
```

Use the actual bucket name if you chose a different one. Do not add a second `ATTACHMENTS` binding. Keep the existing D1 and Durable Object configuration. Update both files so the default script and deployments that directly use `wrangler.toml` agree. If you already have a local `wrangler.my.toml` (section 9), add the same R2 binding there too; the `deploy:local`/`dev:local` drift check errors on structural mismatches and on a missing `wrangler.my.toml`.

### 7.4 Deploy and test

Commit the configuration to your production branch. Keep these Cloudflare build settings:

```text
Build command: node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci
Build variable: SKIP_DEPENDENCY_INSTALL=1
Deploy command: npm run deploy
```

Although the script is named `deploy:kv`, it first copies your modified `wrangler.kv.toml` to the gitignored `wrangler.deploy.toml` and its final Wrangler deployment reads that copy, including the R2 binding; `ensure-kv` writes the resolved KV namespace ID only into that gitignored copy, never into the tracked template.

During migration you **must keep** `ATTACHMENTS_KV` bound: with both stores present, new files are written to R2, reads check R2 first and fall back to KV on a miss, deletes remove both copies, and a warning is logged. Old KV files therefore stay readable; removing the KV binding before the copy is verified orphans them (see 7.5).

After deployment:

1. Check that `ATTACHMENTS` is an R2 binding pointing to the intended bucket.
2. Upload, download and open a small test attachment.
3. Check that an object appears in the R2 bucket.
4. Test upload, sharing and download for a file Send if you use that feature.

Keep the binding in the repository configuration. A dashboard-only binding is not a substitute for the configuration used by subsequent deployments.

### 7.5 Migrate existing KV files before switching

Reads fall back to KV while both stores are bound (see 7.4), but nothing copies files from KV to R2 automatically. The dangerous move is removing the KV binding before the copy finishes: the old attachment bytes stay in the original KV namespace but the Worker cannot reach them, leaving orphans (rebinding that same namespace restores access). While dual-bound, orphan cleanup scans only R2 and will not clear KV leftovers for you.

For an instance with real data, switch in this order and do not skip steps:

1. Save a recoverable database and file backup. A vault JSON/CSV export does not contain all file data, and instance backups exclude Sends.
2. Add the R2 binding as in 7.3 (both templates plus your local `wrangler.my.toml`), **keep** the KV binding, and deploy. New files now go to R2, old files stay readable via the fallback, and deletes remove both copies.
3. Copy the original stored bytes from KV to R2 using **exactly the same object keys**, handling the KV metadata appropriately. Do not replace encrypted objects with decrypted file contents. Pause file creation, changes and deletions while copying.
4. Compare counts and sizes, and spot-check downloads of old attachments, new uploads and existing file Sends.
5. Only after verification and a restore rehearsal pass, remove the `ATTACHMENTS_KV` binding from every Wrangler config (including `wrangler.my.toml`) and redeploy; keep the original KV namespace itself for a while longer instead of emptying it immediately.

This guide does not provide an automatic migration script. Switching back from R2 to KV also requires copying files; objects larger than KV's limit cannot be moved there unchanged.

## 8. Update and prepare for rollback

### 8.1 Check automatic builds

Under **Settings > Builds**, confirm the repository, production branch `main`, enabled builds and the two commands from section 3 (build command `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`, with build variable `SKIP_DEPENDENCY_INSTALL=1` so no dependency install happens before the lockfile/registry validation; type-check/test gates run in GitHub Actions CI). Repair a disconnected GitHub account before expecting automatic deployments.

If you want documentation-only commits to skip a Worker rebuild, find **Build watch paths** on the same page and set:

| Setting | Value |
|---|---|
| Include paths | `*` |
| Exclude paths | `*.md` and `*.txt`, added as two separate rules |

This skips a build when a commit changes only README files, guides or other Markdown/TXT files. A commit still builds if it also changes `src/`, `webapp/`, `package.json` or another code/deployment file. Cloudflare evaluates excludes before includes; empty pushes and pushes containing a large number of files or commits can bypass path filtering and build anyway. See the Workers Builds link at the end of this guide for the current platform details.

Cloudflare deploys your repository's code. Upstream changes do not automatically update your fork: review **Sync fork** on GitHub and inspect changes before merging. Preserve your resource IDs and any R2 configuration.

### 8.2 Confirm that an update deployed

1. First confirm GitHub Actions CI is green on the commit you are about to deploy (CodeQL/Semgrep/Scorecard gates, i18n validation, tests, Worker bundle dry-run; see `.github/CI.md`). Workers Builds deploys on push without waiting for CI, so pushing first and checking later bypasses the gate.
2. Commit and push your changes to `main`.
3. Open the Worker's **Deployments** or **View build history** page.
4. Match the commit message and hash to your push.
5. Wait for both build and deployment to succeed, then check the site.

Queued, building and deploying are separate stages. A successful Git push alone does not show that the Worker is running that revision.

If you pushed before connecting the repository and no build appears, trigger a build in the dashboard. Alternatively, with Git installed, open your actual clone directory and create an empty commit:

```powershell
git commit --allow-empty -m "Trigger Cloudflare deployment"
git push origin main
```

Run those commands from your repository directory. If deployment fails, inspect its logs rather than deleting the Worker, database or file storage.

### 8.3 Switching to 2.0 and preparing a rollback

1. Record the Git commit shown in Cloudflare's deployment history for the active deployment. If it includes updates after the `v1.0` tag, use that commit for rollback.
2. Before upgrading, save matching D1 and KV/R2 snapshots plus resource IDs, bindings and runtime secrets outside the repository. Verify how to restore them. A vault JSON/CSV export is not a complete instance snapshot.
3. To move from an earlier encryption format, bind fresh D1 and file storage and register a new administrator as described in section 5. Do not restore an old instance archive over this installation. For subsequent updates using the same format, keep all bindings and the permanent secrets.
4. Deploy 2.0, then test login, offline unlock, 2FA, synchronization, attachments and Sends. Register a backup public key (see section 5.5), generate a format 4 backup and rehearse decrypting it with your recovery file. The archive excludes Sends, devices and sessions, so it is not by itself a complete rollback snapshot.
5. If a rollback is necessary, pause writes and prepare the matching old code, database, file storage and configuration. A Git revert or a Cloudflare code rollback does not undo data migration. Restoring an older snapshot loses changes made after that snapshot.

Bitkey 2.0 cannot directly restore earlier vaults, even from 1.0 format 3 archives. Keep a trusted old recovery environment. Replacement restore clears existing Sends, devices, pending invites, sessions and other excluded runtime records. An administrator must reactivate restored backup schedules. Read [backup compatibility](./README.md#security-upgrade-and-backup-compatibility) before testing on real data.

For Git commands that end at an `(END)` screen, press **`q`** to leave the pager. To inspect staged changes without the pager, use `git --no-pager diff --cached --stat`.

### 8.4 Rollback matrix (current behavior)

| Rollback action | What reverts | What does **not** revert | Companion steps |
|---|---|---|---|
| Cloudflare version rollback / Git revert + redeploy (code only) | Worker code and web assets | D1 data and schema version, KV/R2 objects, dashboard Secrets, bindings, routes/custom domains, cron trigger | Confirm the older code tolerates data/schema written by the newer code before rolling back; verify login, sync and an attachment afterwards. |
| Reverting Wrangler config (templates or `wrangler.my.toml`) | Deploy shape on the next deploy | Anything already deployed; dashboard-side bindings/Secrets/routes | Mirror structural changes in both templates (and `wrangler.my.toml`); redeploy — editing the file alone changes nothing live. |
| Turning an `ENABLE_*` build feature off | Feature availability after rebuild + redeploy | Stored API keys/Sends/invites, live sessions, downloaded copies | Rebuild and redeploy; still-valid keys/links work again if re-enabled. |
| Restoring an instance backup archive | Vault/account data in the archive | Changes made after the archive; Sends, devices, invites, sessions and API keys are **cleared**, backup trust anchors are cleared, outbound schedules stay disabled until reactivated | Decrypt V4 locally first; afterwards re-register the recovery key, re-pin the signer, re-enter destination credentials, reactivate schedules, and have devices sign in again. Rehearse on an isolated instance, not production. |
| Restoring D1 + KV/R2 snapshots | Database and file storage to the snapshot point | Everything written after the snapshot; Secrets/bindings unless separately restored | Restore a matching set (same point in time, same instance); pause writes during the swap. |
| Rolling back a Secret change | Token signing / decryption behavior of that Secret | Data encrypted under the other value | Never roll back `ACCOUNT_ENCRYPTION_KEY`/`BACKUP_SETTINGS_ENCRYPTION_KEY` without the matching data; changing `JWT_SECRET` only invalidates already-signed tokens and does not by itself force re-login — delete all devices to revoke their sessions if re-login must be forced. |
| Returning to a pre-2.0 / older-format version | Nothing automatically | Current-format data is not readable by the old version, and old archives do not restore into 2.0+ | Keep a trusted old recovery environment and its own D1/storage; do not flip-flop on the production database. |

## 9. Pin resource IDs (required), renaming, and second instances

The shipped configuration resolves resources **by name**: D1 by `database_name`, and KV by the Worker `name` (via `scripts/ensure-kv.cjs`). Name resolution is only a first-deployment bootstrap. **After the first successful deployment, pinning the fixed IDs is a required step, not an optional hardening tip** — but pin them in a **local, gitignored config**, not in the tracked templates: production resource IDs identify your live database and namespace, and nobody should have to commit them to a (possibly public) fork to deploy safely.

1. Copy the template: `Copy-Item wrangler.kv.toml wrangler.my.toml` (PowerShell) or `cp wrangler.kv.toml wrangler.my.toml` (POSIX). `wrangler.my.toml` is already in `.gitignore`.
2. Record the D1 Database ID and KV Namespace ID from the Cloudflare dashboard, and edit the existing binding blocks in `wrangler.my.toml` (uncomment the placeholder lines shipped in the template):

```toml
[[d1_databases]]
binding = "DB"
database_name = "bitkey-db"
database_id = "REPLACE_WITH_YOUR_EXISTING_DATABASE_ID"

[[kv_namespaces]]
binding = "ATTACHMENTS_KV"
id = "REPLACE_WITH_YOUR_EXISTING_KV_NAMESPACE_ID"
```

3. Deploy with `npm run deploy:local` (runs `ensure-kv` against `wrangler.my.toml`, then deploys with `-c wrangler.my.toml`); use `npm run dev:local` for local development against the same file. Keep an offline backup of `wrangler.my.toml` with your other recovery material — it is deliberately not in git. `npm run deploy:local` / `dev:local` run a config-drift check first: a missing `wrangler.my.toml` is an error, a missing or placeholder `database_id` / KV `id` in it is an error (pinning is enforced for local deploys), and changing structural items such as the R2 binding, `workers_dev` or `preview_urls` in either template (`wrangler.kv.toml` and `wrangler.toml` must agree; the validator compares them) without mirroring them in `wrangler.my.toml` (or vice versa) aborts the deploy — align both files as the error says instead of bypassing the check. The one deliberate exception is the KV→R2 migration state: dual binding is allowed by the drift check, which prints a migration warning instead of aborting, so the add-R2-keep-KV order in section 7.5 works with `deploy:local` too.

Replace the existing blocks; do not append duplicate bindings. Confirm that both IDs belong to the resources already holding your data. When the KV ID is pinned, the deployment script uses it instead of selecting a namespace by name; when it is not, the script prints a warning whenever it reuses or creates a namespace by name — read that warning before assuming the deploy hit the right data. On the plain `npm run deploy` path, `ensure-kv` writes the resolved ID only into `wrangler.deploy.toml`, the gitignored copy of `wrangler.kv.toml` made for that deploy — the tracked templates are never modified, and that copy must not be committed; pin the ID in `wrangler.my.toml` as above for local deploys.

Resource IDs identify resources and do not grant account access, but do not commit production IDs to any fork, private or public: the supply-chain validator rejects pinned production IDs in the tracked templates, so a Cloudflare Workers Builds (Git integration) deployment cannot pin IDs at all — the build only sees the repository and resolves resources by name. If you rename the Worker/resources or deploy a second instance, switch that Worker to local `npm run deploy:local` deployments (IDs pinned in the gitignored `wrangler.my.toml`), or explicitly accept the by-name resolution risk (renaming provisions a new empty KV namespace; a second instance with the default names silently connects to the production database and KV namespace).

### 9.1 Renaming the Worker or resources

Renaming is where unpinned, name-based resolution bites:

- **Renaming the Worker without a pinned KV `id` provisions a brand-new, empty KV namespace** named after the new Worker name. The deploy succeeds and the vault opens, but every attachment appears missing — the files are still in the old namespace, which is now orphaned. Pin the existing KV `id` (and `database_id`) in `wrangler.my.toml` **before** renaming, or re-pin the old namespace's ID and redeploy to reattach it.
- Renaming `database_name` without `database_id` similarly points the Worker at a different (new or someone else's) database instead of the one holding your vault.
- Changing only the dashboard name is not enough either: the next deployment reapplies `name` from the Wrangler file you deploy with. Change the name in `wrangler.my.toml`, with the IDs already pinned, and deploy with `npm run deploy:local`; Git-integration builds cannot pin IDs (see above), so renaming under Git integration resolves KV by the new name — switch to `deploy:local` first or explicitly accept that by-name risk.

### 9.2 Deploying a second instance in the same account

A second instance (test, staging, a family member's vault) in the same Cloudflare account must **not** reuse the production names or IDs:

- With the default names (`bitkey` / `bitkey-db`) and no pinned IDs, the second deploy resolves D1 by `database_name` and KV by Worker name — **it silently connects to the production database and production attachment namespace.** Writes, restores and admin actions from the "test" instance then hit live data.
- Copying a production configuration that already has pinned IDs is just as dangerous: the copy points at production by ID. Never copy `wrangler.my.toml` (or pinned production IDs) into another instance. Give the second instance its **own separate checkout** of the repository and start there from the clean template: copy `wrangler.kv.toml` to `wrangler.my.toml` in that checkout and pin the second instance's own IDs in it. Do not keep a second local config under a different filename in the production checkout — `deploy:local` / `dev:local` and the config-drift check only ever read `wrangler.my.toml`, so a differently named file would deploy unchecked (or not at all) while looking configured.
- Give the second instance its own Worker `name`, its own `database_name` **and** `database_id`, and its own KV namespace `id` in its own checkout's `wrangler.my.toml`, and deploy it from that checkout with `npm run deploy:local` (the drift check then validates that instance's pinned IDs against the template); use separate runtime secrets (`JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`, `ADMIN_SETUP_KEY`) and a separate backup recovery key. Verify the bindings page shows the new resources before registering its first administrator.

## 10. Troubleshooting

### The site reports a missing secret

Check **Worker > Settings > Variables and Secrets**, choose the **Secret** type, and apply the configuration. Build variables are separate from runtime Secrets. In 2.0, configure `ACCOUNT_ENCRYPTION_KEY` as well as `JWT_SECRET`. The encryption key must be a standard Base64 string that decodes to 32 bytes.

### R2 bucket not found / code 10085

Check the bucket name, account and whether the bucket exists. If you intended to use default KV storage, check for an accidental R2 binding. Do not create or delete unrelated storage resources to clear the error.

### Duplicate KV namespace / code 10014

Use `npm run deploy` or `npm run deploy:kv` so the lookup script runs. Check the existing namespace name/account and pin its ID using section 9 if needed.

### No KV namespace was created

A fresh deployment should end up with three things: the Worker, D1 database `bitkey-db`, and KV namespace `bitkey` bound as `ATTACHMENTS_KV`. If only the Worker and D1 exist, the KV creation step did not run or lacked permission. First check Workers Builds settings: Build command `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` with build variable `SKIP_DEPENDENCY_INSTALL=1`, Deploy command `npm run deploy` (not `npx wrangler deploy` — that skips `scripts/ensure-kv.cjs`, which creates/binds the namespace). The build log should contain `[ensure-kv] created namespace` or `reusing existing namespace`; if it contains `[ensure-kv] FAILED`, the Workers Builds API token needs Workers KV Storage Edit permission. To create it manually: Cloudflare dashboard → Storage & databases → KV → Create a namespace named `bitkey` (or your Worker name) → open the Worker → Settings → Bindings → add a KV namespace binding named `ATTACHMENTS_KV` pointing at that namespace → redeploy. Afterwards pin the namespace ID per section 9.

### The build rejects the Node.js version

Use the requirements in the repository's `package.json` as the source of truth. For 2.2.0, `engines` allows Node `^22.23.4 || ^24.22.1 || ^26.12.1` (for example 24.22.1 or a later compatible 24.x; do not use an older 24.x). Use a compatible build image or its `NODE_VERSION` setting. Do not remove `engines` merely to silence the error.

### I pushed, but Cloudflare has not updated

Check that GitHub has the commit, the connected repository and production branch match, builds are enabled and build history contains that commit. Local file edits without a push do not trigger a remote build.

### The browser still shows the old page or logo

First confirm the active deployment's commit. Try a hard refresh or a private window; close and reopen an installed PWA while online. Avoid clearing all site storage as the first step: confirm that you can sign in and sync online before deleting local data.

### Registration asks for an invitation after redeploying

Redeploying does not empty D1. While any account exists, initial administrator setup stays closed; it reopens only when every account has been deleted, and then still requires the `ADMIN_SETUP_KEY`. If invite-code registration is enabled (`ENABLE_INVITES=1`, off by default), use the existing administrator account to issue an invitation; do not delete the database to bypass registration rules.

### A backup endpoint redirects or uses HTTP

Configure the final HTTPS URL directly. Bitkey 2.0 rejects redirects and private or local backup destinations. URL checks alone cannot fully prevent DNS rebinding.

### GitHub says `main` is not protected

That is not a deployment error. You can configure branch rules to prevent deletion and force pushes while choosing a review workflow appropriate for your repository.

### Which local files should I upload?

Keep `node_modules`, `.wrangler`, `.env`, secret files, real backups and database snapshots out of a public repository. `.git` is local Git metadata, not a folder to upload through the GitHub website. Keep required project files such as `.github` and `.gitignore`; a leading dot does not mean a file is disposable.

## 11. Leak containment: if a user key may have leaked

The **user key** is the key that actually encrypts your vault items; your master password only wraps (encrypts) a copy of it. That distinction decides what helps after a leak:

- **Changing the master password does not rotate the user key.** It re-wraps the *same* user key under the new password. Anyone who already holds the leaked user key plus any copy of your ciphertext (a synced client cache, an export, an old backup) can still decrypt it, no matter how often the password changes.
- **Rotate the user key in place first.** Settings → Master password → "Rotate vault encryption key" (see "Rotating the vault encryption key (emergency only)" at the end of this guide) generates a fresh user key and re-encrypts the whole vault atomically; every device signs out and old backups become invalid. Anything already copied under the leaked key stays decryptable with it, so rotation contains the future, not the past — the steps below still apply. Only if rotation cannot run (for example a legacy attachment encrypted directly under the old key blocks it and cannot be removed first) fall back to moving to a fresh account, which gets a fresh user key.

Containment steps, in order:

1. **Rotate the vault encryption key in place** (above), then sign back in on a trusted device and take a fresh backup.
2. **Cut off live access.** Change the master password, revoke sessions and trusted devices, rotate or delete personal API keys, and reset 2FA/recovery codes. This stops new sign-ins; it does not undo the leak itself.
3. **Assume every item is compromised.** Rotate the actual credentials at their sources — email and financial accounts first, then everything else: passwords, TOTP seeds, passkeys, API keys, SSH keys. Changing only the vault copy changes nothing.
4. **Destroy old ciphertext.** Delete every backup/export made under the old user key; old archives stay decryptable with the leaked key forever. If the exposure may also have included the backup recovery private key or signer material, generate a new recovery key, re-pin the signer public key, and take fresh backups.
5. **If the instance itself was compromised**, also rotate `JWT_SECRET` — rotation alone only invalidates already-signed tokens and does not force re-login, so delete all devices to revoke their sessions (first complete one backup export or read the signer public key to trigger the signer re-seal, per the README upgrade steps) and review `ACCOUNT_ENCRYPTION_KEY` / `BACKUP_SETTINGS_ENCRYPTION_KEY` exposure with the same assumption: anything they protected must be re-issued, not just re-wrapped.

Server key rotation matrix (what breaks, what to redo):

| Rotated key | Immediate effect | Required follow-up |
|---|---|---|
| `JWT_SECRET` | Existing tokens invalid; signer/settings seals may need re-seal | Trigger one backup export or signer read to re-seal; devices sign in again |
| `ACCOUNT_ENCRYPTION_KEY` | Sealed signer/settings/recovery rows may not unseal | Signer reset (both legs), re-register recovery key, re-pin signer, re-enter destination credentials, fresh backup + rehearsal |
| `BACKUP_SETTINGS_ENCRYPTION_KEY` | Saved destination credentials undecryptable | Re-enter destination credentials and verify a backup run |
| `BACKUP_ENCRYPTION_KEY` | Inner-layer backups made with the old key unrestorable | Keep the old key offline for as long as those backups exist; new backups use the new key |
| `ADMIN_SETUP_KEY` | Only used before first registration | Delete after registration; set a fresh one only if setup must reopen |

Do not keep using the old user key “because the password was changed” — that is exactly the case this section exists to prevent.

## 12. Everyday maintenance

- Register the administrator immediately, enable 2FA and store recovery codes securely.
- Back up regularly and rehearse restores. Data existing in Cloudflare is not the same as having your own recoverable backup.
- Account key derivation is fixed at Argon2id with 6 iterations, 256 MiB and parallelism 4. Settings are read-only. Prelogin returns this profile for every email. Other account profiles cannot sign in or be restored. After a profile change, existing accounts must delete the vault, register again, and re-import. On iOS, entering the master password in the autofill extension may crash from the extension memory limit; Face ID unlock does not run Argon2id and is unaffected.
- For password-protected JSON files, including those in ZIP archives, Argon2id requires 6–10 iterations, 32–256 MiB and parallelism of 4–16. Files with weaker settings or the old Bitkey salt cannot be imported. Re-export them from the source vault. Keep any leading or trailing spaces in the file password.
- On a trusted device, enable offline unlock in account settings, sign in again online and let sync finish. Lock the vault and test opening a synced item while disconnected. After signing out, clearing site data or moving to a new device, sign in online again.
- After master-password or 2FA changes, sign in again on affected clients. If personal API keys are enabled, rotating a key revokes sessions. Cross-device login approval (auth requests) has been deleted (the stub endpoints return 403/empty lists); sign in on each device with the master password or an account passkey.
- Use encrypted JSON rather than CSV for sensitive exports when appropriate. CSV formula neutralization never touches the password/TOTP columns (kept byte-for-byte), so those values may still execute as formulas in spreadsheet software; use the password-manager import flow instead and never open the export as a spreadsheet.
- Do not share master passwords, server secrets, Cloudflare API tokens or full browser access tokens. Monitor quotas and keep deployed clients compatible with the server.
- Mobile push is off by default: the server no longer auto-registers an installation with Bitwarden or relays sync notifications. Sign-in, sync and autofill are unaffected; phones pull on open. To enable push, set `ENABLE_PUSH_RELAY=1` as a Secret (not plain Text; with `ACCOUNT_ENCRYPTION_KEY` also set as a Secret) and redeploy; existing installation credentials are encrypted in place automatically.
- Restoring a backup requires confirming the archive's export time (`exportedAt`); archives older than 7 days warn about rollback. Registering a backup recovery public key requires answering a challenge with the recovery private key (re-enter the recovery passphrase in the panel). If you rotate `ACCOUNT_ENCRYPTION_KEY`/`JWT_SECRET` and the backup signer can no longer be unsealed, use the step-up-protected signer reset endpoint. A pinned signer `keyId` must equal the public key's SHA-256 fingerprint.
- Recovery codes are one-time for step-up: after use a new code is issued — save it. Disabling all 2FA voids the old code; a recovery code cannot be pre-generated before any factor exists; enabling the first factor issues a fresh code.
- Plaintext import now imports password history (max 100 per item) and warns with a count when source attachments cannot be carried over (migrate those manually). Plaintext export aborts entirely if any field fails to decrypt instead of mixing ciphertext into the file; use the account-encrypted export for damaged items. Retrying a failed import is safe (no duplicates); re-importing the same file from an official client is a no-op.
- Changing device trust material requires the master password plus step-up when 2FA is on; deactivating or deleting a single device requires the master password plus step-up. Do both in the Web Vault. Unchanged device re-registration is unaffected. Device identifiers are capped at 128 characters from a restricted charset and each user may hold at most 100 devices (re-registering an existing device always works; at the cap a brand-new device can still sign in and sync, but gets no device row or trust material until another device is removed). Renaming or re-typing a device must come from that device itself, except the Web Vault note rename of another device, which takes master-password + step-up proof. Device lists are page-capped (500 maximum, continuation token for the rest). WebDAV credentials are sent as UTF-8 Basic auth, so non-ASCII usernames/passwords work; a WebDAV username must not contain a colon and is rejected when saving. Revoking device trust (one device or all), bulk untrust, clearing a device push token and deleting all devices take the same master-password + step-up proof in the Web Vault; official clients that omit the proof are refused (login, sync, autofill and local logout are unaffected). While a whole-instance restore is running, every mutating request is refused with `503` (reads stay available; only the restore endpoints themselves are exempt) and the scheduled trash/expired-Send purges pause — retry after the restore finishes instead of treating the `503` as data loss.
- Permanent deletion (single or bulk, from the trash), deleting a completed attachment, changing an existing attachment's encrypted file name/key (through the metadata endpoint or embedded in a cipher update; echoing the stored values unchanged stays session-only), deleting a Send (single or bulk), moving a Send's deletion date earlier, removing or changing a Send's password/auth protection, re-enabling a disabled Send or widening its access limits (raising maxAccessCount or clearing it to unlimited, extending or clearing expirationDate), deleting a folder (single or bulk), removing an item's master-password reprompt, rewriting a cipher or Send key, and revealing a Send's hidden creator email (hideEmail true to false/null) require the master password plus step-up when 2FA is on — do these in the Web Vault, which asks for the proof (one proof covers a whole bulk batch; an empty batch is a no-op). Official Bitwarden clients cannot present this proof on those endpoints and are refused with guidance to use the Web Vault; a stolen session alone can no longer irreversibly destroy items or Sends, wipe your folder organization, strip an item's reprompt gate, strip a Send's password, un-hide its creator email, or revive a Send you had fenced in. Soft delete, restore, ordinary edits (including a Send edit that leaves its password unchanged or extends its deletion date) and rolling back a still-pending attachment upload stay session-only, as do login, sync and autofill. Attachment deletion removes the metadata row before the stored blob, so a failed delete stays retryable. If a Web Vault download finds a legacy attachment format, it asks for that proof before repairing the attachment metadata; cancelling still downloads the file, shows a notice that the repair was deferred, and a later download can collect proof and finish it. A Send deletion date must be in the future on create and update alike (a past date is refused, not treated as an instant delete); creating a Send with a near deletion date is fine, but moving an existing Send's deletion date earlier is treated like deleting it and takes the same proof — the Web Vault editor asks for it when you shorten the deletion days. The same goes for widening a Send's access limits (re-enabling it, raising or unlimiting maxAccessCount, extending or clearing its expiration): the editor asks for proof only when your edit actually widens access, tightening or leaving the limits unchanged stays session-only, and an untouched expiration date is sent back exactly as stored so it is never mistaken for an extension. Turning reprompt or hideEmail on, echoing the stored reprompt/hideEmail/key values, or omitting those fields stays session-only; the Web Vault echoes the stored hideEmail verbatim on Send edits, and asks for proof when you turn reprompt off or first save an expanded sealed legacy item (which rewrites its key) — that save and deleting attachments each need a one-time proof, so save them separately. Send file uploads consume a one-time D1 claim shared by the authenticated and signed-token routes (KV and R2 alike), so concurrent uploads cannot overwrite each other and a completed or pre-upgrade file Send can never be re-uploaded over its stored blob; finish any in-flight file Send upload before upgrading, as a cross-version pending upload must be recreated. Listing remote backups in the Backup center asks for the master password (sent over POST, never in the URL; browsing does not consume a step-up code — download, delete and restore still require step-up), and invite audit entries record only the SHA-256 invite id, never the invite code itself.
- Card/identity fields and attachment file names/keys must be encrypted strings; plaintext values are rejected (official clients are unaffected). Sends past their deletion date are removed and cannot be revived by editing — extend before expiry. A file Send with max access count N can be downloaded exactly N times.

- Backup/restore hardening: if restore promotion fails partway, the backup trust anchors are kept (not cleared) and re-running the same restore finishes the job — do not re-register keys first. If D1 reads fail, write requests return `503` instead of writing on partial state; retry later. A legacy unsigned remote attachment index is not trusted: the first backup re-uploads every attachment blob and skips one prune round, and archives from before signed indexes are no longer auto-pruned — delete those old archives manually at the destination. Retiring the recovery key, changing the backup destination, or disabling the schedule while a backup is running aborts with an error; wait for the run to finish and retry. Legacy external attachments without a signed hash restore with size-only verification and a warning — verify them yourself. Remote restore is memory-bounded (streamed), so large archives do not need to fit in Worker memory.
- Recovery codes and devices: deactivating or deleting a single device requires the master password plus step-up, in the Web Vault (official clients are refused; login/sync/autofill unaffected). Removing selected devices one proof at a time: step-up codes are single-use, so multi-device removal with a code is refused up front — remove devices one by one or use remove-all. After a 2FA recovery strips all factors, no new recovery code is issued until the first factor is bound again, which mints a fresh one. `recover-2fa` is capped by the account budget of 5 attempts/hour. TOTP verification is tightened: login and step-up TOTP guesses are capped at 5 attempts/hour (success refunds its slot; the master-password budget is also 5/hour), with a window of the current 30-second step ±1 to tolerate small clock drift between authenticator and server. Rewriting item contents more than 20 times/hour requires master password + step-up (the Web Vault asks and retries once; official clients are refused — use the Web Vault). Concurrent device registrations that conflict return `409`; retry the registration.
- Deploy/CI: `npm run deploy` (and `deploy:kv`) runs the local lockfile/domain/tracked-template config checks before deploying (seconds; no `wrangler.my.toml` required — plaintext `[vars]` secrets, unknown sections and template drift are rejected), and `deploy:local` additionally runs the config-drift check including your local copy; both TypeScript checks, the full test suite and registry validation run in GitHub Actions CI — do not deploy a commit whose CI is red, and do not bypass with a bare `wrangler deploy`. If the global-domains sync job fails on a large upstream change, a human must review the upstream diff and re-run locally with `--allow-large-change`. npm alias entries (`foo: npm:bar`) in `package-lock.json` are rejected by supply-chain validation; use the real package name.
- Import/export: importing into a single folder no longer auto-archives items. Organization exports import collections as folders (organization items and their attachments are included). Exact duplicates inside one file are skipped by default (uncheck to import every row); duplicates against the existing vault are not detected, so re-importing the same file creates new copies. Large imports are split into chunks of at most 1000 items and 4 MiB automatically. Long notes are allowed up to roughly 75 KB of plaintext. Encrypted ZIP uses weak ZIP-format key derivation (PBKDF2-HMAC-SHA1, 1000 iterations) and file names stay visible: use a long, unique ZIP password or prefer password-protected JSON. Dashlane and NordPass fields (notes, extra fields, categories) are preserved on import where the format carries them.
- Configuration: known dummy/placeholder secret values are rejected by the server (fail-closed) — generate real random secrets, never deploy the `.dev.vars.example` values. With both KV and R2 bound, writes go to R2, reads fall back to KV, deletes remove both, and a warning is shown; after migrating, remove the old binding. `HIDE_WEB_VAULT=1` hides the web vault UI only and does not affect the official-client Passkey connector. CSV formula neutralization has one exception: password and TOTP columns are never neutralized (kept byte-for-byte for re-import), so never open a CSV export in a spreadsheet. New TOTP enrollment secrets must be at least 16 base32 characters. After the vault locks, Send/invite links are no longer written to the clipboard.

- Storage migration and local config: with both KV and R2 bound, new files are written to R2, reads check R2 first and fall back to KV on a miss, deletes remove both copies, and a warning is logged — this is a migration state, not the end state. Correct order: take a recoverable backup → add the R2 binding but **keep** the KV binding and deploy → copy the KV objects to R2 under exactly the same keys (handling the original KV metadata correctly) → verify counts and sizes and spot-check old attachments and file Sends → only then remove the `ATTACHMENTS_KV` binding from every Wrangler config (including `wrangler.my.toml`) and redeploy. Removing the KV binding before the copy finishes orphans the old attachments: the bytes stay in the original KV namespace but the Worker cannot reach them; rebinding that same namespace restores access. While dual-bound, orphan cleanup scans only R2 and will not clear KV leftovers for you. When you change structural items such as the R2 binding or `workers_dev`, make the same change in both Wrangler templates and mirror it in your local `wrangler.my.toml`; `npm run deploy:local` / `dev:local` run a config-drift check first and abort with an error if `wrangler.my.toml` is missing or structurally out of sync with the template — fix the file as the error says instead of bypassing the check. Set the Workers Builds build command to `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` with build variable `SKIP_DEPENDENCY_INSTALL=1`, no longer `npm run build` or a bare `npm run build:ci`.
- Placeholder secrets: if any of `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY`, `BACKUP_SETTINGS_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEY` or `ADMIN_SETUP_KEY` holds a known dummy/placeholder value (including the `.dev.vars.example` values), the whole site returns `500` and cron is skipped entirely — scheduled backups, trash/expired-Send purges and maintenance sweeps do not run, so the instance does not back itself up. Replace placeholders with real random values; if you are not using remote backups yet, do not set `BACKUP_SETTINGS_ENCRYPTION_KEY`/`BACKUP_ENCRYPTION_KEY` at all, and delete `ADMIN_SETUP_KEY` after registration instead of leaving a placeholder. If the whole site returns `500`, check these keys before suspecting the database.
- Deploy/CI gates: GitHub Actions CI runs `npm ci`, supply-chain/registry validation, both TypeScript checks (server + webapp) and the full test suite; Workers Builds uses build variable `SKIP_DEPENDENCY_INSTALL=1` and build command `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`, so the lockfile is validated locally and against the registry before `npm ci` installs anything and `npm run build:ci` runs the local lockfile/domain/tracked-template config validation (no `wrangler.my.toml` required) and builds the web assets; `npm run deploy` runs the same three local checks first. Do not deploy a commit whose CI is red, and do not bypass with a bare `wrangler deploy`. First visit on a fresh deployment lands on the administrator registration form even before the runtime Secrets are set — set the Secrets first, then register; submitting before that is refused server-side. Registration state comes only from D1 (whether any account exists), never from the KV binding, so re-adding KV variables cannot change it; if you land on the login page, open `/api/web-bootstrap` — a fresh instance returns `registrationInviteRequired:false`, and a 500 there is a generic database-initialization failure (details are logged server-side only, never returned to unauthenticated callers); check the four secrets and the D1 binding first, not KV.
- Backup/restore additions: while a restore is running, a long-running write whose write point lands inside the restore window returns `503` — retry after the restore finishes instead of treating it as data loss. When a remote backup archive would extract to more than 64 MiB (mostly attachments), attachment bytes are stored as external blobs on the backup destination and the archive alone is not self-contained: copying just the archive file cannot restore the attachments, so restore from that same destination, or merge the blobs with the recovery CLI (`--external-blobs-dir`, see the Deep360 note below); keeping only the archive file loses the attachments. A local export over the limit fails with an error — use a remote backup (external blobs) or export without attachments. Session, audit and trusted tables have hard caps trimmed by the cron maintenance sweep, and orphaned attachment blobs with no metadata row are deleted automatically by cron (R2 only while dual-bound, see above). Audit-log retention set to "keep forever" or "unlimited entries" is still bounded by that hard ceiling: at most the newest 50,000 entries per actor are kept.
- Import additions: large imports are chunked by bytes, not only by item count, so no single chunk is oversized. NodeWarden JSON import is capped at 256 MiB; use ZIP import for anything larger. When an exact duplicate item inside a file is skipped, its attachments are attached to the kept copy instead of being lost with the duplicate. Overlong folder names produce a preflight warning before import; renaming first avoids a mid-import failure. Notes of about 8 KB no longer trigger a false size-limit error.
- Authentication and UI additions: deleting a YubiKey disables only that YubiKey; TOTP, passkey and other second factors are unaffected and are not switched off with it. Bulk move/archive/soft-delete affecting more than 20 items within an hour requires step-up, as do text-Send content overwrites and deletion-date deferrals beyond 20 per hour. Official clients are refused past those limits — finish the operation in the Web Vault, which asks for the proof; login, sync and autofill are unaffected. If the UI language is missing a translation key, the English text is shown instead of a blank or the raw key. The Web Vault login form has an optional TOTP code field: with TOTP enabled you can submit it together with the master password in one request, skipping the two-step round trip; a wrong or expired code still falls back to the normal two-step flow, and leaving it empty keeps the old flow.
- Security hardening (IP classification / passkey 2FA UV / resource IDs): backup destinations, the icon proxy, WebAuthn allowed origins and DNS-resolved addresses now share one IP classifier — loopback, private, link-local, CGNAT, documentation/benchmarking/special-purpose ranges and IPv4-mapped/compatible, NAT64 and 6to4 embedded forms are all refused, IPv6 passes only for ordinary global-unicast 2000::/3 addresses, and unparseable IP forms fail closed; normal public backup endpoints and hostnames are unaffected. Passkey two-step login now requires user verification (UV): registration and assertion both demand PIN/fingerprint/face and the server checks userVerified, so touch-only legacy FIDO keys can no longer serve as passkey 2FA (master password, TOTP and YubiKey are unaffected; official-client PIN/biometrics work as before). Pinning production D1/KV resource IDs is unchanged: put the real IDs in your local gitignored `wrangler.my.toml` and deploy with `npm run deploy:local` (missing/placeholder IDs abort); Git-integration builds cannot pin IDs (the validator rejects pinned production IDs in the tracked templates) and resolve by name — for a rename or second instance switch to local `npm run deploy:local` or explicitly accept the by-name resolution risk; never commit production IDs to any fork and never fill in fake IDs.
- deep840 validation tightening: changing a backup destination's account or path now requires re-entering its credentials (display-name-only edits are unaffected); invalid cipher type/name, empty folder names, malformed Send dates/password iterations and oversized TOTP secrets are rejected, normal clients are unaffected. The icon variable was removed from the templates (still off by default).

- Deep360 (config/CI/auth residue): the cron trigger goes live with the first deployment, but scheduled backups, trash/expired-Send purges, maintenance caps and the orphan-blob sweep stay no-ops until no dummy secret is configured, `JWT_SECRET` is set and strong, and first-administrator registration has completed — verify bindings before registering anyway, because the gate cannot distinguish your database from a wrong-but-registered one reached by default names. The config-drift check now compares `workers_dev`/`preview_urls`, enforces pinned `database_id`/KV `id` in `wrangler.my.toml` (missing or placeholder IDs abort `deploy:local`/`dev:local`), and allows the dual KV+R2 migration binding with a warning instead of aborting (binding neither still fails; dropping a binding the template still has is drift). Lockfile validation binds peer dependencies to their declared ranges: a package reachable only through a peer edge can no longer enter the graph at an arbitrary version, a missing non-optional peer fails, and a present optional peer must still satisfy its range. Rehearse backup restores in an isolated instance (separate Worker/D1/storage/Secrets); restoring a rehearsal archive into production clears the trust anchors you just created, so afterwards re-register the recovery public key, re-pin the signer key, re-enter destination credentials and verify a fresh backup. A signed account key pair can rotate atomically together with fresh account signatures over the new pair (changing the pair or the wrapped user key while keeping the old signatures is refused); any key rotation also clears the old wrappings held by trusted devices and account-passkey PRF copies, so re-trust devices and re-enable passkey direct unlock afterwards — the passkey credential itself stays valid for login/2FA. A bad second factor after a correct password (TOTP/YubiKey/passkey/recovery code/remember token) is now audit-logged (sampled, provider and reason only, never the submitted token), and using the recovery code to strip all factors writes its own security-level audit event.

- Deep360 (backup/restore): an external-attachment archive (attachment bytes as blobs on the destination) now has two complete restore paths — decrypt with the recovery CLI, then either import the decrypted archive in the Backup center with the destination holding the blobs selected (the server fetches and hash-verifies them; remote inspection shows this guidance before restore), or merge the downloaded `attachments/` blobs with the CLI (`--external-blobs-dir`) and import the merged archive. Importing the unmerged archive without a destination is rejected with that guidance instead of silently restoring without attachments. Signer pins are MAC-authenticated: a legacy or injected pin is untrusted and must be re-pinned (verify the signer public key out of band first). If the remote attachment index is unauthenticated (legacy unsigned, tampered, unknown signer, wrong destination, or rolled back), it is rebuilt from current state, blobs are re-uploaded, and retention pruning is skipped that round — older archives are then never auto-pruned and must be deleted manually at the destination. Scheduled backups run a single pass per cron invocation (a backlog drains over later ticks, it does not loop inside one invocation). Sync-skip now stat-verifies every already-present blob on the destination, so remote stat requests roughly double on attachment-heavy backups — expect slower runs and more WebDAV/S3 requests, in exchange for never skipping a missing or replaced blob.
- Deep360 (import): UTF-16 CSV (with or without BOM) decodes correctly and invalid text fails loudly instead of importing mojibake. URI de-duplication is case-sensitive past scheme/host and never truncates long URIs. Additional tags/folders/collections beyond the one folder an item can live in are all preserved as custom fields and counted in the import summary. Login settings (autofill-on-load, HTTP-auth flag, password revision date) round-trip through plaintext JSON/CSV export and re-import. Default de-duplication keeps identical content filed in different folders. A ZIP attachment that can only be matched ambiguously by id fails the import instead of being mounted on a guess. Proton Pass `extraFields` survive for notes, cards and identities, not only logins.
- Deep360 (quota/lifecycle): per-user row-count caps now apply alongside byte quotas (20,000 ciphers, 2,000 folders, 2,000 Sends; the usage counter is derived state reconciled at schema bootstrap, shrinking a row always stays allowed). Single-item soft-delete/archive share the bulk volume budget: past 20 affected items/hour they require master password + step-up in the Web Vault. The orphan-blob sweep only runs after setup is complete, against a non-empty vault, and (on KV, which has no upload times) only for blobs with age proof — an empty vault pointed at an old blob backend deletes nothing. Abandoned pending/claimed attachment and Send uploads are reclaimed after 2 hours (deep19440; normal uploads finish in minutes). The account attempt budget window is anchored (failures do not slide it), and authenticated proof attempts (master-password verify, step-up) draw on a separate budget row from unauthenticated login guessing, so neither side can lock the other out.
- Deep360 (web vault): offline-unlock expiry is bound inside the encrypted offline profile — editing the stored expiry no longer renews the 30-day window, and offline records saved before this binding (including legacy v1) are discarded, so sign in online once to re-save them. The offline vault snapshot carries a keyed integrity chain: tampering (including flipping a reprompt flag or the saved-at clock), rolling it back to an older snapshot, or a pre-binding legacy snapshot clears the cache and requires an online sync; rotating the vault key likewise invalidates the old snapshot. `HIDE_WEB_VAULT=1` now also retires an already-installed PWA service worker (a self-destroying worker clears its caches and reloads clients onto the hidden 404) instead of leaving the cached shell serving. Reprompt items are excluded from password-health reporting and duplicate detection, so neither can be used to probe a gated password. Relaxing auto-lock — a longer timeout, above all "Never", or switching the timeout action from log out to lock — requires master-password proof (tightening does not), and changing the setting does not reset the idle timer.

- Deep480 (backup trust): the own signer key and recovery public key rows are now MAC-authenticated like signer pins. After upgrading, backups fail closed until you re-register the same recovery key once (master password + step-up + proof of possession) or retire it and register a new one; the own signer row self-authenticates from its sealed private key and needs no action. Rotating `ACCOUNT_ENCRYPTION_KEY` likewise requires re-registering the recovery key and re-pinning/resetting the signer. If the remote index or destination credentials are lost/rotated, the archive registry is rebuilt by scanning the destination and signature-verifying each archive (forged/corrupt archives are never registered); credential rotation alone no longer invalidates the index. External blobs are hash-verified before being skipped and read back after upload (more destination bandwidth; a same-size corrupted blob is re-uploaded instead of silently kept). Scheduled backup and purge run serially under one lease, so a manual backup during purge may get `409` and should be retried.
- Deep480 (import/web vault): chunked imports repeat each referenced folder in every chunk containing its items (a large import may create several same-named folders, one per chunk; items never lose their folder). Out-of-range bundled-attachment indexes count as failed attachments. Keeper extra folders and Passman extra tags are preserved as custom fields and counted. The offline snapshot MAC is always keyed with the vault encryption key: pre-v2 snapshots are cleared on first load and rebuilt by one online sync, and the service worker only caches path/type-validated shell and static assets (unknown file navigations return 503 offline). A sensitive Settings prompt left open across a lock is discarded instead of landing afterwards.
- Deep480 (quota/CI/auth): unauthenticated temp tables have a hard row cap that never evicts live account/Send attempt budgets or lockouts; maintenance cap scans run hourly/daily instead of every 5 minutes (expiry deletes stay immediate); multipart uploads are capped by the declared size while streaming (over-size is `400`/`413` before buffering). CI binds lockfile transitive edges to registry metadata (`--lockfile-registry`, part of the default validator run) and `ensure-kv` fails closed when the top-level Worker `name` cannot be parsed (single-quoted names work). Archiving via full cipher update counts toward the 20/hour bulk budget. The Web Vault pins the account signing anchor per browser: a changed anchor asks for confirmation with fingerprints, a stripped anchor is refused, and clearing site data re-pins on next login. A file Send whose upload is still pending/claimed is inaccessible and does not consume `maxAccessCount`. Push-relay credentials are written atomically and a mismatched legacy pair self-heals by re-registering on the next push/device registration.

- Deep600 (backup trust): copied/renamed duplicates of a signed archive no longer count toward retention, so they cannot push real history out; forged archives that fail registry rebuild are negatively cached with backoff instead of being re-downloaded every round. Trust-anchor rows carry a MAC-bound epoch: replaying an old signer/recovery/pin row cannot undo a reset, retire or unpin. If the backup signer can no longer be unsealed (e.g. after rotating `ACCOUNT_ENCRYPTION_KEY`), signer reset no longer auto-pins the previous signer — confirm its public key out of band and pin it manually via trusted-signer before old archives verify again. Archives with duplicate ZIP entries are rejected.
- Deep600 (web vault/import): the offline snapshot MAC is derived from the vault encryption key on every path; snapshots saved by earlier builds are cleared and rebuilt by one online sync. The account signing-anchor pin is bound to the stable account id (changing email no longer re-opens first-use pinning; upgrading re-pins once on next login, and a pin mismatch blocks login). An overlong folder name in an import skips only that folder (its items import unfoldered, counted in the summary) instead of aborting the whole import.
- Deep600 (quota/CI/other): the orphan-blob sweep also covers unreferenced Send files and restore-staging older than 7 days. Deploy/CI paths that run `npm ci` first verify the lockfile against registry metadata. Yubico validation URLs must be https. Equivalent-domain matching treats public/multi-tenant suffixes (e.g. `github.io`, `atlassian.net`) as suffixes, never as a shared registrable domain.

- Login KDF speed (behavior change): Web Vault master-key derivation now uses a WebAssembly Argon2id build with identical parameters (6 iterations, 256 MiB, parallelism 4) and byte-identical output, falling back to the pure-JS implementation if WebAssembly is unavailable. CSP `script-src` adds `'wasm-unsafe-eval'` (WebAssembly compilation only; `eval()` stays blocked). No password, vault, or compatibility change.
- First-login speed and clipboard (behavior change): Web Vault sign-in no longer sends a prelogin request first (the account KDF parameters are fixed and derived locally, unchanged in strength), Argon2id yields to the main thread less often, independent database steps of server sign-in run concurrently, and first PWA install no longer precaches every locale in parallel (only the locale actually used is cached; opening offline right after the very first visit may show English until opened online once). The timed clipboard clear of a copied secret no longer reads the clipboard in a way that triggers a browser permission prompt: it checks and clears only when clipboard-read permission is already granted, otherwise clearing is deferred to lock/logout/page-close, which overwrite unconditionally on a best-effort basis (a browser may not let the asynchronous clipboard write finish while the page is closing, so closing the page is not a guarantee the secret is gone).

- Deep1080 (behavior changes): backup archive file names now always use UTC timestamps (older local-time names remain restorable; listings may interleave during transition). A Send expiration date must not be after its deletion date (create and update, Web Vault checks first). Folder names must arrive encrypted (EncString) — plaintext folder names are refused. Disabled-account client-credentials login returns the same generic error as wrong credentials. Plaintext-password Sends hash with 600k PBKDF2 iterations (client-hashed Sends keep the Bitwarden-compatible 100k). Known admin/backup paths with a wrong method return 405. The remote attachment index destination binding moved to HMAC; the index rebuilds itself once after upgrade.

- Deep1200 auth (behavior changes): with several Yubico validation URLs configured, a successful YubiKey check now also marks the OTP used on the other mirrors, and an OTP any mirror reports as replayed is refused outright — list each distinct mirror once (duplicates are de-duplicated; the default single URL is unchanged). Failed `recover-2fa` attempts are audit-logged (sampled, reason only). Login and prelogin refuse overlong email/password-hash values with the generic credential error. The TOTP enrollment token no longer carries the TOTP secret, so a token issued before upgrading (10-minute lifetime) must be re-issued by restarting enrollment. Step-up proof now fails closed: if a verification lookup errors, the sensitive operation is refused and can simply be retried.

- Deep1200 (frontend/CI/docs): supply-chain validation now allowlists install scripts and `bin` entries (a new dependency's postinstall or CLI fails CI until deliberately allowlisted; registry metadata binding also catches a lockfile that hides `hasInstallScript`), wrangler configs may only use known sections (unknown sections such as injected routes/service bindings fail the drift check — if you added custom sections to `wrangler.my.toml`, remove them or expect `deploy:local` to abort), and `.gitignore` covers more credential file shapes (SSH keys, `.netrc`, service-account/private-key/secret/token data files, keystores, dumps) without ignoring source files. In the Web Vault, reprompt items show only their type label and a generic icon in the list (no username/URI, card brand/last4, bank or document fragments, no favicon lookup), signing out reliably clears the cached remote-backup listing, and sensitive text areas disable spellcheck. First-administrator setup wording was corrected to match the code: it reopens only when every account is deleted, still gated by `ADMIN_SETUP_KEY`.

- Deep1200 (import/export/backup): imported items are rebuilt from known fields only — unknown nested fields are dropped instead of stored, a malformed item or a plaintext/empty folder name skips just that item/folder (counted in the import summary, its items import unfoldered) instead of failing the whole batch, and a non-array `ciphers`/`folders` field is a `400`. ZIP export attachment names are sanitized for extraction safety (`..`, Windows-illegal characters and reserved names like `CON` are rewritten; normal names unchanged). Downloading a remote backup archive or a backup attachment blob is now audit-logged like backup export. Empty backup paths are rejected (listing the destination root still works). Local restore re-verifies attachment size/SHA-256 against the signed manifest, the recovery CLI checks ZIP bounds (entry count, sizes, duplicate/traversal names) from the central directory before inflating anything, and V4 decryption verifies every chunk hash against the authenticated manifest.

- Deep1440 (behavior changes): permanently trusting a device now extends only its newest remember token and deletes the older ones (sign in again on other sessions of that device if prompted). Passkey registration only offers Ed25519/ES256. Trashed items are read-only: restore before editing or adding attachments, and an item's type can no longer be changed by an update. Imports ignore embedded attachment metadata (attachments still upload separately after import, as before) and skip incomplete SSH-key/FIDO2 items, counted as skipped. Attachment file names/keys over 2048 characters are refused unless unchanged from the stored value. Boolean variables (`HIDE_WEB_VAULT`, `ENABLE_PUSH_RELAY`) accept `1/true/yes/on` and `0/false/no/off`; any other non-empty value fails closed (vault hidden, push relay off). (`DISABLE_ICON_DOWNLOAD` was in this boolean family at Deep1440; since Deep1800 only the exact value `0` enables icons — see below.) — to restore a hidden vault set `HIDE_WEB_VAULT=0` or delete the variable. Invite deletion accepts only the opaque invite id. The Yubico secret key is stored sealed and legacy plaintext is migrated automatically. Sends fail closed on unknown authorization types. ZIP export refuses attachment totals over 128 MiB in the browser, and backup export/local restore files are capped at 64 MiB.

- Deep1560 (behavior changes): Passkey authentication challenges now live 5 minutes instead of 17 (creation and key-set update are unchanged) — finish the ceremony promptly or restart it. A Send created or updated with a non-string password/notes value is refused with `400` instead of silently dropping it, so a Send can no longer end up unprotected by accident. Legacy weekly/monthly backup schedules (168/720 hours) can be saved again; the interval cap is now 720 hours. Echoing an attachment's stored metadata back unchanged no longer bumps the vault revision, folder names are stored trimmed, and a malformed sync response can no longer overwrite the cached vault with an empty snapshot. The recovery CLI refuses repeated options instead of silently taking the last one.
- Deep1680 (behavior changes): Send name/notes/key/text/file-name and a cipher's `data` field must now be encrypted/sealed values — new plaintext is refused with `400`, while echoing a legacy stored value unchanged stays allowed so old rows remain editable. A banned device is refused at login, token refresh, and on existing access tokens. Sync no longer lists Sends past their deletion date (expired-but-not-deleted Sends still show so you can edit them), and trashed items also refuse favorite changes until restored. Passkey login only mints the backup-settings user-verification token for Web Vault sessions. The recovery CLI now requires the pinned signer file to carry its `keyId` and recomputes the fingerprint from the public key — re-export the signer public key if yours lacks one.
- Deep1800 (behavior changes): a banned user's public Sends are no longer accessible (same not-available response as an expired Send) until the account is active again. Website icons are enabled only by the exact `DISABLE_ICON_DOWNLOAD=0` — `false`/`no`/`off` no longer turn them on, matching this guide. The official-client Passkey connector pages load again even with `HIDE_WEB_VAULT=1`. Enrolling an authenticator from an `otpauth://` URI that declares non-default `digits`/`period` (not 6/30) is refused. A signing-key pin stored by an older Web Vault build under your email is migrated automatically on next login; if the server then presents a different key you will be asked to confirm, as with any key change.

- Deep2040 (behavior changes): invite links now use the hash form (`/#/register?invite=…`) so the code never reaches the server in a request line — old query-form links still work and are scrubbed on open. Path-form Send links (`/send/<id>/<key>`) are rewritten to the hash form on open. Issuing a new 2FA remember token retires older tokens for the same device (permanent-trust expiry carries over). ZIP/JSON export skips attachments whose file is missing (404) and warns with the count instead of aborting. Equivalent-domain updates with a non-array domains field are refused with `400` before any step-up code is consumed. The app shell and service worker revalidate on every load, and long-lived tabs check for a new service worker hourly.
- Deep3240 (behavior changes): re-submitting identical YubiKey/TOTP settings no longer re-discloses the Yubico secret and draws on the step-up budget; deleting the sole WebAuthn 2FA credential is allowed when TOTP/YubiKey remains, and a login-passkey registration whose factor state changed mid-ceremony must restart. Imports keep the source creation date (clamped) and skip non-integer type/reprompt or non-boolean favorite. Send passwords are capped at 1024 characters (the public-access limit), file-Send renames via update apply or fail loudly, and the Send list hides deletion-due rows. CSV export warns when a secret cell could run as a spreadsheet formula (values are never escaped). The rotated recovery-code notice stays until dismissed, printing the Web Vault prints nothing, and the recovery CLI writes the private file last. Before `npm ci`, run `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry` (the snippets above now include it; deep4080 adds the registry-binding check against forged-lockfile install scripts).
- Deep3480 (behavior changes): deactivating a missing device no longer consumes a one-time step-up code; backup retention set to keep-all still cleans orphaned attachment blobs; the local recovery CLI external-blob merge cap is now 64 MiB (use destination-selected import for larger archives); plaintext [vars] keys ending in _KEY are rejected by the config check (use Secrets). Generator strength now reflects actual word-list entropy.
- Deep3360 (behavior changes): no-op device-trust revocations and same-state admin ban/unban no longer consume a one-time step-up code; domain-rule saves that would exceed storage quotas are refused with 413 before the code is checked, as are several backup actions with invalid targets. Cipher create/update now require reprompt to be the integer 0/1 and autofillOnPageLoad to be a boolean (official clients already send these types). WebDAV backup directories with more than 10000 entries now fail the listing instead of silently truncating. All Cloudflare runtime variables should be set as Secrets (not plain Text; the feature switches are build variables, see sections 4.4/5.1). The Web Vault reprompt box no longer accepts browser autofill.
- Deep3600 (behavior changes): sign-in races are guarded so a stale login response cannot resurrect a locked/logged-out session; editing a text Send no longer clears its existing text when the field is left untouched; the item selection is frozen while an edit is in flight so a background sync cannot retarget the save; attachment quota checks let non-growing replacements through instead of refusing them at the cap; the sync cache key now includes the app version, so an upgraded deployment does not serve a stale cached sync; and the config validator now rejects known runtime variables (`WEBAUTHN_*`, `BACKUP_ALLOWED_HOSTS`, `HIDE_WEB_VAULT`, `DISABLE_ICON_DOWNLOAD`, `ENABLE_PUSH_RELAY`, `YUBICO_VALIDATION_URLS`) in plaintext `[vars]` — configure them as Secrets (section 5.1). Normal login, sync and autofill are otherwise unchanged.

- Deep5040 (behavior changes): editing a Send now asks before discarding unsaved changes (switching item, new Send, cancel, mobile back, refresh), like the vault editor; a text Send keeps leading/trailing whitespace on create, matching update. The password generator pauses with a notice when a custom word list has fewer than two distinct words instead of silently using the EFF list. Website icons are never fetched for `.private`/`.ip`/`.mail`/`.domain` or `*.fritz.box` hosts, and a few more multi-tenant suffixes (`r.appspot.com`, `pages.gitlab.io`, `convex.cloud`, `okta-emea.com`, `vf.force.com`, `content.force.com`) are treated as public suffixes for equivalent domains. Registration requires a real RSA SPKI public key, and passkey ML-KEM key material is shape-checked on write (stored material is unaffected). A placeholder KV `preview_id` or R2 `preview_bucket_name` in `wrangler.my.toml` now fails the config check — pin the real preview resource or remove the line.
- Deep5280 (behavior changes): deleting a login Passkey with the id of a different-purpose credential (e.g. a 2FA passkey) now returns 404 instead of false success (an already-removed id stays idempotent). Untrust/lost-trust that could not clear trust material due to a concurrent change returns 409 to retry. Import summaries now deduct and warn about server-skipped folders and folder assignments. Send lists fill each page past deletion-due rows; a bulk permanent delete where every item was restored concurrently returns 409; Send create/update with conflicting camelCase/PascalCase duplicates of a field returns 400. Backup export bumps/notifies owners whose expired pending attachments it deletes, and local export plus the recovery CLI warn when pending attachments were skipped; the CLI only calls an archive importable alone within the 64 MiB ZIP / 10000-entry caps. A failed push-relay registration no longer stores the new token, so the next login/registration retries (login itself never fails). Cron invite cleanup deletes expired active invites only; used-invite history remains until an admin explicitly deletes invalid invites.

- Deep5520 (behavior changes): a manual remote backup now reports retention-prune failures and size warnings next to the success message instead of hiding them, and restore warnings (legacy size-only attachment blobs, pending-staged retrieval) are shown after a restore. Revoking one device's or all devices' 2FA trust returns 409 to retry when a concurrent change left remember tokens in place, and a device-trust re-wrap that lost a concurrent update returns 409 instead of false success. Bulk restore/move/archive/unarchive/soft-delete that fails part-way now bumps the sync revision for the chunks that landed. Send deletion/expiration dates must be ISO timestamps; free-form date strings are rejected. A copy queued before the vault locks no longer lands on the clipboard after locking, and auto-lock is not stretched by a wall-clock rollback. Audit logs now record the profile/device/restore metadata they already emitted.

- **Deep31440 (behavior changes):** clicking an in-app link with unsaved vault/Send edits now asks before discarding them, and a background sync can no longer clear an open editor draft; an edit-conflict retry is abandoned when the draft baseline revision disagrees or when a passkey/password-history change intervened. When a new service worker takes over, a persistent toast asks you to refresh, and a page chunk that fails to load shows a refresh button instead of a blank page. TOTP entries are clamped to 6–8 digits and a 10–300 second period (Steam codes stay 5 characters/30 s), a passkey PRF output shorter than 32 bytes is no longer used for direct unlock, and non-canonical base64 key/envelope encodings are rejected. Backup restore warnings and the remote-backup browser are localized, restore confirmations show the archive export time in local time, import options are fixed at submit time (form controls disable while importing), and backup destinations cannot be switched mid-operation. `HEAD /config`, `HEAD /api/config` and `HEAD /api/version` mirror the GET status/headers with an empty body. Login, sync and autofill are otherwise unchanged.

- Deep117840 (behavior changes): the password generator's custom word lists (passphrase and username) are no longer saved in browser storage — they apply for the current visit only and must be re-entered next time; all other generator settings still persist, and a previously saved list is cleared from storage on the next visit. CSV export wording was corrected: passkeys and password history travel only in Bitkey's extension column (other managers will not import them), and attachments and empty folders are not exported. Mouse-wheel reading now counts as activity for auto-lock, and locking or logging out terminates the vault decrypt worker.

## 13. Official references

Use these to check dashboard options, platform limits and client settings. Bitkey-specific behavior is defined by this repository's code and configuration.

- [Bitkey repository](https://github.com/linuxbt/bitkey)
- [Cloudflare Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/)
- [Build configuration](https://developers.cloudflare.com/workers/ci-cd/builds/configuration/)
- [Build image and environment](https://developers.cloudflare.com/workers/ci-cd/builds/build-image/)
- [R2 setup](https://developers.cloudflare.com/r2/get-started/)
- [R2 Worker bindings](https://developers.cloudflare.com/r2/api/workers/workers-api-usage/)
- [R2 pricing](https://developers.cloudflare.com/r2/pricing/)
- [KV limits](https://developers.cloudflare.com/kv/platform/limits/)
- [Bitwarden client environments](https://bitwarden.com/help/change-client-environment/)

## Rotating the vault encryption key (emergency only)

Settings → Master password → "Rotate vault encryption key" generates a
brand-new vault (user) key and re-encrypts the whole vault in your
browser, then commits atomically. Use it only if you suspect the vault
key leaked — not routinely. Afterwards every device must sign in again,
biometric/Passkey unlock and device trust must be set up again, offline
caches are invalid, and **old backups become invalid**: restoring one
brings back the old key, so delete old backups and create fresh ones
right after rotating.

Constraints: rotation requires master password plus step-up (2FA) in the Web Vault and signs out every device; personal API keys are cleared and must be recreated; Sends are re-encrypted with the vault (existing Send links keep working only after clients re-sync — re-share if in doubt); legacy attachments encrypted directly under the old user key whose parent item has no item key block rotation until repaired or removed; very large vaults rotate in the browser and commit in one request, so use a desktop browser on a stable connection and do not close the tab mid-rotation.
