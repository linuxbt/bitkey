# Bitkey Beginner's Deployment and User Guide

> For linuxbt/bitkey 1.0, based on the repository configuration on December 13, 2026.
> The default setup uses **Cloudflare Workers + D1 + KV**. R2 is optional.
> Cloudflare dashboard labels can change. Use the English option names below to find the corresponding settings.

[中文教程](./Bitkey-新手部署教程.md) | [README and 1.0 release notes](./README.md#version-history)

## 1. Choose your storage setup

Bitkey is a self-hosted password manager compatible with Bitwarden clients. You can use its web vault or connect a mobile app, desktop app or browser extension to your own server.

Both setups store accounts and vault entries in D1. The choice below concerns attachments and file Sends.

| | Default: KV | Optional: R2 |
|---|---|---|
| Recommended for | First deployments and a small number of small files | Instances that need larger files or more file storage |
| R2 activation | Not required | Required; follow Cloudflare's subscription and payment prompts |
| File storage | Workers KV | R2 bucket |
| Single-file limit | KV has a 25 MiB value limit; leave room for encryption overhead | Project default: 100 MiB for attachments/file Sends; upload and platform limits also apply |
| Deployment command | `npm run deploy` | The same command after adding the R2 binding in section 7 |

**Start with KV, then verify login and synchronization before adding real data.** Bitkey also enforces a combined reservation quota of 256 MiB and 1,000 attachment/file-Send objects per user. That quota does not replace Cloudflare's account limits or limit total D1 storage.

Workers, D1, KV and R2 have their own quotas and billing rules. Check the official references in section 12 before choosing a plan. Imports, file transfers, backups and D1-backed rate limits all consume resources.

## 2. Prepare your accounts and records

You need:

1. A GitHub account.
2. A Cloudflare account.
3. A browser.
4. A secure place to keep resource IDs, the server URL and the three permanent runtime secrets: `JWT_SECRET`, `ACCOUNT_ENCRYPTION_KEY` and `BACKUP_ENCRYPTION_KEY`. First setup also needs a separate temporary `ADMIN_SETUP_KEY`.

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
| Build command | `npm run build` |
| Deploy command | `npm run deploy` |
| Root directory | `/` |
| Production branch | `main` |
| Preview builds | Leave disabled for the initial setup |
| Cloudflare Access | An extra interactive login page can block Bitwarden APIs; leave it disabled for the basic client setup |

The dashboard may suggest `npx wrangler deploy`. Change it to **`npm run deploy`** so the project's KV lookup/creation script runs. In this repository, `npm run deploy` invokes `npm run deploy:kv`; either command selects the default flow.

If the wizard hides some settings, review them afterward under the Worker's **Settings > Builds**. After deployment, configure all runtime secrets in section 5 before registering an account or calling APIs.

The deployment button starts a guided setup. You still need to authorize accounts, select resources and configure secrets.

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
5. Set the build command to `npm run build`, the deploy command to `npm run deploy`, and the root directory to `/`.
6. Save and check the connection status.

If the page says the project is disconnected from your Git account, use its **Manage** option to repair GitHub authorization. Keep the existing Worker, D1 and KV resources; do not delete them to reconnect a repository.

## 5. Configure runtime secrets and sign in

### 5.1 Add the runtime Secrets

Open **Workers & Pages > bitkey > Settings > Variables and Secrets**. Add each value with the type **Secret**, then apply/deploy the configuration as requested by the dashboard.

These are **Worker runtime Secrets**, not variables under **Settings > Builds**. Do not put their values in your repository, screenshots, chat messages or this guide.

| Name | Required value and purpose |
|---|---|
| `JWT_SECRET` | A strong random string of at least 32 characters. Signs tokens and protects stored backup connection configuration. |
| `ACCOUNT_ENCRYPTION_KEY` | An independently generated 32-byte value in standard Base64: 44 characters ending in `=`. Encrypts stored 2FA secrets and recovery codes. |
| `BACKUP_ENCRYPTION_KEY` | A different random 32-byte value in the same Base64 format. Encrypts/authenticates instance backup data; keep the original value to restore those archives. |
| `ADMIN_SETUP_KEY` | A temporary, independent random string of at least 32 characters. It authorizes only first-administrator registration. Remove it after setup. |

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

Run the following separately for `ACCOUNT_ENCRYPTION_KEY` and `BACKUP_ENCRYPTION_KEY`. Each execution generates a fresh value:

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

Keep secure copies of the values and their names. Normal code updates do not require changing them. Changing the account key without a migration makes existing encrypted 2FA data unreadable; losing a backup key prevents restoring its archives. Changing `JWT_SECRET` invalidates tokens and can affect stored backup connection configuration.

#### Generate `ADMIN_SETUP_KEY` for first registration only

Skip this step when upgrading or redeploying an instance that already has an administrator. For first registration, generate a random value of at least 32 characters that differs from all three permanent secrets.

If you have Node.js installed, run this command in PowerShell.

```powershell
node -p "require('node:crypto').randomBytes(32).toString('hex')"
```

Without Node.js, run the entire PowerShell block for `JWT_SECRET` above again and use the new result. Both methods produce 64 hexadecimal characters. No trailing `=` is needed.

In the Worker's **Settings > Variables and Secrets**, add `ADMIN_SETUP_KEY` with type **Secret**, paste the full result and apply the change. Keep the value handy for the registration form in section 5.3.

#### Upgrading an existing instance

For an existing instance, read [upgrade and rollback preparation](#83-upgrading-to-10-and-preparing-a-rollback) before the new code handles API requests. Initialization migrates plaintext account secrets and hashes existing API keys. Old keys still work after migration but cannot be read back. Newly created API keys are displayed once; keep them securely.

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

If you already have data, make sure `DB` and file storage still point to those resources. Do not replace a populated database with an empty one to clear a deployment error.

### 5.3 Register the administrator

1. Find the deployed HTTPS URL on the Worker's overview/domain page.
2. Open the registration form, enter your email and master password, then paste the temporary value from section 5.1 into `ADMIN_SETUP_KEY` and submit the form.
3. After registration succeeds, remove only `ADMIN_SETUP_KEY` from Worker runtime secrets and apply the change. Keep the three permanent secrets in place.
4. Sign in, create a test vault entry, save it and open it again.

The first registered account in an empty database becomes administrator only with the deployment key. A database flag permanently records completed setup, so deleting the temporary secret does not reopen initial registration. Later users need invitation codes from the administrator.

Your master password unlocks the vault. It is separate from all three server secrets; remember it and keep recovery information securely.

### 5.4 Add a custom domain if needed

Under the Worker's **Settings > Domains & Routes**, add a **Custom Domain** in a domain you manage. Follow Cloudflare's prompts and use the working HTTPS address.

The default `workers.dev` address may be unavailable on some networks. A custom domain can help, but it does not replace checking DNS, TLS and access rules.

## 6. Connect and use the vault

### 6.1 Use the web vault

Open your deployed HTTPS address and sign in, for example:

```text
https://vault.example.com
```

Supported browsers can install the site as a PWA or add it to the home screen. Persistent offline unlock is opt-in. An encrypted offline copy can still be subjected to offline password guessing, so enable it only on a device you trust.

For extra privacy, the runtime text variable `DISABLE_ICON_DOWNLOAD=1` stops external domain icon queries. The separate option `HIDE_WEB_VAULT=1` hides server-hosted frontend pages/assets while preserving client APIs; an already cached PWA may retain its local frontend.

### 6.2 Connect an official Bitwarden client

1. Install a Bitwarden browser extension, mobile app or desktop client.
2. Before signing in, find its server/environment selector, often called **Logging in on** or **Server**.
3. Select **Self-hosted**.
4. Set the **Server URL** to your Bitkey HTTPS root address.
5. Save the server setting, then sign in with the account registered on your own Bitkey instance.
6. Create a test entry and synchronize the client and web vault to confirm both show it.

Use the root URL shown above. Do not enter the GitHub URL, Cloudflare dashboard URL or add `/login`, `/vault` or `/api`. Normally the client derives advanced endpoint URLs from the server root.

An account on Bitwarden's hosted service is separate from your self-hosted account, even if the email address is identical. If registration requires an invitation, register on the Bitkey website first.

The 1.0 web client supplies fresh master-password proof for login-request approval and device trust/deletion. Third-party clients that omit the new proof may have those operations rejected; ordinary login/sync testing does not verify every client feature.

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

Use the actual bucket name if you chose a different one. Do not add a second `ATTACHMENTS` binding. Keep the existing D1 and Durable Object configuration. Update both files so the default script and deployments that directly use `wrangler.toml` agree.

### 7.4 Deploy and test

Commit the configuration to your production branch. Keep these Cloudflare build settings:

```text
Build command: npm run build
Deploy command: npm run deploy
```

Although the script is named `deploy:kv`, its final Wrangler deployment reads your modified `wrangler.kv.toml`, including the R2 binding.

You can keep `ATTACHMENTS_KV` bound. When both stores are present, the application uses R2 for new writes and reads; it does not fall back to KV for missing R2 files.

After deployment:

1. Check that `ATTACHMENTS` is an R2 binding pointing to the intended bucket.
2. Upload, download and open a small test attachment.
3. Check that an object appears in the R2 bucket.
4. Test upload, sharing and download for a file Send if you use that feature.

Keep the binding in the repository configuration. A dashboard-only binding is not a substitute for the configuration used by subsequent deployments.

### 7.5 Migrate existing KV files before switching

Adding an R2 binding does not copy files. Existing KV files can become unavailable because reads now target R2.

For an instance with real data, keep KV until you have a verified migration plan:

1. Save a recoverable database and file backup. A vault JSON/CSV export does not contain all file data, and instance backups exclude Sends.
2. Pause file creation, changes and deletions during migration.
3. Copy the original stored bytes from KV to R2 using **exactly the same object keys**, handling the KV metadata appropriately. Do not replace encrypted objects with decrypted file contents.
4. Compare counts, sizes and representative objects before deploying the R2 binding.
5. Test old attachments, old file Sends and new uploads.
6. Keep the original KV data until checks and a restore rehearsal succeed.

This guide does not provide an automatic migration script. Switching back from R2 to KV also requires copying files; objects larger than KV's limit cannot be moved there unchanged.

## 8. Update and prepare for rollback

### 8.1 Check automatic builds

Under **Settings > Builds**, confirm the repository, production branch `main`, enabled builds and the two commands from section 3. Repair a disconnected GitHub account before expecting automatic deployments.

If you want documentation-only commits to skip a Worker rebuild, find **Build watch paths** on the same page and set:

| Setting | Value |
|---|---|
| Include paths | `*` |
| Exclude paths | `*.md` and `*.txt`, added as two separate rules |

This skips a build when a commit changes only README files, guides or other Markdown/TXT files. A commit still builds if it also changes `src/`, `webapp/`, `package.json` or another code/deployment file. Cloudflare evaluates excludes before includes; empty pushes and pushes containing a large number of files or commits can bypass path filtering and build anyway. See the Workers Builds link at the end of this guide for the current platform details.

Cloudflare deploys your repository's code. Upstream changes do not automatically update your fork: review **Sync fork** on GitHub and inspect changes before merging. Preserve your resource IDs and any R2 configuration.

### 8.2 Confirm that an update deployed

1. Commit and push your changes to `main`.
2. Open the Worker's **Deployments** or **View build history** page.
3. Match the commit message and hash to your push.
4. Wait for both build and deployment to succeed, then check the site.

Queued, building and deploying are separate stages. A successful Git push alone does not show that the Worker is running that revision.

If you pushed before connecting the repository and no build appears, trigger a build in the dashboard. Alternatively, with Git installed, open your actual clone directory and create an empty commit:

```powershell
git commit --allow-empty -m "Trigger Cloudflare deployment"
git push origin main
```

Run those commands from your repository directory. If deployment fails, inspect its logs rather than deleting the Worker, database or file storage.

### 8.3 Upgrading to 1.0 and preparing a rollback

1. Record the commit currently deployed in Cloudflare. A Git commit identifies an old version even without a release number; you can add a `pre-1.0` tag to that verified commit.
2. Before upgrading, save matching D1 and KV/R2 snapshots plus resource IDs, bindings and runtime secrets outside the repository. Verify how to restore them. A vault JSON/CSV export is not a complete instance snapshot.
3. Preserve `JWT_SECRET` and configure the two independent encryption Secrets before the new code handles API requests. Initialization migrates credentials, and old code cannot correctly use some migrated fields.
4. Deploy 1.0, then test login, 2FA, synchronization, attachments and Sends. Generate a format 3 backup and rehearse restoring it to a separate test instance. The archive excludes Sends, devices and sessions, so it is not by itself a complete rollback snapshot.
5. If a rollback is necessary, pause writes and prepare the matching old code, database, file storage and configuration. A Git revert or a Cloudflare code rollback does not undo data migration. Restoring an older snapshot loses changes made after that snapshot.

Legacy plaintext instance ZIP archives cannot be imported directly into 1.0. Keep a trusted old recovery environment. Replacement restore clears existing Sends, devices, sessions and other excluded runtime records; restored backup schedules need explicit administrator reactivation. Read [backup compatibility](./README.md#security-upgrade-and-backup-compatibility) before testing on real data.

For Git commands that end at an `(END)` screen, press **`q`** to leave the pager. To inspect staged changes without the pager, use `git --no-pager diff --cached --stat`.

## 9. Pin resources to avoid deploying against an empty database

After the first successful deployment, record the D1 Database ID and KV Namespace ID. In both Wrangler configuration files, edit the existing binding blocks to include the actual IDs:

```toml
[[d1_databases]]
binding = "DB"
database_name = "bitkey-db"
database_id = "REPLACE_WITH_YOUR_EXISTING_DATABASE_ID"

[[kv_namespaces]]
binding = "ATTACHMENTS_KV"
id = "REPLACE_WITH_YOUR_EXISTING_KV_NAMESPACE_ID"
```

Replace the existing blocks; do not append duplicate bindings. Confirm that both IDs belong to the resources already holding your data. When the KV ID is pinned, the deployment script uses it instead of selecting a namespace by name.

Resource IDs identify resources and do not grant account access. API tokens, passwords and runtime secret values must remain private.

## 10. Troubleshooting

### The site reports a missing secret

Check **Worker > Settings > Variables and Secrets**, choose the **Secret** type, and apply the configuration. Build variables are not runtime Secrets. In 1.0, configure the two encryption keys as well as `JWT_SECRET`; encryption keys must decode to 32 bytes of standard Base64.

### R2 bucket not found / code 10085

Check the bucket name, account and whether the bucket exists. If you intended to use default KV storage, check for an accidental R2 binding. Do not create or delete unrelated storage resources to clear the error.

### Duplicate KV namespace / code 10014

Use `npm run deploy` or `npm run deploy:kv` so the lookup script runs. Check the existing namespace name/account and pin its ID using section 9 if needed.

### The build rejects the Node.js version

Use the requirements in the repository's `package.json` as the source of truth. For 1.0, the Node 24 range begins at `24.22.1`; earlier Node 24 releases do not meet that declared requirement. Use a compatible build image or its `NODE_VERSION` setting. Do not remove `engines` merely to silence the error.

### I pushed, but Cloudflare has not updated

Check that GitHub has the commit, the connected repository and production branch match, builds are enabled and build history contains that commit. Local file edits without a push do not trigger a remote build.

### The browser still shows the old page or logo

First confirm the active deployment's commit. Try a hard refresh or a private window; close and reopen an installed PWA while online. Avoid clearing all site storage as the first step: confirm that you can sign in and sync online before deleting local data.

### Registration asks for an invitation after redeploying

Redeploying does not empty D1. Initial administrator setup requires the temporary deployment key, and a permanent database flag prevents reopening initialization. Use the existing administrator account to issue an invitation; do not delete the database to bypass registration rules.

### A backup endpoint redirects or uses HTTP

Configure the final HTTPS URL directly. Version 1.0 rejects redirects instead of following them with backup data or credentials. Private/local backup destinations are also rejected; URL checks do not provide a complete DNS-rebinding defense.

### GitHub says `main` is not protected

That is not a deployment error. You can configure branch rules to prevent deletion and force pushes while choosing a review workflow appropriate for your repository.

### Which local files should I upload?

Keep `node_modules`, `.wrangler`, `.env`, secret files, real backups and database snapshots out of a public repository. `.git` is local Git metadata, not a folder to upload through the GitHub website. Keep required project files such as `.github` and `.gitignore`; a leading dot does not mean a file is disposable.

## 11. Everyday maintenance

- Register the administrator immediately, enable 2FA and store recovery codes securely.
- Back up regularly and rehearse restores. Data existing in Cloudflare is not the same as having your own recoverable backup.
- New accounts default to PBKDF2-SHA256 with 600,000 iterations. Web settings also support Argon2id; consider your slowest client and verify backups before changing KDF parameters.
- After master-password, KDF or 2FA changes, sign in again on affected clients. API-key rotation revokes sessions, and old incomplete login requests may need to be recreated after upgrade.
- Use encrypted JSON rather than CSV for sensitive exports when appropriate. CSV keeps original field values and may execute formulas when opened by spreadsheet software; use the password-manager import flow instead.
- Do not share master passwords, server secrets, Cloudflare API tokens or full browser access tokens. Monitor quotas and keep deployed clients compatible with the server.

## 12. Official references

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
