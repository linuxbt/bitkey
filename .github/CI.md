# CI gates and deployment linkage

CI is a gate, not a deployment pipeline. No workflow in this repository
holds Cloudflare credentials, and no workflow deploys the Worker; merging
to `main` does not deploy anything by itself. Deployment is separate — and note
(deep2760, matching the deployment guides): Cloudflare Workers Builds
deploys automatically on every push to the production branch, without
waiting for CI. Pushing or syncing a fork first and checking CI later
therefore bypasses this gate, so confirm CI is green on the commit
before pushing it. The only build proof CI produces for the Worker
itself is a credential-free bundle dry-run.

## What blocks, and at what threshold

Uploading SARIF to the Security tab never fails a job by itself, so each
scanner below has an explicit gate step that exits non-zero. Thresholds
are set so reviewed, dismissed findings do not re-block, while new
high-signal findings do.

| Check | Trigger | Gate |
| --- | --- | --- |
| CodeQL (`codeql.yml`) | push, pull request, weekly schedule, manual | Fails on unsuppressed results whose rule `security-severity` is >= 7.0 (high/critical); security-tagged rules without a score gate on `level=error`. Quality-only findings stay advisory. |
| Semgrep CE (`security-extra.yml`) | push, pull request, weekly schedule, manual | Fails on unsuppressed ERROR-level findings. WARNING/INFO stay advisory. |
| OpenSSF Scorecard (`security-extra.yml`) | push to the default branch, weekly schedule, manual dispatch on the default branch | Fails if the binary, high-signal checks `Dangerous-Workflow` or `Binary-Artifacts` regress. Posture checks (branch protection, code review, contributors, ...) stay advisory: gating a single-maintainer repository on them would keep `main` permanently red. Expand the gated list only for checks whose baseline is already clean. |
| Gitleaks, OSV, `npm audit --audit-level=high`, actionlint, zizmor | push, pull request, weekly schedule, manual | Fail on findings as configured in the workflow. |
| Type checks, `test:all`, web build, feature-flag matrix | push, pull request, weekly schedule, manual | Fail on any error. |
| i18n validation (`npm run i18n:validate`, in the regression job) | push, pull request, weekly schedule, manual | Fails on missing/extra locale keys, duplicate key definitions in a locale file (double-, single- or backtick-quoted), empty translations, placeholder mismatches, a referenced `t('...')` key/prefix missing from English, or a locale file with more than 40 strings left identical to English (intentionally-English protocol/log keys excluded). |
| Supply-chain validation (`node scripts/validate-supply-chain.mjs --lockfile-registry && node scripts/validate-supply-chain.mjs` in the regression job after checkout/Node setup and before `npm ci`; the feature-flag and Worker dry-run jobs run `--lockfile` plus `--lockfile-registry` before their `npm ci`; the `npm-audit` job runs `--lockfile` before `npm audit`) | push, pull request, weekly schedule, manual | Fails if any lockfile tarball resolves outside `registry.npmjs.org` or lacks sha512 integrity, if a package carries a non-allowlisted install script or `bin` entry (registry metadata also binds `bin`/install scripts, so a hidden `hasInstallScript` fails), if another package manager's lockfile/config (incl. `.pnpmfile.cjs`, `yarn.config.cjs`), a nested `package.json`/lockfile, or a foreign-manager `package.json` key (`pnpm`/`resolutions`/`volta`/`devEngines`) appears, if `.nvmrc`/`.tool-versions` disagrees with `.node-version`, if a wrangler config uses a section outside the allowlist, if the global equivalent-domain rules/meta are malformed (reserved/local TLDs included), or if `.gitignore` stops ignoring plaintext backup credentials/exports or starts ignoring source files (`git check-ignore` anchors). `--lockfile-registry` is the validator's only network mode (it fetches `registry.npmjs.org` metadata and fails closed); the default run includes it, while `--lockfile`/`--domains`/`--gitignore`/`--config-drift`/`--templates-only` are offline. |
| Global-domain sync (`sync-global-domains.yml`) | weekly schedule, manual | Not a merge gate but gated before it opens its PR: the upstream ref is resolved to an immutable commit SHA (recorded as `resolvedSha`), every upstream rule is validated, and the content change versus the committed baseline must stay inside the unattended-sync caps (`DOMAIN_CHANGE_LIMITS` in `scripts/validate-supply-chain.mjs`, re-applied by the write job against the HEAD baseline): no domain moves to a different rule type and no `excluded` flag flips; added domains <= max(5, 3% of committed), removed <= max(2, 2%), added+removed churn <= max(6, 3%), rule-type churn <= 2, and net rule/domain size change <= 25% — anything beyond fails and needs a human-reviewed local re-run with `--allow-large-change`, then domain/lockfile validation, `test:all` and the web build run in the sync job — a PR opened with the workflow token does not trigger `pull_request` workflows, so the gate cannot live there. Review the domain diff by hand before merging regardless. |
| Worker bundle dry-run | push, pull request, weekly schedule, manual | `wrangler deploy --dry-run` for `wrangler.kv.toml` (feature defines off), `wrangler.toml` (defines on) and the generated `wrangler.deploy.toml` copy `deploy:kv` ships (materialized from `wrangler.kv.toml` in CI; `ensure-kv` itself needs credentials and stays out), via `scripts/worker.cjs` so the `ENABLE_*` define injection is compiled too. No upload, no credentials. |

The weekly schedule (Mondays, UTC) rescans the default branch so new
advisories and scanner rules are evaluated against unchanged code, not
only when someone pushes. A red scheduled run means "triage before the
next deployment", even if the last push was green.

## Scanner image bumps (manual)

Dependabot covers the `npm` and `github-actions` ecosystems only
(`.github/dependabot.yml`). The Semgrep CE and actionlint jobs run
digest-pinned Docker images (`semgrep/semgrep@sha256:…` and
`rhysd/actionlint@sha256:…` in `security-extra.yml`), and nothing
opens a PR when those images age — a stale scanner silently stops
seeing new rules and CVEs. Bump them by hand:

- **Cadence:** review both digests at least monthly, and immediately
  when a scanner advisory or a workflow change touches those jobs.
- **How:** resolve the current upstream release digest, replace only
  the `@sha256:…` pin in `security-extra.yml` (never switch to a
  floating tag), then run the workflow manually
  (`workflow_dispatch`) and confirm the Semgrep ERROR gate and the
  actionlint job pass on the new image before merging. A digest bump
  that turns a gate red is triaged like a new finding, not reverted
  silently.
- Keep the read-only checkout mount and `--network=none` flags as
  they are; a bump changes the pin, not the sandbox shape.

## Dismissing a finding without weakening the gate

- CodeQL: suppress in source with BOTH forms together — a standalone
  `// codeql[<rule-id>]` directive immediately before the sink AND a
  trailing `// lgtm[<rule-id>]` comment on the sink line itself — and
  register the reason in
  `.github/codeql-exclusions.yml`. The gate skips SARIF results carrying
  a standing suppression in `suppressions[]` (only an absent
  `status`, which counts as accepted, or `status: accepted` skips
  the gate; `rejected`, `underReview` or any other status gates
  again — the same whitelist applies to the Semgrep and Scorecard
  gates), and the dismiss-alerts step closes the alert on the
  default branch. Dismissing only in the GitHub UI is not enough: the
  gate cannot see UI dismissals and will fail until the suppression
  lives in source. Either form alone has left alerts open before;
  do not drop one as redundant.
- Semgrep: suppress in source with `// nosemgrep: <rule-id>` and a
  reason next to it. Suppressed findings stay out of the SARIF results.
- Scorecard: there is no per-finding dismissal for the gated checks; a
  regression there is fixed, not dismissed. Advisory checks are triaged
  in the Security tab.

## Deployment linkage

1. Merge and push only with green CI: Workers Builds deploys on push
   to the production branch without waiting for CI (deep2760), so the
   green check must happen before the push, not after. The exact
   required status checks for branch protection are the
   pull-request jobs below — copy the names verbatim (matrix legs are
   separate checks; renaming a job in a workflow renames its check,
   so update branch protection and this table together):

   | Required check (exact name) | Workflow |
   | --- | --- |
   | `CodeQL Analyze (actions)` | `codeql.yml` |
   | `CodeQL Analyze (javascript-typescript)` | `codeql.yml` |
   | `Gitleaks Secret Scan` | `security-extra.yml` |
   | `OSV Dependency Scan` (reusable workflow — select the exact `OSV Dependency Scan / …` entry GitHub lists on the PR) | `security-extra.yml` |
   | `npm audit` | `security-extra.yml` |
   | `Type checks, security regression and build` | `security-extra.yml` |
   | `Feature-flag matrix (defaults-off)` | `security-extra.yml` |
   | `Feature-flag matrix (send-apikey-invites-on)` | `security-extra.yml` |
   | `Worker bundle dry-run (wrangler.kv.toml)` | `security-extra.yml` |
   | `Worker bundle dry-run (wrangler.toml)` | `security-extra.yml` |
   | `Worker bundle dry-run (wrangler.deploy.toml)` | `security-extra.yml` |
   | `Semgrep CE Scan` | `security-extra.yml` |
   | `GitHub Actions Syntax Scan` (actionlint) | `security-extra.yml` |
   | `GitHub Actions Security Scan` (zizmor) | `security-extra.yml` |

   Do not require OpenSSF Scorecard on pull requests: it only runs
   on `main` and the schedule, where its gate blocks those runs
   instead. The global-domain sync workflow is likewise not a
   pull-request check.
2. Deployment itself follows the deployment guide: Workers Builds
   auto-deploys the pushed production branch, or deploy manually with
   the guide's local commands. CI green proves the Worker bundles and
   the gates pass; it does not prove the target Cloudflare account,
   bindings or secrets are correct, so keep the guide's post-deploy
   checks (bindings page, first sign-in, sync, attachment upload) as
   part of every deployment.
3. Never add Cloudflare credentials or a real `wrangler deploy` step to
   these workflows to "automate" deployment. If deployment automation is
   ever wanted, it belongs in a separate, manually dispatched workflow
   with its own review, not in the gate workflows.
