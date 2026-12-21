# Changelog

All notable changes to Bitkey are recorded here. Version history before
2.2 lives in the [README version history](./README.md#version-history).

## [2.2.0] - Unreleased

### Security

- Bitkey's own crypto surfaces are fixed at the highest NIST category:
  ML-KEM-1024 hybrid with P-384, and ML-DSA-87. There is no downgrade
  configuration, and legacy/RSA-wrapped unlock copies and cross-device
  login approvals are deleted rather than disabled. RSA remains only in
  the account key-pair fields the Bitwarden client protocol requires.
- Instance backups use the Backup V4 hybrid format
  (ML-KEM-1024 + P-384 + XAES-256-GCM) signed with ML-DSA-87; the Worker
  holds only backup public keys, and recovery private keys stay offline
  with the operator.
- Security audit fixes across authentication, session handling, backup
  import/export, sync, Sends, attachments and the web vault, each with
  regression tests in `scripts/`.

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
  Cloudflare credentials; deployment remains a manual step after green
  CI.
- Dependabot version updates for GitHub Actions are re-enabled
  (`open-pull-requests-limit` restored above 0, grouped).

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
