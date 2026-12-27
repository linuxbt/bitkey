## Summary

<!-- What changed and why? -->

## Change Type

- [ ] Bug fix
- [ ] Feature
- [ ] Compatibility update
- [ ] Documentation
- [ ] Refactor

## Cross-File Checklist

- [ ] I read `CONTRIBUTING.md`.
- [ ] Schema changes, if any, updated both runtime schema and `migrations/0001_init.sql`.
- [ ] Schema/bootstrap changes, if any, bumped `STORAGE_SCHEMA_VERSION` in `src/services/storage.ts` so existing databases re-run the schema (or documented why no bump is needed).
- [ ] Wrangler template changes, if any, are mirrored in both `wrangler.toml` and `wrangler.kv.toml` (including `[[routes]]` pattern/custom_domain sets); local `wrangler.my.toml` identity (name, pinned IDs, custom domain) and the gitignored `wrangler.deploy.toml` deploy copy (the only file `ensure-kv` writes the resolved KV ID into on the `npm run deploy` path) are not committed.
- [ ] No runtime variable was added to plaintext `[vars]`; every runtime variable is a Cloudflare Secret, never dashboard Text (the only plain variables are the `ENABLE_API_KEY`/`ENABLE_SEND`/`ENABLE_INVITES` build variables plus `SKIP_DEPENDENCY_INSTALL=1`).
- [ ] Build/CI changes, if any, keep the Workers Builds build variable `SKIP_DEPENDENCY_INSTALL=1` set, so dependencies are installed only by the validated build command and not by Workers Builds' automatic install.
- [ ] Persistent data changes, if any, updated backup export/import or documented why backup is not needed.
- [ ] User-facing text changes, if any, updated all locale files.
- [ ] Behavior/default/variable changes, if any, updated both READMEs (`README.md` and `README_ZH.md`) and both deployment guides (EN + ZH); `SECURITY.md` updated if a security claim changed.
- [ ] Bitwarden client compatibility was considered for sync/API shape changes.
- [ ] No secrets, tokens, private deployment values, or real vault data are included.

## Checks

- [ ] `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry` (before installing; `--lockfile-registry` is the validator's only network mode)
- [ ] `npm ci --legacy-peer-deps`
- [ ] `npx --no-install tsc -p tsconfig.json --noEmit`
- [ ] `npx --no-install tsc -p webapp/tsconfig.json --noEmit`
- [ ] `npm run i18n:validate`
- [ ] `node scripts/validate-supply-chain.mjs` (full run; includes the network registry mode)
- [ ] `npm run test:all`
- [ ] `npm run build`
- [ ] Node version matches `engines` in `package.json` (CI pins 22.23.4).
- [ ] Behavior changes updated both deployment guides (EN + ZH) and both READMEs (`README.md` + `README_ZH.md`).

## Notes

<!-- Anything reviewers should pay special attention to? -->
