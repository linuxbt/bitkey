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
- [ ] Persistent data changes, if any, updated backup export/import or documented why backup is not needed.
- [ ] User-facing text changes, if any, updated all locale files.
- [ ] Bitwarden client compatibility was considered for sync/API shape changes.
- [ ] No secrets, tokens, private deployment values, or real vault data are included.

## Checks

- [ ] `npx --no-install tsc -p tsconfig.json --noEmit`
- [ ] `npx --no-install tsc -p webapp/tsconfig.json --noEmit`
- [ ] `npm run i18n:validate`
- [ ] `node scripts/validate-supply-chain.mjs`
- [ ] `npm run test:all`
- [ ] `npm run build`
- [ ] Node version matches `engines` in `package.json` (CI pins 22.23.4).
- [ ] Behavior changes updated both deployment guides (EN + ZH).

## Notes

<!-- Anything reviewers should pay special attention to? -->
