### Changed (strictly typed web stars module)

- Consolidated `apps/web/src/lib/stars.ts` and `apps/web/src/lib/stars-core.js` into a single `// @ts-check` module (`apps/web/src/lib/stars.js`), replacing all 18 unchecked `as` casts with verified JSDoc types and runtime boundary guards, fixing `EcosystemConfig.repos` to allow `null` for `"all-public"`, and removing dead `chartPoints`.
