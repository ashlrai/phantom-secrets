### Changed (one page for the two Unix installer copies)

- `docs/installer-copies.md` replaces the four `installer-copy-*` pages (comparison, maintenance, source map, sync). They restated each other and named two different check commands, one of which left out three suites. The page no longer copies installer hashes or release versions, which went stale on every version bump; `scripts/installer-copy-docs.test.mjs` checks its commands, source map, temporary-file templates and stated difference against both installers.
