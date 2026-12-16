### Fixed (installer docs cite current code)

- Most `scripts/install.sh` line links in the installer docs pointed at the
  wrong code; for example, "stage creation" pointed at OS detection. Those docs
  now link to `docs/installer-copy-source-map.md`, the one test-checked line
  map, and `scripts/installer-copy-source-map.test.mjs` fails if another doc
  cites installer line numbers again.
- The QuickStart citations in `docs/installer-temp-environment.md` are now
  checked against each platform's command array, not just a non-empty range.
- `scripts/internal-notes-fences.test.mjs` no longer crashes with `EISDIR` on
  the `apps/web/src/app/changelog.md/` route directory.

### Removed

- `docs/public-installer-staging-flow.md` and
  `docs/public-installer-staging-questions.md`, which repeated
  `docs/installer-staging.md` (it covers both identical installer copies) and
  the staging error map.
