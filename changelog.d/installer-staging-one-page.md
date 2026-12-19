### Removed (eight installer staging pages folded into one)

- `docs/installer-staging.md` is now the only page on the Unix installer's staging directory, temporary paths, failure messages, and cleanup limits. It replaces the stage-parent, staging-directory-reference, staging-error-map, staging-prefix, staging-prefixes, staging-review, temp-environment, and temporary-paths pages, which restated each other. One of them said the two installer copies "have other differences"; they differ only in the pinned release tag.
- `scripts/installer-staging-docs.test.mjs` replaces the six per-page suites, checks the page against both installer copies and the landing commands, and fails if a second `docs/installer-stag*` or `docs/installer-temp*` page appears.
