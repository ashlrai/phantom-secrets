### Added (documented CLI exit-code table)

- `phantom --help` now ends with an "Exit codes" table: 0 success, 1 command
  failed, 2 bad usage or a `--strict` finding, 3 not found, 4 refused by
  policy, 5 local service unavailable, 141 stdout reader went away. Codes 1
  and 2 keep their existing meaning; codes 3 to 5 are defined and travel
  through any error chain, and commands adopt them one at a time. The README
  gains an "Exit codes" section with the same table.

### CI (crates.io trusted publishing job)

- `release.yml` gains a `crates-publish` job that publishes the workspace
  crates through crates.io trusted publishing (short-lived OIDC token, no
  registry token secret). It runs only on release tags, after qualification,
  the build, and attestation verification, and stays a no-op until the
  repository variable `CRATES_TRUSTED_PUBLISHING` is exactly `true`.

### Fixed (yanked pin-project-lite)

- `Cargo.lock` moves `pin-project-lite` from the yanked 0.2.17 to 0.2.19 so
  `cargo deny` advisories pass again.
