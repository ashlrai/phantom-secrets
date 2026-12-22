### Changed (actionable error messages)

- Vault-open failures in `phantom rotate`, clipboard failures in `phantom reveal --clipboard`, a non-object `permissions` in Claude settings, cloud pull rollbacks, setup backup read/write failures, `init --dry-run` config and `.claude` failures, and secret-snapshot failures in `phantom add` and `phantom pull` now say what happened and the exact command to run next (usually `phantom doctor`).
