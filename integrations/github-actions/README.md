# Phantom Secrets -- GitHub Actions

The GitHub Action in this directory is intentionally disabled in this release.
`action.yml` fails fast with a clear message because the CLI has no
non-interactive Phantom Cloud login for CI, so the action cannot pull a vault.

## Current CI options

- Add the leak gate in [`examples/github-actions`](../../examples/github-actions/README.md):
  a pull-request workflow that installs a checksum-verified release and runs
  `phantom check` and `phantom check --staged`. It needs no vault and no secrets.
- Before deployment, run `phantom sync --platform vercel --project <id>` or
  `phantom sync --platform railway --project <id>` from your own terminal. A
  live sync needs attached terminals and an exact typed challenge, so it cannot
  run as a workflow step; only `phantom sync --dry-run --json` runs headlessly.
  See [`docs/sync.md`](../../docs/sync.md).
- Let the platform's own secret store inject those values during CI/CD.

See [`docs/ci-cd.md`](../../docs/ci-cd.md) for supported patterns.
