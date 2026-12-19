### Fixed (more user-facing errors name the exact next step)

- `phantom sync` refusals now say what to run: `phantom sync --dry-run --json` for `--json` without a dry run, the same `phantom sync --dry-run` retry when a plain dry run finds an empty vault, and `phantom sync --dry-run` before re-running after a failed live preflight.
- A malformed `.phantom.toml` and a vault-listing failure now report one shared message with the repair step and `phantom doctor` across `phantom add`, `remove`, `sync`, `expiry`, `rotate`, `cloud`, `team`, and `vault`.
- `phantom init --dry-run` explains a symlinked `.claude`; `phantom workspace` and validation-schedule refusals name `phantom workspace plan`, `cd`, or a real terminal.
