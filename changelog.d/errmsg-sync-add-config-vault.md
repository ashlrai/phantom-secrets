### Fixed (more user-facing errors name the exact next step)

- `phantom sync` refusals now say what to run: `phantom sync --dry-run --json` for `--json` without a dry run, `phantom add <NAME> --stdin` for an empty vault, dropping `--platform` when it matches no `[[sync]]` target, and `phantom sync --dry-run` after fixing blocked targets or a failed preflight.
- A malformed `.phantom.toml` and a vault-listing failure now report one shared message with the repair step and `phantom doctor` across `phantom add`, `remove`, `sync`, `expiry`, `rotate`, `cloud`, `team`, and `vault`.
- `phantom add` names the interactive or `--stdin` retry when a value cannot be read, and the re-run when `.phantom.toml` changes mid-check; `phantom init --dry-run` explains a symlinked `.claude`; `phantom workspace` and validation-schedule refusals name `phantom workspace plan`, `cd`, or a real terminal.
