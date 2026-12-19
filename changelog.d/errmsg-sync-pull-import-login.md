### Fixed (more user-facing errors name the exact next step)

- `phantom sync` failures now name the fix: `phantom sync --dry-run --json` when `--json` is used live, `phantom add NAME`/`phantom list` for an empty vault, the full `--platform ... --project <project-id>` command when no project ID is known, how to drop or correct `--platform`, and the token env var plus `phantom sync --dry-run` retry for blocked or failed targets.
- `phantom pull` and `phantom import` failures after approval (changed dotenv or import source, rolled-back transaction, non-UTF-8 file, unsafe provider variable name) say what changed and the command to rerun.
- `phantom login` keychain and missing-bearer failures, `phantom reveal --yes`, and `phantom add`'s concurrent-add refusal each name the recovery step.
