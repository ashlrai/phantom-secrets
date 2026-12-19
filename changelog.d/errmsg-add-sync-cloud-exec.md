### Fixed (more user-facing errors name the exact next step)

- `phantom add` failures now name the fix: the hidden-prompt and `--stdin` read failures say which form to use, a malformed or non-UTF-8 managed dotenv says to fix the line (or run `phantom doctor`) and rerun, and a config that changed mid-preflight says to retry.
- `phantom sync` and `phantom sync --dry-run` with an empty vault name `phantom add <NAME>` / `phantom init`; a `--platform`/`--project` filter that matches nothing and blocked dry-run targets name `phantom sync --dry-run`.
- `phantom cloud push`/`pull` keychain-key, corrupt-blob, and unreadable-blob failures name the unlock, `phantom login`, and `phantom cloud push` recovery. `phantom exec` on a malformed dotenv and `phantom remove` without a terminal say how to proceed.
