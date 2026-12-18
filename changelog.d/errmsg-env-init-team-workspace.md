### Fixed (more user-facing errors name the exact next step)

- `phantom env` and `phantom why` on a directory with no dotenv now name `phantom init --empty` (or creating a `KEY=value` file) instead of only pointing at the docs.
- `phantom env` failures now name the fix: `--output <FILE>` for an existing example target, `phantom doctor` for a malformed config or dotenv, and how to verify a file whose durability could not be confirmed.
- `phantom init` failures on a non-UTF-8 or non-regular `.env`, `.gitignore`, `CLAUDE.md`, or `README.md`, a dotenv that vanished mid-preflight, and vault inventory errors now say what to fix and to rerun `phantom init` (or `phantom doctor`).
- `phantom team` headless and preflight refusals, `phantom expiry set` terminal/concurrency refusals, `phantom workspace` stale-request refusals, `phantom vault migrate-linux` platform and recovery guidance, `phantom setup --undo`'s newer-manifest refusal, `phantom upgrade`'s missing standalone-receipt refusals, and `phantom git-credential` (`phantom n`) misuse now each name the command or step that resolves them.
