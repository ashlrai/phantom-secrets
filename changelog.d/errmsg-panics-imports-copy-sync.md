### Changed (actionable errors)

- A panic now prints a two-line report naming the failure and the next step; the stack backtrace appears only with `--verbose`, even when `RUST_BACKTRACE` is set.
- Refusals from `phantom import --from`, `phantom sync --platform`, `phantom audit report --type`, `phantom setup`, `phantom add --stdin`, `phantom copy`, the `phantom init` pre-commit hook step, and `phantom leaks` / `phantom audit incidents` now say what was left unchanged and give the exact command to fix it.

### Fixed (`phantom sync --platform`)

- With `[[sync]]` targets configured, an unknown or capitalized `--platform` (for example `Vercel`) no longer silently matches no target. Phantom accepts the name case-insensitively and refuses an unknown one before it reads the vault.
- `phantom import --from` with an unknown source fails before the terminal check and before reading the file.
