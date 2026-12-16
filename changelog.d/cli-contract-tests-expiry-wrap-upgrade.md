### CI (CLI contract tests)

- Added end-to-end tests that pin the user-facing contracts of `phantom expiry enforce` / `phantom secrets-expiring-soon` (exit status, urgency order, `--days` window, `--fail-closed`, headless `expiry set` refusal), `phantom wrap` / `phantom unwrap` (byte-exact round trip, `--only` / `--skip`, shell command lines, user-owned `:raw` scripts, refusal without writes), and `phantom upgrade` (`--force` refusal and owner routing for unknown, Cargo, and Homebrew installs without network access).
