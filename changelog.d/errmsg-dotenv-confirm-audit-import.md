### Changed (actionable errors for dotenv, confirmation, audit, metadata, and import failures)

- An unresolvable or unsafe managed dotenv, a non-UTF-8 `.env`, and an unreadable `.phantom.toml` recheck now name `phantom doctor` and the file property to fix, across add, remove, import, pull, team, and cloud.
- A failed typed-confirmation read (copy, pull, sync, rotate, Linux vault migration) says to run in an interactive terminal.
- A failed audit write under `PHANTOM_AUDIT=required` (reveal, cloud push and pull) says no value was read or moved and how to fix or unset it.
- Lifecycle-metadata read failures and the token-remap invariant say nothing was changed and what to run next.
- Import file failures (open, read, resolve, parse) say nothing was imported and point to `phantom import --help`; `.env.example` inspection failures say what to check.
