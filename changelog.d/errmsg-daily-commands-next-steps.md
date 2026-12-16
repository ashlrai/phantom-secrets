### Changed (daily-command errors name the cause and the exact command to fix it)

- `phantom add` refusals (empty value, oversized or non-UTF-8 stdin, invalid name) say that nothing was stored and how to re-run; `phantom reveal` outside a terminal points to `phantom exec -- <command>`, and a failed clipboard copy says what to run instead.
- `phantom import --from`, `phantom pull --from` and `phantom sync --platform` name a working example alongside the supported values; a missing provider token names the variable to set; an empty vault or an unmatched `--platform` on `phantom sync` names the next command.
- `phantom wrap`/`unwrap` without a package.json, `phantom env`/`why` without a .env, a failed `phantom login` start, a wrong vault or backup passphrase, and a vault written by a newer Phantom (`phantom upgrade`) each state the next step. The import source list now lives in one place.
