### Changed (error messages)

- Import, export, `add`, `check`, `validate`, `rotate` and `audit` refusals now
  end with the exact next step: the `chmod 600` for a loose passphrase file, the
  `phantom add NAME --stdin` form after a rejected positional value, a working
  `--period`/`--format` example, `phantom list` for an unknown remap name, and
  "nothing was imported" with a re-run command for unreadable import sources.
