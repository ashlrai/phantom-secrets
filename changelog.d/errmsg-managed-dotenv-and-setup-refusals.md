### Changed (managed-dotenv, import and setup errors say how to fix them)

- The four managed-dotenv refusals (configured file missing, no phantom tokens
  in a protected file, several token-bearing files, none found) now come from
  one place in `phantom-core` instead of four copies. `phantom exec`/`start`,
  `phantom env`, `phantom rotate` and the MCP server give the same reason and
  the exact `phantom init --from <file>` command, and name the file by its
  basename instead of an absolute path.
- MCP returns these refusals, and an invalid `dotenv_path`, as `-32600` (a
  project state you fix) instead of `-32603` (a server fault).
- A symlinked dotenv or `.gitignore` refusal includes a portable command that
  replaces the link with a regular file. A non-UTF-8 `.gitignore`, an invalid
  `dotenv_path`, a file edited during `phantom doctor --fix`, `phantom agent
  setup --apply` or `phantom init`, and stale or malformed legacy
  `.phantom.pid` records each name the command to rerun.
- Malformed Doppler, Infisical and dotenvx JSON imports say nothing was
  imported and give the export command and the `phantom import` command to
  rerun. `phantom setup --client claude --replace` says to rerun without
  `--replace`.
