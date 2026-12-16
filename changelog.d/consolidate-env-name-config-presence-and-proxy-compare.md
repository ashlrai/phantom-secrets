### Changed (one copy of the env-name, config-presence, constant-time and state-dir helpers)

- `phantom_core::dotenv::is_canonical_env_name` is now the only
  `[A-Za-z_][A-Za-z0-9_]*` check; it replaces inline copies in the importer
  name refusal, `phantom add`/`copy`/`remove`/`validate`, the managed-remove
  plan, and the MCP name and approval-digest validators. Refusals and bounds
  are unchanged.
- `phantom_core::config::{ConfigPresence, config_presence, CONFIG_NOT_REGULAR}`
  is now the only `.phantom.toml` shape classifier and refusal text, shared by
  the CLI readers, the MCP server, and workspace discovery (re-exported through
  `cli::util`). The same text refuses a symlinked or non-regular config
  everywhere.
- `phantom_core::digest::constant_time_eq` now also serves the proxy session
  token check, so the `subtle` crate is no longer a proxy dependency. The byte
  compare stays constant-time with the same length-first result.
- `phantom_core::home::phantom_dir` is the one `~/.phantom` base for the
  validation report and scheduler state paths.
