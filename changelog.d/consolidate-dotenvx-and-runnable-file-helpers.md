### Changed (internal: one dotenvx detector and one runnable-file check)

- `phantom import` now refuses a dotenvx-encrypted `.env` through the same
  header-gated detector `phantom init` and MCP already use, instead of a
  second copy of it. The refusal message and behavior are unchanged.
- The `phantom-mcp` binary lookup in `phantom setup` and the agent MCP
  command check share one `phantom_core::fs::is_runnable_file` helper.
