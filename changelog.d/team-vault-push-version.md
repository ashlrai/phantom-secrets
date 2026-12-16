### Fixed (team vault push never sends a null version)

- `phantom_core::teams::push_team_vault` with `expected_version: None` now sends `0`, the server's create-only version, instead of `null`, which Phantom Cloud rejects with HTTP 400. `phantom team vault-push` and the MCP tool already passed a version and are unchanged.
