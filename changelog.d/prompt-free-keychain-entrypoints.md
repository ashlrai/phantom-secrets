### Fixed (no Keychain dialogs from the MCP server or agent-run CLI)

- The `phantom` CLI and the MCP server now turn Keychain UI off when the process starts without a terminal, so the cloud sign-in token and lease-key reads (for example `phantom_cloud_status` in a fresh MCP server) fail fast instead of raising a Keychain password dialog. A terminal, `PHANTOM_KEYCHAIN_INTERACTIVE=1` and `PHANTOM_KEYCHAIN_NONINTERACTIVE=1` work as before.
- The repository guard against direct Keychain reads now also catches `security dump-keychain -d` (and flag groups such as `-rd`), while metadata-only `dump-keychain` stays allowed.
