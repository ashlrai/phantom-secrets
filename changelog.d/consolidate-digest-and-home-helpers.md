### Changed (one copy of the SHA-256 hex, constant-time compare and home lookup helpers)

- `phantom_core::digest::sha256_hex` replaces four private helpers
  (`setup_backup::sha256_hex`, `pull::sha256_bytes`, `export_cmd::digest_bytes`
  and the workspace `digest_hex`) and the inline `hex::encode(Sha256::digest(..))`
  call sites in the CLI, MCP server, vault and workspace crates. Every digest
  is byte-for-byte the same.
- `phantom_core::digest::constant_time_eq` replaces three private copies in the
  MCP approval store, the MCP server and the workspace setup transaction.
- `phantom audit alerts`, `phantom audit report --save` and the
  `phantom_audit_alerts` MCP tool resolve the home directory through
  `phantom_core::home::home_dir`, the same resolver that writes
  `~/.phantom/leak-alerts.jsonl`, instead of reading `HOME`/`USERPROFILE`
  themselves. A relative or empty `HOME` is now skipped rather than used as a
  path relative to the current directory.
