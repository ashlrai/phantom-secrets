### Changed (one shared clock and timestamp formatter)

- Library crates now share `phantom_core::time` (`now_unix`, `rfc3339_utc`, `utc_datetime`) instead of more than 40 copies of the same clock and date code. CLI, MCP and proxy output is unchanged. Library users: `phantom_core::posture::rfc3339_utc`, `phantom_core::analytics::unix_to_iso8601` and `phantom_vault::{metadata, shadowing, rotation_gate}::now_secs` are removed; call the `phantom_core::time` functions instead.
