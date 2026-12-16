### Changed (one copy of the Unix-clock and UTC timestamp helpers)

- `phantom_core::time::unix_secs` replaces fifteen private
  `now_unix()`/`now_secs()` copies and every inline
  `SystemTime::now().duration_since(UNIX_EPOCH)` site across phantom-core,
  phantom-vault, phantom-cli, phantom-mcp and phantom-proxy.
- `phantom_core::time::rfc3339_utc` replaces three private copies of the
  Howard Hinnant civil-from-days algorithm
  (`analytics::unix_to_iso8601`, `posture::rfc3339_utc` and the audit
  command's `days_to_ymd`), and `phantom_core::time::unix_millis` replaces
  the setup-backup `now_ms()` helper.
- `phantom_vault::metadata::now_secs` and
  `phantom_core::posture::rfc3339_utc` are no longer exported; call the
  shared helpers instead.
