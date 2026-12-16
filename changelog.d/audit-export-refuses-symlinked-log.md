### Fixed (`phantom audit export-range` and `phantom audit report` refuse a symlinked audit log)

- `phantom audit export-range`, `phantom audit report` and the MCP audit export and compliance report tools no longer read through a symlinked `~/.phantom/audit.log` or report a dangling one as an empty history. They fail with a next step, as `audit show`, `stats` and `analytics` already did.
