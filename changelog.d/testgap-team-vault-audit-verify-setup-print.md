### Fixed (`phantom audit verify --with-context` names what failed)

- `phantom audit verify --with-context` now prints the same per-line tamper, malformed, sequence and head-checkpoint diagnostics as the plain report, including the warning that a log was deleted beside its signed head checkpoint. Before, the forensic view showed only the summary line and the next steps.
