### Fixed (`.gitignore` saved by Windows editors is read the way Git reads it)

- `phantom doctor`, `phantom agent` and the MCP status tools no longer report `.env` as unignored when `.gitignore` starts with a UTF-8 byte order mark, ends its last line with a bare CR, or uses repeated `**/` prefixes such as `**/**/.env`. Git ignores the file in all three cases, so doctor stopped offering to append a duplicate rule. A line with two CRs still counts as not covered, matching Git.
