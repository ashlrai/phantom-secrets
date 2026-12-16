### Changed (validation status reads)

- `phantom fleet-status`, `phantom doctor`, `phantom validate --watch` and the MCP validation batch now read stored validation results once per run instead of once per secret. On an encrypted-file vault with 50 secrets that read dropped from about 22 ms to under 0.5 ms.
