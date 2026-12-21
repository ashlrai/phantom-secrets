### Changed (one copy of each shared helper)

- `phantom exec` and `phantom start` read `PHANTOM_PROXY_HEADER_AUTH_ONLY` through one function, and `phantom rotate --provider` and the MCP `phantom_rotate_provider` tool build their partial-failure stage receipt from one `ProviderRotationStages` type in `phantom-core`. No behavior change.
- The installer PATH test suites import `pathUpdateHarness`, `runPathUpdate`, `pathUpdateFunction` and `assertAppendedBlock` from `scripts/lib/` instead of each keeping its own copy.
