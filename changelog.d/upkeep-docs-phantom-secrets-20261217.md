### Fixed (release-state docs and package docs keep the current verified receipt)

- Corrected stale public release facts in `docs/public-fact-sheet.md`, `mcp-registry/README.md`, and `docs/index.html`: they now point at the verified `v0.8.11` GitHub receipt from 2026-11-16, the bound source commit `2c93e578d8d1a8097b32c1cd89292e339681b77c`, workflow `43947823026`, and the last observed Homebrew formula version `v0.8.13`.
- Restored Gemini CLI to the supported-client list in `docs/public-fact-sheet.md`, matching the current `phantom setup --client gemini` surface.
- `scripts/check-docs-distribution.mjs` and `scripts/docs-distribution.test.mjs` now pin those release facts so future doc edits fail fast if the fact sheet, MCP registry README, or static site drift again.
