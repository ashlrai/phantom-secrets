### Fixed (docs: pull request CI test scope)

- The README, CLAUDE.md, GEMINI.md, `.cursorrules`, the Copilot and Devin
  instructions, and every `llms*.txt` no longer say pull request CI runs no
  Rust tests. `CI Gate` requires `Affected tests (ubuntu-latest)` on every Rust
  change. What pull request CI skips is the full workspace suite on every OS,
  so each copy now says that. The two entry-point suites now reject the bare
  wording.
- `docs/troubleshooting.md` now quotes both proxy startup lines:
  `phantom exec` prints `Proxy running on 127.0.0.1:PORT`, and only
  `phantom start` prints `Proxy started on`.
