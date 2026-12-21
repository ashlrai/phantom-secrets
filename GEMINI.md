# Gemini CLI instructions

@./AGENTS.md

[AGENTS.md](AGENTS.md) is the canonical brief for every coding agent working in `phantom-secrets` (Codex, Claude Code, Cursor, GitHub Copilot, Gemini CLI, Grok, Devin, Aider, Windsurf, or a local model). The import above loads it. If your tool does not follow imports, read AGENTS.md before changing anything.

Quick reference (details and exceptions live in [AGENTS.md](AGENTS.md), [CLAUDE.md](CLAUDE.md), and the [Contribute with an agent](CONTRIBUTING.md#contribute-with-an-agent) path in [CONTRIBUTING.md](CONTRIBUTING.md)):

- Toolchain: Rust `1.95.0` with `rustfmt` and `clippy` (pinned by `rust-toolchain.toml`)
- Setup: `cargo build --workspace --locked`
- Iterate: `scripts/fast-check.sh main` (checks affected crates when only crate `src/*.rs` changed; whole workspace otherwise; on a fork, pass `upstream/main`)
- Full local gate (pull request CI does not run the Rust test suite for the whole workspace (only Ubuntu tests for the affected crates), so run this once before opening a pull request):
  - `cargo test --workspace --all-targets --locked --no-fail-fast`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`
- Documentation-only changes: skip `scripts/fast-check.sh` and run the docs drift checks instead (pull request CI skips them too):
  - `node --test scripts/release/readme-mcp-catalog.test.mjs`
  - `node --test scripts/docs-distribution.test.mjs`
  - `node --test scripts/hot-file-rule.test.mjs`
  - `cargo test --locked -p phantom-secrets --test docs_command_flags_test`
  - Plus every suite that reads the file you edited, including those in `apps/web/tests/` (list them with `git grep -l -F <file-name> -- '*.test.*'`), `bash scripts/test-docs-agents.sh` after editing `docs/agents.md`, and `node scripts/freshness/check.mjs` after editing a file with a `<!-- fresh:begin` marker.
- Pre-push checks (add a `changelog.d/` fragment instead of editing `CHANGELOG.md`; diff against `upstream/main` on a fork):
  - `node scripts/changelog-fold.mjs --check`
  - `git diff main...HEAD | perl .github/tests/secret-shape/scrub.pl --check --allow-fixtures`
- Open a focused PR against the default branch; never force-push shared branches or bypass required checks.
- Fill in the optional "Agent used" line in the PR template so maintainers can see which tools contribute.
- Never commit secrets, tokens or personal data.
