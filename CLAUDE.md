# Phantom: Development Guide

## Quick Reference

```bash
# Build
~/.cargo/bin/cargo build

# Test
~/.cargo/bin/cargo test --workspace --all-targets --locked --no-fail-fast

# Lint (must pass with zero warnings)
~/.cargo/bin/cargo clippy --workspace --all-targets --locked -- -D warnings

# Format in place, then check it the way CI does
~/.cargo/bin/cargo fmt --all
~/.cargo/bin/cargo fmt --all -- --check

# Run CLI
~/.cargo/bin/cargo run -p phantom-secrets --bin phantom -- <command>
```

If `cargo` is not on your PATH (a fresh rustup install puts it in `~/.cargo/bin`), run `export PATH="$HOME/.cargo/bin:$PATH"` first.

## Contributing as an agent

Most changes here come from coding agents. Read [AGENTS.md](AGENTS.md) for the
operating rules, then follow
[Contribute with an agent](CONTRIBUTING.md#contribute-with-an-agent) from fork
to merged pull request. In short:

- While iterating, `scripts/fast-check.sh main` runs format, Clippy, and tests
  for only the crates your branch touches plus their dependents. It narrows
  only when every changed file is Rust source under a crate's `src/`; a doc,
  script, manifest, or `tests/` change checks the whole workspace.
- Before opening the pull request, run the full test, format check, and Clippy
  gate above. Pull request CI does not run the Rust test suite for the whole
  workspace (only Ubuntu tests for the affected crates) or the docs drift
  checks, so your local run is the evidence reviewers see; record the exact
  commands in the
  [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
- After editing docs, run the drift checks:

  ```bash
  node --test scripts/release/readme-mcp-catalog.test.mjs
  node --test scripts/docs-distribution.test.mjs
  node --test scripts/hot-file-rule.test.mjs
  ~/.cargo/bin/cargo test --locked -p phantom-secrets --test docs_command_flags_test
  ```

  Also run every suite that reads the file you edited, including those in
  `apps/web/tests/`: list them with `git grep -l -F <file-name> -- '*.test.*'`
  and run each with `node --test <file>`. A web suite that loads a package
  needs `(cd apps/web && npm ci --no-audit)` first. That search misses two
  checks not named `*.test.*`: after editing `docs/agents.md`, run
  `bash scripts/test-docs-agents.sh`; after editing a file with a
  `<!-- fresh:begin` marker, run `node scripts/freshness/check.mjs`.

- Before you push, run the two pre-push checks. Neither needs a build, and
  pull request CI does not validate fragments:

  ```bash
  node scripts/changelog-fold.mjs --check   # changelog.d/ fragment format
  git diff main...HEAD | perl .github/tests/secret-shape/scrub.pl --check --allow-fixtures
  ```

  The second is the local form of the `Secret-shape scan` that `CI Gate`
  requires; diff against `upstream/main` if your local `main` is stale.

- Add a fragment to [`changelog.d/`](changelog.d/README.md) instead of editing
  `CHANGELOG.md`, and follow the
  [hot-file rule](AGENTS.md#hot-file-rule-avoid-merge-conflicts): a new doc does
  not also edit `docs/README.md`.
- `CI Gate` is the only required check; a passing pull request merges through
  the merge queue, which reruns it on the queued merge commit.

## Architecture

Modular Rust workspace with a shipped secret-protection product and separate
fail-closed governed-execution foundations:

- **phantom-core**: Config (.phantom.toml), .env parsing/rewriting, phantom token generation (256-bit CSPRNG, `phm_` prefix), error types
- **phantom-vault**: `VaultBackend` trait with OS keychain (macOS Keychain, Linux keyutils by default with an explicit `phantom vault migrate-linux` to desktop Secret Service, Windows Credential Manager) and encrypted file fallback. Argon2id parameters hardened to OWASP balanced (m=64 MiB, t=3, p=1) with legacy-default fallback for older vaults
- **phantom-proxy**: HTTP reverse proxy on 127.0.0.1. It authenticates and matches exact routes, discards client control of the route auth header, injects only the route-owned vault value there, and forwards client bodies byte-for-byte under a hard size cap. Client headers/bodies never resolve `phm_` tokens. Uses `hyper` for server and `reqwest` for outbound HTTPS; response streaming/SSE is preserved through scrubbing.
- **phantom-cli**: `clap`-based CLI for init, proxy execution, diagnostics, sync, teams, audit, validation, provider design foundations, and trusted-terminal workspace setup. Live provider issuance/rotation is hard-denied before credential/network access in current releases. Use `phantom --help` as the canonical command inventory. Plaintext JSON export is disabled; reveal requires an attached terminal and exact typed confirmation.
- **phantom-mcp**: MCP server for Claude Code, Cursor, Windsurf, Codex, and Gemini CLI. Uses `rmcp` 3.9 SDK and stdio transport. Exposes core vault/diagnostic/cloud/team tools plus advanced audit, validation, rotation, expiry, leak-incident, and compliance workflows. The exact catalog is declared in `crates/phantom-mcp/src/server.rs`; `mcp-registry/server.json` must match the runtime `tools/list` exactly (CI runs `node scripts/release/mcp-stdio-smoke.mjs target/debug/phantom-mcp 54`; after a reviewed schema change, regenerate with `node scripts/release/mcp-stdio-smoke.mjs target/debug/phantom-mcp 54 mcp-registry/server.json --write-registry`). User-fixable states (not initialized, locked vault, wrong passphrase, bad config) return `-32600` with a next step (`tools/helpers.rs::state_err`); `-32603` is for server faults.
- **governed-execution foundations**: `phantom-workspace` provides the active value-blind Unix setup transaction. `phantom-authority`, `phantom-locus-contract`, `phantom-broker`, and `phantom-runtime` remain fail closed for production execution.

For value-blind diagnostics, use `phantom_status` and `phantom_why`;
`phantom_list_secrets` reports names and locked-vault state without exposing values.

### How the proxy works

The proxy is a **reverse proxy with URL rewriting**, NOT a forward/CONNECT proxy. This avoids MITM/CA certificate issues:

1. `phantom exec` sets `OPENAI_BASE_URL=http://127.0.0.1:PORT/openai` (and similar for other services)
2. API client code sends HTTP to localhost proxy instead of real HTTPS endpoint
3. Proxy authenticates and matches an exact route, then injects the route-owned vault value only into its fixed auth header; client headers/bodies remain unresolved
4. Proxy forwards modified request over TLS to real endpoint (e.g., `api.openai.com`)

### Secret detection

`dotenv.rs::looks_like_secret()` uses heuristics to distinguish secrets from config:
- Key patterns: `*_KEY`, `*_SECRET*`, `*_TOKEN`, `*_PASSWORD`, `DATABASE_URL`, etc.
- Value patterns: `sk-*`, `ghp_*`, connection strings with `@`, high-entropy long strings
- Non-secrets left untouched: `NODE_ENV`, `PORT`, `DEBUG`, etc.

## Conventions

- All code must pass `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo fmt --all -- --check`
- Unit tests go in `#[cfg(test)] mod tests` within source files; CLI integration tests live in `crates/phantom-cli/tests/`
- Integration tests for proxy use `test_server.rs` (mock HTTP server that records requests)
- Error handling: `thiserror` for library crates, `anyhow` for CLI
- CLI output uses `colored` crate; prefix lines with `->`, `ok`, `!`, `warn`, etc.
- Secrets must be `zeroize`d from memory after use
- Read dotenv files through `phantom_core::managed_dotenv::parse_regular_dotenv`, which opens without following a final symlink and checks the opened handle; `DotenvFile::parse_file` follows a symlink, so non-test code does not use it
- An answer built from the vault inventory must not read an empty OS keychain as "no secrets" when a locked encrypted-file vault exists: use `util::inventory_guard` / `util::require_complete_inventory` in the CLI and `require_readable_inventory` in MCP; CLI refusals start with `util::VAULT_LOCKED` ("Vault locked: ...")
- Proxy binds to 127.0.0.1 ONLY; never expose to network
- Audit log is opt-in: `PHANTOM_AUDIT=1` writes JSONL events for vault store/retrieve/delete to `~/.phantom/audit.log`. Schema records the secret **name** only; never the value. Each entry carries an HMAC-SHA256 over the previous entry's hash (chain rooted at a zero-hash). New audit hook points should call `phantom_core::audit::log(op, name)`. Use `phantom audit verify` to check chain integrity.
- Importers live in `phantom-core/src/importers/`. Each format (doppler, infisical, dotenvx, 1password, env) implements a parser that returns a `SecretMap` (`BTreeMap<String, Zeroizing<String>>`). The dispatcher is `phantom_core::importers::parser_for(source)`; the CLI reads the file itself (`commands/import_cmd.rs::read_import_source`).
