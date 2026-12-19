# Changelog

Notable user-facing changes are recorded here. Phantom follows [Semantic Versioning](https://semver.org/) while pre-1.0: minor releases may change unstable interfaces, and breaking changes should be called out explicitly.

## [Unreleased]

## [0.8.28] - 2026-12-19

### Breaking changes and migration

No breaking changes since v0.8.27 for the `phantom` CLI, the MCP server or the `phantom-secrets-*` crates. Existing installations require no migration. v0.8.27 and v0.8.26 were tagged but never released, so this release also carries the [0.8.27 changes](https://github.com/ashlrai/phantom-secrets/blob/main/CHANGELOG.md#0827---2026-12-19) and the [0.8.26 changes](https://github.com/ashlrai/phantom-secrets/blob/main/CHANGELOG.md#0826---2026-12-19).

### CI (release qualification)

- The `phantom-secrets-runtime` test backend retries a spawn that fails with ETXTBSY ("Text file busy"), which happens when another test forks while a fixture script is still being written. That race failed the v0.8.27 crate-packaging step (`runtime::tests::flood`), so v0.8.27 was never released. Shipped code is unchanged.

## [0.8.27] - 2026-12-19

### Breaking changes and migration

No breaking changes since v0.8.26 for the `phantom` CLI, the MCP server or the `phantom-secrets-*` crates. Existing installations require no migration. v0.8.26 was tagged but its release was refused by the full-suite CI gate, so this release also carries the [0.8.26 changes](https://github.com/ashlrai/phantom-secrets/blob/main/CHANGELOG.md#0826---2026-12-19).

### Fixed (closed stdout on Windows)

- On Windows, `phantom status | <reader that exits early>` (and any other command that writes to stdout with an explicit write) now ends quietly with exit 141 once the reader closes the pipe, as on macOS and Linux, instead of printing "The pipe is being closed. (os error 232)" and exiting 1. A broken pipe to anything other than stdout is still reported as an error.

## [0.8.26] - 2026-12-19

### Breaking changes and migration

No breaking changes since v0.8.25 for the `phantom` CLI or MCP server. Existing installations require no migration. Rust library consumers of the `phantom-secrets-*` crates should check the Removed sections below: `phantom_core::secret_detector` (use `phantom_core::redact`), `RotationSource`, `BrowserOpener::is_available` and `VaultBackend::store_with_expiry` were removed, `unix_to_iso8601` moved to `phantom_core::calendar`, and the inactive `phantom-secrets-evidence` and `phantom-secrets-session` crates are no longer published.

### Changed (one calendar implementation)

- The three hand-written copies of the UTC civil-date algorithm (audit analytics timestamps, monthly rotation slots, and `--from`/`--to` date parsing in audit exports) now share `phantom_core::calendar`. `unix_to_iso8601` moved from `phantom_core::analytics` to `phantom_core::calendar`. Output and accepted dates are unchanged.

### Fixed (`phantom doctor` loopback checks)

- `phantom doctor --all` no longer reports a gateway base URL as loopback when
  a backslash hides the real host (`http://other.example\@localhost`), and it
  now classifies every bracketed IPv6 host by its address: `[0:0:0:0:0:0:0:1]`
  and `[::ffff:127.0.0.1]` are loopback, `[2001:db8::1]` is non-loopback
  instead of unparseable.
- The LiteLLM checks in `phantom doctor` use the same classifier. A host name
  that only starts with `127.` (`127.other.example`) no longer counts as
  loopback, so such an `api_base` is not reported as routed through Phantom
  and such a `--host` is reported as a public bind.

### Fixed (more user-facing errors name the exact next step)

- `phantom add` failures now name the fix: the hidden-prompt and `--stdin` read failures say which form to use, a malformed or non-UTF-8 managed dotenv says to fix the line (or run `phantom doctor`) and rerun, and a config that changed mid-preflight says to retry.
- `phantom sync` and `phantom sync --dry-run` with an empty vault name `phantom add <NAME>` / `phantom init`; a `--platform`/`--project` filter that matches nothing and blocked dry-run targets name `phantom sync --dry-run`.
- `phantom cloud push`/`pull` keychain-key, corrupt-blob, and unreadable-blob failures name the unlock, `phantom login`, and `phantom cloud push` recovery. `phantom exec` on a malformed dotenv and `phantom remove` without a terminal say how to proceed.

### Fixed (more user-facing errors name the exact next step)

- `phantom env` and `phantom why` on a directory with no dotenv now name `phantom init --empty` (or creating a `KEY=value` file) instead of only pointing at the docs.
- `phantom env` failures now name the fix: `--output <FILE>` for an existing example target, `phantom doctor` for a malformed config or dotenv, and how to verify a file whose durability could not be confirmed.
- `phantom init` failures on a non-UTF-8 or non-regular `.env`, `.gitignore`, `CLAUDE.md`, or `README.md`, a dotenv that vanished mid-preflight, and vault inventory errors now say what to fix and to rerun `phantom init` (or `phantom doctor`).
- `phantom team` headless and preflight refusals, `phantom expiry set` terminal/concurrency refusals, `phantom workspace` stale-request refusals, `phantom vault migrate-linux` platform and recovery guidance, `phantom setup --undo`'s newer-manifest refusal, `phantom upgrade`'s missing standalone-receipt refusals, and `phantom git-credential` (`phantom n`) misuse now each name the command or step that resolves them.

### Fixed (more user-facing errors name the exact next step)

- `phantom status`, `phantom start`, and `phantom stop` proxy-lifecycle failures now name the blocked lock path, the `ls -l`/`ls -ld` check, and the retry; a malformed `project_id` names `.phantom.toml` and `phantom init`.
- `phantom export` failures now name the fix: `--passphrase-file`/interactive terminal for passphrase reads, `phantom doctor` for vault and config problems, `.phantom.toml` repair for parse failures, disk/permissions for backup writes, and `phantom list`/`phantom remove` when the consent name set is too large.
- `phantom workspace` failures now name the recovery step: `phantom workspace plan` for a fresh plan, `phantom workspace apply <REQUEST>` to retry recovery, `phantom doctor` for vault/dotenv checks, and `cd` for a removed working directory.
- `phantom audit` failures now name the fix: `--format csv`/`--format json` for bad formats, `.phantom.toml` alerting-section repair for unsafe or unreadable configuration, audit-log readability checks via the shared audit-log message, and an issue link for internal serialisation failures.
- `phantom check --log` names the `--log` path check and retry, `phantom mcp-approve` explains expired/unreadable nonces and unwritable approval storage, `phantom open` names the reviewed aliases and browser-setup checks, and `phantom doctor`'s internal pre-commit panic reports itself as a bug with an issue link.

### Fixed (more user-facing errors name the exact next step)

- `phantom sync` refusals now say what to run: `phantom sync --dry-run --json` for `--json` without a dry run, the same `phantom sync --dry-run` retry when a plain dry run finds an empty vault, and `phantom sync --dry-run` before re-running after a failed live preflight.
- A malformed `.phantom.toml` and a vault-listing failure now report one shared message with the repair step and `phantom doctor` across `phantom add`, `remove`, `sync`, `expiry`, `rotate`, `cloud`, `team`, and `vault`.
- `phantom init --dry-run` explains a symlinked `.claude`; `phantom workspace` and validation-schedule refusals name `phantom workspace plan`, `cd`, or a real terminal.

### Fixed (more user-facing errors name the exact next step)

- `phantom sync` names the full `phantom sync --platform vercel --project <project-id>` command when no project ID is known.
- `phantom pull` and `phantom import` failures after approval (changed dotenv or import source, rolled-back transaction, non-UTF-8 file, unsafe provider variable name) say what changed and the command to rerun.
- `phantom login` keychain and missing-bearer failures, `phantom reveal --yes`, and `phantom add`'s concurrent-add refusal each name the recovery step.

### Fixed (actionable errors)

- `phantom watch` names `phantom init` when there is nothing to watch and says
  what shape a malformed dotenv needs; `phantom unwrap` reports a bad
  `package.json` with the same line/column wording as `phantom wrap`.
- `phantom validate schedule` lists the accepted intervals on a bad one, and
  the trusted-terminal refusal for cloud vault effects says to rerun from an
  interactive terminal.

### Changed (website)

- The workbench displays eight coding agents around the Phantom mark and twenty tools in a responsive dock. Both product pages share an obsidian palette and ecosystem navigation.
- The GitHub navigation count now includes every public Ashlr repository.

### Removed (eight installer staging pages folded into one)

- `docs/installer-staging.md` is now the only page on the Unix installer's staging directory, temporary paths, failure messages, and cleanup limits. It replaces the stage-parent, staging-directory-reference, staging-error-map, staging-prefix, staging-prefixes, staging-review, temp-environment, and temporary-paths pages, which restated each other. One of them said the two installer copies "have other differences"; they differ only in the pinned release tag.
- `scripts/installer-staging-docs.test.mjs` replaces the six per-page suites, checks the page against both installer copies and the landing commands, and fails if a second `docs/installer-stag*` or `docs/installer-temp*` page appears.

### CI

- Check `INTEGRATION.md` and the repository's Markdown fence balance offline in the Lint job.

### CI

- Check the internal notes' relative file links offline on every regular CI run.

### CI

- Use local Supabase database ports below the default Linux ephemeral range to avoid port collisions during nightly migration validation.

### Changed (`phantom_capability` and `phantom_do` no longer walk the project)

- The MCP `phantom_capability` and `phantom_do` tools return only a workspace fingerprint, but each call walked the whole project tree and read and parsed every dotenv file in it to compute that fingerprint. They now hash the canonical root path directly, giving the same fingerprint. On this repository each call drops from about 11 ms to 0.3 ms, and the saving grows with the size of the project. A malformed nested dotenv no longer makes either tool fail; `phantom_setup_workspace`, which needs the full inspection, still refuses one.

### Changed (`phantom doctor` sheds unreachable vault-opening code)

- `phantom doctor` never opened a vault backend, but carried four dead branches that did. They are removed; output is unchanged and a test now guards that `doctor.rs` has no `try_create_vault` call.

### Fixed (no Keychain dialogs from the MCP server or agent-run CLI)

- The `phantom` CLI and the MCP server now turn Keychain UI off when the process starts without a terminal, so the cloud sign-in token and lease-key reads (for example `phantom_cloud_status` in a fresh MCP server) fail fast instead of raising a Keychain password dialog. A terminal, `PHANTOM_KEYCHAIN_INTERACTIVE=1` and `PHANTOM_KEYCHAIN_NONINTERACTIVE=1` work as before.
- The repository guard against direct Keychain reads now also catches `security dump-keychain -d` (and flag groups such as `-rd`), while metadata-only `dump-keychain` stays allowed.

### Fixed (quickstart release documentation)

- Identify v0.8.11 in each platform quickstart and test its installer URL and checksum against the verified release fixtures.

### Removed (unused compatibility code)

- `phantom_core::secret_detector`; use `phantom_core::redact`, which it
  re-exported. Nothing in Phantom imported the facade.

### Removed (inactive governed-execution crates)

- Deleted `phantom-secrets-evidence`: a self-described inactive foundation
  intentionally disconnected from execution, with no workspace crate,
  command, test, or document depending on it. It leaves the workspace, the
  crates.io publication order, and the release workflow's publish list.

### Removed (inactive governed-execution crates)

- Deleted `phantom-secrets-session`: a self-described inactive foundation
  whose production factory refused construction, with no workspace crate,
  command, test, or document depending on it. It leaves the workspace, the
  crates.io publication order, and the release workflow's publish list.

### Removed (unused library surface)

- `phantom-secrets-core`: `RotationSource` and `RotationProvider::rotation_source`.
  No command, MCP tool or audit event read the value; only unit tests did.
- `phantom-secrets-core`: `BrowserOpener::is_available`, which no consent
  engine called.
- `phantom-secrets-vault`: `VaultBackend::store_with_expiry` and its file and
  keychain overrides. No command or MCP tool called it; lifecycle metadata is
  written through the compare-and-swap methods.
- `docs/og-render.html`, a one-off social-image render page nothing linked to.

### Fixed (release-state docs and package docs keep the current verified receipt)

- Corrected stale public release facts in `docs/public-fact-sheet.md`, `mcp-registry/README.md`, and `docs/index.html`: they now point at the verified `v0.8.11` GitHub receipt from 2026-11-16, the bound source commit `2c93e578d8d1a8097b32c1cd89292e339681b77c`, workflow `43947823026`, and the last observed Homebrew formula version `v0.8.13`.
- Restored Gemini CLI to the supported-client list in `docs/public-fact-sheet.md`, matching the current `phantom setup --client gemini` surface.
- `scripts/check-docs-distribution.mjs` and `scripts/docs-distribution.test.mjs` now pin those release facts so future doc edits fail fast if the fact sheet, MCP registry README, or static site drift again.

### Fixed (README documents the global `--debug` flag)

- The README Command Reference now lists the global flags (`--verbose`, `--debug`, `--quiet`, `--json`) and says `--debug` adds anyhow's numbered causes and a stack backtrace to a failure, matching `phantom --help`. `--debug` shipped in v0.8.25 but no user doc mentioned it.

### Fixed (`phantom vault gc` retires duplicate copies of live checkouts)

- `phantom vault doctor` now reports superseded namespaces: older copies of a checkout that still exists (its legacy 16-hex namespace, or a linked worktree's own namespace from before worktrees shared their main checkout's). They were counted as live, so `gc` could never remove them.
- `phantom vault gc --include-superseded` retires a superseded namespace only when every secret name it holds is also in the current shared namespace, and retires plaintext (v0.2) items that sit beside their hashed entry. The entry Phantom reads is never a target. `--names-file` lists secret names (never values) for matching hashed items.
- `--manifest` rows now carry an outcome (`pending`, then `deleted` or `failed`), so a failed delete no longer reads as a deletion.
- Linked worktrees created with `git worktree add --relative-paths` now resolve their relative back-pointer from the git admin directory and share their main checkout's namespace instead of keeping their own.

### Fixed (vault)

- A scan confined to a linked worktree recognizes its owner's legacy vault namespace. Both the preview and apply forms of `vault gc --include-unmapped` report an error if a directory or entry in the scan could not be read.
- Agent access to the macOS vault and cloud credential store now stops before a Keychain lookup if Phantom cannot disable password dialogs.

## [0.8.25] - 2026-12-17

### Breaking changes and migration

No breaking changes since v0.8.24 for the `phantom` CLI or MCP server. Existing installations require no migration. Rust library consumers of the `phantom-secrets-*` crates should check the Removed sections below: public helpers that nothing in the workspace called were removed.

### Changed (refused confirmations and upgrade/export failures name the retry)

- Every trusted-terminal challenge mismatch (`phantom remove`, `reveal`, `copy`, `rotate`, `sync`, `pull`, `expiry set`, `validate --check-all`, `validate schedule`, `env use`, `env copy`, `vault migrate-linux`, `cloud`, `team`, `audit` effects, `export`/`import` transfers, `login`, `logout`, `open`, `mcp-approve`, `upgrade`, `workspace apply`, and the external pre-commit hook authorization) now names the exact command to re-run instead of ending at "did not match". A single shared `challenge_retry` helper renders the retry sentence.
- `phantom upgrade` GitHub-release lookup failures say the network/proxy check to run and list the releases page; unsupported updater status, an unsafe or replaced install target, and mid-inspection binary drift name the checksum-verified reinstall path.
- `phantom export` refusal messages — a passphrase mismatch, an absolute or `..` output path, a missing parent directory, a symlink component, and an existing backup target — each name the fix (`mkdir -p`, a different `--output` path, or moving the existing file aside).
- `phantom workspace apply` headless, wrong-workspace, and already-terminal refusals name the exact recovery command; `phantom grant revoke <unknown>` points at `phantom grant list`; `phantom leaks` config failures point at `phantom doctor`; `phantom check --staged` git-inspection failures point at `git status`; `phantom stop` legacy-state refusals describe the manual `.phantom.pid` repair; `phantom mcp-approve` unknown/used nonces point at generating a fresh nonce.

### Changed (common errors name the cause and the exact command to fix it)

- Missing project config, unparseable `.phantom.toml` or `.env`, a missing or already-existing secret, an expired Phantom Cloud login, a sync version conflict, a plan-gated command, and Phantom Cloud HTTP failures (rate limit, server fault, client failure) now say what happened and the next command to run (`phantom init`, `phantom list`, `phantom add NAME --stdin`, `phantom login`, `phantom cloud pull`, `phantom doctor`). Messages never echo response bodies or values.
- Removed the unused `PhantomError::ProxyError` variant.

### Changed (workspace, vault, and keychain errors name the fix; stack traces move behind `--debug`)

- Every `phantom workspace plan|apply|status` failure (bad root, unreadable path, plan drift after approval, unsafe target, participant failure, incomplete or drifted rollback, invalid or mismatched recovery journal, unsupported platform) now says what happened, why nothing or only part was applied, and the exact command to run next (`phantom workspace plan`, `phantom workspace apply`, `phantom doctor`).
- OS credential-store refusals (keychain probe, index read/write, secret store/retrieve/delete/restore, project locks, app-data directory) now end with the fix: unlock the OS credential store and retry — a non-interactive agent cannot answer a keychain prompt — or set `PHANTOM_VAULT_PASSPHRASE` on headless Linux/CI to use the encrypted-file vault.
- An invalid `project_id` for the encrypted-file vault or proxy locking now states the accepted shape and where to fix it (`.phantom.toml` or `phantom init`).
- Added a global `--debug` flag: the default `Error:`/`Caused by:` output stays unchanged, while `--debug` enables verbose logging and prints anyhow's numbered causes plus a stack backtrace. `--debug` after `--` still belongs to the wrapped command.

### Fixed

- `phantom agent doctor` (human view) now prints the documented readiness labels (`unsafe`, `team-ready`, `compliance-ready`) and lowercase risk levels, matching `--json` and the README, instead of Rust variant names such as `ComplianceReady`.

### Fixed (`phantom audit export-range` and `phantom audit report` refuse a symlinked audit log)

- `phantom audit export-range`, `phantom audit report` and the MCP audit export and compliance report tools no longer read through a symlinked `~/.phantom/audit.log` or report a dangling one as an empty history. They fail with a next step, as `audit show`, `stats` and `analytics` already did.

### Changed (`phantom check --staged` scans one patch)

- `phantom check --staged` now reads the added lines of every staged path from a single `git diff` instead of spawning one per file, so large commits scan faster. If the patch sections do not line up with the staged listing, it falls back to scanning each file on its own, so coverage never depends on the pairing and a finding is always reported under the right path.

### CI

- Pull requests and merge-queue runs reuse compiled Rust dependencies from the main branch’s nightly Linux build.

### CI (CLI contract tests)

- Added end-to-end tests that pin the user-facing contracts of `phantom expiry enforce` / `phantom secrets-expiring-soon` (exit status, urgency order, `--days` window, `--fail-closed`, headless `expiry set` refusal), `phantom wrap` / `phantom unwrap` (byte-exact round trip, `--only` / `--skip`, shell command lines, user-owned `:raw` scripts, refusal without writes), and `phantom upgrade` (`--force` refusal and owner routing for unknown, Cargo, and Homebrew installs without network access).

### Changed (one copy of the SHA-256 hex, constant-time compare and home lookup helpers)

- `phantom_core::digest::sha256_hex` replaces four private helpers
  (`setup_backup::sha256_hex`, `pull::sha256_bytes`, `export_cmd::digest_bytes`
  and the workspace `digest_hex`) and the inline `hex::encode(Sha256::digest(..))`
  call sites in the CLI, MCP server, vault and workspace crates. Every digest
  is byte-for-byte the same.
- `phantom_core::digest::constant_time_eq` replaces three private copies in the
  MCP approval store, the MCP server and the workspace setup transaction.
- `phantom audit alerts`, `phantom audit report --save` and the
  `phantom_audit_alerts` MCP tool resolve the home directory through
  `phantom_core::home::home_dir`, the same resolver that writes
  `~/.phantom/leak-alerts.jsonl`, instead of reading `HOME`/`USERPROFILE`
  themselves. A relative or empty `HOME` is now skipped rather than used as a
  path relative to the current directory.

### Changed (internal: one dotenvx detector and one runnable-file check)

- `phantom import` now refuses a dotenvx-encrypted `.env` through the same
  header-gated detector `phantom init` and MCP already use, instead of a
  second copy of it. The refusal message and behavior are unchanged.
- The `phantom-mcp` binary lookup in `phantom setup` and the agent MCP
  command check share one `phantom_core::fs::is_runnable_file` helper.

### Changed (one copy of the env-name, config-presence, constant-time and state-dir helpers)

- `phantom_core::dotenv::is_canonical_env_name` is now the only
  `[A-Za-z_][A-Za-z0-9_]*` check; it replaces inline copies in the importer
  name refusal, `phantom add`/`copy`/`remove`/`validate`, the managed-remove
  plan, and the MCP name and approval-digest validators. Refusals and bounds
  are unchanged.
- `phantom_core::config::{ConfigPresence, config_presence, CONFIG_NOT_REGULAR}`
  is now the only `.phantom.toml` shape classifier and refusal text, shared by
  the CLI readers, the MCP server, and workspace discovery (re-exported through
  `cli::util`). The same text refuses a symlinked or non-regular config
  everywhere.
- `phantom_core::digest::constant_time_eq` now also serves the proxy session
  token check, so the `subtle` crate is no longer a proxy dependency. The byte
  compare stays constant-time with the same length-first result.
- `phantom_core::home::phantom_dir` is the one `~/.phantom` base for the
  validation report and scheduler state paths.

### Changed (one UTC timestamp formatter)

- Four hand-rolled copies of the Unix-seconds to `YYYY-MM-DDTHH:MM:SSZ` conversion (MCP server, leak alerts, posture history, `phantom audit` display) now call `phantom_core::analytics::unix_to_iso8601`. Output is unchanged. Removed the public `phantom_core::posture::rfc3339_utc`.

### Changed (one shared no-follow file open and identity check)

- `phantom import` (encrypted backup and `--from` sources) and the core importer reader each carried their own Unix, Windows and fallback copies of "open without following a link, refuse a non-regular file, confirm the path still names the same file after the read". Both now call `phantom_core::fs::open_nofollow`, `handle_is_plain_file` and `reopened_is_same_file`. Refusal messages are unchanged.
- The five private copies of the Windows `GetFileInformationByHandle` wrapper (core `fs`, anchored files, importers, CLI import, proxy lock) are one `phantom_core::fs::windows_file_information`. On Windows a failure of that call now reports the OS error without the extra "failed for encrypted backup" / "failed for competitor import" line.

### Changed (one copy of the query-URL, terminal-check and nonce helpers)

- The consent engines for PKCE, Supabase, Stripe, Vercel and Sentry build
  their browser URLs through one `issuance::build_query_url` instead of four
  private copies of the same percent-encoder and query builder.
- CLI commands that require an attached terminal share
  `util::terminals_attached`, and the typed-challenge commands share
  `util::fresh_confirmation_nonce`. Refusal messages, challenges and prompts
  are unchanged.

### Changed (one shared Unix clock)

- The 20 private copies of "current Unix seconds" across the core, vault, proxy and CLI crates now call a single `phantom_core::clock::now_unix`. No behavior change.

### Changed (contributor hygiene and local dev loop)

- Removed stale committed `.bridge-evidence/` fleet triage notes, added `/.bridge-evidence/` to `.gitignore`, and dropped it from the root-files table in `CONTRIBUTING.md`.
- Updated `GEMINI.md` to match the pinned Rust `1.95.0` toolchain and the contributor pre-push/docs-drift checklist, guarded by `scripts/agent-entry-points-pre-push.test.mjs`.
- Updated `.github/ISSUE_TEMPLATE/feature_request.yml` to list Gemini CLI among supported setup clients and place confirmation checkboxes at the end of the form, guarded by `scripts/issue-templates.test.mjs`.
- Fixed `scripts/installer-download-interrupt.test.mjs` and `scripts/test-sleep-budget.test.mjs` so `scripts/fast-check.sh` passes on a clean checkout and the interrupt suite runs without multi-second fixed sleeps.
- Added `scripts/repo-hygiene-and-license.test.mjs` to enforce MIT `LICENSE` consistency across workspace crates, npm packages, and `CITATION.cff`, and reject tracked scratch notes or build outputs.

### Changed (contributor docs, root hygiene, and issue templates)

- Updated `CONTRIBUTING.md` and `scripts/ci/affected-filterset.sh` to match `.github/workflows/ci.yml`: documented `Affected tests` (`affected-tests`) and `scripts/ci/fork-pr-cache.test.mjs` in the local pull-request job table, noted non-blocking `install smoke (linux)` and OS `Gate` checks, and added `GEMINI.md` to the root-files table.
- Removed the inactive root `CODEOWNERS` duplicate of `.github/CODEOWNERS`, moved root `DESIGN-connector-packs.md` and `DESIGN-onboarding-wizard.md` proposals under `docs/design/`, and updated `.gitignore` to ignore `.venv/`, `__pycache__/`, and `*.py[cod]`.
- Made `source_identity` optional in `.github/ISSUE_TEMPLATE/bug_report.yml` (matching its "if applicable" label), clarified `.github/PULL_REQUEST_TEMPLATE.md`, and expanded `scripts/repo-hygiene-and-license.test.mjs` and `scripts/issue-templates.test.mjs` to guard PR-job parity, root hygiene, license consistency, and templates.

### Fixed (hermetic `phantom check --staged` git tests)

- Isolated git test helpers in `crates/phantom-cli/src/commands/check.rs` and `crates/phantom-cli/tests/check_test.rs` with `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=""` so `cargo test` passes even when a contributor's global gitignore ignores `.env*` files or global git config enables commit signing.

### Removed (orphan files and tests that never ran)

- Twenty test files that no CI job, Makefile target, glob, or npm script
  ever invoked — eighteen `scripts/*.test.mjs` outside `scripts/ci/`
  (including the 280-line `scripts/release/lint-changelog.test.mjs` and
  the 254-line `scripts/resolve-merge-conflicts.test.mjs`) plus
  `scripts/cli-fragments.test.py` and `scripts/deny-policy.test.py`.
  They provided zero executable coverage; the globbed `scripts/ci/*.test.mjs`
  suite and every CI-enumerated test path is untouched.
- The leftover 1-line `crates/phantom-proxy/src/body_scope.rs` orphan —
  its module was already unwired; this completes that removal.
- `LeakCorrelationEngine::active_incidents` and
  `LeakCorrelationEngine::uncorrelated_incidents`, convenience wrappers that
  only tests invoked. Production and tests both use the single-scan
  `incident_view`, which returns the same two lists. The test-exercised
  internals (`active_incidents_in`, `uncorrelated_incidents_in`,
  `scan_audit_log`, `AuditLeakScan`) are now private to the module.

### Removed (unused exports exercised only by tests)

- `precommit_hook::install` / `install_with_authorization`, the legacy
  one-shot hook installer: every caller was a test; production uses the
  two-phase `prepare_install_plan` + `commit_prepared_install` transaction.
- `mcp_approval::compute_approval_token` and
  `mcp_approval::load_or_create_approval_key`, public wrappers around the
  locked internal paths that only tests invoked.
- `dotenv::DotenvFile::public_key_entries`,
  `crypto_registry::by_blob_alg_id`,
  `fs::anchored::TrustedAnchor::ensure_private_directory`,
  `issuance::IssuanceOutcome::vaulted_names`,
  `issuance::sentry::unpack_seed`, `rotation_provider::BatchRotationItem::is_vendor`,
  `rotation_strategy::RotationEnforcementStatus::is_blocked`, and the
  `#[cfg(test)]` `init::hooks::install_precommit_hook` helper — none had a
  non-test consumer. Tests now exercise the production call paths directly.

### Removed (unwired modules and legacy APIs exercised only by tests)

- `posture` history store (`phantom_core::posture`) and its four test files —
  added as a foundation but never wired into any command, report, or MCP tool.
- `AdaptiveResponseScrubber` / `AdaptiveScrubHit` and the
  `ContextualLeakProfileStore` / `LeakPathObservation` / `RequestContext` /
  JSON-path helpers in `phantom_core::leak_correlation` behind it — a dormant
  adaptive-scrubbing feature whose only callers were its own tests. Response
  scrubbing continues through the bounded streaming path
  (`scrub_stream_chunk` / `finish_stream`) and `scrub_buffered`.
- Legacy streaming-carry wrappers `ResponseScrubber::scrub_chunk`,
  `flush_carry`, `from_legacy_carry`, `into_legacy_carry`, and `overlap_len`,
  superseded by the typed `StreamingScrubState` API the server uses.
- `body_scope` (`phantom_proxy::body_scope`), a deprecated no-op compat module
  kept only for its own edge-case tests.
- `cfg(test)`-only `env list/new/use/copy` machinery in the CLI's `env_scope`
  command module plus the dead dispatch rows; `phantom env` output is
  unchanged. Superseded `env_scope::write_active_env` /
  `known_envs_from_keys` in phantom-core (production uses
  `write_active_env_if_unchanged`).
- `DotenvFile::parse_file` (production parses via `parse_str` after its own
  regular-file check), `Interceptor::analyze_status_line`,
  `run_validation_pipeline_parallel` (the sequential pipeline already runs
  jobs in parallel), the test-only report accessors `invalid_entries` /
  `unreachable_entries` / `not_checked_entries`, and
  `rotation_strategy::compute_new_expires_at`.
- The unused `tracing` dependency of phantom-core.

### Removed (device authorization docs)

- Folded 13 overlapping device-code docs into `docs/device-code-format.md` (format, copy, storage) and `docs/device-code-ui.md` (page states, failures, manual review). The tests that pinned the old pages now check the two remaining pages, and a new check fails if a third `docs/device-*` page is added.

### Changed (docs: design notes in one place, every guide's commands checked)

- The historical issuance contract (`ISSUANCE_CONTRACT.md`) and the two unimplemented design proposals moved into `docs/design/` with the other design notes.
- The stale GitHub Actions example workflow (pinned to v0.7.5) was removed; `integrations/github-actions/README.md` now points to the maintained `examples/github-actions` leak gate.
- An in-process test now checks every `phantom` command and flag in user-facing markdown (root guides, `docs/`, llms files, example, integration and npm READMEs), not only the README.

### Fixed (installer docs cite current code)

- Most `scripts/install.sh` line links in the installer docs pointed at the
  wrong code; for example, "stage creation" pointed at OS detection. Those docs
  now link to `docs/installer-copy-source-map.md`, the one test-checked line
  map, and `scripts/installer-copy-source-map.test.mjs` fails if another doc
  cites installer line numbers again.
- The QuickStart citations in `docs/installer-temp-environment.md` are now
  checked against each platform's command array, not just a non-empty range.
- `scripts/internal-notes-fences.test.mjs` no longer crashes with `EISDIR` on
  the `apps/web/src/app/changelog.md/` route directory.

### Removed

- `docs/public-installer-staging-flow.md` and
  `docs/public-installer-staging-questions.md`, which repeated
  `docs/installer-staging.md` (it covers both identical installer copies) and
  the staging error map.

### Fixed (installer PATH docs describe the real rollback)

- Four installer docs said a failed post-move check leaves the startup file
  replaced. In fact `add_to_user_path` restores an existing file from its
  snapshot, deletes a file it created, and removes the snapshot only after the
  check passes. `docs/installer-path-update-steps.md` now says so, adds the
  line-continuation guard and the stale-marker limit, and
  `scripts/installer-path-update-steps.test.mjs` ties the rollback wording to
  the installer source.

### Removed

- `docs/installer-path-update-flow.md`, `installer-path-update-reference.md`,
  `installer-path-update-questions.md`, `installer-path-review.md` and
  `installer-temp-failure-reference.md`, which repeated (and contradicted)
  `docs/installer-path-update-steps.md`. A test now fails if another
  installer PATH page is added.

### Fixed (distribution channel versions in docs)

- README, `llms.txt`, `docs/llms.txt`, `docs/getting-started.md`, `docs/agent-quickstart.md`, `docs/mcp-secrets-manager.md`, `docs/protect-api-keys-from-ai-coding-agents.md`, `docs/troubleshooting.md`, `mcp-registry/README.md`, and `AGENTS.md` now record the Homebrew formula at `v0.8.13` (observed 2026-12-16) instead of presenting the older `v0.7.9` formula as current.
- `docs/distribution-status.md` gained a dated 2026-12-16 observation: newest GitHub release `v0.8.24`, npm `latest` `0.8.24` for both packages; the `v0.8.11` entry remains the last fully verified receipt.
- `docs/multi-project-keys.md` correctly says named environment scopes are exposed only through `phantom list --scope ENV` filtering in current releases.

### Fixed (help and README quick start)

- `phantom --help` quick start now lists `gemini` among the `setup --client` targets.
- The README command reference documents `--dry-run` for single-project `phantom init` and for `phantom add`, and names `phantom-secrets-core` as the crate that carries the `pq-hybrid` feature.

### Changed (faster `phantom doctor`)

- `phantom doctor` now starts the OS-keychain login probe and the read-only pre-commit hook inspection on background threads while the file checks run, instead of running them one after another. The report text, order and exit codes are unchanged; `doctor --fix` keeps its strictly sequential repair order.

### Changed (more errors say what to run next)

- `phantom exec` refusals for `secret://` launcher references and `--refs-only`, vault read failures, `phantom check --staged` git failures, `phantom pull --from` with an unknown provider, and `phantom upgrade` refusals (cancelled challenge, plan changed, release assets missing, install target not writable, no releases found) now end with the exact command or form to use. Messages never include values.

### Changed (actionable error messages)

- Fifteen more refusals now say what happened and the exact next step: `phantom export` (passphrase mismatch, passphrase-file symlink/size/format, destination outside the project, missing or non-directory parent, existing or symlinked target), `phantom pull` (missing token, provider failure, empty result), `phantom login`/`logout`/`reveal`/`team`/`cloud` (mismatched typed confirmation) and `phantom exec` with no command.

### Changed (more errors name the cause and the exact command to fix it)

- File-system failures (`IO error`) now say what to do for a missing path, a permission problem, a full disk or a read-only file system; Phantom Cloud sign-in failures point to `phantom login`.
- Init and copy transaction failures (preflight, concurrent change, commit, incomplete rollback) say whether anything changed and what to run next.
- Every `phantom audit` read, open and verify failure shares one message with the retry command; an unresolvable home directory says to set `HOME`; a failed report save names `~/.phantom/reports`.

### Changed (managed-dotenv, import and setup errors say how to fix them)

- The four managed-dotenv refusals (configured file missing, no phantom tokens
  in a protected file, several token-bearing files, none found) now come from
  one place in `phantom-core` instead of four copies. `phantom exec`/`start`,
  `phantom env`, `phantom rotate` and the MCP server give the same reason and
  the exact `phantom init --from <file>` command, and name the file by its
  basename instead of an absolute path.
- MCP returns these refusals, and an invalid `dotenv_path`, as `-32600` (a
  project state you fix) instead of `-32603` (a server fault).
- A symlinked dotenv or `.gitignore` refusal includes a portable command that
  replaces the link with a regular file. A non-UTF-8 `.gitignore`, an invalid
  `dotenv_path`, a file edited during `phantom doctor --fix`, `phantom agent
  setup --apply` or `phantom init`, and stale or malformed legacy
  `.phantom.pid` records each name the command to rerun.
- Malformed Doppler, Infisical and dotenvx JSON imports say nothing was
  imported and give the export command and the `phantom import` command to
  rerun. `phantom setup --client claude --replace` says to rerun without
  `--replace`.

### Changed (failure messages name the next command)

- Sixteen more CLI failures now say what happened and the exact command to run next: `rotate --shadow`/`--provider` without `--name`, `import --from` with `--passphrase-file`, `unwrap` without a package.json, `exec` with no command, `reveal` without a terminal, a mismatched reveal or `mcp-approve` confirmation, a failed clipboard copy, `leaks` policy/audit-log read failures, `upgrade` with no releases or a read-only install target, and an over-long secret name for `remove`.

### Changed (actionable errors)

- A panic now prints a two-line report naming the failure and the next step; the stack backtrace appears only with `--verbose`, even when `RUST_BACKTRACE` is set.
- Refusals from `phantom import --from`, `phantom sync --platform`, `phantom audit report --type`, `phantom setup`, `phantom add --stdin`, `phantom copy`, the `phantom init` pre-commit hook step, and `phantom leaks` / `phantom audit incidents` now say what was left unchanged and give the exact command to fix it.

### Fixed (`phantom sync --platform`)

- With `[[sync]]` targets configured, an unknown or capitalized `--platform` (for example `Vercel`) no longer silently matches no target. Phantom accepts the name case-insensitively and refuses an unknown one before it reads the vault.
- `phantom import --from` with an unknown source fails before the terminal check and before reading the file.

### Changed (one "not initialized" message, and wrap, sync, add and consent errors name the next step)

- A missing or broken `.phantom.toml` now gets the same message from every command. `phantom sync`, `watch`, `exec`, `validate`, `validate schedule`, `validate history`, `expiry set`, `env`, `rotate`, `import`, `cloud` and `team` used to carry their own copies ("Not initialized.", a bare "Failed to load .phantom.toml"); they now share the loader `phantom list` uses, so a run from a project subdirectory is told to `cd` to the project root instead of running `phantom init` again, and a config that does not parse names the fix and the TOML position.
- `phantom wrap` and `phantom unwrap` share one set of `package.json` refusals: a missing file, invalid JSON (with line and column, never content), a non-UTF-8 file, a `scripts` member that cannot be edited in place, and a file edited mid-command each say nothing was changed and name the command to rerun. A failed write is no longer reported under "no scripts were wrapped" when the file had been replaced.
- `phantom sync` with an empty vault, an unknown `--platform`, no project ID, or a `--platform` that matches no `[[sync]]` target says nothing was synced and gives the command to run.
- `phantom add` with an empty value or an invalid name, `phantom pull` without the platform token variable or with an empty provider result, `phantom import` of a backup that will not decrypt, `phantom login` when Phantom Cloud is unreachable, and a mistyped confirmation in `phantom cloud`, `team`, `sync`, `pull`, `remove` and `login` say what was left untouched and what to rerun. Messages never include values.

### Changed (project-state, lock and writer-refusal errors name the fix)

- `phantom doctor` and `phantom agent` refusals — an unreadable or non-UTF-8 `.env`, a file that changed mid-repair, an unsafe `.env.example` target, a busy project lock, and unreadable approval state — now say what happened and the exact command or file to fix (`phantom doctor`, `--dry-run`, the approval-state path).
- MCP tools report user-fixable project state as INVALID_REQUEST instead of INTERNAL_ERROR: an unresolvable project directory, an unreadable `.phantom.toml` (naming `phantom doctor`), a busy project transaction lock (naming the other writer), and unreadable managed dotenv, `package.json`, `.gitignore` or `.env.example` files each name the path to check and say to retry.
- `phantom vault gc`, `phantom init --all`, `phantom setup --undo`, `phantom mcp serve`, report-file writes and `phantom redact` input-limit refusals now name the flag to fix or the command to rerun; the vault transaction-lock path and target messages say whether to wait for the other writer or check directory permissions.

### Changed (vault unlock, proxy start/stop and staged-check errors name the next step)

- An encrypted-file vault that will not decrypt now names its path and says to set `PHANTOM_VAULT_PASSPHRASE` to the passphrase the secrets were stored with, or, if that passphrase is right, to move the damaged file aside and restore from `phantom import FILE` or `phantom cloud pull`. A missing, empty or unreadable stored fallback passphrase says the same, and the keychain-fallback failure no longer prints two `Vault error:` prefixes.
- Vault lock failures name the directory to check; data from a newer Phantom (vault, team blob or key share) points to `phantom upgrade --check-only`.
- `phantom start` with nothing to proxy, `phantom stop` outside a terminal or with no legacy state, and `phantom check --staged` git or non-UTF-8 failures now say what to run next and name the staged file.

### Changed (`phantom exec` reads its protected keys in one vault round trip)

- `phantom exec` now reads all of a project's protected keys with one vault lock and unlock instead of one per key. On the encrypted-file vault, reading 40 keys dropped from about 197 ms to about 3 ms in a debug build.

### Changed (encrypted-file vault listing)

- `phantom list` and other inventory reads on an encrypted-file vault now take one lock and decrypt the vault once, instead of once per secret, and always show one consistent snapshot.

### CI (test isolation and deterministic fixtures)

- Isolated test `git` fixture commands from host `GIT_CONFIG_GLOBAL`, system gitconfig, and inherited `GIT_DIR` / `GIT_WORK_TREE` / `GIT_COMMON_DIR` so global `core.excludesfile` or `core.hooksPath` settings cannot break staged-dotenv or hook-repair tests.
- Gave the isolated `mcp_approve` lock-order child process its own temporary `HOME` and serialized its spawn under `PROCESS_ENV_LOCK` so it cannot inherit another parallel test's ephemeral `TempDir`.
- Replaced file-local env mutexes, panic-unsafe env restores, a leaked `remove_var("HOME")`, an unguarded `GIT_DIR` mutation in `linked_checkout`, and coarse `temp_dir` paths with `PROCESS_ENV_LOCK`-backed `ScopedEnv` guards and `tempfile::tempdir()`.
- Anchored leak-correlation, hotspot-baseline, and alert-deduplication tests away from wall-clock hour/day boundaries, added `.no_proxy()` to the TLS ClientHello loopback test, and widened the tight `descendant_drain_bounded` and npm-mcp heartbeat timing margins without adding retries.

### Fixed (`.gitignore` saved by Windows editors is read the way Git reads it)

- `phantom doctor`, `phantom agent` and the MCP status tools no longer report `.env` as unignored when `.gitignore` starts with a UTF-8 byte order mark, ends its last line with a bare CR, or uses repeated `**/` prefixes such as `**/**/.env`. Git ignores the file in all three cases, so doctor stopped offering to append a duplicate rule. A line with two CRs still counts as not covered, matching Git.

### Changed (pre-commit hook lookup runs git once)

- Finding the effective pre-commit hook now takes one `git rev-parse` call instead of three. That lookup runs in `phantom doctor`, `phantom agent status`, `phantom init`, the MCP status and doctor tools, and hook installs. In a git repository `phantom doctor` drops from about 32 ms to about 13 ms (macOS, release build). The rules are unchanged: a hook path that holds a line break, is not UTF-8, or contains `..` is still refused, and a lookup that fails inside a work tree is still reported as an error rather than as "not a git repository".

### CI (offline installer coverage)

- Verify that the Unix installer updates the existing fish config through a symlink into a directory with spaces and leaves split path fragments untouched.

### CI (offline installer coverage)

- Test that the default Unix installer preserves a staging path with spaces and removes it after a successful offline install.

### Changed (macOS launch no longer loads AppKit)
- `phantom reveal --copy` and its delayed clear now use the system `pbcopy`/`pbpaste` on macOS instead of the `arboard` crate, so the macOS binary no longer links AppKit, CoreGraphics and Foundation. Other platforms still use `arboard`.

### Changed (MCP vault reuse and `phantom agent status` probe)

- The MCP server keeps one vault backend handle per project for the length of a session, so the encrypted-file vault derives its key once instead of once per tool call. Every operation still re-locks and re-reads the current ciphertext, so writes from another process and a stale passphrase surface the same as on a fresh open.
- `phantom agent status` and the MCP agent readiness report open the vault only after every dotenv file has parsed, and no longer run a throwaway first pass. A malformed dotenv reports its parse finding without spending a vault unlock.

### CI

- Run the Linux offline installer suite in parallel with Rust coverage during full CI and run each Linux installer check once per workflow.
- Remove the unused standalone docs-command job. The full Rust matrix already runs the docs-command test.

### Changed (proxy refusals say who refused and what to do next)

- Every error the local proxy generates itself (missing session token, unknown route, oversized or slow request body, capacity limits, upstream connection failures, oversized or compressed upstream responses) now returns the same JSON shape: a stable `error`, `"source": "phantom-proxy"` so agents can tell a Phantom refusal from a provider error, and a `hint` with the next step. Existing `error` strings are unchanged.

### Changed (proxy response scrubbing costs less per request)

- The proxy builds its response scrubber once per `phantom exec` or `phantom start` session and shares it across requests, instead of copying every session secret and rebuilding the match filters on each request. A Basic-auth route still gets its own scrubber for the encoded value it sent.
- Checking a response header against the session's secrets no longer builds a substring searcher per header and secret, and a secret longer than the header is skipped outright. With 20 session secrets, scrubbing 14 clean response headers dropped from about 72 µs to about 8 µs, and a proxied loopback request from about 490 µs to about 220 µs (macOS, release build). The cost used to grow with the number of secrets: at 100 secrets the same request dropped from about 1.7 ms to about 0.3 ms.
- Provider key formats are located by their full prefix instead of its first byte, and bodies that are not UTF-8 use the same substring search as text. Scrubbing a clean 1 MB JSON body dropped from about 8.6 ms to about 3.6 ms. What is redacted, and how it is reported, is unchanged.

### Changed (streamed responses scrub clean bytes about 8x faster)

- The streaming response scrubber now forwards runs of bytes that cannot begin a managed value or a known credential prefix without running the per-byte matchers. Clean 8 MiB streamed bodies went from about 6 MiB/s to about 49 MiB/s. Redaction output is unchanged at every chunk size.

### CI (npm republish for an existing release tag)

- `release.yml` gained a `workflow_dispatch` recovery job, `npm-republish`, that runs from protected `main` for a tag whose GitHub Release is already published but whose npm publish was refused. It binds the tag's full CI evidence and publishes the missing packages in the `release` environment, using `main`'s qualifier while reading package bytes and policy from the tag. `qualify-full-ci.mjs` now judges npm qualification by the tag policy.

### Removed (unused library surface)

- `phantom_core::account_ops::{default_kill_path, default_ledger_path}` and
  `AccountOps::with_default_paths`, which nothing called. Callers pass the KILL
  and ledger paths to `AccountOps::new`.
- `examples/q8-status-fixtures.json`, an unreferenced status fixture.

### Removed (unused web helper)

- Removed `findCommercialOffering` from the web app's commercial-offerings module. Nothing in the site called it; only its own test did.

### Removed (dead `Interceptor` compatibility stubs)

- `phantom_proxy::Interceptor` no longer carries the always-inert
  `replace_in_str`, `replace_in_bytes`, `replace_in_str_for_secret`,
  `replace_in_bytes_for_secret`, `format_header_value`, `resolve` and
  `contains_phantom_token` methods, or the unused
  `to_response_scrubber_with_injected`. Client-supplied `phm_` tokens were
  never substituted; behavior is unchanged.

### Removed (unused proxy interceptor state)

- Removed `Interceptor::contains_phantom_token_for_secret` (always `false`) and the token-ownership map that only it read. Constructors keep their signatures.

### Removed (dead script helper)

- Remove the unused `scripts/lib/unmerged-paths.mjs` helper, which nothing imported.

### Removed (broker protocol)

- Removed the unused internal credential-bearing grant wire types.

### Removed (unused library surface)

- `phantom_vault::lease_key`, the lease store key provisioning library that
  had no callers, along with its keychain helper and its `libc` dependency.
  It is still in git history if lease issuance ever ships.
- `phantom_core::teams_vault::revoke_member` and `RotateOutcome::revoked_user`.
  `phantom team revoke` already refuses before it touches credentials or the
  network, and does not call this function.
- `phantom_core::workspace_request::complete_request` and `fail_request`.
  Applied requests finish only through `complete_request_with_receipt`, which
  records evidence, and nothing marked a request failed.
- `phantom_core::crypto_registry::by_wire_label`, which only a test used.

### Removed (vault shadow metadata)

- Removed the unused `phantom_vault::shadowing` module. The `--shadow` and `--promote` rotation paths stay hard denials and never read or wrote it.

### Fixed

- `phantom check --staged` includes added content that resembles a Git patch header.
- `phantom exec` reports the original batch vault failure and stops before launching the child. Only a missing entry in the default environment triggers a lookup under the legacy name.
- Proxy session and approval checks use the shared `subtle` constant-time byte comparison.
- Debug output redacts Phantom mappings, including mappings in token maps. Generation test failures report the failed condition without printing dotenv contents.
- Vault lock errors display the directory separately from the Unix permissions command, so the command works with spaces in directory names.

### Changed (strictly typed web stars module)

- Consolidated `apps/web/src/lib/stars.ts` and `apps/web/src/lib/stars-core.js` into a single `// @ts-check` module (`apps/web/src/lib/stars.js`), replacing all 18 unchecked `as` casts with verified JSDoc types and runtime boundary guards, fixing `EcosystemConfig.repos` to allow `null` for `"all-public"`, and removing dead `chartPoints`.

### Fixed (team vault push never sends a null version)

- `phantom_core::teams::push_team_vault` with `expected_version: None` now sends `0`, the server's create-only version, instead of `null`, which Phantom Cloud rejects with HTTP 400. `phantom team vault-push` and the MCP tool already passed a version and are unchanged.

### Changed (validation status reads)

- `phantom fleet-status`, `phantom doctor`, `phantom validate --watch` and the MCP validation batch now read stored validation results once per run instead of once per secret. On an encrypted-file vault with 50 secrets that read dropped from about 22 ms to under 0.5 ms.

### Fixed

- Vault cleanup tracks shared namespaces by their owning checkout and retains older namespaces while their linked worktrees exist. An unreadable checkout or failed keychain inventory stops cleanup. Entries with incomplete identifiers or unrecognized index accounts are kept.
- Failed-payment invoices use the subscription ID from the invoice parent when the legacy field lacks a usable ID.
- Release verification reports both the tagged commit and the observed protected branch tip.

### Changed (faster encrypted-file vault writes)

- An encrypted-file vault write now keeps the key it derived, so the next read or write on the same handle no longer repeats the 64 MiB Argon2id derivation. `phantom init` on a 40-secret project drops from about 16 s to about 6 s. The on-disk format, salt-per-write and KDF parameters are unchanged.

### CI

- Take CLI refusal test snapshots after the harness prepares Windows AppData directories so fixture creation does not count as a CLI write.

## [0.8.24] - 2026-12-15

Versions 0.8.14 through 0.8.23 were tagged or prepared but never published. Their changes ship in 0.8.24.

### Fixed (release tag binding tolerates main advancing)

- `verify-github-tag-binding.mjs` required protected `main` to be exactly the tagged commit, so any pull request merged while a release was building made Create Release fail. Releases v0.8.15, v0.8.17, v0.8.18, v0.8.20, v0.8.21 and v0.8.23 were lost this way. It now accepts the tag when the tagged commit is still contained in `main`, and still rejects a tag that `main` no longer contains.

### Removed (unused library helpers and dead scripts)

- Removed unused public Rust helpers and their dead tests from `phantom-core`, `phantom-vault`, and `phantom-proxy`:
  - `validation_scheduler::{spawn_scheduler, SchedulerConfig, SchedulerHandle, TickFn}` and `ValidationRunRecord::error_record`
  - `validator::{AutoRotationTriggerResult, check_and_trigger_auto_rotation, ValidationResultEntry, emit_validation_transition_event}` and `ValidationResult::{is_valid, is_invalid, is_unreachable, failure_reason}`
  - `rotation_provider::{AutoSyncOutcome, attempt_vendor_rotation, ProviderRateLimit, BatchRotationProvider}`
  - `audit_export::{AuditExporter::list_reports, parse_date_to_ts, parse_date_to_ts_end}`
  - `leak_correlation::{AuditLeakScan::audit_log_present, LeakIncidentAlerter::load_all_alerts}`
  - `dotenv::DotenvFile::write_phantomized`, `token::TokenMap::resolve_token`, `analytics::Period::cutoff_ts`, `issuance::sentry::SENTRY_ORG_TOKEN_TTL_SECS`, and scoped `teams_vault::{encrypt_secrets_to_blob, decrypt_blob_with_key}` to unit tests
  - `phantom_vault::{file_vault_fallback_dir, shadowing::shadow_dir}`
  - `phantom_proxy::{Interceptor::to_response_scrubber, Interceptor::max_secret_len, Interceptor::scrub_response_str, Interceptor::scrub_response_bytes, RateLimiter::config}`
- Deleted unreferenced `scripts/ci/first-failure.mjs` (superseded by `scripts/ci/nextest-summary.mjs`) and `scripts/supabase/assert-personal-vault-authority.mjs` (superseded by `assert-local-authority.sql` and pgTAP `personal_vault_authority.test.sql`), plus unused exports `ECOSYSTEM_BY_ID`, `installerCopies`, `expectedSelectorPatterns`, and `signingReadinessContract`.

### Removed (unused library helpers)

- Removed public helpers that nothing in the workspace called:
  `PostureLedger::default_location`, `ExportFilter::from_date_strings`,
  `ShadowedSecret::from_meta`, `StreamingScrubState::is_suppressing`,
  `AuditLeakScan::leak_event_count`, `LeakIncidentAlerter::load_recent_alerts` (use
  `scan_recent_alerts(n)?.alerts`), `SchedulerState::secs_until_next_run`,
  `mcp_approval::prune_stale_approvals`, and
  `rotation_provider::STRIPE_APP_SECRET_KEY_ENV`.
- Removed the `audit::log_batch_item_succeeded` and
  `audit::log_team_member_revoked` emitters. Batch vendor rotation and team
  member revocation are hard-denied, so neither event could be written.

### Fixed (docs name the verified `v0.8.11` release consistently)

- Install directions in `AGENTS.md`, `INTEGRATION.md`, `SECURITY.md`, the
  Cursor and getting-started guides, both `llms-full.txt` files, the site
  quickstart panel and `docs/index.html` still named `v0.8.7` next to
  `v0.8.11` download links. They now name `v0.8.11`, the verified GitHub
  release. `docs/distribution-status.md` records that release and says no
  package-channel receipt exists for it.
- The launch drafts (`docs/blog-launch.md`, `docs/blog-devto.md`) showed
  `phantom init`, `phantom exec` and `phantom sync` output the CLI does not
  print. They now show the real `Found N secret(s) to protect:` lines and
  describe the rest.

### Breaking changes and migration

No breaking changes since v0.8.11. Existing installations require no migration. Linked git worktrees now resolve to the namespace of their main checkout; secrets stored earlier under a worktree-specific namespace stay in the keychain until removed with phantom vault gc.

### Security (web dependency audit)

- Updated the phm.dev web lockfile to semver 7.8.6 (and the nested semver 6.3.2 copies), which fixes the moderate range-parsing ReDoS advisory GHSA-rfgr-cjwv-66j6 that failed the release audit.

### Security (video tooling dependencies)

- `video/` now overrides Remotion's exact pins so `semver` resolves to 6.3.2 or
  7.8.6 (GHSA-rfgr-cjwv-66j6) and `ws` to 8.23.0 or later
  (GHSA-37g9-w4hg-h9qr). This clears the failing Dependabot security update.

### Changed (`phantom open` lists every alias)

- The unknown-alias error and the top-level help for `phantom open` now name the `teams`, `repo`, and `home` synonyms alongside `team`, `github`, and `site`. The set of accepted aliases is unchanged, and arbitrary URLs, schemes, credentials, and paths are still rejected before any browser access.

### CI (secret-shape scan covers binary-flagged diffs)

- The `Secret-shape scan` diffs with `git diff --text --no-textconv`, so a path git treats as binary (a NUL byte, or `-diff` or `binary` in `.gitattributes`) is scanned from its raw blob instead of reporting `Binary files differ` and passing unscanned. Removed lines are still dropped as before.

### Added (documented CLI exit-code table)

- `phantom --help` now ends with an "Exit codes" table: 0 success, 1 command
  failed, 2 bad usage or a `--strict` finding, 3 not found, 4 refused by
  policy, 5 local service unavailable, 141 stdout reader went away. Codes 1
  and 2 keep their existing meaning; codes 3 to 5 are defined and travel
  through any error chain, and commands adopt them one at a time. The README
  gains an "Exit codes" section with the same table.

### CI (crates.io trusted publishing job)

- `release.yml` gains a `crates-publish` job that publishes the workspace
  crates through crates.io trusted publishing (short-lived OIDC token, no
  registry token secret). It runs only on release tags, after qualification,
  the build, and attestation verification, and stays a no-op until the
  repository variable `CRATES_TRUSTED_PUBLISHING` is exactly `true`.

### Fixed (yanked pin-project-lite)

- `Cargo.lock` moves `pin-project-lite` from the yanked 0.2.17 to 0.2.19 so
  `cargo deny` advisories pass again.

### Added

- Document setup for Bash, Zsh, Fish, PowerShell, and Elvish shell completion in INTEGRATION.md.

### Changed (phm.dev workbench)

- The workbench homepage checks npm and GitHub for the current stable release, shows provider resources in an orbit with a static reduced-motion view, and links to the Ashlr ecosystem and editor MCP setup.

### Added

- Test that the displayed macOS and Linux QuickStart commands clean up partial installer downloads from temporary paths containing spaces.

### Added (keychain hygiene)

- Linked git worktrees now share the machine-local project namespace of the main working tree that owns them, so one repository no longer writes one full set of keychain items per worktree. Separate clones keep separate namespaces.
- `phantom vault doctor` and `phantom vault gc` inventory Phantom keychain items by metadata only (no secret values, no prompts) and report or delete orphaned namespaces. `gc` is a dry run unless `--apply` is given and can write a manifest of deleted service names.
- Phantom disables Keychain UI for the process when it has no terminal (`PHANTOM_KEYCHAIN_NONINTERACTIVE=1` forces it), so unattended reads fail fast instead of raising password dialogs.
- A test forbids source files from shelling out to `security find-generic-password` and related commands. See `docs/vault-hygiene.md`.

## [0.8.13] - 2026-12-14

### Breaking changes and migration

No breaking changes since v0.8.11. Existing installations require no migration.

Version 0.8.12 was tagged but never published: release qualification refused it before any artifact was built. Its changes ship in 0.8.13.

### CI (macOS and Windows legs off pull requests and the merge queue)

- Pull requests and the merge queue run Ubuntu jobs only. The `Affected build (macos)` and `Affected build (windows)` jobs are removed, the `install smoke (macos)` and `install smoke (windows)` jobs run on schedule and manual dispatch only, and `Affected tests` runs on Ubuntu. The daily run still tests macOS, Linux, and Windows. `CI Gate` and its needs are unchanged.

### Changed (release qualifier matches the live full CI job inventory)

- The release qualifier now requires the install smoke and OS gate jobs of a full manual CI run, and requires Affected tests to be skipped there. Every existing required job and critical step is unchanged, and any extra, missing or renamed job still refuses the release.

### CI (affected filter reads its inputs from files)

- `scripts/ci/affected-filterset.sh` reads the changed paths (NUL-separated)
  and the Cargo metadata from temporary files instead of interpreter
  arguments, so a large diff no longer hits the argument-length limit and a
  path containing unusual characters stays one record.

### Fixed (CI install smoke)

- Allow public release smoke tests to run without a GitHub token, and stop before executing a stale binary when installation, download, checksum verification, or extraction fails.

### CI (Linux, Windows, and macOS gates)

- Pull requests and the merge queue report `Gate (linux)`, `Gate (windows)`,
  and `Gate (macos)`. Windows and macOS build and test only when the platform
  path gate selects them. Each gate passes when its jobs succeed or that gate
  skips them.
- `install smoke (linux)`, `install smoke (windows)`, and `install smoke (macos)`
  install the CLI and run `phantom --help`, `phantom init`, and
  `phantom init --empty`. The daily run also checks the latest published
  release archive. These jobs are not part of `CI Gate`.

### Security (curve25519-dalek AVX-512 advisory)

- Update `curve25519-dalek` 5.0.0 to 5.1.0 to pick up the RUSTSEC-2026-0620
  fix. The 4.1.3 copy pulled in by `crypto_box` and `ed25519-dalek` has no 4.x
  fix; it is only affected by the unstable AVX-512 backend, which Phantom does
  not enable, so `deny.toml` records a scoped ignore until those crates move to 5.x.

### CI (device polling expiration)

- Cover the full fifteen-minute device polling window and plan expiration before, at, and after the deadline using an offline fake clock.

### Changed (every agent entry point names the docs drift checks)

- `llms.txt`, `docs/llms.txt`, `docs/llms-full.txt`, `.cursorrules`,
  `.github/copilot-instructions.md`, `.devin/wiki.json`, and step 3 of
  "Contribute with an agent" in `CONTRIBUTING.md` now list the four docs
  drift checks that pull request CI skips, and tell a documentation-only
  change to run them instead of `scripts/fast-check.sh`. Before, only
  `AGENTS.md`, `CLAUDE.md`, the README, and the pull request template named
  them. `scripts/agent-entry-points-pre-push.test.mjs` now checks every entry
  point for all four commands.

### Changed (docs)

- The agent entry points (`llms.txt`, `docs/llms.txt`, `docs/llms-full.txt`,
  AGENTS.md, the README, the Copilot instructions, and the pull request
  template) now tell fork contributors to branch from and diff against
  `upstream/main`, matching the fork setup in CONTRIBUTING.md.

### Changed (every agent entry point lists the pre-push checks)

- `CLAUDE.md`, `llms.txt`, `docs/llms.txt`, `docs/llms-full.txt`, and
  `.github/copilot-instructions.md` now name the two pre-push checks from
  `CONTRIBUTING.md`: `node scripts/changelog-fold.mjs --check` and the local
  form of the required `Secret-shape scan`. Before, only `CONTRIBUTING.md` and
  `AGENTS.md` listed them, so an agent starting from another entry point could
  push a malformed fragment or a token-shaped string.

### Changed (agent entry points name the local Rust test gate)

- `.cursorrules` and `.devin/wiki.json` now tell agents that pull request CI
  does not run the Rust test suite and give the full local gate, matching the
  Copilot instructions. The README's agent section names the exact
  `cargo test` command, and `scripts/agent-entry-points-pre-push.test.mjs`
  checks that every agent entry point says the Rust tests are a local step.

### Fixed (agent quickstart covers every setup client)

- `docs/agent-quickstart.md` now gives the MCP file paths for Windsurf
  (`~/.codeium/windsurf/mcp_config.json`) and Gemini CLI
  (`~/.gemini/settings.json`), which share the JSON shape it already showed,
  links the Windsurf and Gemini CLI guides, and points to
  `phantom agent status --json` for the value-free MCP approval state.

### Changed (docs: agent key files)

- The Key files list in AGENTS.md now matches the source: command routing is
  in `crates/phantom-cli/src/dispatch.rs`, not `main.rs`, and the list adds the
  files the repository conventions name (the CLI inventory guards in `util.rs`,
  the symlink-safe dotenv reader, the importer dispatcher, the audit log, the
  proxy service routes, response scrubber, and mock test server, and the MCP
  parameter and error helpers) plus every `apps/web` API route group.

### Changed (agent instructions cover agents working from a fork)

- `AGENTS.md` has a new "Agents working for an outside contributor" section.
  Article 1 grants merge rights and names a `publish.sh` push wrapper that
  only the Ashlr fleet's own agents have; the new section tells an agent
  working from a fork to push with plain `git push`, open a pull request, and
  rely on `CI Gate` and the merge queue, with the security floor unchanged.
- "Contribute with an agent" in `CONTRIBUTING.md` now shows the push command
  and says that `publish.sh` is not part of this repository.

### Changed (agents see the same pull request gate as contributors)

- `AGENTS.md` "Build and test" now lists the locked, check-mode gate from
  `CONTRIBUTING.md` (`cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings`), the
  `scripts/fast-check.sh main` iteration loop, and the two pre-push checks
  (changelog fragment validation and the local `Secret-shape scan`), and links
  the "Contribute with an agent" path.

### Changed (docs: `PHANTOM_BLOB_FORMAT`)

- Troubleshooting now documents the previously undocumented
  `PHANTOM_BLOB_FORMAT=v2` opt-in, which makes team pushes write tagged
  blobs that older builds cannot read, and how to roll it back.

### Changed (changelog fragment rules match the validator)

- `changelog.d/README.md` now lists every rule `node scripts/changelog-fold.mjs --check` enforces (first line must be a section heading, no `#` or `##` headings, at least one bullet, no empty fragment) and shows the success and failure output.
- New `scripts/changelog-fold.test.mjs` runs the validator against throwaway roots to keep the README's section names, example, messages, and fold order in step with the script.

### Changed (changelog fragment rules)

- `changelog.d/README.md` now states that only files ending in lowercase
  `.md` are read, so a fragment saved as `512.txt` or `512.MD` is skipped
  without an error and never reaches `CHANGELOG.md`. It also states that a
  fragment name starts with a letter or digit and that a bullet needs a space
  after `-` or `*`. `scripts/changelog-fold.test.mjs` exercises each rule.

### Changed (docs: CI coverage claims)

- README, `docs/litellm.md`, `docs/phantom-with-agents.md`, `examples/README.md`, and the Temporal codec example README no longer say CI runs the Rust tests, the LiteLLM proxy tests, the example recipes, or the Temporal codec tests on every change or every push to `main`. Those run only in the daily full CI run and on manual dispatch; pull requests and the merge queue run only the fast checks.
- README now lists every file `docs_command_flags_test` reads, and CONTRIBUTING tells `apps/web` contributors to run it when they change a documented `phantom` command.

### Fixed (docs)

- The Codex, Cursor, and Windsurf guides now say that `phantom setup --client`
  refuses to overwrite a `phantom` entry that differs from what it would write,
  and that `--replace` overwrites it after writing a backup and a manifest. The
  Codex guide had said that re-running setup merges a stale entry. The guides
  also show `--dry-run`, `--undo`, and `phantom setup --status`, as the Gemini
  CLI guide already did.

### Changed (contributor checks listed by kind of change)

- Step 3 of "Contribute with an agent" in `CONTRIBUTING.md` is now a table
  that maps each kind of change (Rust source under `src/`, other code paths,
  documentation, `apps/web`) to the checks to run, followed by the docs drift
  checks and the suite lookup as copyable command blocks. The commands and
  facts are unchanged; they were one long paragraph before.

### Changed (docs: reading a failed `CI Gate`)

- CONTRIBUTING.md now explains how to read a failed `CI Gate`: it lists each
  mismatched job as `<job-id>=<result> (selected=...)`, the reproduce table maps
  each job ID to its check name and local commands, and a failure in the merge
  queue removes the pull request from the queue. The merge step also notes
  that a change to a `.github/CODEOWNERS` path requests a code-owner review.

### Changed (contributing: CodeQL pull request scope)

- `CONTRIBUTING.md` no longer says CodeQL scans every pull request. It now
  describes what `codeql.yml` does: docs-only pull requests skip analysis,
  other pull requests analyze only the changed languages (Rust only when a
  workflow file changes), and pushes to `main`, the weekly security-extended
  run, and manual dispatch scan all five languages. It also notes that
  neither CodeQL nor `pair-secrets` is a required check.

### Changed (docs)

- `CONTRIBUTING.md` no longer says the daily full run has an off-peak,
  affected-only slot. `scripts/ci/daily-matrix.mjs` is described as a proposed
  refinement that no workflow calls yet: `nightly-full.yml` has one daily
  schedule and always runs the full matrix. The per-surface checks now sit
  under their own `Additional checks by surface` heading instead of under
  `Keyring advisory exceptions`, which moves to the end of `Verification`.

### Changed (contributor docs list every daily-only CI job)

- CONTRIBUTING.md now names the Windows ARM64 source check and the Temporal codec example tests among the jobs that run only in the daily full run, matching `ci.yml`.
- CONTRIBUTING.md gives the local command for the Temporal codec example tests, which pull request and merge-queue CI never run, so a change to `examples/temporal-codec-python/` has a documented check before it merges.

### Changed (contributing: fork setup)

- The "Contribute with an agent" path in `CONTRIBUTING.md` now shows the fork
  setup commands: clone your fork, add `ashlrai/phantom-secrets` as
  `upstream`, and branch from `upstream/main`. It explains that the local
  checks diff against `main`, so on a fork you pass `upstream/main` (for
  example `scripts/fast-check.sh upstream/main`) or keep `main` in sync.
  Development setup now points fork contributors at those steps.

### Changed (docs)

- `CONTRIBUTING.md` "Making a change" now matches the fork path: branch from
  `upstream/main` in a fork, then add a `changelog.d/` fragment, run the two
  pre-push checks, and record the commands in the pull request template.
- `.github/copilot-instructions.md` lists the `scripts/fast-check.sh` iteration
  step, the full test, format, and Clippy gate, and the changelog fragment rule
  alongside the pre-push checks.

### Changed (docs)

- CONTRIBUTING.md now says that the merge-queue `pair-secrets` test fails
  closed until its `ashlrai/phantom` side is wired in, and that only `CI Gate`
  blocks a merge: a red CodeQL, first-run scorecard, or `pair-secrets` check
  does not hold a pull request.

### Changed (contributor docs match the npm wrapper and web CI jobs)

- CONTRIBUTING.md now runs each npm wrapper with `npm test` and `npm pack --dry-run`, the same steps as CI's npm wrapper job. The old per-file loop over `npm-mcp/test/` skipped the shared install-source-marker test and never packed the primary wrapper.
- CONTRIBUTING.md and `apps/web/README.md` list the credential-free steps of the daily web job, including the migration-contract and SEO-observation `node --test` suites, and say when the Supabase migration replay is needed.

### Changed (contributors run the pre-push checks CI relies on)

- `CONTRIBUTING.md` now lists two pre-push checks in the contributor path: the
  changelog fragment check (`node scripts/changelog-fold.mjs --check`) and the
  local form of the required `Secret-shape scan` job, with the test-path rule
  for fake token values.
- The fragment heading list now matches `scripts/changelog-fold.mjs` (adds
  `Removed`, `Deprecated`, and `CI`), and the `scripts/fast-check.sh`
  description names the `scripts/test-sleep-budget.test.mjs` suite it runs.

### Changed (contributor prerequisites name every tool the checks need)

- `CONTRIBUTING.md` said Node.js was needed only for npm wrapper and
  `apps/web` work. Every change needs Node.js for the pre-push changelog
  fragment check and the docs drift checks, and Perl for the local
  `Secret-shape scan` that `CI Gate` requires. `scripts/fast-check.sh` and the
  affected-package selectors need Bash and Python 3. "Development setup" and
  step 2 of "Contribute with an agent" now list these tools.

### Changed (docs)

- The provider hard-denial checks in CONTRIBUTING.md now also list
  `grant_add_denial_test`, which proves `phantom grant add` refuses before it
  reads the client-secret environment variable or touches project state, and
  `rotate_provider_test`, which covers `phantom rotate --provider` failing
  closed. A contributor who changes a grant or rotation path now sees every
  test that guards it.

### Changed (docs)

- CONTRIBUTING.md's repository map now covers every top-level working directory (`mcp-registry`, `examples`, `integrations`, `eval`, `scripts`, `.github`, `changelog.d`, `seo`, `video`), and the secret-shape scan's test-path list includes `test/`, matching `scrub.pl`.

### Changed (docs: reproduce the required pull request jobs locally)

- `CONTRIBUTING.md` gains "Reproduce the pull request jobs locally", a table
  that maps each job `CI Gate` requires on a pull request (`Lint`, the npm
  wrapper tests, `Secret-shape scan`, `Rust dependency policy`, and
  `Source secret scan`) to the commands `.github/workflows/ci.yml` runs, and
  lists the docs and web paths that skip the Rust steps. Step 4 of
  "Contribute with an agent" links to it.

### Changed (docs)

- CONTRIBUTING.md has a Root files map. It says what each root-level file and
  dot-directory is for, which ones are agent entry points checked by
  `scripts/agent-entry-points-pre-push.test.mjs`, which are proposals or
  historical designs rather than shipped behavior, and which are records or
  external-service configuration that no required check reads.

### Changed (docs: the source secret scan also scans branch history)

- The `Source secret scan` row of "Reproduce the pull request jobs locally" in
  `CONTRIBUTING.md` now lists every command the job runs: the
  `validate-gitleaks-ignore` test, the size and timeout flags on
  `gitleaks dir`, and the `gitleaks git` history scan. A new note explains
  that a token committed and then deleted on a branch still fails the job,
  and that the history scan needs a full clone, not a shallow one.

### Fixed (docs)

- The `Source secret scan` row in CONTRIBUTING.md's local reproduction table
  now matches `ci.yml`: fetch every branch head into `refs/remotes/origin/`
  first, then run the history scan with `--log-opts='HEAD --remotes=origin'`.
  The table previously scanned `HEAD` only and omitted the fetch the
  `.gitleaksignore` validator needs. A note explains that in a fork `origin`
  is the fork, so the local run only approximates CI.

### Fixed (docs)

- The `Source secret scan` note in CONTRIBUTING.md's "Reproduce the pull
  request jobs locally" section again says what to do when the history scan
  finds a token you committed and then deleted: remove it from your branch
  history and force-push the branch, never `main`. An earlier edit had split
  that instruction from the sentence it referred to. The note now also says to
  rotate a real credential that reached a pushed commit, and it is split into
  separate paragraphs for the CI behavior and the local fork and shallow-clone
  caveats.

### Changed (docs: what the Secret-shape scan blocks)

- CONTRIBUTING.md now says what the required `Secret-shape scan` blocks, as
  `scrub.pl` implements it: provider token shapes, PEM private-key blocks, and
  a password inside a URL. It states the scanner's real output
  (`<blocked> allowed=<n>`), that it also reads unchanged context lines, that
  the fixture allowance never covers docs or PEM blocks, and how to find a
  match locally without printing it.

### Changed (contributor docs)

- `CONTRIBUTING.md` and `CLAUDE.md` now name the two doc checks that the
  `git grep -l -F <file-name> -- '*.test.*'` search misses and that pull
  request CI does not run: `bash scripts/test-docs-agents.sh` after editing
  `docs/agents.md`, and `node scripts/freshness/check.mjs` after editing a
  file with a generated `fresh:begin` version block.

### Changed (contributor docs)

- `CONTRIBUTING.md` and the pull request template now tell a docs-only
  contributor that suites in `apps/web/tests/` also check root docs, show the
  `git grep` command that lists every suite reading an edited file, and note
  that package-loading web suites need `npm ci` in `apps/web` first.

### Changed (contributor gate commands match CI)

- README.md, AGENTS.md, CLAUDE.md, and the pull request template now give the
  docs drift test as `cargo test --locked -p phantom-secrets --test docs_command_flags_test`
  and the lint gate as `cargo clippy --workspace --all-targets --locked -- -D warnings`
  with `cargo fmt --all -- --check`, the same forms CONTRIBUTING.md and CI use.
  Without `--locked`, Cargo may rewrite `Cargo.lock`, which then widens
  `scripts/fast-check.sh` to the whole workspace and adds an unrelated file to
  the pull request.

### Changed (Copilot instructions match the Cursor rules)

- `.github/copilot-instructions.md` now carries the same safety rules as
  `.cursorrules`: never put a secret value in a command line, never ask for
  one in chat, and use `phantom why <KEY>` for a value-free check. A new MCP
  section says `phantom setup` has no Copilot client (print a snippet with
  `phantom setup --client claude --print`), that MCP never accepts or returns
  values, and that mutating tools need `confirm: true`, a one-use
  `approval_token`, and `PHANTOM_MCP_EFFECTS=trusted-terminal`.

### Changed (Cursor and Devin entry points list the pre-push checks)

- `.cursorrules` and the Devin wiki notes (`.devin/wiki.json`) now name the
  two pre-push checks (`node scripts/changelog-fold.mjs --check` and the local
  `Secret-shape scan`), tell fork contributors to diff against
  `upstream/main`, and point at "Contribute with an agent" in
  `CONTRIBUTING.md`. The earlier entry-point update missed both files.
- New `scripts/agent-entry-points-pre-push.test.mjs` checks that every agent
  entry point keeps naming both checks, `upstream/main`, and the contributor
  path.

### Fixed (docs no longer say `phantom start` serves custom routes)

- `README.md`, `docs/agents.md`, `docs/troubleshooting.md`, `docs/litellm.md`
  and `docs/phantom-with-agents.md` said `phantom start` serves a custom route
  from `.phantom.toml`. It does not: `start` runs the same launch check as
  `phantom exec` (`validate_routes_for_launch`) before vault access, so both
  run only Phantom's exact built-in routes. The docs now say so, name
  `phantom doctor` as the way to find the blocking service, and point to
  `SECURITY.md` for why custom route approval is not supported yet.

### Changed (docs)

- `docs/delegation-quickstart.md` no longer tells you to keep your own copy of
  a client config for rollback. Step 3 now describes what setup does for
  Codex, Cursor, Windsurf, and Gemini CLI: the `--dry-run` diff, the refusal
  of a differing `phantom` entry and `--replace`, the automatic backup and
  `~/.phantom/setup-manifest.json` record, and `phantom setup --undo`
  (`--apply` to perform it). It also names `--status` and says the Claude Code
  writer is previewed with `--print`. The recovery bullet for a wrong client
  config now points at `phantom setup --undo`.

### Changed (docs: phantom doctor flags)

- The README command reference, `docs/llms-full.txt`, and the site's
  `llms-full.txt` now document every `phantom doctor` flag the CLI accepts:
  `--expiry`, `--json`, `--strict`, `--output PATH`, `--pq`, and `--all`,
  alongside `--fix`. Before, the README listed only `--fix`.

### Changed (contributor docs)

- Every agent entry point (`AGENTS.md`, `CLAUDE.md`, `README.md`, the three
  `llms.txt` files, the two site `llms*.txt` copies, `.cursorrules`, the
  Copilot instructions, and the DeepWiki outline) now tells a docs-only
  contributor to run every suite that reads the edited file, including those
  in `apps/web/tests/`, and shows the `git grep` command that lists them.
  `scripts/agent-entry-points-pre-push.test.mjs` checks that each one keeps it.

### Changed (agent entry points name the doc checks the suite search misses)

- Every agent entry point (`AGENTS.md`, `README.md`, the three `llms` guides, `.cursorrules`, `.github/copilot-instructions.md`, `.devin/wiki.json`, and the pull request template) now names `bash scripts/test-docs-agents.sh` and `node scripts/freshness/check.mjs`, the two doc checks that the `git grep` suite lookup misses, matching `CLAUDE.md` and `CONTRIBUTING.md`. `scripts/agent-entry-points-pre-push.test.mjs` guards it.

### Changed (docs: examples index and MCP entrypoint)

- `examples/README.md` lists the PostHog capture script and the Temporal
  payload codec sketch, and says which recipes the daily CI run executes:
  Claude Code, Cursor, and GitHub Actions. The Next.js recipe runs only
  locally.
- `INTEGRATION.md` names the bundled MCP entrypoint as `phantom mcp serve`,
  the command `phantom setup` writes; bare `phantom mcp` needs a subcommand.

### Fixed (exec delivery guidance)

- Remove the headless provider-pull workflow and automatic Docker Compose
  forwarding claim from troubleshooting. Explain terminal consent, existing
  vault provisioning, explicit container environments, and loopback boundaries.
- Align README and machine-readable wrapping guidance with the shared CLI/MCP
  selection rules, shell-command refusals, and supported-route requirement.
- Explain why a generated `SESSION_SECRET` with `no_route` does not deliver
  the stored signing value to an application's environment.
- Add documentation regressions for CI consent, Compose boundaries, script
  wrapping, and generated-secret delivery.

### Changed (contributing: fast-check base)

- CONTRIBUTING.md now explains that one-argument `scripts/fast-check.sh BASE`
  compares with the tip of `BASE`, not the merge base, so a fresh
  `git fetch upstream` can widen the selection to the whole workspace, and
  says to rebase first or run `scripts/fast-check.sh upstream/main HEAD`.

### Changed (contributing: fast-check scope)

- `CONTRIBUTING.md`, `AGENTS.md`, `CLAUDE.md`, and the `llms.txt` files now
  state when `scripts/fast-check.sh` actually narrows its checks: only when
  every changed file is Rust source under a crate's `src/`. A doc, script,
  manifest, lockfile, `build.rs`, or test/fixture change checks the whole
  workspace, so docs-only contributors are told to skip it and run the drift
  checks instead. `CONTRIBUTING.md` also documents which changes each
  argument form covers (working tree and untracked files for `BASE`, commits
  only for `BASE HEAD`), matching `scripts/affected-crates.sh` and its
  fixture tests.

### Fixed (docs list Gemini CLI as a supported MCP client)

- The README MCP section heading and feature list, the architecture trust-boundary
  table, `docs/mcp-secrets-manager.md`, `docs/llms-full.txt`, and the docs landing
  page now name Gemini CLI alongside Claude Code, Cursor, Windsurf, and Codex,
  matching the `phantom setup --client` values (`claude`, `cursor`, `windsurf`,
  `codex`, `gemini`). The README "MCP setup" anchor follows the new heading.

### Changed (docs: Gemini CLI in every client list)

- The docs index now links the Gemini CLI guide, and the README's first MCP
  task, the MCP secrets manager overview, the delegation quickstart, and the
  getting-started readiness note list Gemini CLI next to the other supported
  `phantom setup` clients.

### Added (docs)

- `docs/gemini-cli.md` is a per-client guide for Gemini CLI, matching the
  Claude Code, Codex, Cursor, and Windsurf guides. It covers
  `phantom setup --client gemini` (alias `gemini-cli`), what setup merges into
  `~/.gemini/settings.json`, the `--print`, `--dry-run`, `--replace`, `--undo`,
  and `--status` options, the built-in `google_ai` route for `GEMINI_API_KEY`,
  the MCP effect gates, and troubleshooting. AGENTS.md links it from the
  per-client setup row, and `scripts/client-setup-docs.test.mjs` now checks
  the guide's config example and effect-gate wording.

### Changed (docs: code-owner paths)

- GOVERNANCE.md and the merge step of Contribute with an agent now list every
  path group in `.github/CODEOWNERS`, adding the `CODEOWNERS` file itself, the
  secret-shape scanner, the device-authorization client, and the Supabase
  migrations, so contributors know which changes request a code-owner review.

### Changed (docs)

- `GOVERNANCE.md` now describes the release path the workflows implement: a
  merged `Cargo.toml` version bump with green required checks is tagged by
  `auto-tag.yml`, and `release.yml` waits at the `release` environment before
  creating the GitHub release. It no longer says a release needs a separate
  maintainer decision on a SHA and tag.

### Changed (documentation issue form no longer pins 0.7.x releases)

- The documentation report form's "Which layer" dropdown listed v0.7.5,
  npm 0.7.4, and 0.7.7 source, several releases behind. Its options are now
  version-free (GitHub release, Homebrew tap, npm package, current `main`) and
  ask the reporter to name the exact version or commit SHA.
- `scripts/issue-templates.test.mjs` fails if any issue-form dropdown option
  pins a release version again.

### Changed (issue forms point contributors at the pull request path)

- The GitHub issue chooser has a "Fix it yourself, with or without a coding
  agent" link to "Contribute with an agent" in `CONTRIBUTING.md`, and the
  documentation report form says a small, evidence-backed docs fix can go
  straight to a pull request with the docs drift checks run locally.
- `scripts/issue-templates.test.mjs` checks that both forms keep that link and
  that the `CONTRIBUTING.md` heading it targets still exists.

### Changed (landing page names every crate and the Ashlr ecosystem)

- The open-source section of the static landing page (`docs/index.html`) now
  lists all 12 workspace crates its badge counts, not 5, marking the
  governed-execution foundations as inactive or deny-all. It also describes
  the Ashlr ecosystem and its open-source recursive self-improvement goal,
  links each sibling tool, and links the "Contribute with an agent" path and
  `AGENTS.md`.

### Changed (docs: llms.txt CLI surface matches the CLI source)

- `docs/llms.txt` now lists the flags each command accepts in the source,
  including `add --generate`, `exec --scrub-output`, `setup --undo`,
  `doctor --all`, `status --oneline` and `check --json`. The site's
  `apps/web/public/llms.txt` command list adds the five commands it left
  out: `redact`, `git-credential`, `fleet-status`, `leaks` and `crypto`.

### Changed (docs: full CLI reference)

- Expanded the full CLI reference with the five MCP setup clients, agent
  approval status, and the audit command group. Documented options for
  execution, list and status output, secret management, import and pull,
  checks, and validation. The reference also explains when audit backfill
  and report saving require exact trusted-terminal consent.

### Added (versioned `--json` output for `env`, `audit path`, and `add`)

- `phantom env --json`, `phantom audit path --json`, and
  `phantom add NAME --generate --json` print one JSON object on stdout with a
  `schema` field (`env.v1`, `audit.path.v1`, `add.v1`). They report names and
  metadata only, never secret values or persistent mappings.
- With `--json`, a command failure prints
  `{"schema":"error.v1","code":"command_failed","message":"..."}` on stderr and
  exits nonzero. Output without `--json` is unchanged. The README gains a
  "Machine output" section describing the contract.

### Changed (docs: contributor path in the docs map and SUPPORT.md)

- The documentation map (`docs/README.md`) now links "Contribute with an
  agent" in `CONTRIBUTING.md` from "Where Phantom Secrets fits", the "Start
  here" table, and "Community and project health", which also links
  `AGENTS.md`. `SUPPORT.md` gains a "Contribute a fix or improvement" row
  that points to the same path.

### Changed (docs)

- The documentation map (`docs/README.md`) now links every tracked guide
  outside `docs/internal/`. It gains a Phantom workbench section for the six
  `workbench*.md` pages that phm.dev serves, stating that `phm` is a separate
  product, and adds the task navigator, the delegation FAQ, the `phantom exec`
  agent guide, the DeepWiki configuration, five `docs/design/` notes with
  their status, eight device-code copy and review pages, and nine Unix
  installer reviews.

### Changed (docs)

- The large MCP output design note now names code by symbol instead of stale
  line numbers, and its ownership section matches `.github/CODEOWNERS`: the
  note itself is not code-owned, but an implementation that changes
  `crates/phantom-mcp/src/server.rs` requests a code-owner review.

### Changed (MCP Registry README publication status)

- `mcp-registry/README.md` now opens its publication status with the current
  state: `server.json` names the workspace version that the version-parity
  check enforces, the newest qualified release is `v0.8.7` with verified npm
  `0.8.7` packages, and no later MCP Registry query is recorded. The
  2026-09-29 snapshot stays as labeled history.

### Changed (pull request template and README list the pre-push checks)

- The pull request template's "How to verify" section and the README's
  Contributing section now include the two pre-push checks from
  `CONTRIBUTING.md`: `node scripts/changelog-fold.mjs --check` and the local
  form of the required `Secret-shape scan`. Before, the template a contributor
  fills in offered only the test and docs-drift command blocks.

### Fixed (docs: provider hard-denial is current, not a 0.7.9 claim)

- The grants specification, architecture, platform support, audit index,
  delegation FAQ, multi-project keys guide, and `docs/llms-full.txt` no longer
  say provider issuance, enrollment, rotation, and remote revocation are
  hard-denied "in 0.7.9". The source still hard-denies them before credential
  access and network I/O, so these docs now describe current releases.

### Changed (docs)

- Provider hard-denial statements in README.md, AGENTS.md, CLAUDE.md, and the
  docs no longer pin the behavior to 0.8.7; they describe it as current release
  behavior, which the 0.8.11 source still enforces.

### Changed

- Bound the public GitHub release receipt, README and getting-started install pins, and the in-repo Homebrew formula mirror to the verified `v0.8.11` release.
- Added the AshlrAI Discord invite to the README and CONTRIBUTING.md.

### Changed (README command reference lists every user-facing flag)

- The README command reference now names the flags that `phantom <command> --help` accepts but the table left out, including `init --from`, `exec --bind-source`, `status --oneline`, `add --multiline`/`--first-line`, `remove --dry-run`, `copy --to`/`--rename`, `why --strict`, `pull`/`sync` platform options, `import --from`/`--file`, `validate --check-all`/`--jobs`, and the `audit`, `expiry enforce`, and `fleet-status` filters. The hard-denied `grant add` enrollment flags stay out.

### Changed (README get-started is five steps and drift-tested)

- The README quick start is now five numbered steps (install, protect `.env`,
  check, connect an AI client, run through the proxy) and says plainly that
  step 5 runs your own app, so what it logs is up to that app. It no longer
  recommends the Homebrew formula, which still serves v0.7.9.
- New `doc_facts` tests in `phantom-cli` fail when the README or agent docs
  drift from the code: MCP tool count, tool names and parameters, the command
  reference, `phantom import` sources, `phantom setup --client` values, and
  completion shells. They read local files only and spawn no binary.

### Fixed (headless output regression coverage)

- New tests pin that an unknown command exits `2` with a one-line suggestion
  and no interactive prompt, and that `phantom exec` keeps child stdout and
  stderr on separate streams.

### Fixed (docs: reveal has no non-interactive default)

- `docs/getting-started.md` and the site `llms-full.txt` said `phantom reveal`
  is "blocked in non-interactive contexts by default", which implies a way to
  turn the block off. There is none: reveal needs an attached terminal and the
  exact typed confirmation, as the README and `docs/llms-full.txt` already say.

### Removed (stray agent scratch files at the repository root)

- `RESULT.md` and `RQ-DRAIN-1474.patch`, a per-PR triage note and an unapplied
  patch from a fleet drain run, are gone from the repository root. Nothing
  referenced them. `.gitignore` now ignores root-level `RESULT.md` and
  `RQ-*.patch` so later agent runs do not commit them again.

### Changed (site llms.txt contributor path)

- The site's `llms.txt` and `llms-full.txt` now name the two doc checks that
  the `*.test.*` suite search misses, `bash scripts/test-docs-agents.sh` and
  `node scripts/freshness/check.mjs`, like every repository entry point.
  `scripts/agent-entry-points-pre-push.test.mjs` now checks both site files
  for them.

### Changed (docs: `phantom start` shell exports)

- Troubleshooting now explains what `phantom start` prints for you to run
  (base-URL exports, unset lines for unloaded routes, `PHANTOM_PROXY_PORT`,
  `PHANTOM_PROXY_TOKEN`, `PHANTOM_SESSION_KEYS`) and how it picks bash/zsh,
  fish, PowerShell or cmd.exe syntax, including the previously undocumented
  `PHANTOM_SHELL` override. `docs/llms-full.txt` notes the same.

### Changed (docs)

- The example `phantom status --json` documents in
  `docs/status-consumer-q8.md` now include the `schemaVersion` field, so they
  match the CLI test fixtures they claim to mirror. The guide also explains
  that `schemaVersion` and `schema_version` carry the same number, and lists
  the `available` and `held` lifecycle-lock states alongside the others.

### Fixed (docs: live sync and pull need a trusted terminal)

- Document the terminal and typed challenge requirements for live deployment-platform sync and pull in the README, setup and recovery guides, and CLI references.

### Changed (docs: live sync needs a trusted terminal)

- `docs/sync.md`, `docs/ci-cd.md`, and the GitHub Actions, Vercel, and Railway
  integration READMEs now say that a live `phantom sync` needs attached
  terminals and an exact typed `SYNC <plan-digest> <nonce>` challenge, and
  refuses to run headlessly before reading any vault value. The GitHub Actions
  README no longer lists a live sync as a CI option; only
  `phantom sync --dry-run --json` runs in CI.
- The Railway integration README gains a current CLI flow: `RAILWAY_TOKEN`,
  the default `production` environment at the project level, `[[sync]]`
  `service_id` and `environment_id`, and `phantom pull --from railway`.

### Changed (troubleshooting covers the refused `PHANTOM_API_URL` override)

- `docs/troubleshooting.md` gains a Cloud Sync entry for the
  `PHANTOM_API_URL overrides are disabled` error: cloud commands refuse any
  value of that variable so credentials only go to `https://phm.dev`, and the
  fix is to unset it. The other `PHANTOM_*` variables read only by tests are
  deliberately left undocumented.

### Added (npm wrapper usage reporting)

- The npm wrapper now schedules an install report on first run and an active
  report after seven days since the last successful report
  ([#1586](https://github.com/ashlrai/phantom-secrets/pull/1586)). The payload
  includes tool/version, platform, CI/internal classification, and a random
  installation ID; it excludes secret values, placeholders, paths, project
  names, command arguments, and environment values. Disable reporting with
  `ASHLR_TELEMETRY=0`, `PHANTOM_TELEMETRY=0`, `DO_NOT_TRACK=1`, or
  `"disabled": true` in `~/.ashlr/usage-telemetry.json`. This reporting is in
  the npm wrapper source, not the native binary. Failed sends may retry after
  one hour.

### Changed (agent contributor entry points)

- `GEMINI.md` imports the canonical `AGENTS.md` instructions, and the pull
  request template includes an optional "Agent used" field
  ([#1587](https://github.com/ashlrai/phantom-secrets/pull/1587)).

### CI (first-run release checks)

- The first-run workflow pins its release to `v0.8.11` and adds a Windows
  x64 archive check that verifies the pinned checksum, the checksum sidecar,
  and both binary versions. Linux and macOS retain install-to-first-wrapped-exec
  timing; the Windows row checks installation and versions only
  ([#1602](https://github.com/ashlrai/phantom-secrets/pull/1602)).

### Fixed (secret-management documentation matches current behavior)

- Give team invitations and expiry enforcement their own command-reference
  rows so `--role` and `--fail-closed` attach to the commands that accept them.
- Document the MCP generated-secret operation, which returns a value-free
  receipt instead of accepting or returning plaintext secret values.
- Distinguish remapping persistent project placeholders from rotating provider
  credentials or invalidating an already running `phantom exec` session.
- Explain that status reports the machine-local lifecycle lock; a held lock
  does not establish listener health or authentication.
- Replace walkthrough commands that printed managed mappings or proxy bearers
  with value-free checks, and reject those values in the walkthrough test log.
- Correct the doctor output example: local diagnostics do not open the vault;
  an explicit `phantom agent doctor --json --vault` probes its inventory.
- Set the shell-test fixture's `NODE_ENV` explicitly so the existing quick-start
  staging tests pass the web application's strict typecheck.
- Refresh the platform quickstart reference to the displayed `v0.8.11`
  installer source commit, SHA-256 digests, and version-check label.
- Align platform acceptance rows and the CI public-installer assertion with
  the existing immutable `v0.8.11` receipt. Regression checks reject stale
  source commits, workflow links, or individual native rows.
- Preserve exact source package inventories after the npm reporting addition:
  seven CLI files and six MCP files. Document that the versioned candidate
  acceptance gate still needs separate reconciliation before publication.

### Changed (docs: web checks run locally)

- `apps/web/README.md` no longer says pull request CI runs the web lint, test,
  and build steps. The web job runs only in the daily full run, so the guide
  now lists the full local sequence (`npm ci`, `npm audit`, `npm run lint`,
  `npm test`, `npm run build`).
- `CONTRIBUTING.md` adds `npm run lint` to the web application checks and
  tells `apps/web` contributors in "Contribute with an agent" to run them
  before opening a pull request.

### Changed (docs: contributor path on the website pages)

- The website's `/docs` hub ("Adopt and contribute") and the landing page's
  Ashlr ecosystem section now link "Contribute with an agent" in
  `CONTRIBUTING.md`, the fork-to-merged-pull-request path, and the ecosystem
  section states that `CI Gate` is the only required check and that fork
  contributors need no write access or repository secrets. A new
  `apps/web/tests/contributor-path.test.cjs` keeps the links and the anchor
  in sync.
- The README's "How agents work on this repo" no longer says pull request CI
  runs only format, Clippy, dependency policy, and secret scans: it also runs
  the npm wrapper tests when a change touches paths outside docs and the web
  app, as `.github/workflows/ci.yml` and `CONTRIBUTING.md` describe.

### Changed (docs: contributor path on the website)

- The website's `apps/web/public/llms.txt` and `llms-full.txt` now give the
  fork-to-merged-pull-request path from "Contribute with an agent" that the
  repository's own `llms.txt` files already carried, written for a fork
  (`upstream/main` as the base), so agents reading the site find the same
  gates as agents reading the repository.
- `docs/llms-full.txt` no longer says CI runs the Rust test suite before
  release without qualification: the daily full run and the tag release
  workflow run it, and pull request CI does not.
- `CONTRIBUTING.md` lists the path-filtered First-run scorecard among the
  non-required workflows that can run on pull request code.

### Changed (docs)

- The site's `llms.txt` and `llms-full.txt` now give the documentation-only contributor path: skip `scripts/fast-check.sh` and run the four docs drift checks, which pull request CI skips. A new web test, `apps/web/tests/llms-contributor-path.test.cjs`, keeps both files naming the contributor path, the pre-push checks, and every drift check.

### Fixed (web llms guides list Gemini CLI and the current MCP SDK)

- `apps/web/public/llms.txt` and `llms-full.txt` now list
  `phantom setup --client gemini` (`~/.gemini/settings.json`) wherever they
  list the other MCP clients, and name `rmcp` 3.9, the SDK version the
  workspace pins, instead of 3.5.

### Fixed (workbench agent quickstart links work on GitHub)

- `docs/workbench-agents.md` linked the documentation manifest, the two
  workbench `llms` files, and the Markdown install guide with site-root paths
  such as `/docs/manifest.json`, which resolve against the repository on
  GitHub and 404. They now use the absolute `https://phm.dev` URLs, which work
  on GitHub and on the phm.dev docs page.

### Security (`phantom exec --refs-only`)

- New `phantom exec --refs-only`: the session serves only names passed as
  `NAME=secret://NAME`. Other dotenv names are not loaded, get no session
  token or base-URL override, and their proxy routes are refused with no
  injection. Without a reference the launch is refused. Without the flag,
  behavior is unchanged. See `docs/design/builtin-vault.md` section 4.6a.

### Added (`secret://NAME` references in `phantom exec`)

- A launcher can pass `NAME=secret://NAME` to `phantom exec`. The name is
  protected like a dotenv phantom token: the child gets a session token, the
  proxy holds the value, and an `exec.secret_ref` audit event names the secret.
  Malformed, mismatched or reserved references stop the launch with a
  value-free message. Design: `docs/design/builtin-vault.md`.

### CI (fork pull requests)

- A fork pull request no longer fails `CI Gate` when the read-only token cannot write the Actions cache. Tool archives are still verified and the checks still run; the save is skipped on `pull_request` and does not fail the job if a later save is denied.
- `Lint` does not upload the Rust cache on a pull request. `merge_group` and the nightly run still save it.
- Pull request classification no longer runs `cargo metadata` to build a nextest filterset the Test job does not use.

### Fixed (versioned JSON on Windows)

- `phantom --json env` and `phantom --json add --generate` no longer write the directory-durability warning to stderr, so a successful receipt stays machine-readable on Windows.

### CI (affected tests on hosted runners)

- Pull requests and the merge queue run affected `cargo nextest` on
  GitHub-hosted Ubuntu. macOS and Windows run only when the platform path
  gate selects them. The step uses bash and `cargo` on `PATH`. The first
  failing test is written to the step summary with its file and line. The
  daily full suite on all three operating systems is unchanged.
- A full local `cargo test --workspace --all-targets --locked --no-fail-fast`
  is optional before a pull request. Affected tests, or CI, cover that run.

### Fixed (install smoke release download)

- macOS and Windows install smokes authenticate the releases API read and
  extract the published zip with unzip. The download fails fast with the
  HTTP status and asset URL, and the bytes are checked against `SHA256SUMS`.

### Fixed (versioned JSON keeps the durability warning)

- `phantom env --json` and `phantom add NAME --generate --json` now include
  `durability_verified` and `warnings` on `env.v1` and `add.v1`. A verified
  write whose directory crash durability is not provable sets
  `durability_verified` to false and puts the warning text in `warnings`,
  instead of dropping it. Stderr stays empty for those two commands.
- `phantom audit path --json` is unchanged and still prints a durability
  warning on stderr, because `audit.path.v1` has no durability field.

### Fixed (nightly full matrix)

- Bump the web app to Next.js 15.5.29, which clears the moderate production `npm audit` advisories that failed the web job.
- The project-lock participant test no longer uses 1 second waits for a contender thread, which flaked on loaded runners.

### Added

- Offline public installer coverage verifies download and extraction arguments and installed binaries when the installation directory contains spaces.

### Removed (agent scratch files at the repository root)

- Removed agent run scratch files that a bridge commit added at the
  repository root (`notes.md`, `task_plan.md`, `pr-clear-1c.tsv`,
  `.pr-clear-1c/`, and `handoff/`). Nothing referenced them, and a first-time
  contributor would mistake them for project docs. Root-anchored
  `.gitignore` entries keep them out of future commits;
  `docs/internal/notes.md` and `docs/internal/task_plan.md` are unaffected.

### Removed (stray agent write-probe at the repository root)

- Removed `.test_write.tmp`, an empty file an agent created to test write
  access, which a bridge commit added at the repository root. `.gitignore`
  already excludes it, so it was the only tracked file the ignore rules
  exclude (`git ls-files -ci --exclude-standard` now prints nothing).
  Nothing referenced it.

### CI (same-major action pin bumps)

- Same-major GitHub Action pins move to the tagged commits from Dependabot
  #1599. `Swatinem/rust-cache` and the major cache, artifact, and release
  action jumps stay on their current pins.

### Added (SEO observation tests)

- Verify reversed aggregate observations preserve each page's records, metrics, and GA4 suppression counts.

### Added

- Regression coverage ensuring three SEO observations for one page retain their own metrics when another page's observation is interleaved, across GSC, GA4, and Ahrefs reports.

### Added

- Regression coverage for out-of-order SEO observations and experiment dates, preserving deterministic findings and experiment ledger order.

### Added

- Offline regression coverage for case-distinct SEO observation paths, their existing comparison order, and associated metrics.

### Added (SEO observation tests)

- Verify that root and nested paths keep separate page metadata and aggregate metrics in the saved observation report.

### Added (SEO observation tests)

- Cover string entries in GSC, GA4, and Ahrefs observation arrays, asserting the existing object-validation error without network requests.

### Added

- Regression coverage for non-ASCII page paths in SEO observations and JSON serialization.

### Added

- Regression coverage for Unicode page text in SEO observations, including UTF-8 characters split across response chunks.

### Added (SEO observer tests)

- Verify that GSC, GA4, and Ahrefs observations preserve percent-encoded spaces exactly in page paths and report JSON.

### Added (SEO observer tests)

- Verify that GSC, GA4, and Ahrefs observations preserve complete hyphenated page paths and their metrics in report JSON.

### Added (SEO observer tests)

- Cover null observation rows in GSC, GA4, and Ahrefs aggregate inputs, asserting the existing validation error without network requests.

### Added (SEO observer tests)

- Verify that GSC, GA4, and Ahrefs observations preserve numeric path segments, including leading zeros, as exact strings.

### Added (SEO observer tests)

- Verify that page paths sharing a full prefix retain separate page records, findings, summaries, and GSC, GA4, and Ahrefs metrics in either input order.

### Added (SEO observation tests)

- Verify that pages sharing a title retain distinct paths, canonical URLs, and descriptions in the observation report.

### Added (SEO observer tests)

- Verify that sibling nested paths remain separate in saved page reports, finding summaries, and GSC, GA4, and Ahrefs aggregate observations.

### Added (SEO observer tests)

- Verify that GSC, GA4, and Ahrefs observations preserve underscore page paths and their metrics exactly in report JSON.

### CI (SEO observation regression coverage)

- Verify that unrelated observation options leave the complete report and summary unchanged.

### Added (SEO observer tests)

- Verify that unrelated nested paths keep distinct page observations, findings, and GSC, GA4, and Ahrefs metrics in saved reports in either input order.

### Added (SEO observer tests)

- Verify that a single Search Console observation with all metrics at zero remains supplied and retains its zero values in the report and serialized JSON.

### Added (SEO observation tests)

- Check that two pages retain distinct metadata and findings in the saved JSON report and summary.

### Added (SEO observation tests)

- Verify that a parent page and its nested child keep distinct metadata and findings in the saved report in either sitemap order.

### Security (env.v1 durability warning stays path-free)

- `phantom env --json` puts a fixed sentence in `warnings` when directory
  crash durability is not provable. The example filename stays in `output`
  and is not copied into that sentence.

### Security (`url` 2.5.9)

- Bumped the locked `url` dependency from 2.5.8 to 2.5.9 to clear RUSTSEC-2026-0592 (stack overflow in `Url::origin()` on nested `blob:` URLs). The nightly dependency-policy check was failing on it.

### Changed (README command reference matches the CLI)

- The README command table now lists every public audit subcommand
  (`incidents`, `alerts`, `stats`, `anomalies`, `analytics`, `export`,
  `export-range`, `report`, `feed`), plus `phantom agent status` and
  `phantom validate history`, with the flags each one accepts in source.

### Changed (CLAUDE.md points agents at the contributor path)

- `CLAUDE.md` gains a "Contributing as an agent" section: it links AGENTS.md and
  the "Contribute with an agent" path in CONTRIBUTING.md, and summarizes
  `scripts/fast-check.sh`, the full local gate, the docs drift checks, the
  `changelog.d/` fragment and hot-file rules, and the `CI Gate` merge-queue
  requirement.

### Fixed (contributor guide matches the current release and local check scripts)

- `CONTRIBUTING.md` no longer pins the provider-grant hard-denial to 0.7.5;
  the repository map and grant note now describe current releases and point to
  the `grant` command source, matching the guide's own rule against volatile
  version claims.
- The "Testing affected Rust packages" section moved from under "Questions"
  into "Verification", where the agent path links to it, and now documents
  `scripts/fast-check.sh [BASE [HEAD]]` and exactly what it runs alongside
  `scripts/affected-tests` and `make test-affected`.

### Changed (CONTRIBUTING has an agent contributor path and accurate CI)

- `CONTRIBUTING.md` gains a "Contribute with an agent" path: fork, set up,
  `scripts/fast-check.sh`, the full local gate, a changelog fragment, and how
  `CI Gate`, the merge queue, and auto-merge finish the pull request.
- The Verification section now matches `ci.yml`: pull requests and the merge
  queue run only fast checks, and the full test matrix runs daily through
  `nightly-full.yml` rather than on pushes to `main`.

### Changed (CONTRIBUTING.md explains the Ashlr ecosystem and agent contributors)

- `CONTRIBUTING.md` now has an "Agents and the Ashlr ecosystem" section: the
  shared mission, a link to the README's ecosystem list, and how coding agents
  contribute (AGENTS.md first, value-free commands only, same verification and
  security gates as any other change).

### Fixed (CONTRIBUTING matches the CI workflows and the hot-file rule)

- `CONTRIBUTING.md` no longer says pull request CI runs the Rust suite on
  macOS, Linux, and Windows or that "the Linux CI test job" runs the MCP
  registry smoke; both run in the daily full matrix (`nightly-full.yml`), not
  on pull requests.
- "Pushes to `main` trigger no CI" now says no `CI` workflow jobs run, and the
  Verification section names the other workflows that touch contributions:
  CodeQL on every pull request and `main` push, and `pair-secrets` in the
  merge queue when exec, MCP, or posture code changes.
- The documentation guidelines no longer tell contributors to edit
  `docs/README.md` alongside a new guide, which contradicted the AGENTS.md
  hot-file rule; the "Contribute with an agent" path now links that rule.

### Changed (contributors validate changelog fragments before pushing)

- `changelog.d/README.md` now asks contributors to run
  `node scripts/changelog-fold.mjs --check` before pushing. Pull request and
  merge-queue CI do not validate fragments; only the daily full run does, so a
  malformed fragment could merge and turn that run red.

### Fixed (agent rule files match the current CLI and MCP catalog)

- `.cursorrules` no longer tells agents to pass a secret value on the command
  line (`phantom add <name> <value>` is rejected), no longer claims a fixed
  9-tool MCP catalog or a `value` parameter on `phantom_add_secret`, and no
  longer recommends `npx phantom-secrets-mcp`. It now points to
  `phantom setup --client cursor`, the canonical `tools/list` catalog, and the
  `confirm` plus out-of-band `approval_token` gates.
- `.cursorrules` and `.github/copilot-instructions.md` link agents working on
  Phantom itself to `AGENTS.md`, `CLAUDE.md`, and the agent path in
  `CONTRIBUTING.md`.

### Fixed (governance matches the agent-authored workflow)

- `GOVERNANCE.md` no longer claims the repository has no `CODEOWNERS` mapping:
  it describes the active `.github/CODEOWNERS` and notes that the root
  `CODEOWNERS` is not the one GitHub uses.
- `GOVERNANCE.md` now names coding agents as a role, states that agents under
  `AGENTS.md` may merge pull requests that pass `CI Gate` through the merge
  queue, adds the Ashlr ecosystem and RSI framing, and links the
  "Contribute with an agent" path.

### Changed (root `llms.txt` explains the Ashlr ecosystem)

- The root `llms.txt` now has an "Ashlr ecosystem" section matching the
  README: the shared mission, each tool's role, the inactive Locus contract,
  and how agents work on this repo.

### Changed (documentation map explains where Phantom Secrets fits)

- `docs/README.md` now opens with a "Where Phantom Secrets fits" section: the
  shared Ashlr mission, this repo's role, a link to the README's ecosystem
  list, the inactive Locus contract, and how agents work on this repo.

### Changed (the npm package READMEs explain the Ashlr ecosystem)

- The `phantom-secrets` and `phantom-secrets-mcp` npm package READMEs now have
  a "Part of the Ashlr ecosystem" section: the shared mission, what each
  package installs, and links to the repository README's ecosystem list and
  its notes on how coding agents work on this repo.

### Fixed (README describes what pull request CI actually runs)

- The README's "How agents work on this repo" no longer says CI runs the docs
  drift checks on a change. Pull request and merge-queue CI (`CI Gate`) runs
  format, Clippy, dependency policy, and secret scans; `ci.yml` skips the
  Rust tests and the docs command check for `pull_request` and `merge_group`,
  so contributors run them and the other drift checks locally.
- The README "Contributing" section now links the "Contribute with an agent"
  path in `CONTRIBUTING.md` and lists the same four documentation drift checks
  as `AGENTS.md`, which also notes that pull request CI does not run them.

### Changed (README explains the Ashlr ecosystem and how agents work here)

- The README's "Part of the Ashlr ecosystem" section now states the shared
  mission (an agent-native software factory aiming at open-source recursive
  self-improvement), lists Phantom Secrets' own role, and notes that Locus
  integration is an inactive contract today.
- A new "How agents work on this repo" subsection points to `AGENTS.md`,
  `CLAUDE.md`, the required checks, and `GOVERNANCE.md`.

### Changed (the /secrets page explains the Ashlr ecosystem)

- The Phantom Secrets page on the website now has a "Part of the Ashlr
  ecosystem" section: the shared mission, the seven tools with their commands
  and links, and how coding agents work on this repo. It mirrors the README
  section, and `apps/web/tests/ashlr-ecosystem.test.cjs` checks that the two
  stay in sync.

### Docs (upkeep audit)

- Audited the README, docs and this changelog against the code on the default
  branch. The doc-facts tests pass (CLI commands, flags, `setup --client`
  values, import sources, completion shells, MCP tool count and parameters),
  so no command or flag text needed changing. The README still pins the
  verified `v0.8.7` release on purpose: source `0.8.11` is not yet a
  qualified public release.

### Changed (README quick start)

- The README quick start is now five numbered steps: install, `phantom init`
  (or `phantom init --empty` with no `.env`), `phantom list` and
  `phantom agent doctor`, `phantom setup --client <client>`, then
  `phantom exec -- <command>`. It states that Phantom prints no secret value
  in those steps and that step 5 runs your own app, so that app decides what
  it logs. The install step points at the verified `v0.8.7` release assets
  and notes that Homebrew still serves `v0.7.9`.

### CI (nightly full matrix)

- `nightly-full.yml` runs the full CI matrix, macOS and Windows included, on
  the default branch daily at 08:07 UTC, and on `workflow_dispatch`. Pull
  requests and the merge queue run only the fast checks. A nightly failure
  fails that run and shows in the Actions tab. Its permissions are unchanged
  (`contents: read`, with `id-token: write` only for the coverage upload).

### Tests (documentation drift)

- New doc-facts tests derive the MCP tool count, tool names and parameters,
  the README command table and `phantom setup --client` values, import
  sources, completion shells, and documented CLI flags from the clap command
  tree, the importer dispatcher, and `mcp-registry/server.json`. They fail
  with the doc line to fix when a doc drifts from the code. They read local
  files only.

## [0.8.11] - 2026-11-16

### Breaking changes and migration

No breaking changes since v0.8.10. Existing installations require no migration.

### Security (npm acceptance follows rehearsal)

- npm candidate acceptance checks the format of its seven inputs in a prior
  job and runs the host matrix from those outputs. The matrix starts only
  after the release rehearsal workflow succeeds on the default branch or a
  release tag. Rehearsal remains a single read-only job and is invoked with
  `workflow_call`.

### CI (CodeQL weekly schedule)

- CodeQL runs on default-branch pushes, pull requests, and one Sunday
  schedule. The CodeQL workflow name and analyze job name stay the same.

## [0.8.10] - 2026-11-16

### Breaking changes and migration

No breaking changes since v0.8.9. Existing installations require no migration.

### Added (workbench integration notes)

- `INTEGRATION.md` describes how this repo plugs into the Phantom workbench
  (formerly Ashlr Hub): opt-in delegation, the local proxy, trust boundaries,
  and opt-out. `DESIGN-onboarding-wizard.md` and `DESIGN-connector-packs.md`
  remain proposals and are not implemented.

### Fixed (npm install-source marker)

- The `phantom-secrets` and `phantom-secrets-mcp` wrappers write
  `.phantom-install-source.npm-cli` and `.phantom-install-source.npm-mcp` only
  after binary validation succeeds. A failed validation leaves no ownership
  marker.

### Added (agent quickstart)

- Agents get one copy-paste setup path in `docs/agent-quickstart.md`, mirrored in `AGENTS.md`, `llms.txt` and `llms-full.txt`, with value-free JSON commands and the MCP file shapes `phantom setup` writes for Claude Code, Cursor and Codex. A docs check fails if any copy of the command block drifts.

### CI (PowerShell installer pin)

- The Windows CI job and the release rehearsal contract test now expect the
  public-reference `apps/web/public/install.ps1` to be pinned to the evidenced
  `v0.8.7` release instead of `v0.7.9`; the contract test reads the pin from
  the installer itself.

### Changed (repository docs tooling)

- A `.devin/wiki.json` steering file describes the workspace crates for
  generated repository wikis.

### Removed (unrouted `phantom env` help hint)

- The unused `run_default` helper in `env_scope.rs` is gone; `phantom env`
  still generates `.env.example` as documented.

### Changed (OS credential store crates)

- The vault, the cloud passphrase, and the cloud key pair now reach the OS
  credential store through `keyring-core` 1 and one store crate per platform,
  replacing `keyring` 3: `apple-native-keyring-store` (macOS Keychain),
  `windows-native-keyring-store` (Windows Credential Manager), and on Linux
  `linux-keyutils-keyring-store` plus `dbus-secret-service-keyring-store`.
  The Linux Secret Service store uses blocking D-Bus with bundled libdbus and
  RustCrypto key exchange, so Linux builds need neither a system libdbus nor
  openssl. Service and account names are unchanged. Reading entries that a
  keyring 3 build wrote has not yet been live-tested on Linux Secret Service or
  Windows Credential Manager; see
  `docs/design/keyring-4-migration-scoping.md`.

### Security (dependency advisories)

- `deny.toml` no longer ignores RUSTSEC-2026-0370 (`zvariant`),
  RUSTSEC-2026-0371 (`zbus_names`), or RUSTSEC-2026-0372 (`zvariant_derive`).
  No zbus version remains in the resolved graph, and `cargo deny check` passes
  without those ignores.

### Changed (MCP SDK)

- `phantom-mcp` builds on `rmcp` 3.9 (was 3.5). The tool catalog and
  `mcp-registry/server.json` are unchanged.

### Added (account-ops engine, library only)

- `phantom_core::account_ops` is a value-free create, rotate, revoke, and
  status engine. It ships with a GitHub App installation-token adapter. Each
  operation checks the `~/.ashlr/KILL` switch, binds the secret name to the
  adapter's namespace, and defaults to a dry run. Operations are recorded in
  a hash-chained ledger at `~/.phantom/account-ops.jsonl`, with a head anchor
  that detects truncation. Issued values go only to the vault writer. If
  storing a value fails, the engine revokes it. No CLI or MCP command calls
  the engine, and live provider issuance stays hard-denied.
  `.github/CODEOWNERS` now assigns an owner to the module.

### Fixed (Personal Cloud push)

- The Supabase migration `20261009225441_enforce_personal_vault_quota` adds
  `push_personal_vault`, the function that the `/api/v1/vault/push` route
  calls. It serializes pushes per user and checks the expected version, and
  it admits one new encrypted backup per account. Existing backups, including
  legacy over-quota rows, can still be read and updated. Only the service
  role can call it.

### Security (Personal Cloud table grants)

- The Supabase migration `20261009231437_clamp_browser_table_authority`
  limits browser sessions to `SELECT` on `users`, `vault_blobs`, `teams`, and
  `team_members`, under the existing ownership RLS policies. It also revokes
  every `PUBLIC` and `anon` table privilege, removes column-level grants, and
  drops service-role access to tables the server does not use. Rollback
  scripts are in `apps/web/supabase/rollback/`, and CI now runs the
  `supabase test db` grant and row-isolation suite.

### Fixed (npm wrappers)

- The `phantom-secrets` npm wrapper treats a zero-byte cached binary or
  manifest as missing and downloads it again, even if its digest matches.
- The `phantom-secrets-mcp` wrapper requires the version line to be the
  whole `phantom-mcp --version` output. Tests reject extra blank lines,
  Unicode line separators, and NUL suffixes.
- `npm/README.md` adds `freebsd`/`arm64`, `linux`/`riscv64`, and
  `sunos`/`arm` to the platforms that fail closed before any download.

### Changed (SEO observer)

- `scripts/seo/observe.mjs` now fetches `/llms.txt` and `/llms-full.txt`
  directly instead of requiring them in the sitemap, which lists only HTML
  pages. An `--experiments`, `--gsc-file`, or `--ahrefs-file` input that is
  not valid JSON now exits 1 with the error on stderr instead of writing a failure report.

### CI (release and tool downloads)

- The release workflow pins npm `11.19.0` for trusted publishing (was
  `11.6.2`).
- CI caches the `cargo-deny` and `gitleaks` archives under a key built from
  each tool's version and SHA-256. It retries downloads and still verifies
  the checksum before use. `scripts/ci/verified-download.test.mjs` covers
  that path.

### CI (test coverage)

- New regression tests cover `atomic_write`: empty contents, Unicode bytes,
  replacing an existing file, a parent that cannot be created, and no
  leftover temporary files. They also cover proxy rate limiting and port
  binding, Unix installer staging and PATH-update failure cleanup, npm
  wrapper version and cache validation, and web manifest, quickstart,
  redirect, and request-body handling. `apps/web/README.md` documents how to
  run the web tests.

### CI (docs and installer suite wiring)

- On every push to `main`, CI now runs `scripts/freshness/check.mjs`,
  `scripts/release/lint-changelog.mjs`, and `scripts/changelog-fold.mjs
  --check`. The `[Unreleased]` compare-link fresh block in `CHANGELOG.md` had
  picked up the `[0.8.9]` link at the release cut, and nothing caught it. The
  link now sits outside the block.
- The Linux offline installer step now runs
  `installer-mktemp-failure`, `installer-success-cleanup`,
  `public-installer-staging-creation-failure`, and
  `public-installer-tmpdir-spaces`. They had merged without being added to the
  step, which made the `installer-offline-suite` guard fail.

### Changed (developer guide)

- `CLAUDE.md` names `rmcp` 3.9 as the MCP SDK. The duplicate
  `[Unreleased]` agent-quickstart bullet in `CHANGELOG.md` was removed, because
  the `changelog.d/agent-quickstart.md` fragment already records that change.

### Changed (architecture docs)

- `docs/architecture.md` now lists the library-only `phantom_core::account_ops`
  engine in the current-state map and the sources-of-truth list, with a link
  to its design note. It states that no CLI or MCP command calls the engine.

### Added (`phantom git-credential`)

- `phantom git-credential get`, `store` and `erase` implement the Git
  credential-helper protocol for HTTPS github.com. The helper hands the
  selected project vault credential only to a pipe; terminals and files are
  refused. Setup and the plaintext handoff boundary are in
  `docs/git-credential.md`.

### Added (`phantom redact --stream`)

- `phantom redact --stream` scrubs known credential shapes from stdin to
  stdout, flushing each line, with no vault access. Lines over 1 MiB are
  rejected. Shape detection cannot cover arbitrary or encoded secrets.

### Added (`phantom fleet-status`)

- `phantom fleet-status` is a read-only, value-free fleet posture report: each
  secret's name, expiry state, last stored validation result and
  rotation-schedule state, plus the names with overdue rotations. `--json`
  emits the schema in `docs/fleet-status.md`; `--strict` exits 2 when anything
  needs attention or the inventory is partial.

### Added (`phantom open`, `phantom logout`, `phantom completion`)

- `phantom open [page]` opens only the reviewed aliases `dashboard`,
  `billing`, `team`, `docs`, `pricing`, `github`, `issues` and `site`, from an
  attached trusted terminal. Arbitrary URLs and unknown aliases are rejected
  before any browser access.
- `phantom logout` deletes persistent cloud authorization from the OS keychain
  after approval in an attached trusted terminal.
- `phantom completion <shell>` prints a completion script for bash, zsh, fish,
  powershell or elvish.

### CI (changelog coverage)

- A docs-drift test fails when a visible CLI command is never mentioned in
  `CHANGELOG.md` or an unfolded `changelog.d/` fragment, so a shipped command
  cannot go unrecorded.

### Changed (documentation index)

- `docs/README.md` now links the `phantom exec`, `phantom git-credential`,
  `phantom fleet-status`, `phantom audit feed` and `phantom agent doctor --json`
  references, the MCP secrets manager overview, the hybrid local quickstart and
  the public fact sheet, which were reachable only by file name.

### CI (documented flag drift)

- A docs-drift test fails when `README.md`, `llms.txt` or a `docs/*.md` file
  shows a `phantom <command> --flag` invocation whose flag the command does not
  define. Arguments after a bare `--` belong to the wrapped command and are
  not checked.

### Security (Personal Cloud token and OAuth-state grants)

- The Supabase migration `20261110053000_revoke_platform_token_oauth_state_columns`
  follows `20261009231437_clamp_browser_table_authority`, whose column revoke
  omitted `platform_tokens` and `oauth_states` and whose table-level revoke
  omitted `oauth_states`. Column grants survive a table-level `REVOKE`, so it
  revokes every `PUBLIC`, `anon` and `authenticated` privilege on `oauth_states`
  and the column privileges on both tables. `service_role` table privileges are
  kept. The migration fails if either table is missing. A rollback script and
  the local grant assertions in `scripts/supabase/assert-local-authority.sql`
  cover it.

### Fixed (`phantom-secrets-mcp` unsupported platform)

- The `phantom-secrets-mcp` npm wrapper resolves the release target before it
  touches the cache, lock, or network. An unsupported platform now exits with
  release guidance and leaves nothing behind, matching the `phantom-secrets`
  wrapper.

### Fixed

- The agent quickstart now directs macOS users to the verified v0.8.7 archive. The documented v0.7.9 Homebrew formula does not support `phantom agent doctor --json`.

## [0.8.9] - 2026-11-09

### Breaking changes and migration

No breaking changes since v0.8.8. Existing installations require no migration.

### Changed (distribution docs checks)

- The root `llms.txt` agent entry point is now a checked distribution
  guide, so its local links, anchors, and release claims are verified with
  the rest of the reader docs.

### Fixed (Unix installer test scripts)

- `scripts/installer-path-shell.test.sh` carries the executable bit like
  every sibling `.test.sh` script.

### Added (`phantom audit hotspots`)

- `phantom audit hotspots` lists the per-secret access-spike alerts that the MCP
  `phantom_audit_hotspot_alerts` tool already reported. It has `--name`,
  `--include-acked`, and `--json`; the JSON keys match the MCP tool.
- Listing is read-only: it never appends `vault.hotspot_alert` events to the
  audit log. Acknowledging or snoozing remains the approval-gated MCP action.

### Added (Unix installer PATH-update tests)

- New `installer-path-shell-export` coverage pins an unrelated `export
  SHELL` line surviving the installer PATH update byte-for-byte; plain,
  quoted, odd-spaced, dollar- and command-referencing, PATH-mentioning, and
  marker-lookalike values; every supported final-line ending; a sole-line
  startup file; beside commented-out, `SHELL_SESSION_HISTORY`, and
  bare-assignment lookalike lines; before and after an already-wired block ;
  across the bash, zsh, and fish startup files of both installer copies and
  the full offline install, proves a SHELL claim inside a file cannot
  redirect the update away from the env-selected startup file, and proves
  the preserved line still evaluates when the updated `.bashrc` is sourced.
  A node-free `installer-path-shell.test.sh` leg checks the same
  preservation in `apps/web/public/install.sh` with the shipped
  `add_to_user_path` alone.

### Fixed (`phantom audit verify` failure guidance)

- `phantom audit verify` now prints actionable next steps when chain
  verification fails; treating the log as unreliable for the flagged
  period, checking `phantom audit incidents` and `phantom leaks plan`, and
  revoking and replacing affected credentials at their providers when
  tampering is suspected; in both the default and `--with-context` output.
- `phantom audit verify --json` reports the same guidance in a `next_step`
  field (`null` when the chain verifies clean).

## [0.8.8] - 2026-11-07

### Added (Unix installer PATH-update tests)

- New `installer-path-alias-fallback` coverage pins an unrelated shell alias
  surviving the installer PATH update byte-for-byte across the startup-file
  fallbacks: unset `SHELL` (the installer runs under bash, which assigns the
  login shell at startup, the update lands in that shell's startup file),
  empty `SHELL` (the `${SHELL:-bash}` default → `.bashrc`), unrecognized
  shells (`sh`, `dash`, `tcsh` → `.bashrc`), and pathless names (`zsh`,
  `fish`) that `basename` maps to their own startup files, each routed to
  the file the installer actually chooses, with every other shell's startup
  file left byte-for-byte untouched, in both installer copies. A marker-only
  file (marker line present, PATH line absent) is already wired for
  `grep -qxF`, so its alias stays untouched, and a full offline install with
  `SHELL` unset proves the login-shell wiring end to end. A node-free
  `installer-path-alias-fallback.test.sh` leg checks the same fallbacks in
  `apps/web/public/install.sh` with the shipped `add_to_user_path` alone.
  Both legs are wired into CI.

### Added (Unix installer PATH-update tests)

- New `installer-path-columns-export` coverage pins an unrelated `export
  COLUMNS` line surviving the installer PATH update byte-for-byte, plain,
  quoted, odd-spaced, dollar-referencing, PATH-mentioning, and
  marker-lookalike values; every supported final-line ending; beside
  commented-out, sibling `LINES`, and bare-assignment lookalike lines; a
  sole-line startup file; before and after an already-wired block, across
  the bash, zsh, and fish startup files of both installer copies and the
  full offline install, and proves the preserved line still evaluates when
  the updated `.bashrc` is sourced. A node-free
  `installer-path-columns.test.sh` leg checks the same preservation in
  `apps/web/public/install.sh` with the shipped `add_to_user_path` alone.
  The previously orphaned `installer-path-lines-export.test.mjs` is also
  wired into the CI installer-test step so it actually runs.

### Added (Unix installer PATH-update tests)

- New `installer-path-editor-export` coverage pins an unrelated `export
  EDITOR` line surviving the installer PATH update byte-for-byte, plain,
  quoted, PATH-lookalike, and marker-lookalike values; every supported
  final-line ending; a sole-line startup file; before and after an
  already-wired block, across the bash, zsh, and fish startup files of both
  installer copies and the full offline install, and proves the preserved
  line still evaluates when the updated `.bashrc` is sourced.

### Fixed (Unix installer PATH-update tests)

- `installer-path-trailing-newline` no longer expects the pre-0.8.1
  substring marker check: a startup file that merely mentions the
  `# phantom-secrets PATH` text is now wired like any unmarked file and its
  mentioning line preserved, matching the line-exact `grep -qxF` contract.

### Added (Unix installer PATH-update tests)

- New `installer-path-lang-export` coverage pins an unrelated `export LANG`
  line surviving the installer PATH update byte-for-byte, plain, quoted,
  odd-spaced, dollar-referencing, PATH-mentioning, and marker-lookalike
  values; every supported final-line ending; a sole-line startup file;
  inside a realistic LC_ALL/LANGUAGE/LC_CTYPE locale block; before and after
  an already-wired block, across the bash, zsh, and fish startup files of
  both installer copies and the full offline install, and proves the
  preserved line still evaluates when the updated `.bashrc` is sourced. A
  node-free `installer-path-lang.test.sh` leg checks the same preservation
  in `apps/web/public/install.sh` with the shipped `add_to_user_path` alone.

### Added (Unix installer PATH-update tests)

- New `installer-path-lc-all-export` coverage pins an unrelated `export
  LC_ALL` line surviving the installer PATH update byte-for-byte, plain,
  quoted, odd-spaced, dollar-referencing, PATH-mentioning, and
  marker-lookalike values; every supported final-line ending; a sole-line
  startup file; before and after an already-wired block, across the bash,
  zsh, and fish startup files of both installer copies and the full offline
  install, and proves the preserved line still evaluates when the updated
  `.bashrc` is sourced.

### Added (Unix installer PATH-update tests)

- New `installer-path-lc-ctype-export` coverage pins an unrelated `export
  LC_CTYPE` line surviving the installer PATH update byte-for-byte, plain,
  quoted, odd-spaced, dollar-referencing, PATH-mentioning, and
  marker-lookalike values; every supported final-line ending; commented-out,
  sibling `LC_*`, and bare-assignment lookalike lines beside the export; a
  sole-line startup file; before and after an already-wired block, across
  the bash, zsh, and fish startup files of both installer copies and the
  full offline install, and proves the preserved line still evaluates when
  the updated `.bashrc` is sourced. A node-free
  `installer-path-lc-ctype.test.sh` leg checks the same preservation in
  `apps/web/public/install.sh` with the shipped `add_to_user_path` alone.

### Fixed (Unix installer PATH update)

- `install.sh` now recognizes its `# phantom-secrets PATH` marker only as a
  whole line, so an unrelated export or comment that merely mentions the
  marker text no longer suppresses the PATH update with a misleading
  "already wired" report.

### Added (Unix installer PATH-update tests)

- New `installer-path-tz-export` coverage pins an unrelated `export TZ`
  line surviving the installer PATH update byte-for-byte, plain, quoted,
  odd-spaced, dollar-referencing, POSIX rule, colon-prefixed zone path,
  PATH-mentioning, and marker-lookalike values; every supported final-line
  ending; a sole-line startup file; beside commented-out, TZDIR, and
  bare-assignment lookalike lines; before and after an already-wired block ,
  across the bash, zsh, and fish startup files of both installer copies and
  the full offline install, and proves the preserved line still evaluates
  when the updated `.bashrc` is sourced. A node-free
  `installer-path-tz.test.sh` leg checks the same preservation in
  `apps/web/public/install.sh` with the shipped `add_to_user_path` alone.

### Added (Unix installer PATH-update tests)

- Restore comment, source-line, whitespace, and order-preservation fixtures for both installer copies, including exact marker near-matches and repeated updates.
- Exercise reversed order and complete offline installs for bash, zsh, and fish startup-file formats, including observable Bash sourcing behavior.

### Added (Unix installer staging tests)

- A node-free `installer-staging-failure.test.sh` leg runs the shipped
  `scripts/install.sh` end-to-end under `env -i` while PATH shims make each
  staging-creation step fail in turn, `mktemp -d` refusing the private
  template, `chmod 700` failing on the created stage, the staging
  subdirectories failing halfway, and `mktemp` reporting success for a
  directory that does not exist. Every run must exit nonzero before any
  download, leave a preexisting destination byte-for-byte intact, and
  release the install lock with no stage, backup, or lock sibling left
  beside the destination.

This source candidate includes installer regression coverage and public release evidence updates since 0.8.7. Publication remains subject to the release workflow.

### Breaking changes and migration

No breaking changes since v0.8.7. Existing installations require no migration.

### Changed

- Bound public installer guidance and release evidence to the qualified v0.8.7
  GitHub release, including six native acceptance rows and 19 verified assets.
  Package defaults and hosted service availability remain separate claims.

## [0.8.7] - 2026-11-06

The qualified GitHub release carries the unpublished 0.8.6 source and changes
since the previous published release, `0.7.9`. Tags v0.8.0 through v0.8.6
remain immutable; none establishes a qualified public release.

### Fixed

- Release smoke validation requires both the exact full-CI qualifier and the native build dependency on the actual attestation job. Its complete supplemental publication/receipt suite now runs in the existing CI contract step before tagging. This repairs the source-only smoke assertion that rejected the immutable 0.8.6 candidate after its successful full 20-role producer; no native artifacts, attestations or public/npm writes occurred for that candidate.

- Source-version installer and web guidance checks follow cross-checked Cargo/npm/changelog metadata while retaining strict unique assignments and independent published-release claims. This repairs the stale 0.8.4 assertions that failed the immutable 0.8.5 candidate; older tags and failed qualification remain unchanged.
- Shell PATH setup requires an exact standalone Phantom marker, handles
  unterminated shell-config lines and trailing backslashes, and restores the
  previous config if verification after replacement fails.
- Citation metadata and generated public installation guidance retain the
  verified published release instead of promoting an unqualified source version.
- npm wrappers derive their strict release identity from their own packaged
  metadata before cache access or binary execution. The reviewed six-file
  inventory is closed against missing, extra, duplicate, or substituted files.
- Installer regressions retain independent GNU/BSD diagnostics, real zsh
  startup coverage, literal-dollar and shell-fallback paths, leading whitespace,
  trailing comments, exact operation/path checks, and foreign-byte sentinels.
- Release qualification reuses or dispatches one exact manual tag producer,
  requires all 20 roles and critical steps, and revokes stale run/attempt or
  source-policy evidence before native work and every public/npm write.
- A closed native Windows diagnostic mode preserves the original installer
  bounds and reports safe timeout facts; partial diagnostics cannot qualify a
  release or trigger publication.

### Breaking changes and migration

Upgrading from the last published `0.7.9` includes the output changes recorded
in the 0.8.4 source tranche. JSON consumers must accept `mode: log` and
findings with `kind: log`, plus additive schema identifiers and `status.kind`.
Do not combine `log_path` with `runtime=true`. `validate schedule --json` returns an object; strict agent
readiness failures use exit 2. Broader credential scanning can require removing
or protecting exposed values. Review the 0.7.10, 0.8.0 and 0.8.4 source entries
for details. Vault format and route-owned proxy authentication stay unchanged;
this release grants no new reveal, hosted-service or provider authority.
Existing `v0.8.0` and `v0.8.1` tags stay immutable, as do reserved v0.8.2,
v0.8.3, v0.8.4, v0.8.5 and v0.8.6. The qualified v0.8.7 GitHub assets and
their checksums are available; see
[distribution status](docs/distribution-status.md) for channel evidence.

## [0.8.6] - 2026-11-06

Qualification note: the exact full 20-role CI producer passed, but the later
release-owned source smoke suite failed before native builds or any publication
writer. The immutable tag is unqualified for distribution and is not retried.

This candidate carries the unpublished 0.8.5 source and the changes since the
last published `0.7.9`. Tags v0.8.0 through v0.8.5 remain
immutable; none establishes a qualified public release.

### Fixed

- Source-version installer and web guidance checks follow cross-checked Cargo/npm/changelog metadata while retaining strict unique assignments and independent published-release claims. This repairs the stale 0.8.4 assertions that failed the immutable 0.8.5 candidate; older tags and failed qualification remain unchanged.
- Shell PATH setup requires an exact standalone Phantom marker, handles
  unterminated shell-config lines and trailing backslashes, and restores the
  previous config if verification after replacement fails.
- Citation metadata and generated public installation guidance retain the
  verified published release instead of promoting an unqualified source version.
- npm wrappers derive their strict release identity from their own packaged
  metadata before cache access or binary execution. The reviewed six-file
  inventory is closed against missing, extra, duplicate, or substituted files.
- Installer regressions retain independent GNU/BSD diagnostics, real zsh
  startup coverage, literal-dollar and shell-fallback paths, leading whitespace,
  trailing comments, exact operation/path checks, and foreign-byte sentinels.
- Release qualification reuses or dispatches one exact manual tag producer,
  requires all 20 roles and critical steps, and revokes stale run/attempt or
  source-policy evidence before native work and every public/npm write.
- A closed native Windows diagnostic mode preserves the original installer
  bounds and reports safe timeout facts; partial diagnostics cannot qualify a
  release or trigger publication.

### Breaking changes and migration

Upgrading from the last published `0.7.9` includes the output changes recorded
in the 0.8.4 source tranche. JSON consumers must accept `mode: log` and
findings with `kind: log`, plus additive schema identifiers and `status.kind`.
Do not combine `log_path` with `runtime=true`. `validate schedule --json` returns an object; strict agent
readiness failures use exit 2. Broader credential scanning can require removing
or protecting exposed values. Review the 0.7.10, 0.8.0 and 0.8.4 source entries
for details. Vault format and route-owned proxy authentication stay unchanged;
this candidate grants no new reveal, hosted-service or provider authority.
Existing `v0.8.0` and `v0.8.1` tags stay immutable, as do reserved v0.8.2,
v0.8.3, v0.8.4 and v0.8.5. Keep using checksum-verified v0.7.9 assets until a new
release receipt exists.

## [0.8.5] - 2026-11-06

This candidate carries the unpublished 0.8.4 source and the changes since the
last published `0.7.9`. Tags v0.8.0 through v0.8.4 remain
immutable; none establishes a qualified public release.

### Fixed

- Shell PATH setup requires an exact standalone Phantom marker, handles
  unterminated shell-config lines and trailing backslashes, and restores the
  previous config if verification after replacement fails.
- Citation metadata and generated public installation guidance retain the
  verified published release instead of promoting an unqualified source version.
- npm wrappers derive their strict release identity from their own packaged
  metadata before cache access or binary execution. The reviewed six-file
  inventory is closed against missing, extra, duplicate, or substituted files.
- Installer regressions retain independent GNU/BSD diagnostics, real zsh
  startup coverage, literal-dollar and shell-fallback paths, leading whitespace,
  trailing comments, exact operation/path checks, and foreign-byte sentinels.
- Release qualification reuses or dispatches one exact manual tag producer,
  requires all 20 roles and critical steps, and revokes stale run/attempt or
  source-policy evidence before native work and every public/npm write.
- A closed native Windows diagnostic mode preserves the original installer
  bounds and reports safe timeout facts; partial diagnostics cannot qualify a
  release or trigger publication.

### Breaking changes and migration

Upgrading from the last published `0.7.9` includes the output changes recorded
in the 0.8.4 source tranche. JSON consumers must accept `mode: log` and
findings with `kind: log`, plus additive schema identifiers and `status.kind`.
Do not combine `log_path` with `runtime=true`. `validate schedule --json` returns an object; strict agent
readiness failures use exit 2. Broader credential scanning can require removing
or protecting exposed values. Review the 0.7.10, 0.8.0 and 0.8.4 source entries
for details. Vault format and route-owned proxy authentication stay unchanged;
this candidate grants no new reveal, hosted-service or provider authority.
Existing `v0.8.0` and `v0.8.1` tags stay immutable, as do reserved v0.8.2,
v0.8.3 and v0.8.4. Keep using checksum-verified v0.7.9 assets until a new
release receipt exists.

## [0.8.4] - 2026-11-06

This source candidate carries the unpublished 0.8.3 source tranche and earlier
changes since the last verified public release, v0.7.9. The v0.8.3 tag is
reserved and remains immutable. Source metadata does not establish publication.

### Included since the last published release

- Value-blind agent-log scanning through `phantom check --log PATH` and MCP
  `phantom_check` `log_path`, with bounded input and symlink refusal.
- Broader dotenv and config scanning, schema-tagged JSON reports, safer env
  examples, wrap/sync fixes, bounded audit reads, and vault memory hygiene.
- Fixed route-owned fleet proxy authentication for Devin, Cursor Cloud, and
  Resend; client headers and bodies still never resolve mappings.
- The `async-executor` security update and installer failure-path coverage
  prepared in `0.8.1`. These source changes were not separate public releases.

### Fixed

- Shell PATH setup requires an exact standalone Phantom marker, handles
  unterminated shell-config lines and trailing backslashes, and restores the
  previous config if verification after replacement fails.
- CLI proxy bind, audit read/cursor, multi-project init, login, and cloud
  failures include actionable recovery guidance without printing secret values.
- Hosted device approval and polling return generic, non-cacheable errors
  when their backing operations fail.
- Citation metadata and generated public installation guidance retain the
  verified published release rather than promoting the source candidate.
- Supabase migration verification names duplicate migration files and explains
  a missing migration directory.

### Breaking changes and migration

When upgrading from the last published `0.7.9`, JSON consumers of
`phantom check --json` and MCP `phantom_check` must accept `mode: log` and
findings with `kind: log`. `log_path` cannot be combined with `runtime=true`.
Existing worktree, staged, and runtime reports retain their fields. Consumers
must tolerate additive schema identifiers and `status.kind`; `validate schedule
--json` now returns the schedule object rather than a JSON-encoded string.
Credential comments and additional supported config files can now make
`phantom check` fail: remove or protect the credentials rather than relaxing
the check. Under `agent doctor --strict --json`, non-ready results use exit 2;
non-strict defaults remain unchanged. Review the `0.7.10` and `0.8.0`
source-tranche entries below for detailed output fixes.
The vault format and route-owned proxy authentication boundaries are unchanged.
This candidate does not commission hosted services or enable live provider
issuance. Existing `v0.8.0` and `v0.8.1` tags stay immutable. Install the
checksum-verified `v0.7.9` assets until a new release receipt exists.


## [0.8.3] - 2026-11-06

This source candidate includes the 0.8.2 source tranche and subsequent installer fixes. The `v0.8.2` tag is reserved; the latest verified published release remains `v0.7.9` until publication is established.

### Installer

- Preserve installer PATH handling and staging security checks across supported environments.

## [0.8.2] - 2026-11-05

This source candidate includes the unpublished `0.7.10`, `0.8.0`, and `0.8.1`
source tranches plus installer recovery, CLI diagnostics, and hosted device-auth
error handling merged since the reserved `v0.8.1` tag.
The latest published immutable GitHub release remains `v0.7.9`; neither the
`v0.8.0` nor `v0.8.1` tag proves publication. This candidate must complete the
sanctioned release workflow before its artifacts or packages are available.

### Included since the last published release

- Value-blind agent-log scanning through `phantom check --log PATH` and MCP
  `phantom_check` `log_path`, with bounded input and symlink refusal.
- Broader dotenv and config scanning, schema-tagged JSON reports, safer env
  examples, wrap/sync fixes, bounded audit reads, and vault memory hygiene.
- Fixed route-owned fleet proxy authentication for Devin, Cursor Cloud, and
  Resend; client headers and bodies still never resolve mappings.
- The `async-executor` security update and installer failure-path coverage
  prepared in `0.8.1`. These source changes were not separate public releases.

### Fixed

- Shell PATH setup requires an exact standalone Phantom marker, handles
  unterminated shell-config lines and trailing backslashes, and restores the
  previous config if verification after replacement fails.
- CLI proxy bind, audit read/cursor, multi-project init, login, and cloud
  failures include actionable recovery guidance without printing secret values.
- Hosted device approval and polling return generic, non-cacheable errors
  when their backing operations fail.
- Citation metadata and generated public installation guidance retain the
  verified published release rather than promoting the source candidate.
- Supabase migration verification names duplicate migration files and explains
  a missing migration directory.

### Breaking changes and migration

When upgrading from the last published `0.7.9`, JSON consumers of
`phantom check --json` and MCP `phantom_check` must accept `mode: log` and
findings with `kind: log`. `log_path` cannot be combined with `runtime=true`.
Existing worktree, staged, and runtime reports retain their fields. Consumers
must tolerate additive schema identifiers and `status.kind`; `validate schedule
--json` now returns the schedule object rather than a JSON-encoded string.
Credential comments and additional supported config files can now make
`phantom check` fail: remove or protect the credentials rather than relaxing
the check. Under `agent doctor --strict --json`, non-ready results use exit 2;
non-strict defaults remain unchanged. Review the `0.7.10` and `0.8.0`
source-tranche entries below for detailed output fixes.
The vault format and route-owned proxy authentication boundaries are unchanged.
This candidate does not commission hosted services or enable live provider
issuance. Existing `v0.8.0` and `v0.8.1` tags stay immutable. Install the
checksum-verified `v0.7.9` assets until a new release receipt exists.


## [0.8.1] - 2026-11-03

This patch release rolls up the installer, CLI-contract, and dependency
work merged since `0.8.0`. It does not change the vault format, the proxy,
or the MCP tool catalog. The `v0.8.0` tag is not moved or replaced.
GitHub and npm publication of `0.8.1` follow the existing tag workflow.

### Fixed

- `Cargo.lock` moves `async-executor` from 1.14.0 to 1.14.1, which
  removes a use-after-free advisory from the dependency tree.
- The PowerShell installer candidate pin is derived from source metadata
  by the release check instead of a separately maintained copy.
- `scripts/install.sh` passes a shell syntax check, and its candidate
  copy stays byte-consistent with the documented quickstart.

### Added

- CLI tests pin the exit status for `--help`, an unknown command, and an
  unknown flag.
- Installer tests cover download failure, a missing tool or executable,
  an unsupported platform or architecture, a staging directory with
  spaces, staging uniqueness, and extraction failure.
- Documentation covers the installer PATH update steps, device-code
  readability, and the quickstart staging copy check.

### Breaking changes and migration

None. This release does not change the vault format, the proxy, the MCP
tool catalog, or any CLI output field. Existing `v0.8.0` artifacts stay
immutable.

## [0.8.0] - 2026-11-02

This minor release adds a value-blind scan of agent logs and transcripts
on top of `0.7.10`. Vault files and `phm_` mappings stay readable. The
`v0.7.10` tag is not moved or replaced. GitHub and npm publication of
`0.8.0` follow the existing tag workflow.

### Added

- `phantom check --log PATH` and MCP `phantom_check` with `log_path` scan
  one agent log or transcript. The report names the file, the line, and
  the credential shape. It does not print the matched text, a `phm_`
  mapping, or any other secret value. A symlink is refused. A file over
  8 MiB, or a line over 1 MiB, is refused instead of scanned in part.
  `log_path` cannot be combined with `runtime=true`.

### CI

- Auto-tag creates an annotated `v<version>` tag. The release workflow
  rejects a lightweight tag, which is why the `v0.7.10` tag push did not
  publish a GitHub Release. That tag is immutable and is not moved.

### Breaking changes and migration

Pre-1.0 minor releases may change unstable interfaces. This release does
not change the vault format. Existing `v0.7.10` artifacts stay immutable.
`phantom check --json` and MCP `phantom_check` can report `mode` `log`
and findings with `kind` `log`. Existing worktree, staged, and runtime
reports keep their fields. A consumer that rejects an unknown `mode` or
`kind` must accept `log`. Live provider issuance stays hard-denied.

## [0.7.10] - 2026-11-01

This release rolls up the hardening and fixes merged since `0.7.9`: dotenv,
comment, and `.phantom.toml` scanning in `phantom check` and the pre-commit
scan, value-blind schema-tagged JSON reports, safer `.env.example`
generation, `phantom wrap` and `phantom sync` correctness, symlink-safe audit
readers, and vault memory hygiene. It adds no live provider issuance: provider
issuance and rotation stay hard-denied before credential or network access.
The `v0.7.9` tag and GitHub Release are not moved or replaced.

### Added (built-in fleet exec routes)

- `phantom exec` has three more built-in proxy routes, each with one vault
  name, one upstream and one fixed `Authorization: Bearer` header:
  `fleet_devin` (`DEVIN_API_KEY` to `api.devin.ai`), `fleet_cursor_cloud`
  (`CURSOR_API_KEY` to `api.cursor.com`) and `fleet_email`
  (`FLEET_EMAIL_API_KEY` to `api.resend.com`). Telegram needs path injection
  and is not a built-in route.

### Changed (README leads with agent commands, site agent console)

- The README opens with copy-paste install, JSON status, and MCP setup for
  Claude, Cursor, and Codex, plus diagrams, an FAQ, and a star link.
- The website adds an agent quickstart console with the same snippets and a
  combined GitHub star count. Pageviews are recorded only when
  `NEXT_PUBLIC_POSTHOG_KEY` is set and Do Not Track is off.

### Fixed (audit show --output, rotate --batch expiry dates, validate history)

- `phantom audit show --output FILE` without `--json` printed the events to
  the terminal, left the file empty and reported "wrote 0 line(s)". The
  human-readable events now go into the file, as the flag promises.
- The Old Expiry and New Expiry columns of `phantom rotate --batch` used
  365-day years and 30-day months, so 26 Oct 2026 printed as 13 Nov. They
  now print the real UTC calendar date.
- `phantom validate history` always ended with "Use --last N to see more",
  even when every run was shown. It now says "Showing all N run(s)" then.

### Fixed (counts and JSON in audit alerts, batch rotation and analytics)

- `phantom audit alerts` printed the listed count as the total: 120 alerts
  with the default `--last 50` read "50 leak alert(s) (most recent 50 shown)".
  The header now counts every alert in the file, and `--last 0` no longer
  says "No leak alerts found" when alerts exist.
- `phantom rotate --batch --json` printed "Found N secret(s) due..." on stdout
  ahead of the JSON array, and plain text when nothing was due, so the output
  did not parse. Under `--json` stdout now carries only JSON (`[]` when there
  is nothing to rotate) and the progress line goes to stderr.
- Audit analytics divided accesses by elapsed time but bucketed them by
  calendar day, so one access just before midnight and one just after gave
  an average of 2 a day with a busiest day of 1. The average now divides by
  the calendar days from the first access to the last, inclusive.

### Fixed (`phantom expiry enforce` text output names every failure)

- With `--fail-closed`, the text output said only how many secrets had no
  expiry policy and never named them. When expired secrets were also present
  it dropped that failure entirely, so the exit status was 1 for reasons the
  output did not show. It now lists each no-policy secret with a hint to run
  `phantom expiry set`, alongside the expired ones.
- A secret that expired under a day ago read "0 day(s) overdue"; it now
  reads "expired less than a day ago".

### Fixed (expiry check at 0 days listed unexpired secrets)

- `phantom secrets-expiring-soon --days 0` and the MCP
  `phantom_secrets_expiry_check` tool with `days: 0` are documented to list
  only secrets that have already expired, but they also listed a secret that
  expires later today. Such a secret now appears from `--days 1` on.

### Fixed (validation history was never recorded)

- `phantom validate history`, MCP `phantom_validation_history` and the last
  run shown by `phantom validate schedule --status` stayed empty forever:
  `phantom validate --check-all` and MCP `phantom_validate_all` never
  recorded a run. Each run that checks values is now recorded (counts only,
  no names or values). A failed write is reported and never changes the
  verdict. A run the lifecycle gate refused entirely sends nothing and is not
  recorded.
- `phantom validate schedule 6h --json` printed the schedule as a string
  holding JSON (`{"schedule":"{\"interval\":21600}"}`). It now prints the
  same value as `--status --json` (`{"schedule":{"interval":21600}}`).
- `phantom validate --check-all --json` on an empty vault printed a
  hand-written object without `generated_at` and `refused`. It now prints
  the same report shape as every other run.
- Setting a schedule no longer says `--status` starts a background daemon.
  Nothing runs validation on the schedule by itself.

### Fixed (MCP rotation schedule reported every secret overdue)

- MCP `phantom_rotation_schedule_next` judged the schedule against its own
  `last_rotated`, which nothing ever writes, so every scheduled secret came
  back `overdue: true` with `last_rotated_unix: null`, even one stored a
  minute earlier. It now uses the vault's rotation anchor (the later of when
  the value was stored and when it was last rotated), the same age that
  `phantom exec` rotation enforcement checks.

### Fixed (.gitignore checks follow Git's rules for `.env`)

- `phantom doctor` (CLI and MCP) and `phantom agent` decided whether `.env`
  was ignored by looking for one literal `.env` line. A `.gitignore` using
  `/.env`, `**/.env`, `/**/.env` or `.env*` drew a warning (and `--fix` appended a
  duplicate line), while one that ignored `.env` and then un-ignored it with
  a later `!.env` passed. The checks now apply the last matching rule as Git
  does, and a negated `.env` gets its own warning; `phantom agent` adds its
  env patterns again when a later `!.env` cancelled them. Patterns the
  reader does not understand still count as not covering `.env`.
  The CLI doctor also checks (and with `--fix` appends) the managed
  dotenv's own name from `.phantom.toml`, such as `.env.production`, where
  it used to check `.env` whatever file Phantom managed.

### Added (`phantom add --generate`)

- `phantom add <KEY> --generate` stores a locally generated 256-bit random
  secret and prints only a value-free JSON receipt (`name` plus its SHA-256
  `fingerprint`). Creation is create-only inside the same exact-before
  transaction as `add`, so existing names are always refused.
- MCP `phantom_add_secret` accepts `generate: true` behind the existing
  `confirm` plus one-use `approval_token` gates; with `generate` unset it
  keeps refusing plaintext. See `docs/generated-secrets.md`.

### CI (daily full-suite queue wait)

- Added `scripts/ci/daily-matrix.mjs` and `scripts/ci/offpeak-schedule.json`: the
  tool computes an affected-only OS matrix for the daily `Test (${{ matrix.os }})`
  job (per-leg `cfg` routing, failing closed to all three legs) and emits the
  additive off-peak cron `43 3 * * *`. Required check names are unchanged, and
  the suite asserts a projected wall time inside the 900-second budget.

### CI (PR classification engine)

- Added `scripts/ci/pr-classify.mjs`: one tested engine computing every
  changed-file classification `ci.yml` and `codeql.yml` need, suite
  selection, the `platform` OS-matrix flag, and per-language CodeQL selection.
  It carries forward the unlanded parts of #547: the `full-ci` label alias for
  `ci:full-os`, Tier-1 `.github/CODEOWNERS` paths selecting the OS matrix, an
  unreadable diff failing closed to full coverage, and `.github/` or
  build/dependency-config changes scanning all five CodeQL languages. The
  workflow wiring is a G1-gated follow-up documented in
  `scripts/ci/pr-classify.md`.
- `scripts/fast-check.sh` now runs `scripts/ci/*.test.mjs`, giving the
  previously unwired `daily-matrix.test.mjs` suite an executed home.

### Fixed (doctor names the managed dotenv file)

- `phantom doctor` and the MCP `phantom_doctor` tool now name the dotenv file
  the project manages in their dotenv lines, for example
  `.env.local has 2 unprotected secret(s)` or `No .env.local file in current directory`.
  Before, these lines always said `.env`, even when `.phantom.toml` manages
  another file such as one chosen with `phantom init --from`. Only the
  message text changes. Which file doctor checks, the issue counts and the
  exit codes stay the same.

### Security (dotenv file names with control characters are refused)

- A `phantom.dotenv_path`, or an `env_path` argument to the MCP
  `phantom_init` tool, that contains a control character such as a newline
  is now refused as an invalid file name. Such a name was echoed into doctor reports, results
  returned to MCP agents and, with `doctor --fix`, a `.gitignore` line, where
  it could forge extra lines.

### Added (`--dry-run` for `phantom init`, `phantom add`, and `phantom remove`)

- `phantom init --dry-run` prints the keys it would protect, the project
  files it would write, and the encrypted-file vault path it would create,
  then exits without creating a vault or changing any file. When
  `.claude/settings.local.json` or `.mcp.json` already exist, it prints
  `may update <path>` and does not take the project lock.
  `phantom init --all --dry-run` keeps its existing scan report.
  `phantom init --empty --dry-run` reports the config file and the empty
  vault it would create.
- `phantom add --dry-run` and `phantom remove --dry-run` print the key and
  the files that transaction would write without opening the vault, taking a
  project lock, or creating app-data directories. Plan lines use `would add`
  and `would remove`. They print `would add <name> (vault state not checked
  in dry run)` or `would remove <name> (vault state not checked in dry run)`,
  and `dotenv token check uses project config key names only (vault key names
  not checked in dry run)`, because vault key names cannot be listed without
  opening the vault. Config key names still drive the same dotenv token
  refusal a real run uses. Remove also applies the real dotenv mapping rules
  (exactly one phantom mapping for that name) and prints `would remove <name>
  (not in project config)` when `.phantom.toml` has no `[phantom.secrets]`
  entry for it. Add does not read a value. Remove does not ask for the
  trusted-terminal challenge and does not delete the vault entry. None of
  these previews print secret values.

### Security (`phantom check --staged` scans `#` lines inside quoted values)

- The staged credential-shape scan of `.env`, `.env.*` templates and `.envrc`
  skipped every added line that looked like a credential comment on its own,
  so a credential on a `#` line inside a multi-line quoted value was neither
  reported as a comment nor scanned. The scan now skips only the exact lines
  the whole-file comment report names.

### Security (Argon2 working memory and vault plaintext buffers are scrubbed)

- Encrypted-file vault key derivation now supplies its own Argon2 block
  memory and scrubs the whole working set (up to 64 MiB) on drop, including
  on error paths. `hash_password_into` freed that memory unscrubbed, and the
  final memory block alone determines the derived key. The `argon2` crate's
  `zeroize` feature is enabled so its internal hash state is cleared too.
- `phantom_vault::crypto::decrypt` (and the per-vault warm-unlock cache) now
  returns plaintext in a `Zeroizing<Vec<u8>>`, so decrypted vault JSON is
  scrubbed on drop even if a caller forgets to wrap it. Derived keys moved to
  `Zeroizing<[u8; 32]>`; manual `key.zeroize()` calls were removed.
- The vault's pretty-JSON write path serializes through a zeroizing `Write`
  sink that grows by copying into a fresh scrubbed buffer instead of letting
  `Vec` reallocate plaintext prefixes in place. Emitted bytes are identical.

### Fixed (dotenv comments holding credentials fail every clean check)

- `phantom check`, `phantom check --staged`, the MCP `phantom_check` tool
  and the compliance `env_clean` check judged dotenv files only by their
  parsed entries, so a credential left in a comment passed clean unless
  it matched a code-token shape. A commented-out secret assignment with
  no known prefix (`# AWS_SECRET_ACCESS_KEY=<opaque>`,
  `# DATABASE_URL=postgres://<db-host>/<db>`) committed and scanned
  unreported everywhere, though `phantom doctor` already warned on it.
  All four surfaces now report each commented-out secret assignment by
  name and each other credential-holding comment (a prose note or a
  trailing comment) by line, in both `.env` files and `.envrc`, while
  the staged code scan skips exactly the lines already reported so a
  value is never reported twice.

### Fixed (`phantom check --staged` scans dotenv comments and `.phantom.toml`)

- The pre-commit scan classified staged dotenv files only through the
  dotenv parser, which never sees comments, so a key commented out in a
  committable `.env.example` (`# OPENAI_API_KEY=<key>`) or left in a note
  after a placeholder was reported clean and the commit went through. A
  staged `.phantom.toml` was read only for risky routes and never scanned
  for credentials at all. Both now also get the staged code scan of their
  added lines; a dotenv file that already has entries reported by name is
  not scanned twice.

### Added (schema id on doctor, why, check, and agent doctor JSON)

- `phantom doctor --json`, `phantom why --json`, `phantom check --json`, and
  `phantom agent doctor --json` already printed machine-readable reports.
  Each report now starts with a `schema` string: `phantom.doctor.v1`,
  `phantom.why.v1`, `phantom.check.v1`, or `phantom.agent.doctor.v1`.
  The rest of the JSON is unchanged, and the human output is unchanged.
  Reports still omit secret values. Names appear only where the human
  output already prints them. The new `schema` key is additive, so a
  consumer that requires an exact key set must accept it. Existing exit statuses
  are preserved without `--strict`. For a missing key, `phantom why` exits 1
  in the human view; the JSON view exits 0 by default or 2 with `--strict`.
  The human `phantom agent doctor` view uses the readiness report's exit code,
  while its JSON view exits 0 by default or 2 for a non-ready verdict with
  `--strict`.

  `phantom doctor --strict`, `phantom why --strict`, and
  `phantom agent doctor --json --strict` share one exit table:

  | Code | Meaning |
  | --- | --- |
  | 0 | No issues. Doctor found none, why says the key is protected, or the agent doctor verdict is `ready`. |
  | 1 | Command failure (usage, IO, parse, or another error). This is not an issues-found result. |
  | 2 | Issues found, only when `--strict` is set. |

  A usage error also exits 2 and prints no report. An issues-found result
  prints the report, then exits 2. Doctor counts every issue the same.
  A warning counts. There is no severity weighting. Why exits 2 when the
  JSON report is not protected (the key is missing or unprotected) and when
  the human view classifies the key as not protected. A missing key in the
  human view is still a command error (exit 1)
  because that path prints no report. Agent doctor maps `degraded`, `blocked`,
  and `unknown` to exit 2. That replaces the earlier agent doctor mapping of
  0 ready, 2 degraded, 1 blocked, 3 not evaluated. `--vault` and `--strict`
  still apply only to `phantom agent doctor --json`. Without `--strict`,
  doctor and why keep their previous exits, and `phantom agent doctor --json`
  stays 0. The human `phantom agent doctor` view still uses the readiness
  report's own exit code.

  For agent doctor JSON, key on `schema` (`phantom.agent.doctor.v1`). The
  `.vN` suffix changes only when the JSON shape breaks. `schema_version`
  (currently 1) and `kind` (`phantom.agent.preflight`) stay so older readers
  keep working.

### Added (`phantom status --json` schema id)

- The status document now carries `"kind": "phantom.status"`, the same
  document-id convention `phantom agent doctor --json` uses
  (`phantom.agent.preflight`), so an orchestrator can distinguish this
  contract from other Phantom JSON documents that share `schema_version: 1`.
  The change is additive within schema version 1: consumers keep ignoring
  unknown fields, and a build predating `kind` simply reports as unknown
  status to a consumer that requires it. See `docs/hub-status-contract.md`.

### Added (local posture history store)

- `phantom-secrets-core` gains a local posture history store: counts and
  yes/no flags only, never secret names or values, kept owner-only under
  `~/.phantom/posture/` and capped at 2000 records. Set
  `PHANTOM_POSTURE_HISTORY=0` to turn it off; reads and writes then touch
  nothing. On non-Unix platforms the owner and file-mode check on the host
  key is skipped, so the key's protection there rests on the user profile's
  own permissions.
- History reads and writes validate the schema and metadata and reject unsafe
  file targets and permissions. Writes refuse records from a different host
  key. Reads are size-bounded and corrupt histories are preserved without
  replacing an earlier recovery copy.
- `phantom-secrets-core` now declares `rust-version = "1.89"` (needed for
  `std::fs::File::try_lock`).

### Fixed (monthly rotation schedules follow calendar months)

- A `monthly` rotation schedule counted 30-day blocks from 1970, so a schedule
  for the 1st fired on whatever calendar day the block started, and
  `phantom_rotation_schedule_next` and validation reported that day. Monthly
  slots now fall on `day_of_month` of each calendar month in UTC, on the
  month's last day when it is shorter (the 31st is February 28 or 29).
  `describe` now says `monthly@1st`, not `monthly@1th`. Enforcement's fixed
  30-day window is unchanged.

### Fixed (commented-out secret detection: docs placeholders and quoted PEM headers)

- Commented-out assignments whose value is a docs-style placeholder, such as
  `# API_KEY=your.key.here`, `# API_KEY=...`, `# API_KEY=<your-key>` or
  `# SECRET_TOKEN=YOUR_TOKEN_HERE`, were reported by `phantom doctor` and
  `phantom init` as plaintext secrets left in `.env`. They are now ignored;
  a value that any value rule calls a secret, in whole or in one word, is
  still reported even inside placeholder punctuation, and `.env.example`
  masking is unchanged.
- A commented-out value with an unterminated opening quote, such as the first
  line of a commented multi-line `# CERT_BODY="-----BEGIN PRIVATE KEY-----`,
  was judged with its quote, so value rules that match a prefix missed it
  unless the key name looked secret. It was neither reported nor masked in
  `.env.example`. The quote is now skipped when judging the value; the span
  still covers only that one line.

### Fixed (commented-out secrets in .env are now reported)

- `phantom init` moves live secret entries into the vault, but a secret that
  was only commented out, such as `# OPENAI_API_KEY=<old key>` or
  `# export GITHUB_TOKEN="<token>"`, stayed as plaintext in `.env` and
  nothing said so. `phantom doctor` and MCP `phantom_doctor` now report one
  warning per commented-out assignment that classifies as a secret, naming
  only the key and line number, with a hint to delete the line or store the
  value with `phantom add <NAME> --stdin`; `phantom init` prints the same
  key-and-line warnings when it finishes. Values are never printed, empty
  and `your_<name>_here` placeholders are ignored, and the `.env` file is
  never changed by these checks. `DotenvFile::commented_secret_assignments`
  exposes the existing example-masking detection as (key, line) pairs.

### Fixed (.env.example masks every name the project config declares secret)

- Example generation decided what to mask only from name and value
  heuristics, so a key that `.phantom.toml` lists as a secret (a
  `[phantom.secrets.NAME]` entry or a service's `secret_key`) but whose name
  and value look ordinary, such as `MY_SERVICE_CRED=<short value>`, was copied
  verbatim into the shareable `.env.example`. Those names are now always
  replaced with a placeholder, in live, `export`, quoted and commented-out
  assignments alike. Output for every other entry is unchanged, and without a
  config the heuristics alone decide as before.

### Fixed (.env.example no longer copies credentials in prose comments)

- Example generation masked commented-out assignments and inline comments
  that held a credential, but a full-line prose comment such as
  `# old key: <key>` or `# rotated from <old key> on 2026-01-02` was still
  copied verbatim into the shareable `.env.example`. Every full-line comment
  that is not a commented-out assignment is now judged by the same rule as
  inline comments and, when it holds a credential, replaced with
  `# [comment removed by Phantom: it held a credential]`, keeping its
  indentation and line ending. Commented-out assignments keep their own
  masking, lines inside multi-line quoted values stay part of the value, and
  ordinary prose comments, plain URLs and the generated header are kept.

### Fixed (one refused secret no longer aborts `phantom validate --check-all`)

- `phantom validate --check-all` and MCP `phantom_validate_all` stopped the
  whole run at the first secret the lifecycle gate refused (overdue under
  enforced rotation, demoted to read-only, or unreadable lifecycle metadata),
  so every other secret went unvalidated and no per-secret report came back.
  Each secret is now judged on its own: a refused one is never read or sent
  and appears in the report with status `refused` and its reason (name only),
  a new `refused` count is added to the report, and the rest go on to the
  trusted-terminal consent (CLI) or approval (MCP) and are validated. The run
  still fails when anything was refused: the CLI exits non-zero with each
  refusal, and the MCP result is flagged as an error. The consent challenge
  and the MCP approval bind only the names that will be sent. `--watch`
  keeps refusing the whole name set, since its consent covers a fixed set.

### Fixed (.env.example no longer copies credentials in inline comments)

- Example generation kept every trailing comment after a value verbatim, so
  `PORT=3000 # staging key <key>` or `API_KEY=... # rotated from <old key>`
  put a credential into the shareable `.env.example` even when the value
  itself was masked or was ordinary config. An inline comment (after a live
  entry or after a commented-out assignment) that holds a word the
  classifier's value rules call a secret (a known secret prefix, credentials
  in a URL, or a long high-entropy string; words under 16 characters are
  ignored) is now replaced as a whole by
  `# [comment removed by Phantom: it held a credential]`. Prose comments,
  plain URLs and short words are kept, and quotes, spacing and line endings
  are unchanged.

### Fixed (.env.example no longer copies commented-out secrets)

- `phantom init`, `phantom env`, `phantom doctor --fix`, `phantom agent` and
  the MCP example generator masked live secret entries but copied every
  comment line verbatim, so a key kept commented out in `.env`
  (`# OPENAI_API_KEY=<old key>`, `# export GITHUB_TOKEN="..."`) landed in the
  `.env.example` meant to be committed and shared. A full-line comment that
  holds an assignment the classifier calls a secret now gets the same
  `your_<name>_here` placeholder as a live entry, keeping its quotes and any
  trailing comment. Commented config (`# PORT=8080`) and prose comments are
  unchanged, and `#` lines inside a multi-line quoted value stay part of that
  value.

### Fixed (`phantom check --staged` reads every `.envrc` assignment)

- A staged `.envrc` or `.envrc.local` with an unclosed quote stopped being
  read at that line, and an unclosed quote could pair with the next line's
  opening quote and swallow that assignment, so a credential assigned after a
  shell typo was committed unreported. Each line is now also read on its own
  and the names are combined with the whole-file read, so multi-line quoted
  values are still covered and a typo hides nothing after it.
- A single-quoted value starting with `$` (a `'$argon2id$...'` hash, a
  password beginning with `$`) was skipped as a shell expansion although
  single quotes make it literal text. It is now reported; unquoted and
  double-quoted `$VAR`, `${VAR}`, `$(cmd)` and backticks stay unflagged.
- A name assigned more than once in one `.envrc` is reported once.
- Plain `.env` files are unchanged: an unclosed quote there already fails
  `phantom check` and `phantom check --staged` as malformed dotenv.

### Fixed (`phantom wrap` skips only scripts that already run through `phantom exec`)

- `phantom wrap`, MCP `phantom_wrap` and the shared
  `phantom_core::package_scripts::already_wrapped` treated any script that
  contained `phantom-secrets` or `phantom exec` as already wrapped, so a
  selected script such as `node ./phantom-secrets-demo/server.js`, `npx
  phantom-secrets check` or `echo "phantom exec -- node server.js"` was
  silently left running without the proxy. A script now counts as wrapped only when one of its
  commands actually runs `phantom exec`: `phantom` or `phantom-secrets` (any
  path, `phantom-secrets@VERSION` through a launcher), optionally behind
  `npx`, `pnpx`, `bunx`, `bun x`, `pnpm dlx|exec`, `yarn [dlx|exec]` or
  `npm exec` and Phantom's global flags, followed by `exec`. Quoted text is
  an argument, not a command.
- `phantom unwrap` and MCP `phantom_unwrap` again restore scripts wrapped by
  releases before 0.7.4, which wrote `npx phantom-secrets exec -- <script>`.
  Since 0.7.4 only the current `phantom exec -- <script>` form was restored,
  so those scripts stayed wrapped. A `NAME:raw` that matches neither form is
  still the user's and is left alone.

### Fixed (agent readiness recommends `phantom wrap` only when it would wrap something)

- `phantom agent report`, `phantom agent status` and `phantom agent doctor`
  kept their own "are scripts wrapped" check, separate from the one `phantom wrap`
  uses, so the `package-scripts-not-wrapped` finding could recommend
  `phantom wrap` for a package.json it leaves unchanged (only lint, test or
  typecheck scripts; a shell command line such as
  `NODE_ENV=development next dev`; a script already run through
  `npx phantom-secrets@latest exec`; a user-owned `dev:raw`), and stayed
  silent when one script was wrapped but a selected `build` or `predev` was
  not. The finding now uses the same decision as `phantom wrap`: it is
  reported exactly when `phantom wrap` with its default selection would wrap
  at least one script. Its message now says so.

### Fixed (`phantom validate` applies the lifecycle gates `phantom exec` applies)

- `phantom validate --check-all`, `phantom validate --watch` and
  `phantom_validate_all` read every vault value with a plain retrieve and
  sent it to its provider, so a secret demoted to read-only by the expiry
  policy, or overdue under `enforce_rotation_on_access`, still went over the
  network although `phantom exec` refuses both. Validation now refuses with
  the same "Refusing to validate: ..." lifecycle refusals (names only) before
  the trusted-terminal consent or MCP approval, judges again before any value
  is read, and reads values through the runtime-injection check, so an entry
  demoted in between is never sent. A watch judges every round and ends when
  a secret goes overdue or is demoted. `phantom rotate` still reads the
  outgoing value: rotating is the remedy these refusals name.

### Fixed (why reports the rule the classifier decided by)

- `phantom why`, `phantom why --json` and the MCP `phantom_why` tool
  explained a key with their own copies of the secret heuristics, which had
  drifted from the classifier. `DB_PWD` was reported as `value_pattern` with
  no pattern (the CLI printed no reason at all) although the key-name rule
  `PWD` decided it, and a public-prefixed key such as `VITE_STRIPE_KEY` with a
  secret-shaped value was explained by the `KEY` fragment in its name, which
  the classifier never consults for public-prefixed keys. The classifier now
  returns the rule it decided by (`phantom_core::dotenv::classify_with_reason`),
  and every why surface reports that rule: `reason` and `matched_pattern` always
  match the real classification, `public_prefix_with_secret_value` reports the
  public prefix as `matched_pattern`, and the CLI `Reason:` line names the exact
  key fragment or value rule. Classification itself is unchanged.
- The MCP `phantom_why` summary text still explained a key in its own words:
  every value rule read "the value matches known secret patterns", a public
  prefix overridden by its value gave no rule, and non-secret config listed a
  hand-written subset of the key fragments. The summary now prints the same
  `Reason:` sentence as `phantom why`, from one shared explanation
  (`phantom_core::dotenv::ClassificationReason::explanation`), so a person and
  an agent see the same deciding rule. The JSON report is unchanged.

### Fixed (`phantom wrap` and MCP `phantom_wrap` pick the same scripts)

- The CLI and the MCP tool each kept their own copy of the script selection,
  so the same package.json wrapped differently for a person and an agent:
  `phantom wrap` also wrapped `preview`, while `phantom_wrap` also wrapped
  names containing `type` or `fmt` (`build:types`, `dev:fmt`) that the CLI
  leaves alone, and the two reported a user-owned `NAME:raw` conflict in
  different words. Both now call one shared decision
  (`phantom_core::package_scripts::wrap_scripts` and `unwrap_scripts`) that
  keeps the narrower rule of each: by default only `dev`, `start`, `serve`,
  `build` and `deploy` scripts are wrapped, and lint, test, format, `fmt`,
  `type`, check, clean, prepare and postinstall scripts are not. `preview`
  is no longer wrapped by default; select it with `phantom wrap --only
  preview`. Scripts that already run through Phantom are never wrapped again.

### Fixed (`phantom check --staged` scans direnv `.envrc` assignments like `.env`)

- A staged `.envrc` or `.envrc.local` holds the same `export KEY=value` lines
  as a dotenv file, but the pre-commit scan treated it as code and looked only
  for credential prefixes such as `sk-`. A committed
  `export DATABASE_URL=postgres://app:<password>@host/db`, or a signing value
  with no known prefix, was reported clean, while the same line in `.env` was
  blocked. Each assignment in a staged `.envrc` is now classified by the same
  dotenv rules and reported by name only, with or without `export `. The file
  is still shell: direnv calls (`use nix`, `layout python`, `PATH_add bin`),
  conditionals and repeated names are not errors, and values computed when
  direnv loads (`$(op read ...)`, `${VAR}`, backticks) or left empty are not
  findings. The credential-prefix scan of its added lines still runs.

### Fixed (`phantom check --staged` missed credentials in files git calls binary)

- The pre-commit scan read each staged code file's added lines from
  `git diff`, which prints only "Binary files differ" for a file with a
  `-diff` or `binary` attribute (common for lockfiles, generated code and
  `*.pbxproj`) or with a NUL byte in its content. A credential staged in such
  a file was reported clean and the commit went through. The scan now reads
  the added bytes of every staged file (`git diff --text`); unrelated binary
  assets with no credential shape stay clean.
- A staged text file that is not UTF-8 (Latin-1, for example) failed the
  whole hook as "Staged diff is not valid UTF-8; clean status is
  indeterminate", blocking ordinary commits. Every credential shape scanned
  for is ASCII, so the added lines are now decoded lossily and scanned.
  Staged dotenv files are still refused when they are not UTF-8.

### Fixed (`phantom wrap` / `phantom unwrap` no longer reformat package.json)

- `phantom wrap`, `phantom unwrap`, `phantom_wrap` and `phantom_unwrap`
  re-serialized the whole package.json, which sorted every key alphabetically,
  switched the indent to two spaces and always added a final newline, so one
  wrap produced a diff across unrelated fields. They now edit only the
  affected `scripts` members in the original text: a wrapped script keeps its
  position, its `NAME:raw` copy goes directly after it with the same layout,
  and key order, indentation (spaces or tabs, any width), line endings, string
  escapes and the trailing newline (or its absence) are kept. `phantom unwrap`
  is the exact inverse and restores the file byte for byte. The edited text is
  parsed again and must match the intended change; a package.json the editor
  cannot place the change in (for example a duplicate `scripts` key) is
  refused with no change written.

### Fixed (one hardened active-environment reader)

- `phantom_core::env_scope::read_active_env` and `resolve_env` still followed
  a symlinked `.phantom/env` and returned any name, including `../prod`, so
  only the CLI's own copy of the reader was hardened. They now are the one
  reader: the selector is read without following a symlink, must be UTF-8,
  and must hold a valid environment name; both return an error instead of a
  name, and `resolve_env` validates an explicit environment argument too. `phantom exec` and
  `phantom start` use this reader.
- The refusal for a symlinked, non-UTF-8 or invalid selector told users to
  run `phantom env use <name>`, which the CLI does not accept. It now names
  the working fix: replace `.phantom/env` with a regular file holding one
  valid name, or remove it to serve the default environment.

### Fixed (cloud and team pushes refused a locked vault only after consent)

- `phantom cloud push` and `phantom team vault-push` asked for the typed
  trusted-terminal confirmation before noticing that the project's
  encrypted-file vault was locked (passphrase absent or wrong) or that only a
  partial, keychain-only inventory was visible, so the consent was spent on a
  push that could never succeed. Both now refuse before any consent prompt,
  with the same "Vault locked:" / "Refusing to push ... from a partial
  inventory" errors as before; the check still runs again after consent,
  before any value is read. The MCP `phantom_cloud_push` and
  `phantom_team_vault_push` tools already refused before approval.

### Fixed (cloud push no longer copies a secret demoted to read-only; team push refuses before consent)

- `phantom cloud push` and `phantom_cloud_push` read every value with a plain
  vault retrieve, so a secret the expiry policy demoted to read-only was
  copied into the cloud snapshot, and every machine that later pulled it
  stored it read-write, where `phantom exec` injects it. Both now refuse the
  whole push when any entry is read-only or its lifecycle metadata cannot be
  read, naming entries only: the CLI before the trusted-terminal prompt and
  again after it, and MCP before the one-use approval is requested or
  consumed and again after it, in both cases before any value read, cloud
  passphrase access or network call. Values are then read with the injection
  check, so an entry demoted after the gate is never sent. Rotate or promote
  the entry, then push again.
- `phantom team vault-push` asked for the trusted-terminal confirmation and
  only then refused an overdue enforced secret, a read-only entry or
  unreadable lifecycle metadata, so the user typed the confirmation for a push
  that could not run. These refusals now come before the prompt, from names
  and metadata alone, and run again after it before any value read.
- The read-only lifecycle refusal is one shared function in
  `phantom_vault::rotation_gate` used by `phantom sync`, `phantom_sync`'s
  `live_gate_refusal`, team push and cloud push in the CLI and MCP, so their
  wording cannot drift. Messages are unchanged for sync and team push.
- Unchanged: `phantom reveal` (a trusted-terminal human read), encrypted
  export, and `phantom env copy`, whose copy keeps the source entry's
  read-only mode.

### Fixed (`phantom start` ignored the active environment)

- `phantom start` always served the default environment: after
  `.phantom/env` selected `prod` it quietly mapped the `default/` values (or
  the legacy bare entry), and refused a key that only had a `prod/` entry, while
  `phantom exec` in the same directory served `prod`. Start now resolves the
  environment exactly as exec does and applies the same per-environment
  rotation-on-access gate, read-only lifecycle check and retrieval path: the
  `<env>/NAME` entry, with the legacy bare entry only for the default
  environment. A non-default environment never falls back to default values.
  The "secret(s) mapped" line now names the environment.
- The active-environment selector `.phantom/env` is now read without
  following a symlink, and its contents must be a valid environment name
  (letters, digits, `-`, `_`). `phantom exec` and `phantom start` refuse a symlinked,
  non-UTF-8 or invalid selector before reading any secret value, instead of
  addressing vault entries under an arbitrary prefix.

### Fixed (`phantom wrap` no longer breaks scripts that are a shell command line)

- `phantom wrap` and MCP `phantom_wrap` prefixed each selected script with
  `phantom exec --`. `phantom exec` runs its arguments as one program without
  a shell, so a script such as `NODE_ENV=production node server.js` became a
  script that fails (`NODE_ENV=production` is not a program), and
  `next build && next start` or `node server.js | pino-pretty` ran only the
  first command under the proxy while the rest ran without it. Both now leave
  a script unchanged, with no `:raw` copy, when it is empty, starts with a
  `VAR=value` assignment, chains commands (`&&`, `||`, `|`, `;`, `&`, a line
  break) or uses a subshell; quoted operators and redirections such as
  `2>&1` do not count. The CLI warns once per skipped script (also under
  `--quiet`) and the MCP result lists them with the reason. Simple scripts are
  wrapped exactly as before, and `phantom unwrap` is unchanged. The MCP
  confirmation and approval gates are unchanged.

### Fixed (`phantom sync --dry-run` reports the refusal the live run would return)

- `phantom sync --dry-run` exited 0 and reported a ready plan for a
  selection that the live run refuses: it skipped the rotation-enforcement
  gate and the read-only lifecycle gate. The dry run now applies the same
  gate over the same per-target selection, from vault metadata alone (no
  value read, no prompt, no provider call). When the live run would refuse,
  the report's new `live_gate_refusal` field carries the refusal (names
  only), and the dry run exits non-zero. The `phantom_sync` MCP tool reports
  the same `live_gate_refusal` and says in `next_step` that the live run
  would refuse, instead of telling the agent to run `phantom sync`.

### Fixed (expiry-policy promotion and team push of read-only secrets)

- `phantom_apply_expiry_policy` promoted a read-only secret back to
  read-write whenever `rotated_at` was later than `expires_at`, without
  checking that this `expires_at` was still ahead. A secret rotated once
  after an old expiry whose current expiry had also passed was promoted
  while still expired, only to be demoted again on the next run. Promotion
  now also requires the secret to be unexpired under the same
  `now >= expires_at` rule that demotes it; demotion is unchanged.
- `phantom team vault-push` and `phantom_team_vault_push` read values with a
  plain vault retrieve, so a secret the expiry policy demoted to read-only
  was still encrypted to every team member. Both now refuse the whole push
  before any value read or network call (and, over MCP, before the one-use
  approval is requested or consumed, and again after it) when any entry is
  read-only or its lifecycle metadata cannot be read, naming entries only.
  Values are then read with the injection check, so an entry demoted after
  the gate is never sent. Cloud push, encrypted export, env copy and reveal
  are unchanged.

### Fixed (`phantom sync` no longer pushes a secret demoted to read-only)

- `phantom_apply_expiry_policy` demotes an expired secret to read-only so
  that it is not injected at runtime until it is rotated or promoted, and
  `phantom exec` and foreground `phantom start` refuse it. A live
  `phantom sync` still read it with a plain vault retrieval and pushed it to
  Vercel or Railway, where every deployment injects it. The live sync
  preflight now refuses the whole run when any selected entry is read-only
  (or its lifecycle metadata cannot be read), before the trusted-terminal
  review, any vault value read, or any provider call; the error names the
  entries only. The value read itself now uses the runtime-injection check,
  so an entry demoted between the preflight and the read is recorded as a
  retrieval failure and never sent. `--dry-run` is unchanged. Confirmations
  and the trusted-terminal challenge are unchanged.

### Fixed (a cross-project copy holds its source project's lock until it commits)

- `phantom copy` and MCP `phantom_copy_secret` verified the source project's
  entry before and after the destination writes but did not hold the source
  project's transaction lock, so a source change that landed and was reverted
  between the checks, or landed after the final check, was not excluded. The
  copy transaction now holds both projects' locks for the whole commit, taken
  in one global order (process-local shards by index, then each project's
  filesystem locks by the digest of its canonical path), so two copies in
  opposite directions wait for each other instead of deadlocking, and a
  source and destination that are one canonical project take its lock once.
  The before/after source checks stay as defence in depth.
  `commit_init_with_source_vault` now takes the source project directory, and
  a source change caught mid-commit is reported as
  `InitTransactionError::SourceChangedDuringCommit` with the same message the
  generic commit error carried. Confirmations, approvals and the
  trusted-terminal challenge are unchanged.

### Fixed (evidence verification, MCP approval, workspace-request, leak-profile and compliance-report state resolve through a retained directory)

- `phantom-evidence` receipt verification still opened the lock, integrity
  key and log by path, so renaming `~/.phantom` or `~/.phantom/evidence` away
  after the store opened and putting another directory there redirected the
  reads. Verification now opens each file read-only relative to the
  directories the store retained, through the new
  `PrivateStateDir::open_file_readonly`: never created, never chmod-ed, a
  symlink never followed, and a non-regular, multiply linked, foreign-owned
  or non-0600 file refused as unsafe storage.
- The MCP approval store and the workspace-request store opened their lock
  files by path after checking `~/.phantom`; the approval lock was chmod-ed
  through the handle, so a lock hard-linked to another file changed that
  file's mode, and the workspace-request lock accepted a hard link. Their
  keys (approval HMAC key, request HMAC key, plan-seal and journal roots),
  approval records, request records and the request directory listing and
  pruning were also resolved by path. Both stores now hold `~/.phantom` (and
  `workspace-requests/`, `workspace-journals/`) as `PrivateStateDir`s and
  open, create, replace and remove every file relative to them; a symlinked,
  hard-linked, non-regular or foreign-owned entry is refused with
  `InvalidData` and left unchanged. `load_existing_workspace_plan_key` opens
  `~/.phantom` with the new `PrivateStateDir::open_existing`, which neither
  creates nor tightens it.
- The contextual leak-profile store and saved compliance reports now stage,
  rename and create their files relative to the checked `~/.phantom` and
  `~/.phantom/reports` directories instead of by path.
- `PrivateStateDir` gains `open_existing`, `open_file_readonly`,
  `remove_file` and `file_names`, all relative to the retained descriptor on
  Unix; other platforms keep the path-based fallback that refuses symlinks and
  reparse points.

### Fixed (a copy is refused when its source changes before the commit)

- `phantom copy`, MCP `phantom_copy_secret` and `phantom env copy` read the
  source's metadata before its value, outside the copy transaction, and only
  the source value was checked again at commit (`phantom copy` and MCP copy,
  which write into another project's vault, did not recheck the source at
  all). A source demoted to read-only, given an expiry, or rotated between
  that read and the commit left the copy with stale, weaker metadata, or a
  rotation stamp that did not match its value. The inherited protection is
  now bound to its source entry: the transaction requires the source to
  still hold the copied value and exactly the metadata that was read, at
  preflight, atomically with the destination's inherited-metadata write when
  both live in one vault, and again after every vault write before the final
  dotenv commit. Any drift refuses the copy, rolls the destination back, and
  says to retry. `phantom env copy`'s source guard, which only re-wrote the
  same value, is replaced by this check. `InitSecret::inheriting_source_protection`
  now takes the source entry's name, and cross-project copies commit through
  `commit_init_with_source_vault`. Confirmations, approvals and the
  trusted-terminal challenge are unchanged.

### Fixed (session and evidence state use the shared private-directory helper)

- The inactive `phantom-session` journal and the `phantom-evidence` store
  kept their own copies of the private state-directory helpers. They created
  `sessions/`, `~/.phantom` and `~/.phantom/evidence` with umask permissions
  and then chmod-ed them by path after a separate symlink check, accepted a
  directory owned by another user whenever that chmod succeeded, re-walked
  the directory path for every later lock, state, key, log and receipt
  operation (so a directory renamed away and replaced by a symlink after the
  check redirected Phantom's writes outside it), and chmod-ed an existing
  hard-linked lock or state file, changing its target. Both now use the new
  `phantom_core::fs::PrivateStateDir`: on Unix the directory is created 0700,
  opened without following a symlink, required to be owned by the current
  user, tightened through that descriptor and retained, and every file is
  created, opened, replaced (staging file plus `renameat`) and fsynced
  relative to it. Files must be single-link regular files owned by the
  current user. Refusals keep mapping to each crate's `UnsafeStorage` error;
  nothing about either crate's fail-closed production posture changes.

### Fixed (proxy lifecycle lock file is opened through a verified directory descriptor)

- After checking that `<data dir>/phantom-secrets/proxy-locks` was a private
  real directory, the proxy lifecycle lock file was still opened by path, so
  swapping either directory for a link in that window redirected where the
  lock file was created and opened. On Unix the app directory and
  `proxy-locks` are now opened without following a symlink, must be owned by
  the current user (and private when acquiring), and the lock file is opened
  relative to that descriptor with `O_NOFOLLOW | O_CLOEXEC` (created 0600)
  and must be a regular file owned by the current user. `phantom status`
  inspection uses the same chain and still never creates anything.
  Non-Unix behavior is unchanged.
- New `phantom_core::fs::open_owned_directory` and
  `phantom_core::fs::open_owned_file_at` hold the shared descriptor-relative
  routine; the workspace setup lock now uses them instead of its own copy.

### Fixed (copies are never less protected than their source)

- `phantom copy`, MCP `phantom_copy_secret` and `phantom env copy` carried
  only the source's rotation anchor, so the destination came out read-write,
  with no expiry and no TTL policy even when the source was demoted to
  read-only, past its `expires_at`, or under a rotation policy. A copy of a
  read-only secret was therefore injectable by `phantom exec`, and an expired
  credential's duplicate passed `phantom expiry enforce`. The destination now
  inherits every lifecycle field of the source (`created_at`, `rotated_at`,
  `expires_at`, `rotation_policy` and `vault_mode`) by compare-and-swap inside
  the same create-only vault transaction (`InitSecret::inheriting_source_protection`,
  replacing `inheriting_rotation_anchor`). Validation metadata, the last
  provider check verdict, is deliberately not copied: the destination starts
  never-checked like any new entry. Confirmations, approvals and the
  trusted-terminal challenge are unchanged.

### Fixed (proxy lifecycle and workspace setup locks never follow a planted symlink)

- The workspace setup lock lived in a shared temp-dir folder
  (`phantom-workspace-locks`) created with `create_dir_all` and umask
  permissions, and its `<digest>.lock` file was opened with `O_CREAT`
  following symlinks. On a shared `/tmp`, another local user could pre-create
  that folder and plant a predictable link, so Phantom would create or open an
  arbitrary file the user can write. The folder is now created 0700 and must
  be a real directory owned by the current user with no group or other
  access (an owned one is tightened through a no-follow descriptor), and the
  lock file is opened relative to that descriptor with `O_NOFOLLOW`.
- The proxy lifecycle lock directory was chmod-ed by path after a separate
  symlink check, and its app directory (for example
  `~/.local/share/phantom-secrets`) was created with umask permissions and
  followed if it was a symlink. Both Phantom-owned directories are now
  created 0700, refused when they are symlinks or non-directories, and
  tightened through a no-follow descriptor. A symlinked `~/.local/share` or
  `XDG_DATA_HOME` (or temp directory) is still followed as before.
- New `phantom_core::fs::ensure_private_leaf_dir` holds the shared
  final-component routine; `ensure_private_dir` now calls it after its
  parent-chain checks.

### Fixed (audit tail and audit readers no longer follow a symlinked audit log or `~/.phantom`)

- `phantom audit tail` and `phantom audit anomalies --realtime` created
  `~/.phantom` with `create_dir_all` (umask permissions) and opened
  `audit.log` with a plain create-and-append open, which follows symlinks: a
  planted `audit.log` or `~/.phantom` symlink redirected the follow (and the
  file creation) somewhere else, and a dangling `audit.log` link created its
  target. Both now go through `phantom_core::audit::open_log_for_follow`,
  which creates `~/.phantom` 0700 and the log 0600, refuses a symlinked or
  non-directory `~/.phantom`, and refuses a symlink or non-regular file at
  the log path, failing with a clear error.
- `phantom audit show`, `phantom audit verify`, the analytics and windowed
  anomaly readers, and the MCP `phantom_audit_recent` tool decided whether
  the log existed with `Path::exists`, which follows symlinks: a dangling
  symlink at `audit.log` read as "no audit events yet" with success, and a
  log under a symlinked `~/.phantom` was read through the link. They now use
  `phantom_core::audit::log_present`, which follows nothing: a symlinked
  `~/.phantom` is refused, and anything at the log path is handed to the
  no-follow reader, which refuses it. A missing log still reads as empty.
  `phantom doctor` reports a symlinked or non-regular audit log as an issue.
  The JSONL schema and HMAC chain are unchanged.

### Fixed (copies keep their source's rotation age)

- `phantom copy`, MCP `phantom_copy_secret` and `phantom env copy` judged
  the source against `enforce_rotation_on_access` but stored the destination
  as new, so a secret 29 days into a 30-day window came out of the copy with
  a fresh 30-day clock. The destination entry now inherits the source's
  rotation anchor (`created_at` and `rotated_at`) inside the same vault
  transaction, so the gate judges the copy overdue exactly when the source
  is. A source with no recorded age gives a copy with no recorded age, which
  the gate refuses for an enforced secret. Confirmations, approvals and the
  trusted-terminal challenge are unchanged.

### Fixed (workspace-request and MCP approval state dirs use the shared private-dir helper; `.env.example` presence is never followed)

- The workspace-request store (`~/.phantom/workspace-requests`, the setup
  journal directory and its lock) and the MCP approval store kept their own
  copies of the private-directory routine: `create_dir_all` followed a
  symlinked `~/.phantom` ancestor and created state at its target, missing
  `.phantom` ancestors were created with umask permissions, and the final
  `chmod 0700` went by path to a directory of any owner. Both now call
  `phantom_core::fs::ensure_private_dir`, like the rest of Phantom's state:
  symlinked or non-directory components are refused, missing `.phantom`
  ancestors are created 0700, and only a directory the caller owns is
  tightened, through a no-follow handle. A refusal still reports
  `ErrorKind::InvalidData`.
- Workspace inspection judged `.env.example` with `Path::is_file`, which
  follows symlinks. A dangling link or a directory at that name read as
  absent, so setup planned to generate the file and the transaction's
  no-follow writer then refused the whole plan. Presence is now judged with
  `symlink_metadata`: any object at the name counts as present and is never
  followed or replaced. A symlink to a shared `.env.example` still counts as
  present, exactly as before.

### Fixed (`enforce_rotation_on_access` covers team, provider and competitor imports)

- The remaining inflows also gave a value of unknown age a fresh rotation
  anchor (or kept the local one on overwrite), laundering an overdue secret:
  `phantom team vault-pull`, MCP `phantom_team_vault_pull`, provider
  `phantom pull --from vercel|railway`, and `phantom import --from
  doppler|infisical|dotenvx|1password|env`. Each now refuses every entry it
  would write whose secret has `enforce_rotation_on_access = true`, before
  any vault or config write, with the same `Refusing to ...: rotation
  enforcement blocked N secret(s).` wording. `phantom import --from` judges
  names before the trusted-terminal challenge; team and provider pulls learn
  the names only from the download, so they judge them after it. Entries
  that are not written (an identical value, or an existing entry skipped
  without `--force`) keep their anchor and are not judged.
- Known limit: `phantom remove NAME` followed by `phantom add NAME` with the
  same old value still starts a fresh age. Telling a re-added old value from
  a genuine replacement would mean keeping a value-derived fingerprint of a
  removed secret, so it is left as is.

### Fixed (existing loose Phantom state directories are tightened to 0700)

- A `~/.phantom` or project `.phantom` directory that already existed with
  group/other permissions (for example 0755 from an older release or a loose
  umask) was never tightened: only newly created state directories and the
  final directory of `ensure_private_dir` were made 0700, so audit logs,
  leak incidents, validation reports and backups written beneath an existing
  loose `.phantom` stayed listable by other local users.
  `phantom_core::fs::ensure_real_parent` (and so `ensure_private_dir`,
  `atomic_write` and `write_new_file`) now chmods every existing directory
  from the outermost `.phantom` down to the target's parent to 0700 on Unix
  when it is a real directory owned by the current user. A symlinked
  `.phantom` is still refused and nothing reached through it is chmod-ed;
  directories owned by another user are left as they are; directories
  outside a `.phantom` tree (the home directory, the project root) and paths
  that step out with `..` are never tightened. Windows is unchanged.

### Fixed (proxy resolves upstream relative references before scoping them to the route)

- An upstream `Location`, `Content-Location` or `Link` target written as a
  relative reference (`next`, `../v2/x`, `?page=2`) was forwarded unchanged,
  so the client resolved it against its own local URL: `../` could climb out
  of the `/<route>` prefix (onto another route of the same proxy, which a 307
  or 308 would replay the request body to), and a route with a base path or
  SDK version prefix landed on the wrong upstream path. The proxy now
  resolves the reference against the upstream request URL first and maps the
  result like an absolute one, including the relative form under the
  `/<route>/_phantom/<session token>/` base. A same-origin reference the
  route cannot reach (outside its base path, or one the route would forward
  to a different upstream path) is now dropped with a warning instead of
  forwarded; absolute URLs on other origins are still left untouched.
- A `Link` `anchor` parameter naming the route's upstream is now mapped the
  same way as the link target (written back as a quoted string). A `Link`
  header with any unreachable target or anchor is dropped.

### Fixed (`enforce_rotation_on_access` covers cloud push/pull and encrypted backups)

- `phantom cloud push` and MCP `phantom_cloud_push` handed every vault value,
  overdue enforced secrets included, to the cloud copy. They now apply the
  rotation gate before consent or approval (names and metadata only) and
  again before any value is read, refusing with the same
  `Refusing to push to Phantom Cloud: rotation enforcement blocked N
  secret(s).` wording as `phantom exec`.
- `phantom export` carried overdue enforced values into a backup. It now
  refuses them before the trusted-terminal review and again before reading.
- A pulled or restored value carries no rotation anchor: a new entry was
  stamped as stored now and a forced overwrite kept the local anchor, so an
  overdue value round-tripped through the cloud or an old backup came back
  looking fresh. `phantom cloud pull`, MCP `phantom_cloud_pull` and
  `phantom import <backup>` now refuse to write any secret with
  `enforce_rotation_on_access = true` (its age is unknown) before any vault
  or config write; the encrypted restore refuses before its challenge.
  Values identical to the local entry (cloud pull) and entries skipped
  without `--force` are not written and are not gated.
- `phantom copy` now applies the rotation gate before the trusted-terminal
  challenge too, so the user is not asked to confirm a copy that will be
  refused. The challenge is unchanged and the gate still runs again just
  before the source value is read.

### Fixed (Phantom state ancestors are created private; discovery does not follow a `.phantom.toml` link)

- Creating a nested Phantom state directory (for example
  `~/.phantom/shadows/<project>`) made the final directory 0700 but created
  missing ancestors such as `~/.phantom` and `~/.phantom/shadows` with umask
  permissions (usually 0755). `phantom_core::fs::ensure_real_parent`, and so
  `ensure_private_dir` and `write_new_file`, now create any missing directory
  named `.phantom` or beneath one with mode 0700 on Unix. Directories outside
  a `.phantom` tree keep ordinary permissions, and existing directories (the
  home directory included) are never chmod-ed by this path.
- Workspace discovery reported `phantom_initialized` for a `.phantom.toml`
  that was a symlink (followed to its target) or a directory. It now uses the
  CLI's rule: only a regular, non-symlink file counts.

### Fixed (audit, hotspot-ack and shadow state files stay private and are never read or written through a symlink)

- The audit writer created `~/.phantom` with `create_dir_all`, so a fresh
  directory came out 0755 under the usual umask. It is now created owner-only
  (0700); an existing directory you own is tightened, and a symlink or
  non-directory at `~/.phantom` makes the write fail instead of being used.
- Hotspot acknowledgements (`~/.phantom/hotspot-alerts.jsonl`) were
  appended with umask permissions through any symlink at that path and read
  back through one. The file is now opened owner-only (0600, tightened when
  older), never through a symlink, and only a regular file is read; ack
  records behind a link are ignored, so the alert stays visible.
- `phantom audit verify`, `audit stats`, the context walk, hotspot detection,
  the recent-lines reader behind `audit tail`, and the HMAC key and head
  checkpoint loads read their files with `std::fs` calls that followed a
  symlink (and a dangling link read as "no log yet"). They now read regular
  files only and refuse a symlink, directory, FIFO, or device. The audit
  chain format and HMAC are unchanged.
- `ShadowStore` (`~/.phantom/shadows/<project>`) now creates its directory
  owner-only and refuses a symlinked one, writes metadata atomically (0600)
  instead of truncating through a symlink, and reads only regular files.

### Fixed (symlinked `.env` reads and `.phantom.toml` presence checks)

- `DotenvFile::parse_file` read `.env` through symlinks, so a `.env` symlink
  planted in a project made Phantom read a file outside it. It now reads the
  file only as a regular, non-symlink file and refuses a symlink (dangling or
  not), directory, FIFO or device with an error naming the path. A missing
  `.env` is still reported as not found.
- The before-image that `atomic_write_if_unchanged` reads back to compare
  (which can be `.env` plaintext) is now zeroized when dropped.
- `phantom init --multi` treated a directory or symlink named `.phantom.toml`
  as "already protected", and the "run from the project root" hint followed a
  symlinked ancestor `.phantom.toml`. Both now use the same regular-file rule
  as the config loader: such a repo is reported as refused instead of
  skipped, and only a regular ancestor config is named as the project root.

### Fixed (setup backups are created exclusively; leak profiles stay private)

- `phantom setup --client` checked that a `<config>.phantom-bak-<ms>` name was
  free and then renamed over it, so a backup created in between (by a second
  setup run or anything else) could be replaced. Backups are now published
  with a no-replace link/rename (`phantom_core::fs::write_new_file`); an
  object already at the name, even a dangling symlink, is skipped, never
  overwritten.
- The leak-profile store (`~/.phantom/leak-profiles.jsonl`) created
  `~/.phantom` with umask permissions, wrote the file with umask permissions
  through any symlink at the path, and read it through a symlink. The state
  directory is now created 0700 on Unix (an existing one owned by the user is
  tightened; `phantom_core::fs::ensure_private_dir`), the file is written with
  `atomic_write` (0600, replaces a link instead of following it), and it is
  read only as a regular file.

### Fixed (mapped upstream URIs keep the path-auth base; `Content-Location` and `Link` are mapped too)

- A route reached through the `/<route>/_phantom/<session token>/` base URL
  got its upstream redirects mapped to `/<route>/...`, which drops that base,
  so the client's follow-up request was refused as unauthenticated. Mapped
  URIs are now written relative to the request URL (for example
  `../v1/files/abc`), so the client resolves them under its own
  authenticated base and the proxy never echoes the session token, let
  alone a vault value, in a response header. A target with no exact
  relative form (the bare route base, or one whose dot segments would climb
  out of the base) falls back to `/<route>/...`, which fails closed with 401.
- `Content-Location` and every `<target>` of a `Link` header that names the
  route's own upstream are now mapped exactly like `Location`, so an
  upstream origin URL (for example a pagination `rel="next"` link) no longer
  reaches the client and sends it around the proxy. Targets on other
  origins, relative references, and `Link` parameters are left unchanged;
  a `Link` header that does not parse is forwarded as is.

### Fixed (competitor imports: UTF-16 exports and the 1Password format)

- `phantom import --from doppler|infisical|dotenvx|1password|env` failed on a
  UTF-16 export, which Windows PowerShell 5.1 writes for `>` and `Out-File`
  by default, with an unexplained JSON syntax or "not valid UTF-8" error. A
  UTF-16 or UTF-32 file (with a byte-order mark, or BOM-less UTF-16) is now
  refused with an error that names the encoding and how to re-save it as
  UTF-8; nothing is imported and nothing is transcoded silently.
- `phantom import --help`, where the 1Password parse error points, now
  states the expected `--file` format for every source, including the exact
  1Password contract (one flat JSON object of environment variable names) and
  the `op`/`jq` flattening command. Raw `op item get --format json` output is
  refused with that hint instead of a generic "array value" error, and
  `docs/troubleshooting.md` states the same contract. A doc-facts test keeps
  the help, its 1Password example, and the troubleshooting copy in sync with
  the parser.

### Fixed (library writers of `.phantom.toml` and rewritten `.env` files)

- `PhantomConfig::save` wrote `.phantom.toml` with a plain truncate-and-write:
  a crash could leave a truncated config, and a symlinked `.phantom.toml`
  (for example one planted in a cloned repository) was followed, so the TOML
  overwrote the file outside the project it pointed at. It now refuses a
  symlink or other non-regular target, writes atomically (same-directory
  staging file, fsync, rename), keeps an existing file's permissions, and
  creates a new file private.
- `DotenvFile::write_phantomized` replaced a symlinked `.env` with a regular
  file, reset an existing file's mode to 0600, and overwrote a file that had
  been edited after it was parsed with a rewrite of the stale image (silently
  dropping the edit). It now refuses a symlink or other non-regular target,
  keeps the existing mode, and refuses when the file no longer equals the
  source it was parsed from. The CLI and MCP write paths already used the
  anchored exact-before transactions and are unchanged; this hardens the
  public `phantom-secrets-core` API.

### Fixed (`enforce_rotation_on_access` was bypassable by switching commands)

- Only `phantom exec` and `phantom start` applied the rotation gate, so an
  overdue enforced secret could still be printed by `phantom reveal`, copied
  into another project by `phantom copy` or the `phantom_copy_secret` MCP tool,
  pushed to Vercel or Railway by `phantom sync`, sent to teammates by
  `phantom team vault-push` or `phantom_team_vault_push`, or re-stamped as new
  by `phantom env copy`. Each now refuses before any secret value is read, with
  the same per-secret message as `phantom exec` ("Refusing to reveal: ...",
  "Refusing to sync: ...", and so on). `env/NAME` entries are judged by the
  `[phantom.secrets.NAME]` policy and that entry's own age. The MCP tools refuse
  before a one-use approval is consumed and check again just before the read.
- Listing, status, validation, `phantom rotate` and the rotation tools stay
  ungated so an overdue secret can still be found and fixed.

### Fixed (audit log is owner-only and never follows a symlink)

- `~/.phantom/audit.log` and `audit.lock` were opened with plain
  `OpenOptions`: a new log took the process umask (typically 0644, so other
  local users could read secret names, process paths and pids), and a
  symlink planted at either path was followed, redirecting audit appends or
  locking into another file. Both are now opened with `O_NOFOLLOW` and
  created 0600; an existing log or lock with group/other bits is tightened
  to 0600 on the next write; a symlink, directory or FIFO at either path is
  refused (an error under `PHANTOM_AUDIT=required`, skipped under
  best-effort).

### Fixed (every remaining CLI command reads `.phantom.toml` only as a regular file)

- `phantom list`, `reveal`, `status`, `watch`, `add` (and `copy`), `expiry`
  (report, `set`, `enforce`, `rotate`), `rotate --all`, `env list`/`env new`,
  `validate` (and `schedule`, `history`), `grant list`/`status`/`revoke`,
  `leaks plan`, the `agent` readiness vault probe and the `doctor` config
  check still followed a `.phantom.toml` symlink or gated on `exists()`. A
  symlink to another project's config chose which dotenv `watch` and
  `expiry rotate` read, which vault `list`, `expiry` and `env` opened, which
  leak-response policy `leaks plan` applied, and what doctor reported as a
  valid config; a dangling one read as "not initialized" (or as the default
  leak policy); a FIFO hung `list`, `expiry`, `rotate --all` and `env`. They
  now share the regular, non-symlink read used by exec, sync and check, and
  fail closed with a message naming only `.phantom.toml`. `cloud`, `team` and
  `init` now parse the exact bytes they already read safely instead of
  reading the file a second time through the path. Regular files behave as
  before; `phantom reveal` now reports a broken config before its terminal
  prompt instead of after it.

### Fixed (URL query credentials hidden by encoding or a fragment)

- `phantom init` missed a credential in a URL's query string when the
  parameter name was percent-encoded (`?pass%77ord=`, `?api%5Fkey=sk_...`),
  for both public-prefixed and ordinary keys. Parameter names (and the
  values checked for a known secret prefix) are now percent-decoded once
  before matching, case-insensitively.
- A non-public URL checked an older, shorter parameter list than
  public-prefixed URLs, so `?client_secret=`, `?passwd=`,
  `?X-Amz-Signature=`, `?X-Goog-Signature=` and `?key=` holding a known
  secret prefix were left in plaintext under keys such as `CALLBACK_URL`.
  Both paths now share one parser and one credential list; non-public URLs
  keep the broader `auth`/`token`/`api_key` names.
- A non-public URL's `#fragment` was read as part of the last query value,
  so an OAuth implicit-flow credential (`?state=x#access_token=...`) was
  missed. The fragment is now split from the query and its parameters are
  checked on their own for non-public keys; public-prefixed keys ignore the
  fragment as before. Ordinary config such as `?ref=main` or `?lang=en`
  stays non-secret.

### Fixed (proxy redirects lost their route prefix; HEAD responses claimed an empty body)

- An upstream `Location` naming an absolute path, such as a `302` to
  `/v1/files/abc` or a `201` pointing at a new resource, was passed through
  unchanged. Every route shares the proxy's one origin, so the client
  resolved it to `http://127.0.0.1:PORT/v1/files/abc`, dropped the
  `/<route>` prefix and got "no route". A `Location` on the route's own
  upstream (an absolute path, or an absolute URL with the route's scheme,
  host and port, under its base path) is now mapped back to
  `/<route>/...`. Relative references, other hosts, `//host` references and
  paths outside the base path are left unchanged, so a redirect is never
  rewritten to carry the route's credential anywhere else; so is a path the
  route would forward to a different upstream path (its SDK version
  prefix). Upstream redirects are still not followed by the proxy.
- A response to `HEAD` was sent with `content-length: 0`, the length of the
  proxy's empty buffered body, instead of the upstream length of the
  representation a `GET` would return (RFC 9110 section 8.6), so clients
  probing a file's size saw zero. The proxy now forwards the upstream
  `content-length` for `HEAD`, or none when upstream sent none. 204 and 304
  responses were already correct and are now covered by tests.

### Fixed (`enforce_rotation_on_access` was never enforced)

- `enforce_rotation_on_access = true` under `[phantom.secrets.NAME]` was
  documented to block `phantom exec` once the secret was overdue for rotation,
  but nothing called the check, so the option did nothing. `phantom exec` and
  `phantom start` now refuse before any secret value is read when an enforced
  secret is at least one schedule period old (`rotate_every`,
  `rotation_schedule`, or `[phantom.rotation_policy]`; monthly is 30 days).
  The refusal names the secret, its age and the fix, never a value.
- Age is measured from machine-local vault metadata: the later of when the
  vault entry was stored and its last recorded provider rotation. A
  `last_rotated` written in `.phantom.toml` is ignored for this check, so a
  committed edit cannot unlock it. An enforced secret with no schedule, no
  recorded store time, or a store time in the future is refused rather than
  let through.
- The refusal no longer points at `phantom rotate NAME` or a
  `--skip-rotation-check` flag, neither of which replaces a credential or
  exists in this release. To unblock, rotate the credential at its provider
  and replace it with `phantom remove NAME` then `phantom add NAME`, or set
  `enforce_rotation_on_access = false`.

### Fixed (competitor imports: BOM-prefixed JSON and one-pass name fixes)

- `phantom import --from doppler|infisical|dotenvx|1password` refused a JSON
  export that started with a UTF-8 byte-order mark, as Windows PowerShell 5.1
  writes with `Out-File -Encoding utf8`; Infisical and dotenvx then misread
  the JSON as a malformed `.env`. A single leading BOM is now ignored.
- A JSON export with several names that are not environment keys (such as
  Infisical keys `db-host` and `app.port`) was refused one name at a time.
  The refusal now lists every such entry (up to 10, then a count) with a
  suggested name, for example `"db-host" (rename to "db_host")`. Nothing is
  renamed automatically and nothing is imported until the export is fixed.
- The import format table in `docs/troubleshooting.md` described 1Password
  input as `op item list` output (it is a flat `{"KEY": "value"}` object) and
  left out Infisical's JSON array and dotenvx's JSON object. The 1Password
  `jq` recipe produced several objects instead of one; it now builds one
  object and stops on duplicate field labels.

### Fixed (MCP tools read `.phantom.toml` only as a regular file)

- The MCP compliance `env_clean` check and `phantom_check` worktree scan
  treated a dangling `.phantom.toml` symlink as "no config" and could report
  clean while the configured `dotenv_path` went unscanned; followed a symlink
  to another project's config, whose `dotenv_path` then chose what was
  scanned; and blocked forever on a FIFO named `.phantom.toml`. They now read
  the config the way `phantom check` does: only as a regular, non-symlink
  file, with anything else making the result indeterminate (failing, never
  clean). The refusal text names `.phantom.toml` only, never an absolute or
  outside path.
- The same read now backs every MCP tool that loads the project config
  (status, why, cloud status, the vault tools and init), so a symlinked config
  is refused instead of followed, and a dangling one is no longer reported as
  "not initialized".

### Fixed (exec, start, sync, doctor and why read `.phantom.toml` only as a regular file)

- `phantom exec`, `phantom start`, `phantom sync`, `phantom doctor` and
  `phantom why` followed a `.phantom.toml` symlink. One pointing outside the
  project had that other file's `dotenv_path` and routes choose which dotenv
  exec protected and proxied, which file `doctor --fix` repaired, and what
  sync pushed; a dangling one read as "not initialized", so doctor and why
  judged `./.env` instead. A FIFO named `.phantom.toml` hung each command.
  They now share the regular, non-symlink read `phantom check` uses; anything
  else fails closed with a message naming `.phantom.toml` and no other path.

### Fixed (encrypted-file fallback passphrase left unscrubbed in memory)

- When the OS keychain was unavailable, the generated passphrase for the
  encrypted-file fallback vault (and a `PHANTOM_VAULT_PASSPHRASE` value) was
  read from secure storage, generated, verified and handed to the file vault
  as plain `String`s that were freed without being scrubbed, as were the raw
  random bytes it was generated from. Every copy on that path is now held in
  a buffer zeroized on drop, and the value is moved, not copied, into the
  file vault. Vault selection, read-after-write verification and the refusal
  to generate a replacement key for an existing vault are unchanged.

### Fixed (proxy forwarded upstream cookies unscoped across routes)

- Every proxy route is served from the same local origin
  (`127.0.0.1:PORT`), but the proxy passed an upstream's `Set-Cookie`
  through unchanged. A cookie with `Path=/` (or with no `Path`, set on a
  request to the bare route) was therefore stored by a client cookie jar
  for the whole proxy and sent with requests to every other route, and the
  proxy forwards client cookies, so one provider's session cookie reached
  another provider, and a hostile upstream could plant cookies on another
  route. The proxy now removes the upstream's `Domain` and `Path` and sets
  `Path=/<route>` on each `Set-Cookie`, keeping other attributes. Cookies
  that require `Path=/` (the `__Host-` prefix) are rejected by strict
  clients as a result, which keeps them on their route.

### Fixed (encrypted-file vault kept decrypted secrets in memory unscrubbed)

- Every encrypted-file vault operation, including `list` and metadata reads,
  decrypts the whole vault. The JSON buffer was scrubbed, but the parsed
  secret values were dropped without being zeroized, so every secret in the
  vault was left in freed heap memory after each call. The decrypted state
  could also be printed in full through `Debug`. Decrypted values are now
  overwritten when they drop, `Debug` shows names and metadata only, and the
  vault passphrase held by the backend is scrubbed when the backend drops.

### Fixed (browser-prefixed URLs carrying a query-string credential)

- `phantom init` left a public-prefixed URL in plaintext when its query
  string carried a credential, such as `?password=`, `?secret=`,
  `?client_secret=`, a request signature (`sig`, `signature`,
  `X-Amz-Signature`, `X-Goog-Signature`, as in signed S3, GCS or Azure SAS
  URLs), or a `token`/`key`/`api_key` parameter holding a known secret
  prefix. Those values are now classified as secrets. Browser-public tokens
  (Mapbox `pk.`, Google Maps browser keys), analytics params and empty
  placeholders stay public.

### Fixed (exact `rotate_every` intervals)

- A per-secret `rotate_every` longer than 7 days was rounded to monthly, so
  `rotate_every = "90d"` (or `"365d"`) made `phantom_rotation_schedule_next`
  report a monthly schedule and a rotation due about three times too often.
  Every length is now kept exactly as an interval schedule (`strategy =
  "interval"`, new `interval_days` field); `1d` and `7d`/`1w` keep the daily
  and weekly schedules. Weeks (`"12w"`) are accepted alongside days (`"90d"`).
- A `rotate_every` that did not parse (`"3mo"`, `"90 days"`, `"0d"`) was
  silently ignored, falling back to the global policy or to no schedule. It is
  now a config error naming the secret's section, without echoing the value.

### Fixed (imported names that are not environment keys)

- `phantom import --from doppler|infisical|dotenvx|1password` with a JSON
  export vaulted any string as a secret name, such as a 1Password field label
  (`API Key`), a name containing `=` or `-`, or an empty name, and reported
  success, although `phantom exec` can never inject such a name and
  `phantom add` refuses it. These imports now refuse the whole file when any
  name does not match `[A-Za-z_][A-Za-z0-9_]*`; the error names the entry,
  never a value. Doppler's `DOPPLER_*` metadata keys are still skipped first.

### Fixed (worktree check reads `.phantom.toml` only as a regular file)

- `phantom check` (without `--staged`) followed a `.phantom.toml` symlink.
  A dangling one was treated as "no config" and reported clean while a
  credential sat in the regular file its `dotenv_path` would name; one
  pointing outside the project had that other file choose which dotenv files
  were scanned. A FIFO or device named `.phantom.toml` hung the check.
  `.phantom.toml` is now read only as a regular, non-symlink file; anything
  else fails closed with a message naming `.phantom.toml`, as dotenv scan
  targets already did. Ordinary regular configs scan as before.

### Fixed (Vercel pull mixed values from different environments)

- `phantom pull --from vercel` read every Vercel variable for a name and kept
  whichever was listed last, so when a name existed as separate variables
  for several environments (say production and development) a pull could
  store the development value where production was expected, with no
  warning. Pull now keeps only project-wide variables that apply to the
  configured `targets` (those of the Vercel `[[sync]]` entry for the
  project, or production and preview when none names it, the same default
  `phantom sync` uses), and skips Git-branch-scoped preview variables. If
  several such variables for one name do not carry the same value, the pull
  is refused before any local change, naming the key and its environments,
  never a value. The approval plan now lists those `targets`. A name with a
  single matching variable is pulled as before; a name that exists only for
  environments outside the targets is no longer pulled.

### Fixed (browser-prefixed keys holding a private key or URL password)

- `phantom init` left a PEM private key or a connection URL with a password
  (`postgres://user:pass@host`, `redis://:pass@host`) in plaintext when its
  key had a framework public prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`,
  `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`), because only a short list of
  vendor key prefixes overrode the public classification. Those values are
  now classified as secrets and replaced with phantom tokens. Certificates,
  public keys, public JWTs such as a Supabase anon key, and URLs without a
  password stay public.

### Fixed (pre-commit scan by staged entry type)

- `phantom check --staged` skipped every type-changed path (status `T`), so
  a symlink replaced by a regular file holding a credential, or a symlinked
  `.env` replaced by a real one, was reported clean. Type changes are now
  listed and scanned by their staged mode.
- A staged symlink whose name looks like a dotenv or `.phantom.toml` had its
  target path parsed as dotenv text and failed the hook on a commit holding
  no secret; its staged blob is now scanned for credential shapes like code.
  A staged submodule (gitlink) named like a dotenv or `.phantom.toml` made
  the hook fail reading a blob that does not exist; gitlinks are now skipped.
  The check reads only the staged index, never a symlink's target.

### Fixed (JSON imports with a repeated name)

- `phantom import --from 1password|dotenvx|doppler|infisical` now refuses a
  JSON export in which a secret name appears more than once, naming the entry
  (never a value), and imports nothing. Flat JSON objects previously collapsed
  the repeat to its last value with no warning, so a merged or hand-edited
  export could silently store a stale credential; Infisical arrays only
  warned. The dotenv path already refused duplicates.

### Fixed (Vercel sync matched variables by key only)

- `phantom sync` to Vercel matched an existing variable by name alone, but
  Vercel keeps one variable per name and environment set. When the name
  existed only for another environment (say development), sync overwrote
  that variable with the value meant for production and preview, reported
  "updated", and never created it where it was configured. When production
  and preview held separate variables, only the first one listed was
  updated. Sync now never touches a variable whose environments are all
  outside the configured `targets`, updates every project-wide variable
  that applies to a configured target, creates one for the targets nothing
  covers, and leaves Git-branch-scoped preview variables alone. A variable
  that also applies to other environments (Vercel's default is all three)
  is still updated, and sync prints a `warn` line naming those
  environments, e.g. "STRIPE_KEY: also applies to development".

### Fixed (pre-commit code scan under common git config)

- `phantom check --staged` (the pre-commit hook) reported clean for a
  credential added to a staged code file when git was set to
  `color.ui = always`, used an external diff tool (`diff.external`, as
  difftastic's setup does), had a textconv driver for the file, or when the
  check ran from a subdirectory (with or without `diff.relative`). The
  added-line scan now asks git for a plain, uncolored, root-relative diff
  with external diff and textconv turned off, so those settings no longer
  hide a staged key.

### Fixed (audit log durability and key creation)

- With `PHANTOM_AUDIT=1`, each audit line is now fsynced (and the directory
  when the log is created) before the head checkpoint that names it is
  written, so a power loss can no longer leave the checkpoint pointing past
  durable log content and `phantom audit verify` reporting a permanent
  mismatch.
- The audit HMAC key is now written to an owner-only staging file, fsynced,
  and linked into place without replacing an existing key, then the directory
  is fsynced. A crash mid-write no longer leaves a truncated key that breaks
  the whole chain.
- A batch rotation failure reason longer than 120 characters is cut on a
  character boundary; a multibyte character at the cut no longer panics.

### Fixed (init and workspace apply beside a locked file vault)

- Rerunning `phantom init` to protect a new dotenv value, and
  `phantom workspace apply`, stored the new secrets in the OS keychain when the
  project's secrets were in an encrypted-file vault the process could not open,
  splitting the project across two vaults. They now refuse before any vault or
  project file change: "Vault locked: …" when the keychain is empty, or
  "Refusing to … from a partial inventory" when it holds only some secrets,
  with the unlock step (set `PHANTOM_VAULT_PASSPHRASE`), as `phantom add`,
  `phantom cloud pull` and `phantom import` already do.

### Fixed (single-name lookups beside a locked file vault)

- `phantom rotate --name <KEY>` and the MCP tools `phantom_remove_secret`,
  `phantom_copy_secret` (source secret), `phantom_secrets_auto_rotate`,
  `phantom_validate_secret` and `phantom_rotation_schedule_next` reported
  "Secret '<KEY>' not found" when the secret was in an encrypted-file vault
  the process could not open and the OS keychain did not hold it. They now
  refuse with "Vault locked: …" and the unlock step (set
  `PHANTOM_VAULT_PASSPHRASE`), and change nothing. A GitHub grant rotation no
  longer plans a new target in the keychain beside a locked file vault.

### Added (agent doctor preflight)

- `phantom agent doctor --json` prints a value-free preflight
  (`phantom.agent.preflight`, schema version 1) with a verdict, readiness,
  risk level, check ids and severities, and whether an agent can be started.
  It never includes secret names, values, paths, project ids or messages. By
  default it does not open the vault or read the keychain and writes no audit
  lines; `--vault` opts in to the vault and cloud login probe. The exit code
  stays 0 unless `--strict` is set (0 ready, 2 degraded, 1 blocked, 3 could
  not evaluate). See `docs/agent-preflight-contract.md`.

### Security (proxy path auth position and multiply encoded paths)

- URL-carried proxy auth (`/_phantom/<token>/`) is accepted only directly
  after the route prefix, as the URLs `phantom exec` sets place it. A
  `_phantom` segment anywhere else is no longer silently cut out of the path
  (which sent the request to a different upstream endpoint) and can no longer
  ride upstream in the forwarded path; the request is refused with 400 before
  routing.
- Path segments are checked for dot segments and encoded separators at every
  percent-decoding layer, so `%252e%252e` or `%252f` is refused with 400
  instead of reaching an upstream that decodes twice.

### Security (proxy partial-echo redaction)

- The proxy now redacts any run of 12 or more consecutive characters of a
  managed key in response headers and bodies, not only the whole key, so an
  upstream that echoes part of the swapped-in key (first half, last half or a
  middle slice) no longer passes it to the child. Streams carry at most 11
  trailing bytes between chunks, and only while they could still start a run,
  so runs split across chunks are caught without delaying clean events.
  Masked displays such as `sk-ant-api03-...wxyz` pass unchanged. Partial
  matching applies to token-like values of 16 or more characters; connection
  strings and passphrases are still matched exactly only.

### Security (vendor error summaries)

- Rotation and issuance error summaries keep a vendor's `type`, `code` or
  `status` value only when it is a short structural code such as
  `invalid_request_error`. Any other value prints as `withheld`, so a key a
  vendor echoes into one of those fields no longer reaches CLI output, MCP
  responses or the audit log.

### CI (docs command check on docs-only PRs)

- New `Docs command check` job runs `docs_command_flags_test` on pull requests
  that change README.md, top-level `docs/*.md`, `apps/web/src/`,
  `apps/web/public/llms*.txt` or a workflow. Docs-only and web-only PRs skip
  the Test job, so until now the check that documented `phantom` commands and
  flags match the CLI never ran on the PRs that change those docs; drift could
  only show up on `main` after merge. It is part of `CI Gate`.

### Docs (Temporal: codec errors in the CLI)

- `docs/temporal.md`: explains why `temporal workflow show` reports
  `context deadline exceeded` after about 10 seconds when the Codec Server
  refuses: the Go SDK retries the codec error as gRPC `Unknown` inside the
  default 10 second RPC timeout. Links each step at CLI v1.9.1, SDK v1.47.0
  and api-go v1.63.5, and records a local measurement (5 decode calls, 10.0 s,
  for 400, 500, 422 and a bad 200). Upstream behavior; the example is unchanged.

### CI (Temporal codec example)

- New `Temporal codec example tests` job runs the example's 25 unit and local
  HTTP tests when `examples/temporal-codec-python/` or a workflow changes, and
  on every push to `main`; it is part of `CI Gate`. Dependencies come from
  `requirements-ci.txt`: exact versions, wheels only, `--require-hashes`. A
  skipped test fails the job.

### Fixed (Temporal codec example: Web UI calls)

- `examples/temporal-codec-python`: the codec server now routes on the URL
  path only. Temporal Web UI 2.54.1 calls `/decode?preserveStorageRefs=true`,
  which the sketch refused (preflight 403, POST 404). A malformed body now gets
  400. Adds `e2e_worker.py` and `e2e_start.py`, and `docs/temporal.md` records a
  local end-to-end run (CLI v1.9.1 dev server on 127.0.0.1, worker under
  `phantom exec`, payloads `binary/encrypted` in history, decoded through
  `--codec-endpoint`, CORS preflight checked with curl). The Web UI rendering
  was not checked.

### Changed (Temporal codec example: CORS allowlist and key delivery)

- `examples/temporal-codec-python`: the codec server gains an opt-in exact
  origin allowlist (`PHANTOM_TEMPORAL_CODEC_CORS_ORIGINS`, default none).
  `*`, `null` and patterns are refused at startup; allowed origins get only
  `POST`/`OPTIONS` on `/encode` and `/decode` with `Content-Type` and
  `X-Namespace`, and other origins get 403 with no CORS headers.
- Keys can now be read once from an inherited pipe
  (`PHANTOM_TEMPORAL_CODEC_KEYS_FD`) that is closed after reading, keeping
  them out of argv and the environment. Fixes the server failing at startup
  because `PHANTOM_TEMPORAL_CODEC_KEY_ID` was parsed as a key.

### Docs (Temporal)

- `docs/temporal.md`: configure an Authorizer (the default `noopAuthorizer`
  allows every request, per Temporal's security guide), pin Temporal Server
  v1.32.1 or newer (release page cited), a Codec Server section from
  Temporal's data encryption guide, and why workflow history should carry
  secret names rather than `phm_` placeholders (`phantom exec` placeholders
  are per run). It links the `examples/temporal-codec-python` sketch and
  restates its open question: `phantom exec` does not deliver a codec key.

### Added (proxy TLS key exchange: negotiation test and doctor line)

- New hermetic test `crates/phantom-proxy/tests/tls_pq_negotiation_test.rs`:
  a local rustls server on 127.0.0.1 that accepts only X25519MLKEM768, with a
  per-run self-signed certificate trusted only by the test, completes the
  handshake with the proxy's real upstream TLS client and records
  X25519MLKEM768 on the server side. A negative control server that accepts
  only MLKEM768, which the proxy does not offer, fails with
  `NoKxGroupsInCommon` and the proxy returns 502 `tls_handshake_failed`.
- `phantom doctor`, `phantom doctor --pq` and `phantom doctor --all --json`
  report the key exchange groups the proxy offers, read from the proxy's own
  provider config (`phantom_proxy::upstream_offered_key_exchange_groups`),
  for example "offers X25519MLKEM768 first ...; negotiated only if the
  upstream supports it". A test checks that this list equals the
  supported_groups the proxy sends in its ClientHello. The `--pq` JSON gains
  `proxy_tls_key_exchange`; its "not assessed" entry now names only the group
  negotiated with each real upstream.
- Test-only `ProxyServer::start_trusting_test_roots` (behind the existing
  `test-utils` feature) adds trust anchors for a local TLS upstream. Release
  builds keep webpki roots only. `aws-lc-rs` (already in the lockfile via
  rustls) is a new dev-dependency of the proxy crate.

### Docs and tests (LiteLLM gateway)

- `docs/litellm.md` is now the single LiteLLM guide: the example config
  inline (`phm_` placeholder, `api_base` from the Phantom proxy, run under
  `phantom exec -- litellm`), pinning to `1.83.0` or newer with the
  removed `1.82.7` and `1.82.8` releases and GHSA-5mg7-485q-xm76,
  `allow_client_side_credentials: false`, loopback only, never
  `phantom reveal`, and one "Connect an agent" section for Claude Code,
  Codex, Gemini CLI and Cursor. The Claude Code, Codex and Cursor guides
  now link to it instead of repeating it.
- New hermetic test `crates/phantom-proxy/tests/litellm_gateway_hermetic_test.rs`
  (no LiteLLM, 127.0.0.1 only): the test acts as the LiteLLM client against
  a mock OpenAI-compatible upstream and a second mock that no route names. It
  checks that the placeholder is swapped only at the proxy and only toward the
  configured upstream, that the second mock never receives a request (Host
  override, absolute-form URL, forwarding headers, upstream redirect), and
  that the real key never appears in error or reflected bodies, proxy logs or
  the audit ledger. `tracing-subscriber` (already a workspace dependency) is
  added as a dev-dependency of the proxy crate to capture its logs.

### Added (lease status classification library, no callers)

- `LeaseSummary::status(store_generation, now_unix)` returns a value-free
  `LeaseStatus` (`revoked_by_restart`, `revoked`, `not_yet_valid`, `expired`,
  `exhausted`, `current`, `inconsistent`) for status displays. It is pure and
  is not an authorization decision; `begin_use` keeps its own checks.
- `DurableReplayStore::stored_generation` reads the broker generation from the
  authenticated snapshot without an epoch and never writes, so a status view
  can tell leases revoked by a restart from leases revoked explicitly.
- Nothing calls either yet: no CLI command, and no lease issuance, revoke or
  rotate flow is enabled.

### Added (lease store key provisioning library, no callers)

- `phantom_vault::lease_key` provisions and loads the 32-byte key that
  authenticates the broker's lease store, per the decisions recorded in the
  #230 design note. Provisioning is an explicit call that generates the key
  from the OS CSPRNG, stores it in the OS credential store (macOS Keychain,
  Windows Credential Manager), reads it back, and never overwrites an existing
  entry. Loading never provisions. Linux fails closed until a reboot-durable
  Secret Service store exists. Key bytes are never printed or logged.
- `DurableReplayStore::list_leases` returns a value-free `LeaseSummary` per
  lease (ids, operation, generation, use counts, revoked flag, time window).
  It verifies the snapshot MAC, needs no broker epoch, and never writes.
- Nothing calls either yet: no CLI command, and no lease issuance, revoke or
  rotate flow is enabled.

### Added (`phantom setup --undo`)

- `phantom setup --undo` reads `~/.phantom/setup-manifest.json` and shows what
  it would restore from the backups or remove (files setup created). It is a
  dry run by default; `--undo --apply` performs it. Entries are undone newest
  first and marked undone in the manifest. Backups are kept.
- A file is acted on only if its SHA-256 still equals what setup wrote.
  Otherwise that file is refused and named, its backup is kept, and the other
  files still proceed (exit code is non-zero). `--force-undo` (with `--apply`)
  overrides only that check; it never overrides the symlink refusal or a backup
  that no longer matches the manifest. A missing backup is refused. No file
  contents are printed.

### Changed (`phantom setup --client` refuses to overwrite a differing entry)

- For Cursor, Windsurf, Gemini CLI and Codex, `phantom setup --client <c>` now
  refuses when a `phantom` entry already exists and differs from what setup
  would write (including an entry with extra keys such as `env`). The error
  names the entry and the file and never prints values. Pass `--replace` to
  overwrite it. An identical entry is left untouched.
- Before any write to an existing client config, setup copies it byte for byte
  to `<config>.phantom-bak-<ms>` (mode 0600) and records the change in
  `~/.phantom/setup-manifest.json`: path, backup path, timestamp, action, and
  SHA-256 hashes before and after. The manifest holds no config values. It
  prepares a later `--undo`.
- Behavior change: scripts that relied on setup silently replacing a stale
  entry must add `--replace`. `--replace` is not used for Claude Code, whose
  setup merges into its files, and cannot be combined with `--dry-run`.

### Fixed (audit HMAC key length)

- The audit HMAC key loader now rejects a key file that does not decode to
  exactly 32 bytes, with an error that states the expected and found
  lengths and never echoes key material. Phantom always writes 32 bytes, so
  only a hand-edited or corrupted file is affected. Delete `audit-hmac-key`
  to regenerate it (this starts a new chain). Fixes #270.

### Added (`phantom doctor --all`)

- `phantom doctor --all` (with optional `--json`) prints one read-only,
  value-free report that combines the health checks, the `--pq` report, agent
  readiness (`agent doctor`), MCP approval status (`agent status`) and which of
  `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` and `OLLAMA_HOST` are set and whether
  each points at a loopback host. It never prints a URL and fixes nothing; it
  conflicts with `--fix`, `--pq` and `--expiry`. Default `phantom doctor`
  behavior is unchanged.

### Added (`leaks plan` provider facts)

- `phantom leaks plan` now shows, for each incident with a matched provider,
  where a human rotates the credential and that live rotation is disabled in
  this build. `--json` adds `manual_rotation_location` and `live_rotation`
  (both null when no provider matched). Static text only, no values, no
  network, no writes.

### Fixed (`leaks plan` with `on_leak = "off"`)

- `on_leak = "off"` in a repository's `.phantom.toml` made `phantom leaks
  plan` answer "Nothing to plan" (and `plan: []` in `--json`) without
  reading the user's incidents, which live in `~/.phantom` and cover every
  project. It still plans nothing, but it now warns how many active
  incidents it left out and names `phantom audit incidents`; `--json` adds
  `suppressed_incidents` (null when the incidents could not be read).

### Fixed (`phantom_expiry_enforce` over a keychain-only view)

- With some secrets in the OS keychain beside an encrypted-file vault the
  MCP process could not open, `phantom_expiry_enforce` answered
  `pass: true` (with a `vault_note`) over the keychain alone, while
  `phantom expiry enforce`, whose answer it claims to match, refuses a
  partial inventory. The tool now refuses too (-32600, with the unlock step)
  instead of passing the gate over secrets it never read.

### Fixed (`phantom cloud status`)

- Any account lookup failure, including a network failure, a 5xx response or
  an unparseable reply, was reported as "token expired, run `phantom login`",
  so users were told to log in again when that would not help. Only an
  authentication rejection (HTTP 401) is reported that way now; other
  failures say the account status could not be checked and name the kind of
  failure (could not reach Phantom Cloud, server error, refused, unexpected
  response). The terminal prints only fixed text for that kind; MCP
  `phantom_cloud_status` also gives the HTTP status, using the classifier now
  in `phantom-secrets-core`.

### Fixed (cloud vault key and team keypair)

- Any failure to read the cloud vault key from the OS keychain (a locked or
  unreachable keychain, an access denial, an undecodable value) was treated as
  "no key yet", so `phantom cloud push`/`pull` and the matching MCP tools
  generated a fresh key and overwrote the stored one, leaving every vault
  already pushed under it undecryptable. The team-vault keypair had the same
  flaw and could overwrite the private key that existing team key shares are
  encrypted to. A new key or keypair is now created only when the keychain
  reports no entry; any other read failure is returned as an error and the
  stored key is left untouched.

### Added (`phantom doctor --pq`)

- `phantom doctor --pq` (with optional `--json`) prints a read-only,
  value-free post-quantum readiness report: which algorithms Phantom uses per
  surface, which are quantum-vulnerable (X25519, Ed25519) and which are
  resistant at their current 256-bit key size, and the state of the
  experimental, unaudited `pq-hybrid` feature. It reads no vault, key, or
  config and needs no project.

### Added (`phantom crypto inventory`)

- `phantom crypto inventory [--format text|json]` lists every algorithm and
  format tag Phantom names (AEAD, KDF, MAC, KEM, signature), with its status
  (default, experimental) and quantum class (vulnerable, resistant, hybrid),
  from the crypto-agility registry. It reads no vault, key, or config and
  needs no project. The JSON is Phantom's own shape, not a CycloneDX CBOM.

### Fixed (MCP `phantom_cloud_status`)

- A `.phantom.toml` that existed but could not be read or parsed was treated
  as no config, so the tool silently omitted the last synced version. It now
  says the config could not be loaded, that the local sync state is unknown,
  and how to recover. A missing config still reports nothing. A partial cloud
  reconciliation (blocked `phantom_cloud_push`) is now reported too, matching
  `phantom cloud status`.
- Any account lookup failure, including a network failure, a 5xx response or
  an unparseable reply, was reported as "token expired, run `phantom login`".
  Only an authentication rejection (HTTP 401) is reported that way now; other
  failures say the account status could not be checked and give the failure
  class (could not reach Phantom Cloud, server error with its HTTP status, and
  so on).

### Fixed (`phantom doctor` Claude Code settings check)

- A `.claude/settings.local.json` that exists but is not valid JSON was
  skipped with no row and no issue, so `phantom doctor` could finish with
  "All checks passed!" (and `--json` with `"ok": true`) while the dotenv
  read-grant and legacy MCP entry checks never ran. Doctor now reports it as
  a counted warning with a fix step, and does not print the "dotenv read
  grants remain closed" pass for it.

### Fixed (`phantom cloud status`)

- A `.phantom.toml` that existed but could not be read or parsed was treated
  as no config, so status silently omitted the last synced version and any
  partial-reconciliation warning (a blocked `phantom cloud push`). Status now
  warns that the config could not be loaded, that the local sync state is
  unknown, and how to recover. A missing config still prints nothing.

### Fixed (`phantom audit show --json`, `phantom audit stats --analytics --json`)

- With `--json` and no events, `phantom audit show` (including
  `--leaked-secrets`) printed "No audit events yet" or "No matching audit
  events" on stdout, so a script reading stdout as JSON Lines got prose. The
  hint now goes to stderr and stdout carries zero event lines.
  `phantom audit stats --analytics --json` had the same problem; it now
  prints its normal `{generated_at, secrets}` object with an empty `secrets`
  list. Output without `--json` is unchanged, and an unreadable audit log
  still fails with a nonzero exit.

### Fixed (`phantom audit show`)

- An audit log that existed but could not be read (for example a directory
  at `~/.phantom/audit.log`, or an I/O error) was reported as "No matching
  audit events" and the command exited 0, so `--json` consumers saw an empty
  result. `phantom audit show` now fails with the read error and a nonzero
  exit, matching the MCP `phantom_audit_recent` tool. A missing log still
  reports "No audit events yet", and a readable empty log still succeeds.

### Fixed (`phantom import --from doppler|dotenvx|1password`)

- JSON exports silently dropped entries they could not interpret (an array,
  a nested object, or a Doppler object without a usable `raw`/`computed`
  field; 1Password only printed a warning) and imported the rest, so the
  command reported `0 skipped, 0 failed` while a secret never reached the
  vault. Such an entry now refuses the whole import before any vault change,
  naming the entry and its JSON type but never a value. A Doppler entry
  with `"raw": null` now falls back to its `computed` value instead of being
  dropped; `null` and empty values are still skipped as unset.

### Fixed (`phantom doctor`, `phantom agent setup --apply`, `phantom env`)

- A `.phantom.toml` that existed but could not be read or parsed was treated
  as "no config". `phantom doctor` judged `./.env` instead of the managed
  dotenv the config names, and `--fix` wrote `.gitignore` and `.env.example`
  from it; `phantom agent setup --apply` and `phantom env` did the same.
  Doctor now reports the broken config as a failed check with a next step
  (fix or restore it), marks the managed dotenv as not checked, and `--fix`
  makes no repairs. `phantom agent setup --apply` and `phantom env` refuse
  before any change. A config that does not exist still means "not
  initialized".

### Fixed (`phantom why`)

- A `.phantom.toml` that existed but could not be read or parsed was
  treated as "not initialized": `phantom why` classified `./.env` instead of
  the managed dotenv, dropped the service and exec verdict, and exited 0, so
  a protected key read as fine (`--json`: `"protected": true`, `"exec":
  null`) while `phantom exec` refused to start. It is now an error saying
  protection status is indeterminate, matching MCP `phantom_why`; only a
  missing config still means the project is not initialized.

### Fixed (`phantom list --min-anomaly-score`)

- An audit log that existed but could not be read, or failed integrity
  verification, was treated as empty: every secret came back as
  `anomaly:normal`, the filter matched nothing at levels 1 and 2, and the
  command exited 0. It is now an error naming the audit log (run
  `phantom audit verify`); a log that does not exist yet still means no
  history. The flag is also compared as the documented level (0 = all,
  1 = caution and alert, 2 = alert only) against the anomaly class rather
  than the 0-100 heuristic score, so one retrieval no longer passes
  `--min-anomaly-score 2`, and values above 2 are refused by the parser.

### Fixed (`phantom_audit_anomalies`, `phantom_audit_anomalies_realtime`, `phantom_audit_hotspot_alerts`, `phantom_audit_incidents`, `phantom_leak_incidents_realtime`)

- These tools returned every finding, alert or incident they computed,
  bounded only by the size of the audit log and incident store. Each list
  now holds at most `max_records` entries (new optional parameter on the
  anomaly and incident tools: default 1000, max 10000; a fixed 10000 for
  `phantom_audit_hotspot_alerts`) within the 1 MiB MCP response ceiling
  `phantom_audit_analytics` uses, keeping the highest scores, the most
  urgent alerts (unacked first, then fastest) and the most confident
  incidents. `total_findings`, `total_alerts`, `incident_count` and
  `uncorrelated_count` stay exact; `<list>_returned`, `records_truncated`
  and `max_records` say what was left out. `phantom_audit_incidents` now
  lists incidents most confident first (then most recently seen).
  `ack: true` on `phantom_audit_hotspot_alerts` still acknowledges every
  matching alert, listed or not. Names and counts only, never values.

### Fixed (`phantom_audit_export_report` with `action: "report"`)

- The compliance report came back inline with no bound: one heatmap entry
  per secret (with every day), every leak incident, every rotation-audit
  and anomaly entry, however large the audit history. Each of those lists
  now holds at most `max_records` entries (default 1000, max 10000) within
  the same 1 MiB response ceiling as `action: "export"` and
  `phantom_audit_analytics`, keeping the most-accessed secrets, the newest
  incidents, the secrets longest since rotation and the highest anomaly
  scores. `total_events`, `distinct_secrets` and `high_severity_events`
  stay exact; `heatmap_total`/`heatmap_returned` (and the same pair for
  `leak_timeline`, `rotation_audit`, `anomaly_summary`),
  `records_truncated` and `max_records` say what was left out. A report
  saved with `save: true` is still complete on disk. Names and counts
  only, never values.

### Fixed (`phantom_expiry_enforce`, `phantom expiry enforce --json`)

- With `fail_closed=true` the MCP tool put the secrets that have no expiry
  into its `expired` array (status `no_expiry_policy`), while
  `phantom expiry enforce --fail-closed --json`, which the tool claimed to
  match, kept `expired` to secrets whose expiry has passed and named no
  one. Both now serialize one report,
  `phantom_vault::metadata::ExpiryEnforceReport`: `expired` holds only
  expired secrets, and the new `no_expiry_policy` array names the
  no-expiry violations under fail-closed (empty otherwise). `pass`,
  `ok_count` and `no_expiry_count` are unchanged. Names and timestamps
  only, never values.

### Fixed (`phantom_validate_secret`, `phantom doctor` validation check)

- A read error on a secret's stored validation results was turned into a
  default record and reported as `never_checked: true, is_valid: false`.
  `phantom_validate_secret` now returns `metadata_error: true` with a note
  and null status fields (`metadata_error` is `false` otherwise). The
  doctor validation check warns that those secrets' state is unknown
  instead of counting them as never checked, and no longer reports "All
  secrets passed" over unreadable results.

### Fixed (`phantom_audit_alerts`)

- `last` was passed through with no maximum, so a large value returned
  every persisted leak alert into the agent's context, and the alerts file
  was read whole into memory to pick them. The tool now clamps `last` to
  10000 (the `phantom_audit_analytics` maximum), keeps the newest alerts
  that fit a 1 MiB response, and reports `records_total` (every alert in
  the file), `records_returned`, `records_truncated`, `max_records` and
  `unparsable_lines`; `alert_count` still counts the alerts listed. The
  file is streamed once without following a symlink, holding at most
  `last` alerts and one 64 KiB line in memory, and `phantom audit alerts`
  reads it the same way. Names only, never values.

### Fixed (`phantom_compliance_status`)

- With this project's secrets in an encrypted-file vault the MCP process
  could not open (`PHANTOM_VAULT_PASSPHRASE` unset there) and an empty OS
  keychain selected instead, the badge reported `vault_accessible` and
  `secrets_have_ttl` as passing ("All secrets have an expiry or a rotation
  policy") and could report `compliant: true` over a vault it never read.
  With some keychain entries beside the locked file it reported the vault
  accessible and judged TTLs over the keychain alone. Both checks now fail
  in both states, with the unlock step in the detail, the same rule
  `phantom agent doctor` already applies to its vault probe. A secret
  lifecycle metadata read error now fails `secrets_have_ttl` without
  marking the vault inaccessible.
- The `secrets_have_ttl` detail listed every secret name lacking a TTL in
  one string. It now names at most 20 and always gives the exact count
  ("and N more"; `phantom_secret_rotation_due` lists every one). Names
  only, never values.

### Fixed (`phantom_audit_analytics`, `phantom audit analytics`)

- The analytics window was rounded to a neighbouring preset while the
  report still echoed the requested value. MCP `window_days` 1 to 29
  covered 30 days and 31 or more covered all history; CLI `--window` 1 to
  7 covered 7 days and 8 or more covered 30 days, so `--window 90`
  silently dropped days 31 to 90. Both now cover exactly the last N days
  (`0` is still all history), through one shared
  `phantom_core::analytics::Period::from_window_days`, so the MCP tool and
  the CLI agree. Analytics, records, time series and CSV all follow the
  window. Names and counts only, never values.
- `phantom_audit_analytics` returned every access record in the window
  inline, however many there were. It now returns only the newest
  `max_records` (new parameter: default 1000, at most 10000) within a
  1 MiB response, and reports `records_total`, `records_returned`,
  `records_truncated` and the effective `max_records`. `analytics` and
  `time_series` still cover the whole window. With `format: "csv"` the CSV
  stays the first text block, and the same counts come back in
  `structuredContent` and in a second JSON text block. The CLI keeps
  writing the full export to `--export FILE` or stdout.
- Anomaly-score thresholds now follow one rule everywhere: they are clamped
  to 0.0..=1.0 and NaN is refused with an invalid-params (MCP) or argument
  (CLI) error. The rule covers `min_anomaly_score` on
  `phantom_audit_stats` and `phantom_audit_analytics`, `min_score` on
  `phantom_audit_anomalies`, `threshold` on
  `phantom_audit_anomalies_realtime`, and the CLI's `--min-anomaly-score`
  on `audit stats`, `audit export` and `audit analytics` plus
  `--threshold` on `audit anomalies`. Before, NaN was accepted and
  silently matched nothing, and `phantom_audit_anomalies` echoed an
  out-of-range `min_score` back unchanged.
- The analytics summary and the access records used to come from two
  separate reads of the audit log, each with its own clock reading, so they
  could disagree about an event at the window edge or one appended between
  the reads. `phantom_audit_analytics` and `phantom audit analytics` now
  read once against one `now` (`phantom_core::analytics::export_analytics`),
  and `generated_at` is that same instant.

### Fixed (`phantom_audit_export_report` with `action: "export"`)

- The export returned every matching audit row inline, however many there
  were. It is now bounded like `phantom_audit_analytics`: only the newest
  `max_records` (new parameter: default 1000, at most 10000) within a
  1 MiB response. The CSV or JSON array stays the first text block, and
  `records_total`, `records_returned`, `records_truncated` and the
  effective `max_records` come back in `structuredContent` and a second
  JSON text block. `phantom audit export-range` still writes every row.
- An empty match returned a prose sentence even when `format: "json"` was
  requested. It now returns `[]` for JSON (as `phantom audit export-range`
  does) and a header-only CSV for CSV, with zero counts.

### Fixed (audit CSV exports and `phantom audit export-range`)

- Audit CSV exports did not quote a field containing a bare carriage
  return (`\r`); they only quoted commas, quotes and line feeds. CSV and
  spreadsheet readers treat a bare `\r` as a record break, so one audit
  row (for example a process or hostname field with a `\r`) was read as
  two, the second one forged. `phantom audit export --format csv`,
  `phantom audit analytics --format csv`, `phantom audit export-range
  --format csv`, `phantom_audit_analytics` and
  `phantom_audit_export_report` CSV now quote it, through one shared RFC
  4180 escaper instead of two copies.
- `phantom audit export-range --format json` printed nothing on stdout when
  no rows matched, so `| jq` and scripts got invalid JSON. It now prints
  `[]`, like `phantom audit export`. Names only, never values.

### Fixed (`phantom_secrets_expiry_check`, `phantom_secret_rotation_due`, `phantom_compliance_status`, `phantom secrets-expiring-soon`)

- `days_remaining` truncated toward zero, so a secret that expired less
  than 24 h ago reported `0`, which every consumer reads as "not expired
  yet" despite the documented "negative means already expired". It is now
  floored and strictly negative once a secret has expired (including the
  exact expiry instant): under 24 h ago reports `-1`. Expired values that
  are not a whole number of days shift by one (2.5 days ago: `-3`, was
  `-2`). `SecretMetadata::is_expiring_soon` no longer also returns true
  for a secret that expired under 24 h ago.
- `phantom_secret_rotation_due` put a secret with an `expires_at` but no
  rotation policy (for example a provider-issued expiry) under `no_ttl`,
  even once expired, so an agent never saw it as due. It is now classified
  by its expiry into `due`, `warning` or `ok`, matching `phantom rotate
  --batch` and `phantom doctor`; `no_ttl` holds only secrets with neither
  an expiry nor a policy. Each entry gains `has_rotation_policy`.
- `phantom_compliance_status` failed `secrets_have_ttl` for a secret with
  an `expires_at` but no rotation policy. A secret now passes when it has
  either, the same rule as `phantom_secret_rotation_due` and `phantom
  doctor`.
- `phantom_secrets_expiry_check` entries and `phantom secrets-expiring-soon
  --json` entries gain an `expired` boolean. Existing fields are unchanged.
  Names and lifecycle metadata only, never values.

### Fixed (`phantom_audit_incidents`, `phantom_leak_incidents_realtime`, `phantom audit incidents`)

- The proxy only appends `proxy.response_leak` audit events; incidents are
  persisted by the approval-gated `phantom audit alerts --backfill` (MCP
  `phantom_audit_alerts` with `backfill=true`). Until someone ran it, the
  read-only incident queries answered "No active leak incidents" while
  fresh leak events sat in the audit log. They now also correlate the last
  24 h of leak events in memory, without writing anything, and list the
  incidents no backfill has persisted in `uncorrelated_incidents` (MCP:
  plus `uncorrelated_count`), filtered like persisted incidents
  (`min_confidence`, 24 h window, cleared by a later store of the secret).
  Names only, never values. Each query parses the audit log once, keeping
  only the window's leak events and each name's latest store time.
- Both MCP tools now always return the same JSON object (also as
  structuredContent) with `audit_log_present` and a `next_step`, instead of
  plain text when nothing was found. "Set PHANTOM_AUDIT=1" is said only
  when no audit log exists.
- `phantom audit incidents --json` prints the same object whether or not
  anything was found (it printed a bare `[]` when empty), and the text
  output lists unpersisted incidents. `phantom leaks plan` warns on stderr
  when its plan omits them.

### Fixed (`phantom_audit_recent` and `phantom audit show`)

- Both read the whole audit log into memory to return the last few
  events, and the log is append-only and never rotated. They now read only
  the newest 8 MiB (seeking from the end, dropping the partial first line),
  so memory stays bounded however long the log grows. `phantom audit
  verify` still reads and checks the whole chain.
- Lines that are not audit events used to be skipped silently (MCP) or
  echoed to stderr (CLI). They are now counted, never echoed:
  `phantom_audit_recent` reports `unparsable_lines` and a note pointing at
  `phantom audit verify`, and `phantom audit show` prints the count.
- `phantom_audit_recent` reports `window_truncated` and
  `matched_in_window`; `total_in_log` is present only when the window
  covered the whole log. `phantom audit show` says when older events were
  not examined and fewer than `--last` matched.

### Fixed (`phantom check --runtime` and MCP `phantom_check` runtime mode)

- The runtime check looked only at a fixed list of well-known variable
  names, and the CLI and MCP server used two different lists. A phantom
  token in any other variable, such as one `phantom init` wrote for a
  custom key, was reported clean. Both now scan every environment variable
  through one shared function and report the names (never the values).
- A phantom token is now excused only when it belongs to a live proxy
  session. `PHANTOM_PROXY_PORT` and `PHANTOM_PROXY_TOKEN` must lead to a
  proxy whose health endpoint answers 200 with a body that identifies the
  Phantom proxy (a loopback request with a short timeout and a bounded
  read), and the variable must be named in `PHANTOM_SESSION_KEYS`.
  `phantom exec` now sets that for its child, listing only keys a route
  serves; `phantom start` prints it with its other exports, listing every
  dotenv key holding a phantom token (names only). Excused names are listed in the
  JSON report's `excused` field with `proxy_session: true`. Session
  variables with no live proxy behind them, such as exports left over from
  a stopped `phantom start`, excuse nothing and add a value-free
  `session_warning`. Before this, the check flagged a running session's
  own tokens as "proxy not running". Outside a session the report shape is
  unchanged.
- Variable names in the runtime check's text output have control
  characters escaped.

### Fixed (exec signals and `why` input)

- A SIGTERM, SIGHUP or SIGINT sent to `phantom exec` killed Phantom and left
  the child running, orphaned, against a proxy that was gone. Phantom now
  forwards the signal to the child, waits for it, shuts the proxy down, and
  exits with the child's status (128 + N when signal N ended it). A signal
  Phantom inherited as ignored (`nohup`, a background job started by a
  script) stays ignored and is not forwarded, so the child keeps ignoring it
  too. A SIGINT is not forwarded while Phantom is the foreground process
  group of its terminal, because a terminal Ctrl-C has already reached the
  child; a `kill -INT` from another process in that situation is not
  forwarded either. On Windows, Phantom now waits for the child after Ctrl-C
  instead of exiting first.
- `phantom why ""` (or a blank name) answered "not found" with exit 0. It now
  exits 1 and asks for the exact key name.
- `phantom why` hints named the MCP tool `phantom_status` where the CLI
  command `phantom status` belongs; they now name both.

### Changed (`phantom add --stdin` input handling)

- `phantom add NAME --stdin` used to store only the first line of piped
  input and report success, silently truncating PEM keys and JSON
  documents. Input that still has more than one line after trailing line
  endings are dropped is now refused before anything is stored, with a
  message that names the line count but never the input. Pass
  `--multiline` to store every line, or `--first-line` to keep the old
  first-line behaviour (for example `pass show svc/api | phantom add
  API_KEY --stdin --first-line`, since pass and gopass put metadata after
  the key). Both flags require `--stdin` and are mutually exclusive.
  Single-line input is stored exactly as before.
- `--stdin` reads at most 64 KiB; larger or non-UTF-8 input is refused
  before any write.
- `--stdin` is refused when stdin is a terminal, where the typed value
  would echo; omit it for the hidden prompt.

### Fixed (CLI consistency)

- `phantom why <KEY>` for a key that is not in the dotenv now exits non-zero
  instead of 0. Its `--json` report keeps exit 0, and its `next_step` names
  the `phantom status` command rather than the `phantom_status` MCP tool.
- `phantom doctor` now checks Gemini CLI's MCP config, the same clients
  `phantom setup --status` reports.
- The CLAUDE.md section `phantom init` writes now names the vault backend
  init used (for example the volatile linux-keyutils keyring or the encrypted
  file) instead of always saying "OS keychain".
- `list`, `reveal`, `start`, `expiry`, `rotate`, `export` and `grant` run
  from a project subdirectory now name the parent `.phantom.toml` and say to
  run from there, instead of "Run phantom init first."

### Added (agent status)

- `phantom agent status [--json]` is a read-only, value-free view of MCP
  approval state (pending, approved-and-unused, expired, and whether the
  approval key file exists). It takes no lock and creates no file, and never
  prints nonces, argument hashes, or parameter summaries. Lease state is
  reported as unavailable because the broker is not wired into the CLI.
  Revert: remove the `Status` variant of `AgentAction`; nothing else depends on it.

### Fixed (locked-vault paths missed by #220/#221)

- MCP `phantom_cloud_push` and `phantom_team_vault_push` built the pushed
  snapshot from the OS keychain beside an encrypted-file vault this process
  could not open: an empty keychain answered "No secrets to push", and a
  non-empty one requested approval for a push that would replace the remote
  copy without the file vault's secrets. Both now refuse with "Vault locked"
  and the unlock step, as `phantom cloud push` and `phantom team vault-push`
  do.
- `phantom rotate --batch` answered "No secrets in vault." (or nothing due)
  with exit 0 in that state; it now refuses like `phantom
  secrets-expiring-soon`, and notes a keychain-only answer.
- `phantom export` prepared a backup from that keychain-only view; it now
  refuses before review instead of writing a backup that leaves out the
  file vault's secrets.

### Fixed (broken pipe)

- `phantom <cmd> | head` (for `list`, `why`, `doctor`, `status`,
  `check --json`, `audit` and the rest) panicked with exit 101 and
  "failed printing to stdout: Broken pipe" when the reader closed early. A
  write to a closed stdout is now a quiet exit with status 141, as a shell
  reports SIGPIPE. The SIGPIPE disposition is unchanged, so `phantom exec`
  children and the in-process proxy behave as before. On Windows only the
  `println!` case exits 141; a broken-pipe error a command returns stays an
  error there, since it cannot be tied to stdout.

### Fixed (MCP expiry gate and sync platform; Gemini CLI setup)

- MCP `phantom_expiry_enforce` read TTLs only from `.phantom.toml` overrides,
  while `phantom expiry set` writes them to vault metadata. It returned
  `pass: true` for a secret whose TTL had expired, and with `fail_closed: true`
  it passed secrets with no TTL at all. It now reads vault metadata and gives
  the same answer as `phantom expiry enforce --json`, and it refuses a locked
  encrypted-file vault instead of passing over it.
- MCP `phantom_sync` answered an unsupported `platform` such as `"heroku"` with
  "No sync targets configured". It now returns invalid params naming the
  supported platforms (vercel, railway). Platform names match case-insensitively.
- `phantom setup --status` listed Gemini CLI, but `phantom setup --client
  gemini` was rejected. It now writes `mcpServers.phantom` into
  `~/.gemini/settings.json` (other settings are kept), and `--print` shows the
  snippet.

### Fixed (agent report)

- A malformed dotenv no longer hides a missing managed dotenv in
  `phantom agent report`/`doctor`.

### Fixed (audit verification and audit inputs)

- `phantom audit verify` printed "No audit log found" and exited 0 when
  `~/.phantom/audit.log` had been deleted but its signed head checkpoint
  remained. It now verifies, reports the head mismatch and the missing log,
  and exits 1, as the docs describe.
- `phantom audit verify --json` printed human text. It now prints a JSON
  object (`clean`, `log_present`, counts, `head`, and line numbers; no event
  names or HMACs) and keeps exit 1 on failure.
- `phantom audit report`, `phantom audit export-range` and the MCP tool
  `phantom_audit_export_report` read a malformed date (`notadate`,
  `2026-13-45`, `2026-02-30`) as "no bound", so a scoped report silently
  covered the whole history. A malformed date, or `from` after `to`, is now
  an error (exit 1, or `-32602` over MCP).
- `phantom audit incidents --min-confidence`, `phantom_audit_incidents` and
  `phantom_leak_incidents_realtime` accepted scores outside 0.0 to 1.0, so
  `5` hid every incident and answered "No active leak incidents". They now
  reject such values.
- `phantom exec` and `phantom start` refusing a protected key with no vault
  entry now give the next step: `phantom add KEY` from a trusted terminal,
  or remove the key from the dotenv (default environment only).

### Fixed (locked-vault follow-ups)

- `phantom exec` and `phantom start` said a protected key "has no vault entry"
  when the key was in an encrypted-file vault this process could not open.
  They still refuse, now with "Vault locked: …" and the unlock step.
- `phantom agent report`/`doctor` reported Protected when the configured
  managed dotenv was missing (or could not be resolved), although every
  `phantom exec` would refuse to launch. It is now a critical
  `managed-dotenv-unresolved` finding, as it is a failed check in
  `phantom doctor`.
- The locked-vault notice told users to set `PHANTOM_VAULT_PASSPHRASE` "to the
  passphrase used", which cannot be followed for a vault made by the automatic
  encrypted-file fallback: that passphrase was generated by Phantom and kept
  in the OS credential store. The notice now says so, names the stored entry,
  and says that no Phantom command opens such a file while the OS keychain
  works.
- With `PHANTOM_REQUIRE_KEYCHAIN=1`, Phantom uses only the OS keychain even
  when `PHANTOM_VAULT_PASSPHRASE` is set, but a set passphrase silenced the
  locked-vault notice, so an empty keychain read as "no secrets" beside an
  existing encrypted-file vault. The notice now covers that case and names
  `PHANTOM_REQUIRE_KEYCHAIN` as the reason.

### Fixed (CLI commands no longer answer "empty" for a locked vault)

- When the project's secrets are in an encrypted-file vault and
  `PHANTOM_VAULT_PASSPHRASE` is not set in the shell, Phantom selects the OS
  keychain instead. With nothing in it, several commands answered as if the
  project had no secrets, with exit 0: `phantom list --json` printed `[]`,
  `phantom expiry enforce` passed (even with `--fail-closed`), and
  `phantom secrets-expiring-soon`, `phantom validate --check-all` and
  `phantom sync --dry-run --json` reported nothing to do. `phantom agent
  report`/`doctor` called the vault accessible. Each now exits 1 with
  "Vault locked: …" and the step to unlock it (set `PHANTOM_VAULT_PASSPHRASE`);
  `phantom list` does the same instead of a warning with exit 0.
- When the keychain does hold some secrets beside a locked file vault, read
  answers are served with a `warn` that they cover only the keychain. Commands
  that must see every secret refuse instead: `phantom expiry enforce`,
  `phantom cloud push` and `phantom team vault-push` (a push from that view
  would replace the remote copy with a partial set).
- `phantom doctor` stopped with the resolver's error when the managed dotenv
  was missing (or could not be resolved). It now reports that as a failed check
  with a fix and finishes the other checks; `phantom doctor --fix` still makes
  no repairs in that state.

### Fixed (MCP errors for states the user can fix)

- With the project's secrets in an encrypted-file vault and
  `PHANTOM_VAULT_PASSPHRASE` unset in the MCP server's environment,
  `phantom_secrets_expiry_check`, `phantom_secret_rotation_due`,
  `phantom_validate_secret` and `phantom_rotation_schedule_next` answered from
  the empty OS keychain: nothing expiring, nothing due, or "secret not found".
  They now refuse with "Vault locked" and the unlock step, as
  `phantom_list_secrets` already reported; the notice also says to back up or
  move aside (not delete) the vault file if the secrets have since moved to
  the OS keychain. When the
  keychain does hold entries beside such a file vault, they answer with a
  `vault_note` saying the answer covers only the keychain.
- Before `phantom init`, with an unloadable `.phantom.toml`, with a wrong
  `PHANTOM_VAULT_PASSPHRASE`, or (for cloud push/pull) before `phantom login`,
  tools returned -32603, which a client shows as a server failure, some with
  no next step ("Project is not initialized", "Decryption failed — wrong
  passphrase or corrupt data"). These are now -32600 errors that name the
  step: `phantom init`, `phantom_doctor`, `phantom login`, or, for a vault
  that will not decrypt (a wrong passphrase or a corrupt vault file), the
  passphrase to set in the server's env config and the restore path.

### Security (dotenv reads check the file they read)

- Reading a dotenv value-blind (`phantom check`, `phantom why`, MCP
  `phantom_check`, `phantom_why` and compliance `env_clean`, and managed
  dotenv resolution) looked the path up to refuse a symlink, then opened it in
  a second step, so a file swapped for a symlink in between was followed. The
  file is now opened without following a final symlink (`O_NOFOLLOW` on Unix,
  `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) and judged on the opened handle;
  a FIFO is refused rather than waited on. On Windows a symlink or junction
  is refused; any other reparse file (a OneDrive/Cloud Files file, a
  deduplicated file) is re-opened from the same handle without the reparse
  flag, so its real contents are read rather than its stub, and refused if
  that reopen fails. Refusals
  and the managed-dotenv "does not exist" / "contains no phantom tokens"
  errors name the file relative to the project instead of by absolute path.
- The remaining project dotenv reads read the same way: `phantom doctor`,
  `phantom watch`, the plaintext hint after `phantom import`, agent readiness,
  workspace discovery and MCP `phantom_status`. Before, they followed a
  symlinked dotenv and reported on its target. Now `phantom doctor` fails the
  `.env` check for a symlink, `phantom watch` refuses it at start-up and
  reports it after a change instead of skipping it silently, and agent
  readiness reports it as an `env-parse-error` finding. The `phantom doctor`
  `.env.example` repair and `phantom_status` reuse the copy already read
  instead of reading the path a second time; `phantom_status` refuses a
  symlinked or malformed managed dotenv as a state error (-32600) with a next
  step instead of -32603. The user-named import source was
  already refused when it is a symlink and is unchanged.
- `phantom_core::fs::read_regular_file`, the read that repairs and
  exact-replace writes take their before-image from (dotenvs, `.gitignore`,
  `.env.example`, `.phantom.toml` and other local state, across init, doctor,
  import, export, cloud, team and the MCP server), now shares that open. On Unix it adds `O_NONBLOCK` and `O_NOCTTY`. On Windows a symlink or
  junction is still refused, but another reparse file (a OneDrive/Cloud Files
  file) was refused outright and is now re-opened from the same handle and
  read for its real contents, so `phantom doctor --fix` works on a synced
  folder. The check that the path still names the file after the read compares
  identity instead of refusing any reparse attribute.

### Fixed (`phantom init` no longer replaces an existing `.env.example`)

- `phantom init` replaced an existing, often committed and hand-written,
  `.env.example` with a generated stub, silently. On one real project that
  dropped about 600 documented lines. init now leaves an existing
  `.env.example` byte-for-byte unchanged, says so on an `->` line, and points at
  `phantom env --output <file>` for a generated example in a new file. It still
  generates `.env.example` when there is none. The pre-commit check
  (`phantom check --staged`) still scans a staged `.env.example` for real
  values, and init now warns, by key name only, when the example it keeps
  holds values that check would refuse.

### Fixed (MCP listing and compliance tools before init or with a locked vault)

- `phantom_list_secrets` and `phantom_list_with_expiry` returned -32603
  "Not initialized" before `phantom init`, which a client shows as a server
  failure. They now return their empty report with `initialized: false` and a
  `next_step`, and open no vault.
- `phantom_compliance_status` resolved the dotenv for its `env_clean` check by
  opening the vault, so before init or with a locked vault the whole report
  failed with -32603. `env_clean` is now read value-blind, without the vault,
  and the vault checks report `pass: false` as before. It also judged one file
  only, so plaintext in `.env.local` passed beside a protected or absent
  `.env`. It now scans `.env`, `.env.local`, `.env.development`,
  `.env.development.local`, `.env.production`, `.env.production.local`,
  `.env.test`, `.env.test.local` and the configured `dotenv_path`, naming each
  offending key by file; a symlinked or unparseable file is indeterminate and
  fails the check. `phantom check` scans the same list (it previously skipped
  `.env.development.local`, `.env.production.local` and the `.env.test` files).
- MCP `phantom_check` kept its own four-file list, ignored `dotenv_path` and
  followed symlinks, so an agent's check could pass a repo the CLI failed, or
  report a file outside the project. It now scans the same list as
  `phantom check` and `env_clean`; a symlink is not read and is reported as
  indeterminate, so the result is not clean.
- The `confirm: true` refusal called every gated tool "a destructive vault
  operation", including `phantom_cloud_status`, `phantom_team_list`,
  `phantom_team_members` and `phantom_validate_all`, which read but send a
  stored credential to a provider. The gate is unchanged (both `confirm` and an
  approval token are still required, as `docs/claude-code.md` specifies); the
  message now says what it guards.

### Fixed (MCP Registry catalog drift)

- `mcp-registry/server.json` still carried the pre-#201 `format` parameter
  descriptions for `phantom_audit_analytics` and `phantom_audit_export_report`,
  so it no longer matched the server's `tools/list`. It is regenerated from the
  runtime catalog, and CI now runs the same registry-parity smoke the release
  build runs, so a tool schema change cannot leave the catalog stale until a
  tag.

### Fixed (MCP `phantom_why` before init and with a locked vault)

- MCP `phantom_why` failed with an internal error (-32603) in a project where
  `phantom init` has not run yet, which is exactly when an agent asks why a key
  is not protected. `phantom why` on the CLI already answered there. It also
  opened the vault only to list names, so a locked keychain or a wrong
  `PHANTOM_VAULT_PASSPHRASE` turned a value-free question into an error.
  - `phantom_why` now reads only `.phantom.toml` and the dotenv, never the
    vault. Before init it classifies `./.env` as `phantom why` does, says the
    project is not initialized, and returns `exec: null`; `next_step` for an
    unprotected secret points at `phantom init`.
  - Its JSON now comes from the same `why_report` that `phantom why --json`
    prints, so the two cannot drift. A malformed `.phantom.toml` or dotenv is
    still an error. Nothing is created or initialized by asking.
  - Before init, `phantom why` and `phantom_why` refuse a `./.env` that is a
    symlink or not a regular file, as the managed-dotenv resolver already
    does after init, so neither reads a file outside the project.
  - When `.phantom.toml` lists no secrets and the dotenv holds no tokens,
    the human summary adds that `phantom_why` does not read the vault and
    points at `phantom_doctor` / `phantom_status` for vault/dotenv drift. The
    JSON is unchanged.

### Fixed (protected keys with no proxy route)

- A protected key that no proxy route injects (for example `GROQ_API_KEY`,
  or a signing secret such as `NEXTAUTH_SECRET`) reaches a `phantom exec`
  child only as a session token that no provider accepts. Nothing said so:
  `phantom why` and MCP `phantom_why` reported it as `PROTECTED` with no next
  step, and `phantom exec` counted it as proxied.
  - `phantom exec` now counts only routed secrets as proxied and warns, on
    stderr and also under `--quiet`, naming each protected key it hands the
    child with no route. Names only, never values.
  - `phantom why`, `phantom why --json` and MCP `phantom_why` add a
    value-free `exec` object for a protected key: `delivery` (`proxied`,
    `no_route`, `withheld`, `connection_string_refused` or
    `custom_route_refused`), `service`, `upstream` and `blocked_by`.
    `blocked_by` names the service when the config stops exec from starting
    for every key (a custom or altered route, or a protected connection
    string), using the same check exec runs. `next_step` explains every
    answer but an unblocked `proxied`. Routing, injection and the effects
    gate are unchanged.

### Fixed (CLI and MCP JSON output)

- `phantom audit stats --json` with an empty audit log now prints the same
  JSON object as a populated log (`total_events: 0`, `secrets: []`) instead
  of a human hint; the hint goes to stderr.
- `phantom audit export --format json` with no matching records now prints
  `[]` instead of nothing on stdout.
- `phantom why <KEY> --json` now honors the global `--json` flag and prints
  the value-free report the MCP `phantom_why` tool returns (`key`,
  `dotenv_exists`, `found`, `classification`, `protected`, `reason`,
  `matched_pattern`, `service`, `next_step`), including `found: false` when
  the key or the `.env` file is missing. Human output is unchanged.
- The MCP `phantom_audit_analytics` and `phantom_audit_export_report` tools
  accept `format` as `json` or `csv` in any letter case and reject any other
  value with an invalid-params (-32602) error. They previously fell back to
  JSON for unrecognized values, including `CSV`.

### Fixed (MCP)

- `phantom_add_secret_interactive` works out of the box again. It only returns
  `phantom add NAME` for the user's trusted terminal (no value accepted, nothing
  stored, no file or network access), yet it required
  `PHANTOM_MCP_EFFECTS=trusted-terminal` plus an approval token, so the add flow
  that `phantom init` documents always failed. It now needs neither gate nor
  `confirm`, keeps strict `[A-Za-z_][A-Za-z0-9_]*` name validation, and no
  longer advertises `approval_token` (legacy callers that send it are still
  accepted). Every tool that performs an effect keeps both gates unchanged.
- Every MCP tool whose schema takes `approval_token` now says so in its
  description, including how approval is obtained; a unit test walks the tool
  catalog to keep it that way.
- The refusal for effectful tools with effects disabled now also says that the
  operator must approve each call in their own trusted terminal and supply the
  `approval_token`, and `docs/claude-code.md` documents how to set
  `PHANTOM_MCP_EFFECTS` outside agent authority.
- MCP secret-name validation now also rejects names longer than 256 bytes.

### Fixed (upgrade)

- `phantom upgrade` no longer depends on the `zip` 8 line, which crates.io has
  yanked in full and which failed the `cargo-deny` dependency policy.
  `self_update` is now built without its zip backend, and Windows `.zip`
  release assets go through Phantom's own path on `zip` 9.0.3: the same
  exact-asset selection, writability probe, and `SHA256SUMS` (plus GitHub
  asset digest) verification before anything is extracted, then a
  `self-replace` swap of the running executable. Only the root
  `phantom.exe` regular-file entry is extracted, to a path Phantom chooses;
  an archive with any absolute, drive-qualified, or `..` entry name, a
  duplicate or symlinked `phantom.exe`, or an entry over the 256 MiB binary
  limit is refused. Linux and macOS `.tar.gz` upgrades are unchanged.

### Fixed (proxy)

- Cloudflare tooling now works under `phantom exec`. The built-in
  `cloudflare` route exported only `CLOUDFLARE_API_TOKEN_BASE_URL`, which no
  Cloudflare tool reads, so Wrangler and the official SDKs sent the `phm_`
  token straight to `api.cloudflare.com` and got `401`. `phantom exec` now
  also exports `CLOUDFLARE_API_BASE_URL` (Wrangler) and `CLOUDFLARE_BASE_URL`
  (the `cloudflare` TypeScript and Python SDKs), and the route restores the
  `/client/v4` path those tools expect in their base URL, so
  `/accounts/...` reaches `https://api.cloudflare.com/client/v4/accounts/...`.
  Requests that already send `/client/v4/...` are unchanged. Both variables
  are scrubbed from the inherited environment like the other route
  overrides. The route definition and its auth handling are unchanged, so
  agentic validation is unaffected and no config change is needed.
- The built-in `twilio` route now sends valid HTTP Basic credentials. It
  previously injected `Authorization: Basic <raw auth token>`, which Twilio
  rejects on every request. The route now keeps the username from the
  client's first `Authorization: Basic` header (the Account SID, a non-secret
  identifier) and replaces the password with the vault value; the client's
  password is always discarded. A request with no usable username (missing,
  non-Basic, containing a `phm_` token, over 128 bytes, or outside
  `[A-Za-z0-9._@+-]`) now gets a local `400` from the proxy naming the fix
  (`Authorization: Basic base64(<ACCOUNT_SID>:<anything>)`) and never
  reaches Twilio. This handling applies only to the exact trusted `twilio`
  route definition, not to custom routes with the same header shape. No
  config change is needed.
- The built-in `google_ai` (Gemini) route now owns every slot where Google
  accepts an API key. The client's `key` and `api_key` query parameters
  (matched case-insensitively after percent-decoding) are dropped, and an
  `Authorization` header carrying a `phm_` token is dropped, so
  `curl ...?key=$GEMINI_API_KEY` and the OpenAI-compatible endpoint
  (`Authorization: Bearer $GEMINI_API_KEY`) reach Gemini with the injected
  `x-goog-api-key`. A client's own OAuth bearer (no `phm_` token) is still
  forwarded. Other routes forward `key` query parameters unchanged.
- The `phantom_token` query parameter is now stripped with the same
  percent-decoded, case-insensitive name match.
- `phantom init` no longer protects a Twilio Account SID (`AC` plus 32
  lowercase hex characters under a key ending in `ACCOUNT_SID`). It is a
  public identifier that appears in every Twilio REST path, so replacing it
  with a `phm_` token broke `/Accounts/{sid}/...` requests. Projects
  initialized earlier keep the SID protected until it is written back to
  `.env` as its plain value.

### Changed (MCP, agent-visible)

- `phantom_list_secrets`, `phantom_status`, `phantom_why`, `phantom_sync`, and
  `phantom_list_with_expiry` now return a human summary, a value-blind JSON
  report as a second text block, and the same report as MCP
  `structuredContent`. Agents that read only the first text block see the
  same summary as before. `phantom_list_with_expiry` reports `expired` and
  `expiring_soon` as `null` when `show_expiry=false`. `phantom_sync` echoes
  `token_env` only when it is a valid env var name and otherwise reports
  `<invalid env var name>`.
- Tools that already returned a JSON object (`phantom_capability`,
  `phantom_do`, `phantom_setup_workspace`, and the audit, leak-incident,
  compliance, validation, expiry, and rotation-schedule tools) keep their
  JSON text unchanged and now also attach it as `structuredContent`.
- The compliance export tool's `report` action with `save=true` no longer
  prefixes the JSON with a `// saved to: <path>` line. It now returns
  `Compliance report saved to: <path>` as its own first text block, followed
  by the JSON report as a separate text block and as `structuredContent`.
- An unknown compliance export `action` now fails with `INVALID_PARAMS`
  (previously `INTERNAL_ERROR`) and tells the agent to retry with `export` or
  `report`.
- Config-load, vault-initialization, and missing-secret errors now name the
  next step (`phantom_doctor`, `phantom doctor` or `PHANTOM_VAULT_PASSPHRASE`,
  `phantom_list_secrets`).

### Fixed

- Commented-out secret assignments and other credential-shaped comments
  fail `phantom check`, MCP `phantom_check`, and the compliance env check.
- `phantom check --staged` also scans dotenv comments, `.phantom.toml`,
  and direnv `.envrc` assignments.
- A locked encrypted-file vault is no longer reported as an empty vault.
- Dotenv, audit, proxy, and workspace state opens do not follow a planted
  symlink.
- A secret demoted to read-only is not injected by `phantom exec` and is
  not pushed by `phantom sync` or a team vault push.
- `phantom wrap` and `phantom unwrap` keep `package.json` formatting and
  no longer break a script that is a shell command line.

### Security

- A dotenv read checks the file it opened, not a path that was swapped
  for a symlink after the lookup.
- Proxy lifecycle locks, audit readers, and workspace state directories
  refuse a symlinked target.

### Breaking changes and migration

Pre-1.0 minor releases may change unstable interfaces. This release does
not change the vault format. Existing `v0.7.9` artifacts stay immutable.
`phantom check --json` and MCP `phantom_check` can report `mode` `log`
and findings with `kind` `log`. Existing worktree, staged, and runtime
reports keep their fields. A consumer that rejects an unknown `mode` or
`kind` must accept `log`. Live provider issuance stays hard-denied.
Run `phantom setup --client <client>` again only when you want the
current MCP command path.


### Breaking changes and migration

There are no intentional CLI, proxy, vault, or network-policy breaking changes.
`phantom check` now reports credentials left in dotenv comments, so a project
that was clean under `0.7.9` can fail `phantom check` until those comments are
removed.

## [0.7.9] - 2026-09-06

This fix-forward release repairs agent onboarding and Ashlr Hub inspection
compatibility. It does not move or replace the immutable `v0.7.8` tag or its
GitHub Release.

**Release receipt:** the immutable
[`v0.7.9` GitHub release](https://github.com/ashlrai/phantom-secrets/releases/tag/v0.7.9)
(published 2026-09-07) binds 19 assets to source commit
`7a51ce512ec4aee12cc29ff859036af63fbe93db`. Tag-bound workflow
[34153902556](https://github.com/ashlrai/phantom-secrets/actions/runs/34153902556)
passed source verification, all six native release rows, checksum and SPDX SBOM
verification, and artifact attestations. As of 2026-09-29 the Homebrew formula
still installs `v0.7.8`, npm `latest` remains `0.6.0`, and no crates.io or MCP
Registry `0.7.9` publication exists.

### Fixed

- Emit a stable, metadata-only `phantom status --json` response so integrations
  can inspect initialization state without opening the vault, using a bearer,
  or probing the legacy proxy listener.
- Write Claude project MCP registration to `.mcp.json`, preserve unrelated
  settings in `.claude/settings.local.json`, and make legacy-only registration
  visible in readiness diagnostics.
- Exercise the installed CLI and MCP onboarding walkthrough in the
  cross-platform CI matrix, in addition to source-level tests.

### Breaking changes and migration

There are no intentional CLI, proxy, vault, or network-policy breaking changes.
For a project configured by an earlier Phantom build, run
`phantom setup --client claude` from a trusted terminal and review the
generated `.mcp.json`; existing permission settings remain in
`.claude/settings.local.json`. Existing `v0.7.8` artifacts stay immutable.

## [0.7.8] - 2026-09-05

This patch fixes the Windows npm-wrapper failures exposed by the independent
post-release package gate for `v0.7.7`. It does not move or replace the
immutable `v0.7.7` tag or GitHub Release, and `0.7.8` remains a source
candidate until its own tag-bound native, release, and distribution gates pass.

### Fixed

- Accept a Windows 8.3 lexical alias such as `RUNNER~1` only when bigint
  `lstat` volume and file identifiers prove that the alias and native realpath
  name the same filesystem object. Symlinks, junctions, other reparse escapes,
  zero file identifiers, and identity mismatches remain fail-closed.
- Run the bounded Windows ZIP extractor from a private temporary PowerShell
  script with separately passed file arguments. Preserve the exact,
  case-sensitive two-member archive contract and report sanitized extraction
  or candidate-version phase failures without echoing child output or paths.
- Make every native npm-wrapper regression command an independent workflow
  step, so a later passing command cannot mask an earlier Windows failure.
- Install and execute both wrappers from the exact matrix archive with fresh
  caches on every native release runner, including Windows x64 and ARM64.

### Breaking changes and migration

There are no intentional CLI, MCP, proxy, configuration, or network-policy
breaking changes. Existing `v0.7.7` GitHub artifacts remain immutable. Do not
advertise or install `v0.7.8` as a public release until its separately reviewed
release and package receipts exist.

## [0.7.7] - 2026-09-03

This fix-forward patch moves the completed adoption and cross-platform work to
a new release identity. The remote annotated `v0.7.6` tag remains immutably
bound to source commit `618f9f261433d99449ab1541db8a326f40c6493a` and has no
GitHub Release. It must not be moved or reused for the newer source.

### Added

- Render the primary installation, client-integration, architecture, platform,
  troubleshooting, and enterprise guides as first-party static documentation
  with canonical metadata, structured data, sitemap entries, and bounded
  Markdown link handling.
- Add an explicit trusted-terminal Linux migration from the existing volatile
  kernel keyring to Secret Service. Unmigrated projects retain their existing
  backend, partial or contradictory migration state fails closed, and the
  encrypted-file vault remains the documented headless option.
- Exercise both npm wrappers inside every matching native release runner after
  the exact archive and transactional installer have passed acceptance.

### Fixed

- Preserve the six-host package acceptance boundary while passing native
  absolute npm tarball paths through unchanged.
- Keep Windows short-path tildes such as `RUNNER~1` from being encoded as a
  literal `%7E` path segment.
- Resolve native home and cache paths consistently on Windows, including when
  Git Bash or MSYS exports a Unix-shaped `HOME`, without widening accepted
  filesystem authority.
- Restore the adoption-focused landing experience, direct GitHub star actions,
  six-target download chooser, machine-readable discovery files, and truthful
  public release metadata while keeping hosted-service and deployment claims
  separately gated.
- Strengthen encrypted-file restart coverage and Linux backend reporting so a
  volatile kernel-keyring project is not described as reboot-persistent.
- Carry forward dedicated security, pricing, enterprise, and government pages
  from the unpublished `0.7.6` public-site tranche.
- Retain its privacy-preserving analytics, accessibility, responsive behavior,
  and fail-closed rendering when hosted dependencies are not commissioned.

### Breaking changes and migration

There are no intentional CLI, MCP, proxy, or configuration breaking changes.
Linux users must explicitly run and approve `phantom vault migrate-linux` from
an attached trusted terminal before a project switches to Secret Service. The
source and automation are release-candidate evidence only until an immutable
`v0.7.7` GitHub Release and its six native acceptance rows are verified.
Existing direct or Homebrew `v0.7.5` installations can remain in place until
that release is available and independently verified.

## [0.7.6] - 2026-09-03

This patch fixes the Windows path handling in Phantom's exact npm
prepublication gate and refreshes the public adoption experience. It does not
weaken the six-host package acceptance boundary: `0.7.6` must pass that gate
from immutable tagged source before either npm package can be promoted.

### Fixed

- Pass native absolute tarball paths to npm during prepublication acceptance.
  This avoids double-encoding Windows short-path tildes such as `RUNNER~1`,
  which previously made npm resolve a nonexistent literal `%7E` directory.
- Add regression coverage for Windows 8.3-style temporary paths while
  preserving exact tag, source-SHA, package-integrity, cache, and dist-tag
  receipts.

### Public project experience

- Rebuild the landing page around Phantom's local, value-blind security model
  and add dedicated security, pricing, enterprise, and government pages.
- Define the MIT core and written-scope commercial evaluation, integration,
  and support paths without claiming unavailable hosted controls,
  certifications, procurement vehicles, or contractual service levels.
- Reduce the public site's initial JavaScript and harden privacy-preserving
  analytics, accessibility, responsive behavior, and fail-closed dashboard
  rendering when hosted dependencies are not commissioned.

### Breaking changes and migration

There are no intentional CLI, MCP, configuration, vault, proxy, or network
policy breaking changes. The npm acceptance correction affects release
validation only. Existing direct or Homebrew `v0.7.5` installations can remain
in place until an immutable `v0.7.6` release is available and verified.

## [0.7.5] - 2026-09-03

This patch is an immutable GitHub fix-forward release carrying npm-wrapper
portability fixes. The immutable
`0.7.4` npm versions were published under `release-candidate`, were not
promoted to `latest`, and remain available by exact version. Acceptance found
cross-platform first-use installation defects. The immutable `v0.7.5` GitHub
release at source commit `d2969e73995cc139e6253e0c8a70f1d683f88e20`
supersedes those candidates without overwriting or withdrawing them. Its 19
assets, all six native rows, and GitHub provenance and SPDX attestations passed
workflow 33709338577. That GitHub receipt does not prove a Homebrew, npm,
crates.io, or MCP Registry `0.7.5` publication, a commissioned hosted service,
provider activation, signing/notarization, certification, or customer acceptance.

### Fixed

- Open downloaded native binaries read/write before `fsync`, preserving the
  durability barrier on Windows where `FlushFileBuffers` rejects a read-only
  file handle.
- Normalize extracted Unix release binaries from archive mode `0755` to the
  private cache mode `0700` before applying the strict owned-path policy, then
  verify the installed executable retains that private mode.
- Apply the same portability behavior and regression coverage to both the
  `phantom-secrets` and `phantom-secrets-mcp` wrappers.
- Preserve a checksum-matched previous-version cache byte-for-byte until the
  replacement binary and manifest are fully verified and atomically promoted;
  failed downloads, extraction, flushes, or version checks leave no transaction
  debris and never execute the prior binary under the new wrapper version.

### Breaking changes and migration

There are no intentional CLI, MCP, configuration, vault, or network-policy
breaking changes. Users who explicitly installed an npm `0.7.4`
`release-candidate` should replace it with the exact `v0.7.5` GitHub release
artifact for their OS and architecture, after verifying the published
checksum. Do not rely on an unpinned package-manager dist-tag: no npm `0.7.5`
publication is represented by this release receipt.

## [0.7.4] - 2026-09-02

This release hardens local agent setup, transactional secret protection, MCP
effect authorization, retained filesystem authority, Windows private-file
permissions, and the default-closed hosted-service boundary. Its immutable
GitHub Release and Homebrew formula are published. Its npm packages remain
quarantined under `release-candidate` after cross-platform acceptance failed;
crates.io, MCP Registry, hosted-service commissioning, provider integrations,
and customer acceptance are not represented by this release.

### Security and filesystem integrity

- Project transactions now retain the directory identity acquired with the
  project lock. Before-image reads for governed mutations, compare-and-swap
  writes, unlinks, permission changes, and parent creation resolve relative to
  that retained capability, reject paths outside the governed root, and do not
  follow symlink or Windows reparse-point components.
- Sensitive anchored file updates require a regular, single-link target and an
  exact identity-and-content before-image. This rejects hard-linked targets and
  byte-for-byte replacement inodes, while rename-and-decoy tests verify that a
  swapped ambient project path is not mutated.
- Initialization admission now retains the reviewed project-root identity and
  exact leaf snapshots before vault provisioning. After the project lock is
  acquired, Phantom revalidates that root and each reviewed leaf's identity,
  bytes, and permissions before mutation; a byte-identical rename decoy is
  rejected as concurrent drift.
- Anchored writes, unlinks, and directory creation return explicit effect
  outcomes. `CommittedVerifiedButDurabilityUncertain` is a committed, exactly
  verified success with a value-free warning/receipt when the platform cannot
  prove directory crash durability; callers must not roll it back or retry it.
  `CommittedButUncertain` remains a **Partial** result when post-publish
  verification or durability is unresolved and requires reconciliation. Exact
  creation receipts permit cleanup only of the directory identity Phantom
  created.
- On Windows, new private anchored files and directories establish and verify
  a protected current-user DACL before secret bytes are written. Replacement
  files receive and verify the reviewed file's exact DACL, inheritance state,
  and read-only state before bytes are copied. These are source-level contracts;
  protected native Windows CI acceptance remains pending.
- Governed CLI and MCP project-file mutation paths now use the retained project
  root for initialization, token remapping, wrapping, unwrapping, environment
  selection, agent guidance, doctor repairs, rotation, and workspace
  participation. Read-only check, status, audit, and proposal discovery remains
  observational and is not a sealed mutation snapshot or authority grant.
- Workflows that need both machine-local vault authority and a project lock now
  retain the reviewed project identity, resolve vault/application authority
  (which can take the process-environment guard), and only then acquire the
  project transaction lock. They compare the acquired root identity with the
  reviewed anchor and reread exact config state before use. This removes the
  inverse environment-lock/project-lock order and rejects a same-path root
  replacement during vault resolution.
- Noninteractive `phantom mcp-approve` admission now fails before inspecting
  approval state, generating a challenge, or reading stdin. The denial path
  therefore does not strand a project-lock waiter behind a test or host
  environment guard.
  Rollback restores only verified transaction-owned effects and preserves
  rename-replacement decoys.
- Git-hook installation retains the effective hook parent resolved through
  Git, including linked worktrees and `core.hooksPath`. Project-local hook
  targets use the project capability; externally located hook targets require
  their own explicitly authorized retained root and do not gain project-root
  authority. CLI doctor repairs prepare one exact hook plan and require an
  attached trusted-terminal authorization for global/system hook roots; MCP
  repair refuses those external writes.
- `phantom setup` distinguishes project-local Claude settings from explicitly
  authorized global Cursor, Windsurf, and Codex configuration roots. Global
  parents are traversed or created beneath a retained home-directory anchor,
  exact directory receipts bound rollback, and setup coordination lives under
  retained `~/.phantom` application state instead of an ambient home-root or a
  rollback-owned client directory.

### Architecture and evidence

- Local filesystem authority, effect receipts, operator boundaries, and
  source-contract versus native-platform evidence are now documented across
  the architecture, threat model, platform matrix, audit index, onboarding,
  troubleshooting, and machine-readable documentation surfaces.
- Phantom uses Rama's upstream main snapshot
  [`267e4790c899736e6f60d982c8a0932406d4079e`](https://github.com/plabayo/rama/commit/267e4790c899736e6f60d982c8a0932406d4079e),
  reviewed 2026-09-01, as a benchmark for explicit stacks, modular crates,
  runnable examples, and tiered platform CI. Rama is not a Phantom dependency,
  and this comparison does not claim feature or platform parity.
- Locus verification, broker leases, production engineering execution, and
  externally trusted receipts remain inactive and fail closed. Enterprise
  packaging remains a planned contract/commissioning path, not an activated or
  customer-accepted service.

### Breaking changes and migration

- Rust callers of `phantom-core` must now handle `Result` from
  `DotenvFile::rewrite_with_phantoms` and
  `DotenvFile::generate_example_content`. Mutation and generated-output APIs
  reject malformed or duplicate mappings instead of returning partial output;
  `DotenvFile::upsert_with_phantoms` is the format-preserving API for adding
  prepared mappings. Phantom remains pre-1.0, but this source-level signature
  change is called out explicitly for library consumers.
- `phantom setup` and initialization no longer generate an unpinned `npx`
  fallback when a local MCP runtime cannot be resolved. After the immutable
  `0.7.4` release receipt exists, install both `phantom` and `phantom-mcp` from
  that same release, then rerun setup; until then, `0.7.3` remains the reviewed
  distribution. Existing legacy registry-backed entries are migrated only when
  the local replacement can be resolved safely.
- Initialization now requires a supported dry-run flag combination, an exact
  canonical executable pre-commit hook, and a transaction that commits the
  managed dotenv file last. Rerun `phantom init` from a trusted terminal to
  repair stale setup. Partial failures roll back only transaction-owned state;
  operators should still keep a separately protected recovery copy.
- Legacy `phantom watch --auto-rotate` and scheduled placeholder-remap paths no
  longer claim provider credential rotation. The MCP compatibility names
  `phantom_secrets_auto_rotate` and `phantom_rotate_with_expiry` perform only
  approved local `phm_` remaps and do not renew credential lifecycle metadata,
  clear incidents, or sync. Rotate through the provider's trusted interface,
  then store the successor with trusted-terminal `phantom add`.
- `phantom watch --auto` now fails before vault or dotenv mutation. The legacy
  watcher could leave partial state after a concurrent edit or nth write
  failure. Use `phantom watch` for detection, review the change, and run
  transactional `phantom init` from a trusted terminal.
- All live vendor issuance/rotation execution is unavailable in 0.7.4. Batch,
  single-provider CLI, MCP, enrollment exchange, additive issuance, and rolling
  refresh paths fail before provider credential access and network I/O. Source
  adapters and exact `cfg(test)` mocks are local transaction evidence only, not
  provider activation or acceptance. Operators must rotate at the vendor and
  then use Phantom's trusted local secret-entry path.
- Hosted billing, personal cloud-vault, and team routes now return unavailable
  unless their exact commissioning gates are enabled. Operators must separately
  verify required migrations, environment variables, provider configuration,
  rollback, and authenticated acceptance before enabling those gates.
- Effectful advanced MCP tools are now disabled unless
  `PHANTOM_MCP_EFFECTS=trusted-terminal` is configured outside the requesting
  agent's authority. Approval requires an attached terminal, a displayed
  value-blind effect and exact parameter summary, and a fresh typed challenge.
  A same-user shell or agent-controlled PTY is not human-presence proof; leave
  effects disabled when the approval command or storage is within agent scope.
- Windows rejects `--passphrase-file` before path access because native
  handle-bound owner/DACL verification is not yet implemented. Use the hidden
  trusted-terminal prompt. Unix private regular files remain supported.
- A live v0.7.3 standalone proxy cannot be stopped by the new binary because
  v0.7.3 did not ship an authenticated remote-shutdown endpoint. Stop it with
  Ctrl-C in its owning v0.7.3 terminal. If that terminal is unavailable, use a
  checksum-verified v0.7.3 binary from a trusted terminal, or independently
  verify that no process/listener owns the legacy record before manually
  removing `.phantom.pid`; v0.7.4 never kills or deletes that state.
- Legacy direct installs sharing the npm installation root may be ambiguous.
  Reinstall with the reviewed direct installer to create a source receipt;
  `phantom upgrade` now fails closed instead of guessing ownership.

### Security

- Dotenv parsing now retains exact source spans and preserves BOM, LF, CRLF,
  lone-CR endings, quotes, comments, spacing, multiline values, and terminal
  newline shape outside explicitly changed values. Every mutating caller fails
  closed on malformed, duplicate, unsafe, or concurrently changed mappings
  before vault, approval, provider, or unrelated repair effects where the
  command contract permits; diagnostics contain locations and fixed categories,
  never source values.
- Serializes the full MCP terminal-approval and one-use consumption critical
  sections across threads and processes, uses collision-safe atomic storage,
  and gives approved tokens a fresh five-minute use window. Concurrent replay
  of one approval now permits exactly one successful consumption.
- Classifies all 54 current MCP tools by effect. Tools that write state,
  retrieve or use credentials, or make provider/network requests require both
  `confirm: true` and a matching out-of-band one-use approval token; conditional
  tools require those gates whenever effectful parameters are supplied.
- Keeps incident reads read-only, removes false auto-rotation behavior, rejects
  unsupported team ownership invitation, and keeps stored secret values out of
  approval and MCP response contracts.
- Removes dummy `phm_cand_` shadow "credential" promotion. Candidate and
  promotion compatibility paths now fail closed until a real provider-backed,
  out-of-band candidate workflow exists.
- Resolves the effective Git hook through Git, including linked worktrees and
  `core.hooksPath`, and requires Phantom's canonical local check to be first and
  executable before readiness passes.
- Makes fallback vault provisioning fail closed unless a generated passphrase
  is durably persisted and verified, serializes keychain index/metadata
  transactions, compensates partial mutations (including legacy plaintext-name
  migration), exposes a fallible public vault constructor, and propagates
  backend errors instead of replacing missing encryption keys or panicking.
- Makes standalone proxy lifecycle foreground-only and three-terminal-gated.
  Its persistent advisory lock is stored in the OS user-data directory, keyed
  by local project identity, contains no PID, port, or bearer, and is not
  listener authentication. Unix permissions are restricted; Windows uses the
  inherited user-data-directory ACL, which Phantom does not independently
  verify. Detached `start --daemon` and all external shutdown fail closed;
  `phantom stop` authenticates legacy v0.7.3 state only to report safe manual
  migration guidance and never kills a process or deletes the record.
- Removes the file-vault passphrase and ambient protected dotenv values from
  both proxied and direct `phantom exec` child environments, inserts only fresh
  session tokens for protected keys, scrubs configured service, connection,
  rotation, sync, proxy-control, and built-in base-URL variables, and refuses
  missing vault mappings or configured connection strings before child launch.
- Persists one strictly validated dotenv-like filename beside `.phantom.toml`,
  migrates conventional legacy dotenv names without path traversal or symlinks,
  and refuses direct launch when protected state has no token-bearing managed file.
- Disables all client-controlled token substitution in request headers and
  bodies. Only the authenticated, exactly matched route injects its configured
  vault value into its fixed authentication header; missing mappings fail before
  any upstream call. Bodies remain byte-preserving under a hard size cap.
  Credential-bearing upstream HTTP disables ambient forward-proxy discovery.

### Reliability and authority boundaries

- Makes initialization recoverable across vault, config, guidance, hook, and
  dotenv updates using compare-and-swap checks, collision-safe atomic writes,
  and rollback that never stores plaintext secret backups or journals.
- Spans initialization and token-remap compare-and-swap checks with
  cross-process project locks so concurrent writers cannot overwrite a newer
  dotenv or vault state between verification and commit. All MCP token-remap
  paths use the same locked before-image discipline.
- Propagates vault inspection, credential-read, and provider-rotation metadata
  failures across MCP and CLI flows instead of rendering an empty vault,
  starting a partially mapped session, overwriting on an unknown destination
  state, or reporting a false rotation success. Non-forced cloud pulls preflight
  every overwrite decision before their first store.
- Scopes competitor-import overwrite approval to the exact existing names the
  user reviewed; a newly appearing duplicate remains untouched unless
  `--force` is explicit.
- Normalizes Pro access from an exact lowercase plan plus a strictly valid,
  timezone-qualified future expiry. Billing lookup exhausts bounded Stripe
  subscription pagination and fails closed on malformed or non-progressing
  pages.
- Keeps generated scripts and hooks on reviewed local executables, and aligns
  current-source package metadata, MCP schemas, and documentation with shipped
  behavior rather than uncommissioned pricing or hosted-service promises.
- Serializes direct and npm installer promotion with owner/stale-recovery
  locks, records distribution ownership transactionally, and verifies the
  reviewed direct binaries before promotion. PowerShell no longer recommends
  piping a network response into execution.
- Builds GNU Linux archives on an explicit Ubuntu 22.04 baseline and rejects
  either binary when ELF requirements exceed `GLIBC_2.35` or cannot be proven.
  This is a symbol ceiling, not native archive acceptance. Shell exports use
  quoted Bash, Fish, PowerShell, or cmd syntax with `PHANTOM_SHELL` available
  for nested-shell overrides.
- The authority, Locus-contract, broker, runtime, session, and evidence crates
  remain fail-closed foundations. This release does not activate a Locus
  verifier, issue broker leases, execute production engineering actions, or
  create externally trusted execution receipts.

## [0.7.3] - 2026-08-31

This is the security fix-forward for `0.7.0`. The protected `0.7.1` and `0.7.2`
tag workflows both stopped before creating a GitHub Release: `0.7.1` failed its
release-note contract, while `0.7.2` exposed and removed a non-hermetic proxy
unit test that depended on public `httpbin.org`. Publication remains gated on
protected-branch CI and the tag-triggered immutable-release workflow. The web
changes also require the included Supabase migration before deployment; source
publication does not imply that migration or the web application is active in
production.

### Breaking security changes

- `phantom exec` and `phantom start` accept only Phantom's exact built-in API
  routes. Repository-defined or altered proxy destinations now fail closed
  until a future trusted-terminal approval format can bind custom routes to a
  machine-local decision.
- `.phantom.toml` keeps its committed project ID as the portable cloud/team
  identity, while local vault, shadow, and scheduler state are namespaced from
  the canonical checkout directory. A clone or move therefore keeps its remote
  identity but starts with isolated local state and cannot select another
  checkout's vault through repository config.
- Protected connection strings such as `DATABASE_URL` are no longer injected
  into an agent child process. These now fail closed pending a protocol-aware
  database broker.
- Runtime mock-rotation and alternate Stripe endpoint environment variables no
  longer activate in shipped binaries. Hermetic mock behavior is compiled only
  into unit tests.

### Security

- Pins Phantom Cloud authentication to `https://phm.dev/api/v1`; runtime API
  origin overrides are rejected before cloud network access.
- Replaces secret-derived response labels with the constant
  `[REDACTED:vault-secret]`, including short and Unicode values.
- Disables upstream redirects, buffers and validates complete bounded request
  bodies before contacting an upstream, and bounds buffered upstream responses
  before redaction.
- Rejects unsafe file-vault project IDs before creating any vault path.
- Makes audit statistics verify the HMAC chain and treats unsigned records
  appended after a signed chain as tampering.
- Makes GitHub login identity immutable to ordinary user updates, resolves team
  invites through a normalized unique identity, and moves device-code issuance
  plus per-client/global rate limiting into one database transaction.
- Removes device codes from OAuth URLs and analytics page-view capture, strictly
  validates team X25519 public keys, and adds browser isolation headers.
- Updates Rust and video dependency graphs to resolve actionable advisories.

### Breaking changes and migration

- Treat `0.7.0` and the unpublished `0.7.1` and `0.7.2` tags as superseded, and
  upgrade to `0.7.3` before using cloud, team,
  proxy, connection-string, provider-rotation, or agent execution workflows.
- Local vault namespaces now use a domain-separated SHA-256 digest of the
  canonical checkout path. The former 64-bit path namespace is deliberately
  not opened automatically because collision compatibility would preserve a
  cross-vault selection risk. Before upgrading an offline-only `0.7.0`
  checkout, create an encrypted backup with `phantom export --output FILE` from
  a trusted terminal; after upgrading, restore it with `phantom import FILE`.
  Cloud/team users can instead repopulate through a normal encrypted pull.
  Never copy plaintext secret values into a repository.

## [0.7.2] - 2026-08-31

The protected tag exists as evidence of a failed-closed release attempt. The
release-note contract passed, but the exact-tag workspace suite exposed a proxy
unit test whose mock route still depended on public `httpbin.org`; a transient
upstream 502 failed the suite before any artifacts or GitHub Release were
created. The test is hermetic in `0.7.3`.

## [0.7.1] - 2026-08-31

The protected tag exists as evidence of a failed-closed release attempt. All
source, platform-build, artifact-set, SBOM, and attestation gates passed, but
the workflow rejected the changelog heading before creating a GitHub Release.
No `0.7.1` release assets were published. Use `0.7.3`.

## [0.7.0] - 2026-08-31

Publication is gated on exact-source CI and the tag-triggered release workflow.
Provider activation, native signing/notarization, and customer acceptance
remain separate evidence gates.

### Breaking changes and migration

- Positional secret values are rejected. Replace `phantom add KEY VALUE` with
  `phantom add KEY` for a hidden trusted-terminal prompt, or pipe one value to
  `phantom add KEY --stdin` from a trusted producer.
- Plaintext backup export is removed. Use `phantom export --output FILE` and a
  hidden passphrase prompt, or `--passphrase-file PRIVATE_FILE` for bounded
  automation; use the same input mode with `phantom import`.
- The former `--passphrase` command-line option is rejected because process
  arguments are observable. Move automation to a private, non-symlink regular
  file with mode `0600` or stricter on Unix.
- Noninteractive reveal through `--yes` is rejected. Run `phantom reveal KEY`
  from a trusted interactive terminal; Phantom copies to the clipboard and
  refuses plaintext stdout fallback.
- `phantom init` no longer leaves plaintext dotenv backup files. Create a
  separately protected recovery copy before upgrading if your operating
  procedure depended on the former backup behavior.

### Added

- Trusted-terminal `phantom grant add`, `list`, and `status` workflows for
  provider credentials, with implemented issuance paths for GitHub App,
  Vercel Integration, Sentry Integration, Supabase OAuth, and Stripe App OAuth.
- Direct-to-vault issuance root storage and value-free provider-grant lifecycle
  output. The current [grant specification](docs/grants-spec.md) is distinct
  from inactive execution-kernel authority grants.
- Value-blind workspace planning and bearerless request handling, with a
  separate trusted-terminal Unix apply transaction.
- Fail-closed authority, Locus-contract, broker, runtime, session, and evidence
  foundations for future governed engineering execution.
- Canonical architecture, platform-support, release-readiness, audit-index,
  security-policy, and repository-contribution documentation.
- Bounded web request parsing and an atomic Stripe billing-event transaction
  with retryable claims, historical subscription bindings, and monotonic
  event ordering.
- Six-target release packaging with exact artifact-set verification,
  archive-specific SPDX 2.3 SBOMs, and GitHub provenance attestations.

### Changed

- The primary npm CLI wrapper now verifies a private cached binary through an
  exact version and checksum manifest, uses bounded allowlisted downloads and
  archive validation, and preserves the prior verified binary across failed
  installation attempts.
- Encrypted backup and restore now use hidden or private-file passphrase input,
  bounded reads, zeroizing buffers, private staging, durable atomic
  no-overwrite publication, and nonzero partial-restore failures.
- `phantom setup` removes only legacy dotenv read grants while preserving all
  unrelated allow and deny rules. `phantom init` no longer creates plaintext
  dotenv backups.

### Security

- Provider issuance uses a closed production endpoint map, names provider
  client secrets by environment variable instead of command-line value, and
  keeps issued roots out of CLI output.
- `phantom grant revoke` fails closed before local mutation while supported
  provider remote revocation remains unwired.
- Production engineering execution remains unavailable: provider grants do not
  become authority grants, broker leases, or execution permits.
- Plaintext backup export, positional secret values, argv passphrases, and
  noninteractive secret reveal bypasses fail closed before project mutation.
- Rust advisories, licenses, duplicate families, and registry sources are
  enforced by cargo-deny; the documented no-fix RSA advisory remains limited
  to a dev-only test dependency.

## [0.6.0] - 2026-05-04

### Added

- Opt-in JSONL audit log with an HMAC-SHA256 integrity chain and `phantom audit verify`.
- Streaming proxy request handling while preserving scoped phantom-token replacement.
- Bundled MCP serving from the main CLI and dedicated MCP package support.
- Multi-project initialization and setup helpers for multiple AI clients.
- Importers for Doppler, Infisical, dotenvx, 1Password, and dotenv files.
- A repository threat model covering assets, actors, mitigations, cryptography, trust boundaries, and known gaps.

For older release notes and downloadable artifacts, see [GitHub Releases](https://github.com/ashlrai/phantom-secrets/releases).

<!-- fresh:begin changelog-unreleased-compare -->
[Unreleased]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.28...HEAD
<!-- fresh:end -->
[0.8.28]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.27...v0.8.28
[0.8.27]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.26...v0.8.27
[0.8.26]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.25...v0.8.26
[0.8.25]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.24...v0.8.25
[0.8.24]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.13...v0.8.24
[0.8.13]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.11...v0.8.13
[0.8.11]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.10...v0.8.11
[0.8.10]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.9...v0.8.10
[0.8.9]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.8...v0.8.9
[0.8.8]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.7...v0.8.8
[0.8.7]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.6...v0.8.7
[0.8.6]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.5...v0.8.6
[0.8.5]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.4...v0.8.5
[0.8.4]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.3...v0.8.4
[0.8.3]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/ashlrai/phantom-secrets/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.10...v0.8.0
[0.7.10]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.9...v0.7.10
[0.7.9]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.8...v0.7.9
[0.7.8]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.7...v0.7.8
[0.7.7]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.6...v0.7.7
[0.7.6]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.5...v0.7.6
[0.7.5]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/ashlrai/phantom-secrets/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/ashlrai/phantom-secrets/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/ashlrai/phantom-secrets/releases/tag/v0.6.0
