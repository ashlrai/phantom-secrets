### Changed (contributor docs, root hygiene, and issue templates)

- Updated `CONTRIBUTING.md` and `scripts/ci/affected-filterset.sh` to match `.github/workflows/ci.yml`: documented `Affected tests` (`affected-tests`) and `scripts/ci/fork-pr-cache.test.mjs` in the local pull-request job table, noted non-blocking `install smoke (linux)` and OS `Gate` checks, and added `GEMINI.md` to the root-files table.
- Removed the inactive root `CODEOWNERS` duplicate of `.github/CODEOWNERS`, moved root `DESIGN-connector-packs.md` and `DESIGN-onboarding-wizard.md` proposals under `docs/design/`, and updated `.gitignore` to ignore `.venv/`, `__pycache__/`, and `*.py[cod]`.
- Made `source_identity` optional in `.github/ISSUE_TEMPLATE/bug_report.yml` (matching its "if applicable" label), clarified `.github/PULL_REQUEST_TEMPLATE.md`, and expanded `scripts/repo-hygiene-and-license.test.mjs` and `scripts/issue-templates.test.mjs` to guard PR-job parity, root hygiene, license consistency, and templates.

### Fixed (hermetic `phantom check --staged` git tests)

- Isolated git test helpers in `crates/phantom-cli/src/commands/check.rs` and `crates/phantom-cli/tests/check_test.rs` with `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=""` so `cargo test` passes even when a contributor's global gitignore ignores `.env*` files or global git config enables commit signing.
