### Changed (contributor hygiene and local dev loop)

- Removed stale committed `.bridge-evidence/` fleet triage notes, added `/.bridge-evidence/` to `.gitignore`, and dropped it from the root-files table in `CONTRIBUTING.md`.
- Updated `GEMINI.md` to match the pinned Rust `1.95.0` toolchain and the contributor pre-push/docs-drift checklist, guarded by `scripts/agent-entry-points-pre-push.test.mjs`.
- Updated `.github/ISSUE_TEMPLATE/feature_request.yml` to list Gemini CLI among supported setup clients and place confirmation checkboxes at the end of the form, guarded by `scripts/issue-templates.test.mjs`.
- Fixed `scripts/installer-download-interrupt.test.mjs` and `scripts/test-sleep-budget.test.mjs` so `scripts/fast-check.sh` passes on a clean checkout and the interrupt suite runs without multi-second fixed sleeps.
- Added `scripts/repo-hygiene-and-license.test.mjs` to enforce MIT `LICENSE` consistency across workspace crates, npm packages, and `CITATION.cff`, and reject tracked scratch notes or build outputs.
