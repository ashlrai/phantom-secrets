### Changed (docs: design notes in one place, every guide's commands checked)

- The historical issuance contract (`ISSUANCE_CONTRACT.md`) and the two unimplemented design proposals moved into `docs/design/` with the other design notes.
- The stale GitHub Actions example workflow (pinned to v0.7.5) was removed; `integrations/github-actions/README.md` now points to the maintained `examples/github-actions` leak gate.
- An in-process test now checks every `phantom` command and flag in user-facing markdown (root guides, `docs/`, llms files, example, integration and npm READMEs), not only the README.
