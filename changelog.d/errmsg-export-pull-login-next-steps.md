### Changed (actionable error messages)

- Fifteen more refusals now say what happened and the exact next step: `phantom export` (passphrase mismatch, passphrase-file symlink/size/format, destination outside the project, missing or non-directory parent, existing or symlinked target), `phantom pull` (missing token, provider failure, empty result), `phantom login`/`logout`/`reveal`/`team`/`cloud` (mismatched typed confirmation) and `phantom exec` with no command.
