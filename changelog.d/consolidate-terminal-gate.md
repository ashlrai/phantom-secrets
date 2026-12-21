### Changed (one attached-terminal check)

- `phantom login`, `logout`, `open` and `upgrade` and the pre-commit hook's external-install authorization now use the shared `phantom_core::noninteractive::terminals_attached` check, the same one every other trusted-terminal command uses, in place of five copies. Refusal messages and behavior are unchanged.
