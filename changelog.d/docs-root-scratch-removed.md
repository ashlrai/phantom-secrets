### Removed (stray agent scratch files at the repository root)

- `RESULT.md` and `RQ-DRAIN-1474.patch`, a per-PR triage note and an unapplied
  patch from a fleet drain run, are gone from the repository root. Nothing
  referenced them. `.gitignore` now ignores root-level `RESULT.md` and
  `RQ-*.patch` so later agent runs do not commit them again.
