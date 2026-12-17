### Changed (`phantom check --staged` scans one patch)

- `phantom check --staged` now reads the added lines of every staged path from a single `git diff` instead of spawning one per file, so large commits scan faster. If the patch sections do not line up with the staged listing, it falls back to scanning each file on its own, so coverage never depends on the pairing and a finding is always reported under the right path.
