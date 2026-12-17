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
