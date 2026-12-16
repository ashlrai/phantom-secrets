### Removed (device authorization docs)

- Folded 13 overlapping device-code docs into `docs/device-code-format.md` (format, copy, storage) and `docs/device-code-ui.md` (page states, failures, manual review). The tests that pinned the old pages now check the two remaining pages, and a new check fails if a third `docs/device-*` page is added.
