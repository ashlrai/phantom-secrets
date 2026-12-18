### Fixed (`phantom vault gc` retires duplicate copies of live checkouts)

- `phantom vault doctor` now reports superseded namespaces: older copies of a checkout that still exists (its legacy 16-hex namespace, or a linked worktree's own namespace from before worktrees shared their main checkout's). They were counted as live, so `gc` could never remove them.
- `phantom vault gc --include-superseded` retires a superseded namespace only when every secret name it holds is also in the current shared namespace, and retires plaintext (v0.2) items that sit beside their hashed entry. The entry Phantom reads is never a target. `--names-file` lists secret names (never values) for matching hashed items.
- `--manifest` rows now carry an outcome (`pending`, then `deleted` or `failed`), so a failed delete no longer reads as a deletion.
- Linked worktrees created with `git worktree add --relative-paths` now resolve their relative back-pointer from the git admin directory and share their main checkout's namespace instead of keeping their own.
