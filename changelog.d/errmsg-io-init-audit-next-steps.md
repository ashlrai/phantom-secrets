### Changed (more errors name the cause and the exact command to fix it)

- File-system failures (`IO error`) now say what to do for a missing path, a permission problem, a full disk or a read-only file system; Phantom Cloud sign-in failures point to `phantom login`.
- Init and copy transaction failures (preflight, concurrent change, commit, incomplete rollback) say whether anything changed and what to run next.
- Every `phantom audit` read, open and verify failure shares one message with the retry command; an unresolvable home directory says to set `HOME`; a failed report save names `~/.phantom/reports`.
