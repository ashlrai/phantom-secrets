### Changed (`phantom exec` reads its protected keys in one vault round trip)

- `phantom exec` now reads all of a project's protected keys with one vault lock and unlock instead of one per key. On the encrypted-file vault, reading 40 keys dropped from about 197 ms to about 3 ms in a debug build. Missing, read-only, and failing entries still go through the per-key path, so refusal messages are unchanged.
