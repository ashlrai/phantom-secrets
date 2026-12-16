### CI (test isolation and deterministic fixtures)

- Isolated test `git` fixture commands from host `GIT_CONFIG_GLOBAL`, system gitconfig, and inherited `GIT_DIR` / `GIT_WORK_TREE` / `GIT_COMMON_DIR` so global `core.excludesfile` or `core.hooksPath` settings cannot break staged-dotenv or hook-repair tests.
- Gave the isolated `mcp_approve` lock-order child process its own temporary `HOME` and serialized its spawn under `PROCESS_ENV_LOCK` so it cannot inherit another parallel test's ephemeral `TempDir`.
- Replaced file-local env mutexes, panic-unsafe env restores, a leaked `remove_var("HOME")`, an unguarded `GIT_DIR` mutation in `linked_checkout`, and coarse `temp_dir` paths with `PROCESS_ENV_LOCK`-backed `ScopedEnv` guards and `tempfile::tempdir()`.
- Anchored leak-correlation, hotspot-baseline, and alert-deduplication tests away from wall-clock hour/day boundaries, added `.no_proxy()` to the TLS ClientHello loopback test, and widened the tight `descendant_drain_bounded` and npm-mcp heartbeat timing margins without adding retries.
