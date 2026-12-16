### Removed (unwired modules and legacy APIs exercised only by tests)

- `posture` history store (`phantom_core::posture`) and its four test files —
  added as a foundation but never wired into any command, report, or MCP tool.
- `AdaptiveResponseScrubber` / `AdaptiveScrubHit` and the
  `ContextualLeakProfileStore` / `LeakPathObservation` / `RequestContext` /
  JSON-path helpers in `phantom_core::leak_correlation` behind it — a dormant
  adaptive-scrubbing feature whose only callers were its own tests. Response
  scrubbing continues through the bounded streaming path
  (`scrub_stream_chunk` / `finish_stream`) and `scrub_buffered`.
- Legacy streaming-carry wrappers `ResponseScrubber::scrub_chunk`,
  `flush_carry`, `from_legacy_carry`, `into_legacy_carry`, and `overlap_len`,
  superseded by the typed `StreamingScrubState` API the server uses.
- `body_scope` (`phantom_proxy::body_scope`), a deprecated no-op compat module
  kept only for its own edge-case tests.
- `cfg(test)`-only `env list/new/use/copy` machinery in the CLI's `env_scope`
  command module plus the dead dispatch rows; `phantom env` output is
  unchanged. Superseded `env_scope::write_active_env` /
  `known_envs_from_keys` in phantom-core (production uses
  `write_active_env_if_unchanged`).
- `DotenvFile::parse_file` (production parses via `parse_str` after its own
  regular-file check), `Interceptor::analyze_status_line`,
  `run_validation_pipeline_parallel` (the sequential pipeline already runs
  jobs in parallel), the test-only report accessors `invalid_entries` /
  `unreachable_entries` / `not_checked_entries`, and
  `rotation_strategy::compute_new_expires_at`.
- The unused `tracing` dependency of phantom-core.
