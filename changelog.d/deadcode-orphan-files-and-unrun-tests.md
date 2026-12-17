### Removed (orphan files and tests that never ran)

- Twenty test files that no CI job, Makefile target, glob, or npm script
  ever invoked — eighteen `scripts/*.test.mjs` outside `scripts/ci/`
  (including the 280-line `scripts/release/lint-changelog.test.mjs` and
  the 254-line `scripts/resolve-merge-conflicts.test.mjs`) plus
  `scripts/cli-fragments.test.py` and `scripts/deny-policy.test.py`.
  They provided zero executable coverage; the globbed `scripts/ci/*.test.mjs`
  suite and every CI-enumerated test path is untouched.
- The leftover 1-line `crates/phantom-proxy/src/body_scope.rs` orphan —
  its module was already unwired; this completes that removal.
- `LeakCorrelationEngine::active_incidents` and
  `LeakCorrelationEngine::uncorrelated_incidents`, convenience wrappers that
  only tests invoked. Production and tests both use the single-scan
  `incident_view`, which returns the same two lists. The test-exercised
  internals (`active_incidents_in`, `uncorrelated_incidents_in`,
  `scan_audit_log`, `AuditLeakScan`) are now private to the module.
