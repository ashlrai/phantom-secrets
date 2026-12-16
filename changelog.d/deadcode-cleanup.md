### Removed (unused library helpers and dead scripts)

- Removed unused public Rust helpers and their dead tests from `phantom-core`, `phantom-vault`, and `phantom-proxy`:
  - `validation_scheduler::{spawn_scheduler, SchedulerConfig, SchedulerHandle, TickFn}` and `ValidationRunRecord::error_record`
  - `validator::{AutoRotationTriggerResult, check_and_trigger_auto_rotation, ValidationResultEntry, emit_validation_transition_event}` and `ValidationResult::{is_valid, is_invalid, is_unreachable, failure_reason}`
  - `rotation_provider::{AutoSyncOutcome, attempt_vendor_rotation, ProviderRateLimit, BatchRotationProvider}`
  - `audit_export::{AuditExporter::list_reports, parse_date_to_ts, parse_date_to_ts_end}`
  - `leak_correlation::{AuditLeakScan::audit_log_present, LeakIncidentAlerter::load_all_alerts}`
  - `dotenv::DotenvFile::write_phantomized`, `token::TokenMap::resolve_token`, `analytics::Period::cutoff_ts`, `issuance::sentry::SENTRY_ORG_TOKEN_TTL_SECS`, and scoped `teams_vault::{encrypt_secrets_to_blob, decrypt_blob_with_key}` to unit tests
  - `phantom_vault::{file_vault_fallback_dir, shadowing::shadow_dir}`
  - `phantom_proxy::{Interceptor::to_response_scrubber, Interceptor::max_secret_len, Interceptor::scrub_response_str, Interceptor::scrub_response_bytes, RateLimiter::config}`
- Deleted unreferenced `scripts/ci/first-failure.mjs` (superseded by `scripts/ci/nextest-summary.mjs`) and `scripts/supabase/assert-personal-vault-authority.mjs` (superseded by `assert-local-authority.sql` and pgTAP `personal_vault_authority.test.sql`), plus unused exports `ECOSYSTEM_BY_ID`, `installerCopies`, `expectedSelectorPatterns`, and `signingReadinessContract`.
