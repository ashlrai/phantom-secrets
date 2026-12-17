### Removed (unused exports exercised only by tests)

- `precommit_hook::install` / `install_with_authorization`, the legacy
  one-shot hook installer: every caller was a test; production uses the
  two-phase `prepare_install_plan` + `commit_prepared_install` transaction.
- `mcp_approval::compute_approval_token` and
  `mcp_approval::load_or_create_approval_key`, public wrappers around the
  locked internal paths that only tests invoked.
- `dotenv::DotenvFile::public_key_entries`,
  `crypto_registry::by_blob_alg_id`,
  `fs::anchored::TrustedAnchor::ensure_private_directory`,
  `issuance::IssuanceOutcome::vaulted_names`,
  `issuance::sentry::unpack_seed`, `rotation_provider::BatchRotationItem::is_vendor`,
  `rotation_strategy::RotationEnforcementStatus::is_blocked`, and the
  `#[cfg(test)]` `init::hooks::install_precommit_hook` helper — none had a
  non-test consumer. Tests now exercise the production call paths directly.
