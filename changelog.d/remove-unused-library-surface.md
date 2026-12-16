### Removed (unused library surface)

- `phantom_vault::lease_key`, the lease store key provisioning library that
  had no callers, along with its keychain helper and its `libc` dependency.
  It is still in git history if lease issuance ever ships.
- `phantom_core::teams_vault::revoke_member` and `RotateOutcome::revoked_user`.
  `phantom team revoke` already refuses before it touches credentials or the
  network, and does not call this function.
- `phantom_core::workspace_request::complete_request` and `fail_request`.
  Applied requests finish only through `complete_request_with_receipt`, which
  records evidence, and nothing marked a request failed.
- `phantom_core::crypto_registry::by_wire_label`, which only a test used.
