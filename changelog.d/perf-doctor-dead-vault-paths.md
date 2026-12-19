### Changed (`phantom doctor` sheds unreachable vault-opening code)

- `phantom doctor` never opened a vault backend, but carried four dead branches that did. They are removed; output is unchanged and a test now guards that `doctor.rs` has no `try_create_vault` call.
