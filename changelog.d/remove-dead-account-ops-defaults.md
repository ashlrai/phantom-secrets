### Removed (unused library surface)

- `phantom_core::account_ops::{default_kill_path, default_ledger_path}` and
  `AccountOps::with_default_paths`, which nothing called. Callers pass the KILL
  and ledger paths to `AccountOps::new`.
- `examples/q8-status-fixtures.json`, an unreferenced status fixture.
