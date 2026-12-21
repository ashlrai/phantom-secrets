### Removed (`phantom-secrets-vault` unused alias)

- `phantom_vault::create_vault` is removed. It only forwarded to `try_create_vault`, which every caller already uses.
