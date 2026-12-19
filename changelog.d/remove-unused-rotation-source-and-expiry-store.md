### Removed (unused library surface)

- `phantom-secrets-core`: `RotationSource` and `RotationProvider::rotation_source`.
  No command, MCP tool or audit event read the value; only unit tests did.
- `phantom-secrets-core`: `BrowserOpener::is_available`, which no consent
  engine called.
- `phantom-secrets-vault`: `VaultBackend::store_with_expiry` and its file and
  keychain overrides. No command or MCP tool called it; lifecycle metadata is
  written through the compare-and-swap methods.
- `docs/og-render.html`, a one-off social-image render page nothing linked to.
