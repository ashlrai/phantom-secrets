### Fixed

- Vault cleanup tracks shared namespaces by their owning checkout and retains older namespaces while their linked worktrees exist. An unreadable checkout or failed keychain inventory stops cleanup. Entries with incomplete identifiers or unrecognized index accounts are kept.
- Failed-payment invoices use the subscription ID from the invoice parent when the legacy field lacks a usable ID.
- Release verification reports both the tagged commit and the observed protected branch tip.
