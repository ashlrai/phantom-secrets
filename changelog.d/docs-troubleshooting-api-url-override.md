### Changed (troubleshooting covers the refused `PHANTOM_API_URL` override)

- `docs/troubleshooting.md` gains a Cloud Sync entry for the
  `PHANTOM_API_URL overrides are disabled` error: cloud commands refuse any
  value of that variable so credentials only go to `https://phm.dev`, and the
  fix is to unset it. The other `PHANTOM_*` variables read only by tests are
  deliberately left undocumented.
