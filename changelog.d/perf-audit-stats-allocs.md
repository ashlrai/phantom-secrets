### Fixed (audit statistics allocate less per event)

- `phantom list --min-anomaly-score` and `phantom audit analytics` no longer allocate an operation string and a map key for every event in the audit log while summing statistics. Results are unchanged.
