### CI

- Run the Linux offline installer suite in parallel with Rust coverage during full CI and run each Linux installer check once per workflow.
- Remove the unused standalone docs-command job. The full Rust matrix already runs the docs-command test.
