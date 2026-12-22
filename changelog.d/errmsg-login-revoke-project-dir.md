### Changed (actionable errors for login, grant revoke, and unreadable state)

- `phantom login` names what the login service returned that Phantom refused (a bad address, interval, expiry, or code) and says to run `phantom login` again or `phantom upgrade`, instead of a bare "unsafe" line.
- `phantom grant revoke --json` now ends with the provider-specific next step, not just "remote revocation is required".
- An unresolvable project directory, an unreadable `.phantom.toml`, a failed vault metadata read, a failed cloud-pull destination check, and audit analytics or export failures each name the command that fixes or diagnoses them (`cd <your-project>`, `phantom doctor`, `phantom audit verify`).
