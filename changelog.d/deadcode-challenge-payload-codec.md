### Removed

- Deleted the test-only `encode_challenge_payload`/`decode_challenge_payload` codec in `phantom-core`'s rotation provider, which no shipped code path ever called, along with the three tests that exercised only that codec. `redact_challenge_id` still fully redacts `payload_`-prefixed ids, and its test now asserts the redacted form directly.
