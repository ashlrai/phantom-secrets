### Changed (proxy refusals say who refused and what to do next)

- Every error the local proxy generates itself (missing session token, unknown route, oversized or slow request body, capacity limits, upstream connection failures, oversized or compressed upstream responses) now returns the same JSON shape: a stable `error`, `"source": "phantom-proxy"` so agents can tell a Phantom refusal from a provider error, and a `hint` with the next step. Existing `error` strings are unchanged.
