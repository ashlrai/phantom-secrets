### Fixed (`phantom init --all`, `phantom audit analytics` and `phantom audit anomalies --realtime` edge cases)

- `phantom init --all DIR --jobs 0` now runs one worker. It used to start no workers: every repo was skipped and the run reported success with nothing protected.
- `phantom audit anomalies --realtime` alerts on an event once it is complete. An event read while it was still being appended used to be parsed as two malformed lines, and its alert was lost.
- `phantom audit anomalies --realtime` re-scores only the secret each new event names. An event that names no secret, such as `cloud.push`, used to print every flagged secret again.
- `phantom audit analytics --export` names `--export` when the destination already exists. It used to tell you to choose a new `--output` path, a flag this command does not have.
- `phantom audit analytics --export` writes a file that ends in a newline, the same bytes the command prints to stdout.
- When `phantom audit anomalies --realtime` cannot open the audit log, the error now names that command to rerun instead of `phantom audit tail`.
