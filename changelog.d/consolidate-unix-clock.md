### Changed (one shared Unix clock)

- The 20 private copies of "current Unix seconds" across the core, vault, proxy and CLI crates now call a single `phantom_core::clock::now_unix`. No behavior change.
