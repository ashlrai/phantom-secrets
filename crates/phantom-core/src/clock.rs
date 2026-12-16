//! Wall-clock helper shared across the workspace.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in whole seconds (0 on a pre-epoch clock).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
