//! The one wall-clock helper every crate shares.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in whole seconds; `0` if the system clock is set
/// before the epoch.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Current Unix time in whole milliseconds; `0` if the system clock is set
/// before the epoch.
pub fn now_unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_unix_is_after_2020_and_monotone_enough() {
        let a = now_unix();
        assert!(a > 1_577_836_800, "clock reads before 2020: {a}");
        assert!(now_unix() >= a);
    }

    #[test]
    fn now_unix_millis_is_after_2020_and_monotone_enough() {
        let a = now_unix_millis();
        assert!(a > 1_577_836_800_000, "clock reads before 2020: {a}");
        assert!(now_unix_millis() >= a);
    }
}
