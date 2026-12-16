//! Wall-clock helpers shared by every crate.
//!
//! These are the single implementation of "current Unix seconds" and UTC
//! civil-time formatting; modules call them instead of keeping local copies.
//! Everything here is std-only so no date crate enters the dependency tree.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in whole seconds; 0 on a clock set before the epoch.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format Unix seconds as RFC 3339 UTC: `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339_utc(secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil_utc(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Format Unix seconds as a human-readable UTC `YYYY-MM-DD HH:MM:SS`.
pub fn utc_datetime(secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil_utc(secs);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
}

/// Split Unix seconds into UTC `(year, month, day, hour, minute, second)`
/// using Howard Hinnant's `civil_from_days`
/// (<http://howardhinnant.github.io/date_algorithms.html>).
fn civil_utc(secs: u64) -> (i64, u64, u64, u64, u64, u64) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u64;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u64;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_formats_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_utc(1_792_901_096), "2026-10-25T04:04:56Z");
        // Last second of a leap year rolls into the next year correctly.
        assert_eq!(rfc3339_utc(1_735_689_599), "2024-12-31T23:59:59Z");
        assert_eq!(rfc3339_utc(1_735_689_600), "2025-01-01T00:00:00Z");
    }

    #[test]
    fn utc_datetime_uses_space_separator_and_no_suffix() {
        assert_eq!(utc_datetime(1_705_314_645), "2024-01-15 10:30:45");
        assert_eq!(utc_datetime(0), "1970-01-01 00:00:00");
    }

    #[test]
    fn now_unix_is_after_2024() {
        assert!(now_unix() > 1_704_067_200);
    }
}
