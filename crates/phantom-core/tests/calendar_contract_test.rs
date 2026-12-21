//! Behavior of the shared UTC calendar helpers: every day on the calendar maps
//! to one valid civil date and back, and timestamps render the way receipts,
//! audit logs, and expiry checks read them.

use phantom_core::calendar::{civil_from_days, days_from_civil, days_in_month, unix_to_iso8601};

#[test]
fn walking_every_day_for_four_centuries_never_skips_or_repeats_a_date() {
    // 1900-01-01 through 2300-12-31 spans the 1900/2100/2200/2300 non-leap
    // century years and the 2000 leap one.
    let start = days_from_civil(1900, 1, 1);
    let end = days_from_civil(2300, 12, 31);
    let (mut year, mut month, mut day) = (1900_i64, 1_u32, 1_u32);
    for days in start..=end {
        assert_eq!(civil_from_days(days), (year, month, day), "day {days}");
        assert_eq!(days_from_civil(year, month, day), days);
        // Advance one calendar day by the month-length table alone.
        if day < days_in_month(year, month).unwrap() {
            day += 1;
        } else if month < 12 {
            (month, day) = (month + 1, 1);
        } else {
            (year, month, day) = (year + 1, 1, 1);
        }
    }
    assert_eq!((year, month, day), (2301, 1, 1));
}

#[test]
fn century_years_are_leap_only_when_divisible_by_four_hundred() {
    for (year, february) in [(1900, 28), (2000, 29), (2100, 28), (2200, 28), (2400, 29)] {
        assert_eq!(days_in_month(year, 2), Some(february), "{year}");
        assert_eq!(
            days_from_civil(year, 3, 1) - days_from_civil(year, 2, 1),
            i64::from(february)
        );
    }
}

#[test]
fn timestamps_render_as_fixed_width_utc_around_month_and_year_ends() {
    for (secs, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (86_399, "1970-01-01T23:59:59Z"),
        (86_400, "1970-01-02T00:00:00Z"),
        // 2024-02-29 is a leap day; the next second is March.
        (1_709_251_199, "2024-02-29T23:59:59Z"),
        (1_709_251_200, "2024-03-01T00:00:00Z"),
        // 2100 has no February 29.
        (4_107_542_399, "2100-02-28T23:59:59Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
        (1_798_761_599, "2026-12-31T23:59:59Z"),
        (1_798_761_600, "2027-01-01T00:00:00Z"),
    ] {
        assert_eq!(unix_to_iso8601(secs), text, "{secs}");
    }
}

#[test]
fn rendered_timestamps_agree_with_the_day_arithmetic_and_sort_as_text() {
    let mut previous = String::new();
    for secs in (0..4_000_000_000_u64).step_by(86_400 * 7 + 3_661) {
        let text = unix_to_iso8601(secs);
        assert_eq!(text.len(), 20, "{text}");
        let (year, month, day) = civil_from_days((secs / 86_400) as i64);
        assert!(text.starts_with(&format!("{year:04}-{month:02}-{day:02}T")));
        assert!(text > previous, "{text} must sort after {previous}");
        previous = text;
    }
}

#[test]
fn invalid_months_have_no_length() {
    assert_eq!(days_in_month(2026, 0), None);
    assert_eq!(days_in_month(2026, 13), None);
    assert_eq!(days_in_month(2026, u32::MAX), None);
}
