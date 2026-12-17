//! What a panic prints.
//!
//! A panic is a Phantom bug, not a user mistake, so the default report is two
//! lines: what failed and where, and what to do next. Rust's default hook
//! adds a full stack backtrace whenever `RUST_BACKTRACE` is set, which agent
//! and CI shells commonly export; that buried the one useful line under
//! dozens of frames. The backtrace is printed only under `--verbose`.
//!
//! The stdout broken-pipe panic stays silent: `main` turns it into a quiet
//! exit (see [`crate::broken_pipe`]).

use std::panic::PanicHookInfo;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set once `--verbose` is parsed. Panics before parsing get the short report.
static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Include a backtrace in panic reports from now on (`--verbose`).
pub fn set_verbose(verbose: bool) {
    VERBOSE.store(verbose, Ordering::Relaxed);
}

pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        if crate::broken_pipe::is_stdout_broken_pipe_panic(info.payload()) {
            return;
        }
        let verbose = VERBOSE.load(Ordering::Relaxed);
        let mut report = render(info, verbose);
        if verbose {
            report.push_str(&format!(
                "\n\nBacktrace:\n{}",
                std::backtrace::Backtrace::force_capture()
            ));
        }
        eprintln!("{report}");
    }));
}

fn render(info: &PanicHookInfo<'_>, verbose: bool) -> String {
    let message = info
        .payload()
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| info.payload().downcast_ref::<&str>().copied())
        .unwrap_or("unknown panic");
    let location = info
        .location()
        .map(|location| format!("{}:{}", location.file(), location.line()));
    report_text(message, location.as_deref(), verbose)
}

/// The report for a panic with `message` at `location`.
fn report_text(message: &str, location: Option<&str>, verbose: bool) -> String {
    let at = location.map(|l| format!(" (at {l})")).unwrap_or_default();
    let next = if verbose {
        "Please report it with the backtrace below: run `phantom open issues`."
    } else {
        "Re-run the same command with --verbose to include a backtrace, then report it: run `phantom open issues`."
    };
    format!("Error: Phantom hit an internal error, a bug rather than something you did: {message}{at}.\n  {next}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_report_is_short_and_says_how_to_get_the_backtrace() {
        let report = report_text("index out of bounds", Some("src/x.rs:7"), false);
        assert!(
            report.starts_with("Error: Phantom hit an internal error"),
            "{report}"
        );
        assert!(
            report.contains("index out of bounds (at src/x.rs:7)"),
            "{report}"
        );
        assert!(
            report.contains("--verbose to include a backtrace"),
            "{report}"
        );
        assert!(report.contains("`phantom open issues`"), "{report}");
        assert!(!report.contains("Backtrace"), "{report}");
        assert_eq!(report.lines().count(), 2, "{report}");
    }

    #[test]
    fn verbose_report_points_at_the_backtrace_that_follows() {
        let report = report_text("boom", None, true);
        assert!(report.contains(": boom."), "{report}");
        assert!(report.contains("backtrace below"), "{report}");
        assert!(!report.contains("--verbose"), "{report}");
    }
}
