//! `phantom validate schedule` and `phantom validate history` sub-commands.
//!
//! `schedule <interval>` — configure the background revalidation scheduler.
//! `schedule --status`   — show current schedule and staleness.
//! `schedule --disable`  — turn off the scheduler.
//! `history`             — display past validation runs.

use anyhow::Result;
use colored::Colorize;
use phantom_core::validation_scheduler::{state_file_path, Schedule, SchedulerState, MAX_HISTORY};
use std::io::Write;

/// Parse a user-supplied interval; a bad one lists what is accepted.
fn parse_interval(raw: &str) -> Result<Schedule> {
    Schedule::parse(raw).map_err(|e| {
        anyhow::anyhow!(
            "{e}. Accepted: hourly, 6h, 30m, daily, weekly, disabled; nothing was changed"
        )
    })
}

/// Run `phantom validate schedule [interval] [--status] [--disable]`.
pub fn run_schedule(interval: Option<&str>, status: bool, disable: bool, json: bool) -> Result<()> {
    let project_dir = crate::util::project_dir()?.canonicalize()?;
    let (config, config_before) = crate::util::load_project_config_exact(&project_dir)?;
    let state_path = state_file_path(config.local_project_id());
    let (mut state, before) = SchedulerState::load_exact(&state_path)?;

    // --disable
    if disable {
        require_trusted_terminal_schedule(
            &project_dir,
            config.local_project_id(),
            &config_before,
            &state_path,
            before.as_deref(),
            &Schedule::Disabled,
        )?;
        state.schedule = Some(Schedule::Disabled);
        state.save_if_unchanged(&state_path, before.as_deref())?;
        if json {
            println!("{}", schedule_json(&state.schedule));
        } else {
            println!("{} Validation scheduler disabled.", "info".blue());
        }
        return Ok(());
    }

    // --status (or no args: also show status)
    if status || (interval.is_none() && !disable) {
        return write_schedule_status(&state, json, &mut std::io::stdout());
    }

    // Set new interval
    let raw = interval.unwrap();
    let sched = parse_interval(raw)?;

    let description = sched.description();
    require_trusted_terminal_schedule(
        &project_dir,
        config.local_project_id(),
        &config_before,
        &state_path,
        before.as_deref(),
        &sched,
    )?;
    state.schedule = Some(sched);
    state.save_if_unchanged(&state_path, before.as_deref())?;

    if json {
        println!("{}", schedule_json(&state.schedule));
    } else {
        println!(
            "{} Validation schedule set to {}.",
            "ok".green(),
            description.bold()
        );
        println!("  State persisted to: {}", state_path.display());
        println!();
        println!("  Phantom does not run validation on this schedule by itself.");
        println!(
            "  `phantom validate schedule --status` shows when `phantom validate --check-all` last ran."
        );
    }

    Ok(())
}

fn require_trusted_terminal_schedule(
    project_dir: &std::path::Path,
    project_id: &str,
    config_before: &[u8],
    state_path: &std::path::Path,
    state_before: Option<&[u8]>,
    schedule: &Schedule,
) -> Result<()> {
    if !crate::util::terminals_attached() {
        anyhow::bail!("Validation schedule changes need an interactive terminal on stdin, stdout, and stderr, and none is attached, so the scheduler state was not written. Re-run this command from a real terminal window (not a pipe, CI job, or agent shell).");
    }
    let digest = phantom_core::digest::sha256_hex_parts(&[
        b"phantom-validation-schedule-v1\0",
        config_before,
        state_before.unwrap_or(b""),
    ]);
    let challenge = format!(
        "SET VALIDATION SCHEDULE {} IN {} ID {} STATE {} DIGEST {}",
        schedule.description(),
        project_dir.display(),
        project_id,
        state_path.display(),
        digest
    );
    eprintln!("This changes persistent validation scheduler policy.\nType this exact challenge to continue:\n{challenge}");
    let response = crate::challenge::read_challenge_response(
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
        "> ",
    )?;
    if response.trim_end_matches(['\r', '\n']) != challenge {
        anyhow::bail!(
            "Schedule confirmation did not match exactly; scheduler state was not written. {}",
            crate::util::challenge_retry("phantom validate schedule <INTERVAL>")
        );
    }
    Ok(())
}

/// Run `phantom validate history [--last N] [--json]`.
pub fn run_history(last: Option<usize>, json: bool) -> Result<()> {
    let project_dir = crate::util::project_dir()?.canonicalize()?;
    let config = crate::util::load_project_config(&project_dir)?;
    let state_path = state_file_path(config.local_project_id());
    let state = SchedulerState::load(&state_path)?;
    write_history(&state, last, json, &mut std::io::stdout())
}

/// The newest `last` runs (default 20). `--json` is an array, newest run
/// first; the table reads oldest to newest, ending at the latest run.
fn write_history(
    state: &SchedulerState,
    last: Option<usize>,
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    if state.history.is_empty() {
        if json {
            writeln!(out, "[]")?;
        } else {
            writeln!(
                out,
                "{} No validation history yet. Run `phantom validate --check-all` to start.",
                "info".blue()
            )?;
        }
        return Ok(());
    }

    let limit = last.unwrap_or(20).min(MAX_HISTORY);
    let entries: Vec<_> = state.history.iter().rev().take(limit).collect();

    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(&entries)?)?;
        return Ok(());
    }

    writeln!(out, "{}\n", "Validation History".bold().underline())?;

    for record in entries.iter().rev() {
        let ts = format_timestamp(record.started_at);
        let duration = record.finished_at.saturating_sub(record.started_at);

        if let Some(ref err) = record.error {
            writeln!(
                out,
                "  {} {} ({}s)  {}",
                "ERROR".red().bold(),
                ts,
                duration,
                err.dimmed()
            )?;
        } else {
            let summary = format!(
                "total:{} pass:{} fail:{} unreachable:{}",
                record.total, record.pass, record.fail, record.unreachable
            );
            let status_label = if record.fail > 0 {
                "FAIL ".red().bold().to_string()
            } else if record.unreachable > 0 {
                "WARN ".yellow().bold().to_string()
            } else {
                "pass ".green().to_string()
            };
            writeln!(
                out,
                "  {} {} ({}s)  {}",
                status_label,
                ts,
                duration,
                summary.dimmed()
            )?;
        }
    }

    writeln!(
        out,
        "\n{}",
        history_footer(entries.len(), state.history.len())
    )?;

    Ok(())
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// The `--json` answer after setting or disabling a schedule. `schedule`
/// is the same value `--status --json` reports, not a string holding JSON.
fn schedule_json(schedule: &Option<Schedule>) -> serde_json::Value {
    serde_json::json!({ "schedule": schedule })
}

fn write_schedule_status(state: &SchedulerState, json: bool, out: &mut dyn Write) -> Result<()> {
    if json {
        let report = serde_json::json!({
            "schedule": state.schedule,
            "last_run_at": state.last_run_at,
            "last_run": state.last_run,
            "stale_1h": state.is_stale(3600),
            "stale_24h": state.is_stale(86400),
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
        return Ok(());
    }

    writeln!(
        out,
        "{}\n",
        "Validation Scheduler Status".bold().underline()
    )?;

    match &state.schedule {
        None => writeln!(out, "  Schedule:  {}", "not configured".dimmed())?,
        Some(s) => writeln!(out, "  Schedule:  {}", s.description().bold())?,
    }

    if state.last_run_at == 0 {
        writeln!(out, "  Last run:  {}", "never".yellow())?;
    } else {
        writeln!(out, "  Last run:  {}", format_timestamp(state.last_run_at))?;
        if state.is_stale(86400) {
            writeln!(out, "  Staleness: {}", "stale (>24h ago)".yellow())?;
        } else if state.is_stale(3600) {
            writeln!(out, "  Staleness: {}", "stale (>1h ago)".dimmed())?;
        } else {
            writeln!(out, "  Staleness: {}", "fresh".green())?;
        }
    }

    if let Some(ref run) = state.last_run {
        writeln!(
            out,
            "  Last result: total={} pass={} fail={} unreachable={}",
            run.total, run.pass, run.fail, run.unreachable
        )?;
    }

    writeln!(out, "  History:   {} run(s) stored", state.history.len())?;

    Ok(())
}

fn format_timestamp(ts: u64) -> String {
    // Minimal formatting: show relative time.
    let now = phantom_core::clock::now_unix();
    crate::util::human_age(now.saturating_sub(ts))
}

/// The line under `validate history`: suggests --last only when runs are
/// hidden.
fn history_footer(shown: usize, total: usize) -> String {
    if shown < total {
        format!("  Showing {shown} of {total} total run(s). Use --last N to see more.")
    } else {
        format!("  Showing all {total} run(s).")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_interval_lists_the_accepted_values_and_never_changes_state() {
        let error = super::parse_interval("6x").unwrap_err().to_string();
        assert!(error.contains("'6x'"), "{error}");
        assert!(
            error.contains("hourly, 6h, 30m, daily, weekly, disabled"),
            "{error}"
        );
        assert!(error.contains("nothing was changed"), "{error}");
        assert!(super::parse_interval("6h").is_ok());
    }

    /// `schedule 6h --json` printed `{"schedule":"{\"interval\":21600}"}`:
    /// the schedule as a string holding JSON, unlike `--status --json`.
    #[test]
    fn set_and_disable_json_report_the_schedule_as_status_does() {
        assert_eq!(
            schedule_json(&Some(Schedule::parse("6h").unwrap())).to_string(),
            r#"{"schedule":{"interval":21600}}"#
        );
        assert_eq!(
            schedule_json(&Some(Schedule::Disabled)).to_string(),
            r#"{"schedule":"disabled"}"#
        );
    }

    use phantom_core::validation_scheduler::ValidationRunRecord;

    /// A run that started `age` seconds ago and took five seconds.
    fn run_record(age: u64, pass: usize, fail: usize, unreachable: usize) -> ValidationRunRecord {
        let started_at = phantom_core::clock::now_unix() - age;
        ValidationRunRecord {
            started_at,
            finished_at: started_at + 5,
            total: pass + fail + unreachable,
            pass,
            fail,
            unreachable,
            not_checked: 0,
            error: None,
        }
    }

    /// `count` passing runs, oldest first, the way `--check-all` records them.
    fn state_with_runs(count: usize) -> SchedulerState {
        let mut state = SchedulerState::default();
        for age in (1..=count as u64).rev() {
            state.push_run(run_record(age * 7200, age as usize, 0, 0));
        }
        state
    }

    fn history(state: &SchedulerState, last: Option<usize>, json: bool) -> String {
        colored::control::set_override(false);
        let mut out = Vec::new();
        write_history(state, last, json, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn status(state: &SchedulerState, json: bool) -> String {
        colored::control::set_override(false);
        let mut out = Vec::new();
        write_schedule_status(state, json, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn history_before_any_run_is_an_empty_array_or_the_command_that_starts_one() {
        let state = SchedulerState::default();
        assert_eq!(history(&state, None, true), "[]\n");
        assert_eq!(history(&state, Some(5), true), "[]\n");
        assert_eq!(
            history(&state, None, false),
            "info No validation history yet. Run `phantom validate --check-all` to start.\n"
        );
    }

    /// `pass` doubles as each run's age rank here: 1 is the newest run.
    #[test]
    fn history_json_lists_the_newest_runs_first_and_honours_last() {
        let state = state_with_runs(25);
        let ranks = |last| -> Vec<u64> {
            let parsed: serde_json::Value =
                serde_json::from_str(&history(&state, last, true)).unwrap();
            parsed
                .as_array()
                .unwrap()
                .iter()
                .map(|run| run["pass"].as_u64().unwrap())
                .collect()
        };
        assert_eq!(ranks(None), (1..=20).collect::<Vec<_>>(), "default is 20");
        assert_eq!(ranks(Some(3)), [1, 2, 3]);
        assert_eq!(ranks(Some(1000)), (1..=25).collect::<Vec<_>>());
        assert!(ranks(Some(0)).is_empty());

        // Each run carries its counts and times; a clean run has no error key.
        let parsed: serde_json::Value =
            serde_json::from_str(&history(&state, Some(1), true)).unwrap();
        let newest = &parsed[0];
        assert_eq!(newest["total"], 1);
        assert_eq!(newest["fail"], 0);
        assert_eq!(newest["unreachable"], 0);
        assert_eq!(
            newest["finished_at"].as_u64().unwrap() - newest["started_at"].as_u64().unwrap(),
            5
        );
        assert!(newest.get("error").is_none());
    }

    #[test]
    fn history_table_reads_oldest_to_newest_and_labels_each_outcome() {
        let mut state = SchedulerState::default();
        state.push_run(run_record(4 * 86400, 3, 0, 0));
        state.push_run(run_record(3 * 3600, 2, 0, 1));
        state.push_run(run_record(10 * 60, 1, 2, 1));
        let mut failed = run_record(90, 0, 0, 0);
        failed.error = Some("vault locked".to_string());
        state.push_run(failed);

        let text = history(&state, None, false);
        let rows: Vec<&str> = text.lines().filter(|l| l.contains("ago")).collect();
        assert_eq!(
            rows,
            [
                "  pass  4d ago (5s)  total:3 pass:3 fail:0 unreachable:0",
                // Unreachable providers are a warning; any failure outranks them.
                "  WARN  3h ago (5s)  total:3 pass:2 fail:0 unreachable:1",
                "  FAIL  10m ago (5s)  total:4 pass:1 fail:2 unreachable:1",
                "  ERROR 1m ago (5s)  vault locked",
            ],
            "{text}"
        );
        assert!(text.starts_with("Validation History\n\n"), "{text}");
        assert!(text.ends_with("\n\n  Showing all 4 run(s).\n"), "{text}");

        // --last keeps the newest runs and says that older ones exist.
        let newest_two = history(&state, Some(2), false);
        assert!(!newest_two.contains("4d ago"), "{newest_two}");
        assert!(!newest_two.contains("3h ago"), "{newest_two}");
        assert!(newest_two.contains("FAIL  10m ago"), "{newest_two}");
        assert!(newest_two.contains("ERROR 1m ago"), "{newest_two}");
        assert!(
            newest_two.ends_with("  Showing 2 of 4 total run(s). Use --last N to see more.\n"),
            "{newest_two}"
        );
    }

    #[test]
    fn status_before_any_schedule_or_run_reports_never_and_stale() {
        let state = SchedulerState::default();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&status(&state, true)).unwrap(),
            serde_json::json!({
                "schedule": null,
                "last_run_at": 0,
                "last_run": null,
                "stale_1h": true,
                "stale_24h": true,
            })
        );
        assert_eq!(
            status(&state, false),
            "Validation Scheduler Status\n\n  Schedule:  not configured\n  Last run:  never\n  History:   0 run(s) stored\n"
        );
    }

    #[test]
    fn status_reports_the_schedule_the_last_result_and_how_stale_it_is() {
        for (age, stale_1h, stale_24h, staleness) in [
            (120, false, false, "fresh"),
            (2 * 3600, true, false, "stale (>1h ago)"),
            (2 * 86400, true, true, "stale (>24h ago)"),
        ] {
            let mut state = SchedulerState {
                schedule: Some(Schedule::parse("6h").unwrap()),
                ..SchedulerState::default()
            };
            state.push_run(run_record(age, 4, 1, 2));

            let json: serde_json::Value = serde_json::from_str(&status(&state, true)).unwrap();
            assert_eq!(json["schedule"], serde_json::json!({ "interval": 21600 }));
            assert_eq!(json["last_run_at"], state.last_run_at);
            assert_eq!(json["last_run"]["fail"], 1);
            assert_eq!(json["stale_1h"], stale_1h, "{age}");
            assert_eq!(json["stale_24h"], stale_24h, "{age}");

            let text = status(&state, false);
            assert!(text.contains("  Schedule:  every 6 hour(s)\n"), "{text}");
            assert!(
                text.contains(&format!("  Staleness: {staleness}\n")),
                "{text}"
            );
            assert!(
                text.contains("  Last result: total=7 pass=4 fail=1 unreachable=2\n"),
                "{text}"
            );
            assert!(text.ends_with("  History:   1 run(s) stored\n"), "{text}");
        }

        let disabled = SchedulerState {
            schedule: Some(Schedule::Disabled),
            ..SchedulerState::default()
        };
        assert!(status(&disabled, false).contains("  Schedule:  disabled\n"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&status(&disabled, true)).unwrap()
                ["schedule"],
            "disabled"
        );
    }

    /// The interval is parsed before the terminal check, so this reached the
    /// overflow from any shell: a panic in debug builds.
    #[test]
    fn an_interval_too_long_to_store_is_refused_like_any_other_bad_interval() {
        let error = parse_interval("9999999999999999h").unwrap_err().to_string();
        assert!(error.contains("'9999999999999999h' is too long"), "{error}");
        assert!(error.contains("nothing was changed"), "{error}");
    }

    #[test]
    fn history_footer_suggests_last_only_when_runs_are_hidden() {
        assert_eq!(history_footer(3, 3), "  Showing all 3 run(s).");
        assert!(history_footer(20, 45).contains("Use --last N to see more."));
    }

    #[test]
    fn headless_schedule_consent_denies_without_write_authority() {
        if !crate::util::terminals_attached() {
            let error = require_trusted_terminal_schedule(
                std::path::Path::new("/tmp/project"),
                "local-id",
                b"config",
                std::path::Path::new("/tmp/state"),
                None,
                &Schedule::Disabled,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("scheduler state was not written"));
            assert!(error.contains("interactive terminal"), "{error}");
        }
    }

    #[test]
    fn challenge_mismatch_names_the_retry_command() {
        let source = include_str!("validation_scheduler.rs");
        assert!(source.contains(
            "Schedule confirmation did not match exactly; scheduler state was not written. {}"
        ));
        assert!(source.contains("challenge_retry(\"phantom validate schedule <INTERVAL>\")"));
    }
}
