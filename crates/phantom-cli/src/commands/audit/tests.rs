use super::*;
use std::io::Write;
use tempfile::tempdir;

#[test]
fn export_range_with_no_matches_prints_valid_json() {
    let out = render_export_range("json", &[]).unwrap();
    let parsed: Value = serde_json::from_str(&out).expect("stdout must be valid JSON");
    assert_eq!(parsed, serde_json::json!([]));
    assert_eq!(render_export_range("csv", &[]).unwrap(), "");
    assert!(render_export_range("xml", &[]).is_err());
}

fn write_fixture(dir: &std::path::Path, lines: &[&str]) -> PathBuf {
    let path = dir.join("audit.log");
    let mut f = std::fs::File::create(&path).unwrap();
    for line in lines {
        writeln!(f, "{}", line).unwrap();
    }
    path
}

const LINE_STORE: &str =
    r#"{"ts":1700000000,"op":"vault.store","name":"OPENAI_API_KEY","process":"phantom","pid":1}"#;
const LINE_RETRIEVE: &str = r#"{"ts":1700000060,"op":"vault.retrieve","name":"OPENAI_API_KEY","process":"phantom","pid":2}"#;
const LINE_PUSH: &str = r#"{"ts":1700000120,"op":"cloud.push","process":"phantom","pid":3}"#;
const LINE_STRIPE: &str =
    r#"{"ts":1700000180,"op":"vault.store","name":"STRIPE_KEY","process":"phantom","pid":4}"#;
const LINE_MALFORMED: &str = r#"{"ts":not-valid-json"#;

#[test]
fn incident_auto_rotation_flag_fails_before_correlation_or_mutation() {
    let error = run_incidents(0.9, true, true).unwrap_err();
    assert!(error.to_string().contains("deprecated and disabled"));
    assert!(error
        .to_string()
        .contains("does not rotate the leaked provider credential"));
}

#[test]
fn analytics_export_refuses_paths_outside_project_root() {
    let project = tempdir().unwrap();
    for filename in [
        "../report.json",
        "/tmp/report.json",
        "nested/report.json",
        "a..b",
    ] {
        assert!(prepare_analytics_export_in(project.path(), filename).is_err());
    }
    assert!(!project.path().join("report.json").exists());
}

#[test]
fn analytics_export_refuses_concurrent_destination_without_overwrite() {
    let project = tempdir().unwrap();
    let plan = prepare_analytics_export_in(project.path(), "audit.json").unwrap();
    std::fs::write(&plan.path, b"concurrent owner").unwrap();

    let error = plan.commit(b"phantom report").unwrap_err();

    assert!(error.to_string().contains("Refusing to overwrite"));
    assert_eq!(std::fs::read(&plan.path).unwrap(), b"concurrent owner");
}

#[cfg(unix)]
#[test]
fn analytics_export_refuses_symlink_destination() {
    use std::os::unix::fs::symlink;

    let project = tempdir().unwrap();
    let owner = project.path().join("owner.json");
    let target = project.path().join("audit.json");
    std::fs::write(&owner, b"owner").unwrap();
    symlink(&owner, &target).unwrap();

    assert!(prepare_analytics_export_in(project.path(), "audit.json").is_err());
    assert_eq!(std::fs::read(owner).unwrap(), b"owner");
}

#[test]
fn filter_by_op() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(
        tmp.path(),
        &[LINE_STORE, LINE_RETRIEVE, LINE_PUSH, LINE_STRIPE],
    );
    let results = read_matching_lines(&path, Some("vault.store"), None)
        .unwrap()
        .lines;
    assert_eq!(results.len(), 2);
    assert!(results[0].contains("vault.store"));
    assert!(results[1].contains("STRIPE_KEY"));
}

#[test]
fn filter_by_name() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(
        tmp.path(),
        &[LINE_STORE, LINE_RETRIEVE, LINE_PUSH, LINE_STRIPE],
    );
    let results = read_matching_lines(&path, None, Some("OPENAI_API_KEY"))
        .unwrap()
        .lines;
    assert_eq!(results.len(), 2);
    assert!(results[0].contains("vault.store"));
    assert!(results[1].contains("vault.retrieve"));
}

#[test]
fn filter_by_op_and_name() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(
        tmp.path(),
        &[LINE_STORE, LINE_RETRIEVE, LINE_PUSH, LINE_STRIPE],
    );
    let results = read_matching_lines(&path, Some("vault.store"), Some("OPENAI_API_KEY"))
        .unwrap()
        .lines;
    assert_eq!(results.len(), 1);
    assert!(results[0].contains("vault.store"));
    assert!(results[0].contains("OPENAI_API_KEY"));
}

#[test]
fn last_n_limits_output() {
    // Simulate the --last N slice used in run_show
    let all: Vec<String> = (0..10)
        .map(|i| {
            format!(
                r#"{{"ts":{},"op":"vault.store","name":"K{}","process":"p","pid":1}}"#,
                1700000000u64 + i,
                i
            )
        })
        .collect();

    let window: Vec<&str> = all.iter().rev().take(3).rev().map(String::as_str).collect();

    assert_eq!(window.len(), 3);
    // Should be the last 3 (indices 7, 8, 9)
    assert!(window[0].contains("K7"));
    assert!(window[2].contains("K9"));
}

#[test]
fn malformed_line_is_skipped_not_panicked() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(tmp.path(), &[LINE_STORE, LINE_MALFORMED, LINE_PUSH]);
    // Should return 2 valid lines, not crash, and count the bad one
    let results = read_matching_lines(&path, None, None).unwrap();
    assert_eq!(results.lines.len(), 2);
    assert_eq!(results.unparsable, 1);
    assert!(!results.window_truncated);
}

#[test]
fn empty_file_returns_no_lines() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(tmp.path(), &[]);
    let results = read_matching_lines(&path, None, None).unwrap();
    assert!(results.lines.is_empty());
}

#[test]
fn matching_lines_come_from_the_newest_window_only() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(
        tmp.path(),
        &[LINE_STORE, LINE_RETRIEVE, LINE_PUSH, LINE_STRIPE],
    );
    // The last line plus a fragment of the one before it.
    let window = LINE_STRIPE.len() as u64 + 1 + 5;
    let results = read_matching_lines_within(&path, None, None, window).unwrap();
    assert!(results.window_truncated);
    assert_eq!(results.lines, [LINE_STRIPE]);
    assert_eq!(results.unparsable, 0);
}

#[test]
fn show_fails_when_the_audit_log_cannot_be_read() {
    // A directory at the log path exists but cannot be read as a file,
    // even as root. Before this fix `audit show` printed "No matching
    // audit events" (and nothing at all with --json) and exited 0.
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    std::fs::create_dir(&path).unwrap();

    assert!(read_matching_lines(&path, None, None).is_err());
    assert!(run_show_at(
        &path,
        20,
        None,
        None,
        true,
        false,
        &mut Vec::new(),
        &mut Vec::new()
    )
    .is_err());
    assert!(run_show_at(
        &path,
        20,
        None,
        None,
        false,
        false,
        &mut Vec::new(),
        &mut Vec::new()
    )
    .is_err());
    assert!(run_show_at(
        &path,
        20,
        None,
        None,
        true,
        true,
        &mut Vec::new(),
        &mut Vec::new()
    )
    .is_err());
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// A symlink planted at `audit.log` must not redirect `audit tail` (which
/// opens the log for append) into another file.
#[cfg(unix)]
#[test]
fn follow_refuses_symlinked_audit_log_and_leaves_target_untouched() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join(".phantom");
    std::fs::create_dir(&dir).unwrap();
    let target = tmp.path().join("elsewhere.txt");
    std::fs::write(&target, b"original\n").unwrap();
    let log = dir.join("audit.log");
    std::os::unix::fs::symlink(&target, &log).unwrap();

    assert!(open_log_for_follow(&log, "phantom audit tail").is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"original\n");
    assert!(std::fs::symlink_metadata(&log)
        .unwrap()
        .file_type()
        .is_symlink());
}

/// A dangling symlink at `audit.log` must not make `audit tail` create
/// the link's target.
#[cfg(unix)]
#[test]
fn follow_refuses_dangling_symlinked_audit_log() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join(".phantom");
    std::fs::create_dir(&dir).unwrap();
    let target = tmp.path().join("planted.log");
    std::os::unix::fs::symlink(&target, dir.join("audit.log")).unwrap();

    assert!(open_log_for_follow(&dir.join("audit.log"), "phantom audit tail").is_err());
    assert!(std::fs::symlink_metadata(&target).is_err());
}

/// A symlinked `~/.phantom` must not become the directory `audit tail`
/// creates the log in.
#[cfg(unix)]
#[test]
fn follow_refuses_symlinked_phantom_dir() {
    let tmp = tempdir().unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let dir = tmp.path().join(".phantom");
    std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();

    assert!(open_log_for_follow(&dir.join("audit.log"), "phantom audit tail").is_err());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

/// A fresh `~/.phantom` created by `audit tail` is 0700 and the log 0600,
/// whatever the umask.
#[cfg(unix)]
#[test]
fn follow_creates_private_dir_and_log() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join(".phantom");
    let log = dir.join("audit.log");

    open_log_for_follow(&log, "phantom audit tail").unwrap();
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(mode_of(&log), 0o600);
}

/// `audit show` must not report a dangling symlinked log as "no events
/// yet" and exit 0.
#[cfg(unix)]
#[test]
fn show_refuses_dangling_symlinked_audit_log() {
    let tmp = tempdir().unwrap();
    let log = tmp.path().join("audit.log");
    std::os::unix::fs::symlink(tmp.path().join("missing.log"), &log).unwrap();
    for json in [true, false] {
        assert!(run_show_at(
            &log,
            20,
            None,
            None,
            json,
            false,
            &mut Vec::new(),
            &mut Vec::new()
        )
        .is_err());
    }
}

/// `audit show` must not read a log through a symlinked `~/.phantom`.
#[cfg(unix)]
#[test]
fn show_refuses_log_in_symlinked_phantom_dir() {
    let tmp = tempdir().unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("audit.log"), b"{\"op\":\"vault.store\"}\n").unwrap();
    let dir = tmp.path().join(".phantom");
    std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
    assert!(run_show_at(
        &dir.join("audit.log"),
        20,
        None,
        None,
        true,
        false,
        &mut Vec::new(),
        &mut Vec::new()
    )
    .is_err());
}

#[test]
fn show_reports_an_empty_but_readable_log_as_success() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(tmp.path(), &[]);
    assert!(run_show_at(
        &path,
        20,
        None,
        None,
        true,
        false,
        &mut Vec::new(),
        &mut Vec::new()
    )
    .is_ok());
}

/// Run `audit show` against `path` and return (stdout, stderr).
fn show_output(
    path: &std::path::Path,
    op: Option<&str>,
    json: bool,
    leaked: bool,
) -> (String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_show_at(path, 20, op, None, json, leaked, &mut out, &mut err).unwrap();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Every non-empty stdout line must be a JSON object (JSON Lines).
fn all_lines_are_json_objects(stdout: &str) -> bool {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .all(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| v.is_object()))
}

#[test]
fn show_json_keeps_stdout_machine_readable_when_the_log_is_missing() {
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    for leaked in [false, true] {
        let (stdout, stderr) = show_output(&path, None, true, leaked);
        assert!(stdout.is_empty());
        assert!(stderr.contains("No audit events yet"));
    }
    // Human output is unchanged: the hint stays on stdout.
    let (stdout, stderr) = show_output(&path, None, false, false);
    assert!(stdout.contains("No audit events yet"));
    assert!(stderr.is_empty());
}

#[test]
fn show_json_keeps_stdout_machine_readable_when_nothing_matches() {
    let tmp = tempdir().unwrap();
    let empty = write_fixture(tmp.path(), &[]);
    let (stdout, stderr) = show_output(&empty, None, true, false);
    assert!(stdout.is_empty());
    assert!(stderr.contains("No matching audit events"));

    let other = tempdir().unwrap();
    let path = write_fixture(other.path(), &[LINE_STORE, LINE_PUSH]);
    for (op, leaked) in [(Some("vault.delete"), false), (None, true)] {
        let (stdout, stderr) = show_output(&path, op, true, leaked);
        assert!(stdout.is_empty());
        assert!(stderr.contains("No matching audit events"));
    }

    let (stdout, stderr) = show_output(&path, Some("vault.delete"), false, false);
    assert!(stdout.contains("No matching audit events"));
    assert!(stderr.is_empty());
}

#[test]
fn show_json_prints_one_event_object_per_line() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(tmp.path(), &[LINE_STORE, LINE_PUSH]);
    let (stdout, stderr) = show_output(&path, None, true, false);
    assert_eq!(stdout.lines().count(), 2);
    assert!(all_lines_are_json_objects(&stdout));
    assert!(stderr.is_empty());
}

#[test]
fn stats_analytics_json_with_no_events_prints_the_empty_envelope() {
    let report = phantom_core::analytics::AnalyticsReport {
        generated_at: "2026-01-01T00:00:00Z".to_string(),
        secrets: Vec::new(),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    render_stats_analytics(&report, true, 0, None, &mut out, &mut err).unwrap();
    let parsed: Value =
        serde_json::from_slice(&out).expect("stats --analytics --json stdout must be JSON");
    assert_eq!(
        parsed,
        serde_json::json!({"generated_at": "2026-01-01T00:00:00Z", "secrets": []})
    );
    assert!(String::from_utf8(err)
        .unwrap()
        .contains("No audit events yet"));

    // Human output is unchanged.
    let mut out = Vec::new();
    let mut err = Vec::new();
    render_stats_analytics(&report, false, 0, None, &mut out, &mut err).unwrap();
    assert!(String::from_utf8(out)
        .unwrap()
        .contains("No audit events yet"));
    assert!(err.is_empty());
}

#[test]
fn format_unix_ts_known_value() {
    // 2024-01-15 10:30:45 UTC = 1705314645
    let s = format_unix_ts(1705314645);
    assert_eq!(s, "2024-01-15 10:30:45");
}

#[test]
fn matches_filters_no_filters() {
    assert!(matches_filters(LINE_STORE, None, None));
}

#[test]
fn matches_filters_op_miss() {
    assert!(!matches_filters(LINE_STORE, Some("cloud.push"), None));
}

#[test]
fn matches_filters_name_miss() {
    assert!(!matches_filters(LINE_STORE, None, Some("STRIPE_KEY")));
}

#[test]
fn audit_effect_refuses_headless_execution_before_prompt() {
    let plan = serde_json::json!({"action": "audit-report-save"});
    let mut reader = std::io::Cursor::new(Vec::<u8>::new());
    let mut writer = Vec::new();

    let error = confirm_audit_effect(&plan, false, &mut reader, &mut writer).unwrap_err();

    assert!(error.to_string().contains("trusted terminal"));
    assert!(writer.is_empty());
}

#[test]
fn audit_effect_requires_exact_plan_bound_challenge() {
    let plan = serde_json::json!({
        "action": "audit-alerts-backfill",
        "config_sha256": "abc",
    });
    let plan_json = serde_json::to_string_pretty(&plan).unwrap();
    let challenge = format!(
        "phantom audit authorize {}",
        phantom_core::digest::sha256_hex(plan_json.as_bytes())
    );
    let mut reader = std::io::Cursor::new(format!("{challenge}\n").into_bytes());
    let mut writer = Vec::new();

    confirm_audit_effect(&plan, true, &mut reader, &mut writer).unwrap();

    let prompt = String::from_utf8(writer).unwrap();
    assert!(prompt.contains(&challenge));
    assert!(prompt.contains("config_sha256"));
}

#[test]
fn audit_challenge_mismatch_names_the_retry() {
    let plan = serde_json::json!({"action": "audit-report-save"});
    let mut reader = std::io::Cursor::new(b"phantom audit authorize wrong\n");
    let mut writer = Vec::new();

    let error = confirm_audit_effect(&plan, true, &mut reader, &mut writer).unwrap_err();

    assert!(error.to_string().contains("did not match"), "{error}");
    assert!(error.to_string().contains("phantom audit"), "{error}");
}

// ── run_analytics integration tests ───────────────────────────────

use crate::test_support::with_audit_home;

// Serialise tests that mutate HOME / PHANTOM_AUDIT env vars.

fn write_analytics_log(path: &std::path::Path, entries: &[(u64, &str, Option<&str>)]) {
    use std::io::Write;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for (ts, op, name) in entries {
        let line = if let Some(n) = name {
            format!(
                r#"{{"seq":1,"ts":{ts},"op":"{op}","name":"{n}","pid":1,"process":"phantom","prev_hmac":"GENESIS"}}"#
            )
        } else {
            format!(
                r#"{{"seq":1,"ts":{ts},"op":"{op}","pid":1,"process":"phantom","prev_hmac":"GENESIS"}}"#
            )
        };
        writeln!(f, "{}", line).unwrap();
    }
}

#[test]
fn analytics_spike_anomaly_above_threshold() {
    with_audit_home(|tmp| {
        let log_path = tmp.join(".phantom/audit.log");
        let base_day = 1_700_000_000_u64 / 86400 * 86400;
        let mut entries: Vec<(u64, &str, Option<&str>)> = Vec::new();
        // 1 access/day on days 1–4
        for i in 1u64..=4 {
            entries.push((base_day + i * 86400, "vault.retrieve", Some("SPIKE_KEY")));
        }
        // 50 accesses on day 0 (spike → anomaly_score >= 0.6)
        for j in 0..50u64 {
            entries.push((base_day + 10 + j, "vault.retrieve", Some("SPIKE_KEY")));
        }
        write_analytics_log(&log_path, &entries);

        // Verify anomaly score directly via analytics API.
        let report =
            phantom_core::analytics::compute_analytics(phantom_core::analytics::Period::All)
                .unwrap();
        let s = report
            .secrets
            .iter()
            .find(|s| s.name == "SPIKE_KEY")
            .unwrap();
        assert!(
            s.anomaly_score >= 0.6,
            "spike should have anomaly_score >= 0.6, got {}",
            s.anomaly_score
        );
    });
}

#[test]
fn analytics_csv_export_format_validation() {
    with_audit_home(|tmp| {
        let log_path = tmp.join(".phantom/audit.log");
        let now = 1_700_000_000_u64;
        write_analytics_log(
            &log_path,
            &[
                (now - 200, "vault.retrieve", Some("KEY_A")),
                (now - 100, "vault.store", Some("KEY_B")),
            ],
        );

        let records =
            phantom_core::analytics::export_records(phantom_core::analytics::Period::All, None)
                .unwrap();
        assert_eq!(records.len(), 2, "should have 2 records");

        let csv = phantom_core::analytics::records_to_csv(&records);
        // Header must be present.
        assert!(
            csv.starts_with("ts,datetime,op,name,process\n"),
            "CSV must have correct header; got: {:?}",
            &csv[..csv.find('\n').unwrap_or(csv.len())]
        );
        // Both secret names must appear.
        assert!(csv.contains("KEY_A"), "CSV must contain KEY_A");
        assert!(csv.contains("KEY_B"), "CSV must contain KEY_B");
        // No secret values (they are never logged).
        let lines: Vec<&str> = csv.lines().skip(1).collect();
        for line in &lines {
            let fields: Vec<&str> = line.split(',').collect();
            // CSV has 5 columns: ts,datetime,op,name,process
            assert_eq!(
                fields.len(),
                5,
                "each CSV data row should have 5 columns, got: {:?}",
                line
            );
        }
    });
}

#[test]
fn analytics_min_anomaly_score_filters_records() {
    with_audit_home(|tmp| {
        let log_path = tmp.join(".phantom/audit.log");
        let now = 1_700_000_000_u64;
        // NORMAL_KEY: 3 accesses spread over 3 consecutive seconds (no anomaly).
        // QUIET_KEY: 10-day gap → anomaly_score >= 0.5.
        let mut entries = vec![
            (now - 2 * 86400, "vault.retrieve", Some("NORMAL_KEY")),
            (now - 86400, "vault.retrieve", Some("NORMAL_KEY")),
            (now, "vault.retrieve", Some("NORMAL_KEY")),
            (now - 11 * 86400, "vault.retrieve", Some("QUIET_KEY")),
            (now - 86400, "vault.retrieve", Some("QUIET_KEY")),
        ];
        // Ensure chronological order.
        entries.sort_by_key(|e| e.0);
        write_analytics_log(&log_path, &entries);

        let records = phantom_core::analytics::export_records(
            phantom_core::analytics::Period::All,
            Some(0.5),
        )
        .unwrap();
        // Only QUIET_KEY should be included.
        assert!(
            records.iter().all(|r| r.name == "QUIET_KEY"),
            "min_anomaly_score=0.5 should keep only QUIET_KEY; got {:?}",
            records.iter().map(|r| &r.name).collect::<Vec<_>>()
        );
    });
}

// ── audit analytics: report, export, CI gate ──────────────────────────────

const ANALYTICS_DAY: u64 = 1_700_000_000 / 86400 * 86400; // 2023-11-14
const ANALYTICS_NOW: u64 = ANALYTICS_DAY + 10 * 86400;

/// `phantom audit analytics` with every output going to `out`/`err`, at a
/// fixed clock. Returns the gate result and both streams.
fn analytics_output(
    min_anomaly_score: Option<f64>,
    format: &str,
    export: Option<(&std::path::Path, &str)>,
    auto_alert: bool,
) -> (Result<bool>, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = write_analytics(
        0,
        min_anomaly_score,
        format,
        export,
        auto_alert,
        ANALYTICS_NOW,
        &mut out,
        &mut err,
    );
    (
        result,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// SPIKE_KEY: 50 reads on one day, one a day on four more (score 0.6).
/// STEADY_KEY: one read a day for three days (score 0.0).
fn write_spike_and_steady_log(home: &std::path::Path) {
    let mut entries: Vec<(u64, &str, Option<&str>)> = Vec::new();
    for j in 0..50 {
        entries.push((ANALYTICS_DAY + 10 + j, "vault.retrieve", Some("SPIKE_KEY")));
    }
    for i in 1..=4 {
        entries.push((
            ANALYTICS_DAY + i * 86400,
            "vault.retrieve",
            Some("SPIKE_KEY"),
        ));
    }
    for i in 1..=3 {
        entries.push((
            ANALYTICS_DAY + i * 86400 + 5,
            "vault.retrieve",
            Some("STEADY_KEY"),
        ));
    }
    entries.sort_by_key(|e| e.0);
    write_analytics_log(&home.join(".phantom/audit.log"), &entries);
}

/// The JSON report is one envelope ending in a newline: per-secret
/// analytics, the raw records, and a per-secret daily time series that BI
/// tools chart directly.
#[test]
fn analytics_json_report_buckets_each_secret_by_day() {
    with_audit_home(|home| {
        write_analytics_log(
            &home.join(".phantom/audit.log"),
            &[
                (ANALYTICS_DAY + 60, "vault.retrieve", Some("KEY_A")),
                (ANALYTICS_DAY + 120, "vault.retrieve", Some("KEY_A")),
                (ANALYTICS_DAY + 86400 + 60, "vault.store", Some("KEY_A")),
                (ANALYTICS_DAY + 86400 + 90, "vault.retrieve", Some("KEY_B")),
            ],
        );

        let (result, out, err) = analytics_output(None, "json", None, false);

        assert!(result.unwrap(), "no gate requested: always passes");
        assert_eq!(err, "");
        assert!(out.ends_with("}\n"), "{out:?}");
        let report: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["window_days"], 0);
        assert_eq!(report["records"].as_array().unwrap().len(), 4);
        assert_eq!(
            report["time_series"],
            serde_json::json!([
                {"name": "KEY_A", "daily_buckets": [
                    {"date": "2023-11-14", "count": 2},
                    {"date": "2023-11-15", "count": 1},
                ]},
                {"name": "KEY_B", "daily_buckets": [
                    {"date": "2023-11-15", "count": 1},
                ]},
            ])
        );
        let mut names: Vec<&str> = report["analytics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["KEY_A", "KEY_B"]);
    });
}

/// With nothing logged, CSV is just the header and JSON is the same
/// envelope with empty lists, so a dashboard import never chokes.
#[test]
fn analytics_with_no_events_still_emits_a_parseable_report() {
    with_audit_home(|_| {
        let (result, csv, err) = analytics_output(None, "csv", None, true);
        assert!(result.unwrap());
        assert_eq!(csv, "ts,datetime,op,name,process\n");
        assert_eq!(err, "");

        let (result, json, _) = analytics_output(None, "json", None, true);
        assert!(result.unwrap());
        let report: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(report["records"], serde_json::json!([]));
        assert_eq!(report["analytics"], serde_json::json!([]));
        assert_eq!(report["time_series"], serde_json::json!([]));
    });
}

/// `--auto-alert-on-anomaly` is a CI gate: it fails (exit 1 in the caller)
/// only when a secret meets the threshold, names exactly the flagged
/// secrets on stderr, and still writes the full report first.
#[test]
fn analytics_auto_alert_gates_on_the_threshold_after_writing_the_report() {
    with_audit_home(|home| {
        write_spike_and_steady_log(home);

        // Without the flag a spike is reported, never gated.
        let (result, _, err) = analytics_output(None, "json", None, false);
        assert!(result.unwrap());
        assert_eq!(err, "");

        // Default threshold 0.5: the 0.6 spike fails the gate.
        let (result, out, err) = analytics_output(None, "json", None, true);
        assert!(!result.unwrap(), "spike must fail the gate");
        let report: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["records"].as_array().unwrap().len(), 57);
        assert!(
            err.contains("1 secret(s) exceed anomaly threshold 0.50"),
            "{err}"
        );
        assert!(err.contains("SPIKE_KEY"), "{err}");
        assert!(!err.contains("STEADY_KEY"), "{err}");

        // A threshold above the spike's score passes, and also filters the
        // report down to secrets at or above it.
        let (result, out, err) = analytics_output(Some(0.7), "json", None, true);
        assert!(result.unwrap());
        assert_eq!(err, "");
        let report: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["records"], serde_json::json!([]));
    });
}

/// `--export FILE` writes exactly the bytes stdout would carry to one new
/// project file, keeps stdout empty, and refuses to overwrite an existing
/// file, naming the flag to change.
#[test]
fn analytics_export_creates_one_new_file_and_never_overwrites() {
    with_audit_home(|home| {
        write_spike_and_steady_log(home);
        let project = tempdir().unwrap();
        let (_, stdout_report, _) = analytics_output(None, "csv", None, false);

        let (result, out, err) =
            analytics_output(None, "csv", Some((project.path(), "audit.csv")), true);

        assert!(!result.unwrap(), "the gate still applies to an export");
        assert_eq!(out, "");
        assert!(err.contains("Analytics exported to"), "{err}");
        let path = project.path().join("audit.csv");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), stdout_report);

        std::fs::write(&path, "owner").unwrap();
        let (result, out, _) =
            analytics_output(None, "json", Some((project.path(), "audit.csv")), false);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("already exists"), "{error}");
        assert!(error.contains("--export"), "{error}");
        assert!(!error.contains("--output"), "{error}");
        assert_eq!(out, "");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "owner");
    });
}

#[test]
fn show_text_writes_events_into_out() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(tmp.path(), &[LINE_STORE, LINE_PUSH]);
    let (stdout, stderr) = show_output(&path, None, false, false);
    assert_eq!(stdout.lines().count(), 2);
    assert!(stderr.is_empty());
}

#[test]
fn calendar_conversion_handles_epoch_leap_days_and_year_ends() {
    assert_eq!(format_unix_ts(0), "1970-01-01 00:00:00");
    assert_eq!(format_unix_ts(86_399), "1970-01-01 23:59:59");
    // 2000-02-29 (divisible by 400) and 2100-03-01 (2100 is not a leap year).
    assert_eq!(format_unix_ts(11_016 * 86_400), "2000-02-29 00:00:00");
    assert_eq!(format_unix_ts(11_017 * 86_400), "2000-03-01 00:00:00");
    assert_eq!(format_unix_ts(47_541 * 86_400), "2100-03-01 00:00:00");
    assert_eq!(format_unix_ts(1_709_164_800), "2024-02-29 00:00:00");
    assert_eq!(format_unix_ts(1_735_689_599), "2024-12-31 23:59:59");
    assert_eq!(format_unix_ts(1_735_689_600), "2025-01-01 00:00:00");
}

fn rendered(line: &str) -> (String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    write_event(line, &mut out, &mut err).unwrap();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn event_line_shows_time_op_name_and_origin() {
    colored::control::set_override(false);
    let (out, err) = rendered(LINE_STORE);
    assert_eq!(
        out,
        "2023-11-14 22:13:20  vault.store  OPENAI_API_KEY  (phantom 1)\n"
    );
    assert!(err.is_empty());
}

#[test]
fn event_line_without_a_name_or_with_missing_fields_still_renders() {
    colored::control::set_override(false);
    let (out, _) = rendered(LINE_PUSH);
    assert_eq!(out, "2023-11-14 22:15:20  cloud.push  (phantom 3)\n");
    let (out, _) = rendered("{}");
    assert_eq!(out, "?  ?  (? ?)\n");
}

#[test]
fn malformed_event_is_reported_on_stderr_and_not_printed_to_stdout() {
    colored::control::set_override(false);
    let (out, err) = rendered(LINE_MALFORMED);
    assert!(out.is_empty());
    assert!(err.contains("Skipping malformed line"));
}

#[test]
fn audit_log_failures_name_a_next_step() {
    let read = audit_log_error("read audit log", "denied", "phantom audit stats").to_string();
    assert!(
        read.starts_with("Failed to read audit log: denied."),
        "{read}"
    );
    assert!(read.contains("not a symlink"), "{read}");
    assert!(read.ends_with("run `phantom audit stats` again."), "{read}");

    let home = home_dir_error(None).to_string();
    assert!(home.contains("Set HOME"), "{home}");
    let detailed = home_dir_error(Some(&"no HOME")).to_string();
    assert!(detailed.contains("(no HOME)"), "{detailed}");
}

// ── audit tail ──────────────────────────────────────────────────────────────

/// Follow `path` the way `phantom audit tail` does: open it, then append one
/// of `appends` each time the follower has caught up, and stop once none are
/// left. Returns (stdout, stderr).
fn tail_output(
    path: &std::path::Path,
    op: Option<&str>,
    name: Option<&str>,
    appends: &[&str],
) -> (String, String) {
    colored::control::set_override(false);
    let mut reader = open_log_for_follow(path, "phantom audit tail").unwrap();
    let mut pending = appends.iter();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    follow_events(&mut reader, op, name, &mut out, &mut err, &mut || {
        let Some(chunk) = pending.next() else {
            return false;
        };
        let mut log = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        log.write_all(chunk.as_bytes()).unwrap();
        true
    })
    .unwrap();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn line(event: &str) -> String {
    format!("{event}\n")
}

#[test]
fn tail_waits_on_a_home_with_no_log_and_shows_a_new_event_as_one_line() {
    let home = tempdir().unwrap();
    let path = home.path().join(".phantom").join("audit.log");

    let (out, err) = tail_output(&path, None, None, &[&line(LINE_STORE)]);

    assert_eq!(
        out,
        "2023-11-14 22:13:20  vault.store  OPENAI_API_KEY  (phantom 1)\n"
    );
    assert_eq!(err, "");
    // The follower created the log it waits on; the event is still in it.
    assert_eq!(std::fs::read_to_string(&path).unwrap(), line(LINE_STORE));
}

#[test]
fn tail_shows_only_events_appended_after_it_started() {
    let home = tempdir().unwrap();
    let path = write_fixture(home.path(), &[LINE_STORE, LINE_RETRIEVE]);

    let (quiet, _) = tail_output(&path, None, None, &[]);
    assert_eq!(quiet, "", "history is `audit show`'s job");

    // An event with no secret name has no name column.
    let (out, err) = tail_output(&path, None, None, &[&line(LINE_PUSH), &line(LINE_STRIPE)]);
    assert_eq!(
        out,
        "2023-11-14 22:15:20  cloud.push  (phantom 3)\n\
         2023-11-14 22:16:20  vault.store  STRIPE_KEY  (phantom 4)\n"
    );
    assert_eq!(err, "");
}

#[test]
fn tail_filters_by_op_and_by_name() {
    let appended = [LINE_STORE, LINE_RETRIEVE, LINE_PUSH, LINE_STRIPE]
        .map(line)
        .concat();
    for (op, name, expected) in [
        (
            Some("vault.store"),
            None,
            vec!["(phantom 1)", "(phantom 4)"],
        ),
        (
            None,
            Some("OPENAI_API_KEY"),
            vec!["(phantom 1)", "(phantom 2)"],
        ),
        (Some("vault.store"), Some("STRIPE_KEY"), vec!["(phantom 4)"]),
        (Some("vault.delete"), None, vec![]),
        // Filters match whole values, not prefixes.
        (Some("vault"), None, vec![]),
        (None, Some("OPENAI"), vec![]),
    ] {
        let home = tempdir().unwrap();
        let path = write_fixture(home.path(), &[]);
        let (out, err) = tail_output(&path, op, name, &[&appended]);
        let shown: Vec<&str> = out.lines().collect();
        assert_eq!(shown.len(), expected.len(), "{op:?} {name:?}: {out}");
        for (shown, suffix) in shown.iter().zip(&expected) {
            assert!(shown.ends_with(suffix), "{op:?} {name:?}: {out}");
        }
        assert_eq!(err, "", "{op:?} {name:?}");
    }
}

/// A poll can land between the two halves of an append. Each half used to
/// count as a line: unfiltered, both were echoed to stderr as malformed and
/// the event never showed; filtered, the event vanished without a word.
#[test]
fn tail_shows_an_event_once_when_it_arrives_in_pieces() {
    let whole = line(LINE_RETRIEVE);
    let (head, rest) = whole.split_at(whole.len() / 2);
    let (mid, end) = rest.split_at(rest.len() - 1);
    for (op, name) in [
        (None, None),
        (Some("vault.retrieve"), Some("OPENAI_API_KEY")),
    ] {
        let home = tempdir().unwrap();
        let path = write_fixture(home.path(), &[]);
        // The newline arrives last and alone, then a whole second event.
        let (out, err) = tail_output(&path, op, name, &[head, mid, end, &line(LINE_RETRIEVE)]);
        let expected = "2023-11-14 22:14:20  vault.retrieve  OPENAI_API_KEY  (phantom 2)\n";
        assert_eq!(out, expected.repeat(2), "{op:?} {name:?}");
        assert_eq!(err, "", "{op:?} {name:?}");
    }
}

#[test]
fn tail_keeps_following_after_a_line_that_is_not_an_audit_event() {
    let home = tempdir().unwrap();
    let path = write_fixture(home.path(), &[]);

    let (out, err) = tail_output(
        &path,
        None,
        None,
        &[
            &line(LINE_MALFORMED),
            "\r\n",
            &line(LINE_STORE).replace('\n', "\r\n"),
        ],
    );

    // The bad lines are reported on stderr only; CRLF events still parse.
    assert_eq!(
        out,
        "2023-11-14 22:13:20  vault.store  OPENAI_API_KEY  (phantom 1)\n"
    );
    assert_eq!(err.matches("Skipping malformed line").count(), 2, "{err}");

    // Under a filter a line that cannot match is skipped without comment.
    let (out, err) = tail_output(&path, Some("vault.store"), None, &[&line(LINE_MALFORMED)]);
    assert_eq!((out.as_str(), err.as_str()), ("", ""));
}

#[cfg(unix)]
#[test]
fn tail_refuses_a_symlinked_log_and_names_the_repair() {
    let home = tempdir().unwrap();
    let real = write_fixture(home.path(), &[LINE_STORE]);
    let link = home.path().join("linked.log");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let error = open_log_for_follow(&link, "phantom audit tail")
        .err()
        .unwrap()
        .to_string();

    assert!(error.contains("Failed to open audit log"), "{error}");
    assert!(error.contains("`phantom audit tail`"), "{error}");
    assert!(!error.contains("OPENAI_API_KEY"), "{error}");
}

// ── audit anomalies --realtime ──────────────────────────────────────────────

fn retrieve_line(ts: u64, name: &str) -> String {
    format!(
        "{{\"ts\":{ts},\"op\":\"vault.retrieve\",\"name\":\"{name}\",\"process\":\"phantom\",\"pid\":1}}\n"
    )
}

/// Run `audit anomalies --realtime` against `home`'s audit log, which starts
/// as `initial`; each `wait` appends the next chunk, then the follow ends.
fn realtime_anomalies(
    home: &std::path::Path,
    initial: &[String],
    name_filter: Option<&str>,
    json: bool,
    appends: &[String],
) -> String {
    let path = home.join(".phantom/audit.log");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, initial.concat()).unwrap();
    let mut reader = open_log_for_follow(&path, "phantom audit anomalies --realtime").unwrap();
    let mut pending = appends.iter();
    let mut out = Vec::new();
    follow_anomalies(
        &mut reader,
        name_filter,
        None,
        0.5,
        json,
        &mut out,
        &mut || {
            let Some(chunk) = pending.next() else {
                return false;
            };
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            log.write_all(chunk.as_bytes()).unwrap();
            true
        },
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

fn alerted_names(json_lines: &str) -> Vec<String> {
    json_lines
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            assert!(v["anomaly_score"].as_f64().unwrap() >= 0.5, "{v}");
            v["name"].as_str().unwrap().to_string()
        })
        .collect()
}

/// A secret re-read after a 10-day quiet gap alerts once its event lands,
/// even when the append arrives in two pieces. Each poll used to start a
/// fresh line, so a split append parsed as two malformed lines and the
/// alert was lost.
#[test]
fn realtime_anomalies_alert_on_an_event_split_across_polls() {
    with_audit_home(|home| {
        let event = retrieve_line(ANALYTICS_DAY + 10 * 86400, "QUIET_KEY");
        let (head, tail) = event.split_at(25);

        let out = realtime_anomalies(
            home,
            &[retrieve_line(ANALYTICS_DAY, "QUIET_KEY")],
            None,
            true,
            &[head.to_string(), tail.to_string()],
        );

        assert_eq!(alerted_names(&out), ["QUIET_KEY"]);
        let alert: Value = serde_json::from_str(out.trim_end()).unwrap();
        assert_eq!(alert["max_quiet_gap_days"], 10);
        assert_eq!(alert["alert"], true);
    });
}

/// Each new event re-scores only its own secret, under `--name` only the
/// named one, and events that name no secret, malformed lines, and scores
/// below the threshold write nothing. An unnamed event used to re-print
/// every flagged secret.
#[test]
fn realtime_anomalies_score_only_the_secret_each_event_names() {
    with_audit_home(|home| {
        let initial = [
            retrieve_line(ANALYTICS_DAY, "QUIET_KEY"),
            retrieve_line(ANALYTICS_DAY, "OTHER_KEY"),
        ];
        let later = ANALYTICS_DAY + 10 * 86400;
        let appends = [
            retrieve_line(later, "FRESH_KEY"),
            retrieve_line(later, "OTHER_KEY"),
            retrieve_line(later + 1, "QUIET_KEY"),
            line(LINE_PUSH),
            line(LINE_MALFORMED),
        ];

        let all = realtime_anomalies(home, &initial, None, true, &appends);
        assert_eq!(alerted_names(&all), ["OTHER_KEY", "QUIET_KEY"]);

        let named = realtime_anomalies(home, &initial, Some("QUIET_KEY"), true, &appends);
        assert_eq!(alerted_names(&named), ["QUIET_KEY"]);

        let human = realtime_anomalies(home, &initial, Some("QUIET_KEY"), false, &appends);
        assert_eq!(human.lines().count(), 1, "{human}");
        assert!(human.contains("QUIET_KEY"), "{human}");
        assert!(human.contains("score="), "{human}");
        assert!(human.contains("quiet_gap=10d"), "{human}");
    });
}

/// An unreadable log names the realtime command to rerun, not `audit tail`.
#[cfg(unix)]
#[test]
fn realtime_anomalies_open_failure_names_its_own_retry() {
    let home = tempdir().unwrap();
    let real = write_fixture(home.path(), &[LINE_STORE]);
    let link = home.path().join("linked.log");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let error = open_log_for_follow(&link, "phantom audit anomalies --realtime")
        .err()
        .unwrap()
        .to_string();

    assert!(
        error.contains("`phantom audit anomalies --realtime`"),
        "{error}"
    );
}

#[test]
fn filtered_and_unfiltered_reads_count_malformed_lines_alike() {
    let tmp = tempdir().unwrap();
    let path = write_fixture(tmp.path(), &[LINE_STORE, "{not json", LINE_RETRIEVE]);
    let all = read_matching_lines(&path, None, None).unwrap();
    assert_eq!((all.lines.len(), all.unparsable), (2, 1));
    let some = read_matching_lines(&path, Some("vault.store"), None).unwrap();
    assert_eq!((some.lines.len(), some.unparsable), (1, 1));
}
