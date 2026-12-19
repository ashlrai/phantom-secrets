//! `phantom audit stats`, `export`, `export-range`, `report`, `alerts` and
//! one-shot `anomalies` against a populated audit log: what each prints, how
//! its filters narrow the result, and what it refuses. Each test runs the
//! command in-process against a temporary HOME; fixtures hold secret names
//! only, never values.

use super::alerts::{write_alerts, write_anomalies_once};
use super::analytics::{write_export, write_stats};
use super::report::{write_export_range, write_report, ExportRangeFields};
use super::*;
use crate::test_support::with_audit_home;
use std::path::Path;

const ALPHA: &str = "REPORT_ALPHA_KEY";
const BETA: &str = "REPORT_BETA_KEY";

/// What a command wrote: its result, stdout and stderr.
struct Ran {
    result: Result<()>,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        assert!(self.result.is_ok(), "command failed: {:?}", self.result);
        serde_json::from_str(&self.out)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {}", self.out))
    }

    fn refused(&self) -> String {
        assert!(self.out.is_empty(), "a refusal wrote stdout: {}", self.out);
        format!("{:#}", self.result.as_ref().expect_err("command succeeded"))
    }
}

fn ran(command: impl FnOnce(&mut dyn Write, &mut dyn Write) -> Result<()>) -> Ran {
    colored::control::set_override(false);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = command(&mut out, &mut err);
    Ran {
        result,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

fn rows(value: &Value) -> &Vec<Value> {
    value.as_array().expect("a JSON array")
}

/// A temporary HOME whose signed audit log holds five events: ALPHA stored
/// once and fetched twice, BETA stored and deleted.
fn with_events<T>(test: impl FnOnce(&Path) -> T) -> T {
    with_audit_home(|home| {
        for (op, name) in [
            ("vault.store", ALPHA),
            ("vault.retrieve", ALPHA),
            ("vault.retrieve", ALPHA),
            ("vault.store", BETA),
            ("vault.delete", BETA),
        ] {
            phantom_core::audit::log_result(op, Some(name)).expect("write audit event");
        }
        test(home)
    })
}

// ── audit stats / audit export ──────────────────────────────────────────────

fn stats(json: bool, top: usize, analytics: bool, min_score: Option<f64>) -> Ran {
    ran(|out, err| write_stats(json, top, analytics, min_score, out, err))
}

#[test]
fn stats_counts_each_secret_by_operation() {
    with_events(|_| {
        let all = stats(true, 0, false, None).json();
        assert_eq!(all["total_events"], 5);
        assert_eq!(all["secret_events"], 5);
        assert!(all["first_event_ts"].as_u64() <= all["last_event_ts"].as_u64());

        // Busiest secret first.
        let secrets = rows(&all["secrets"]);
        assert_eq!(secrets.len(), 2);
        let counts = |s: &Value| {
            ["total", "stores", "retrieves", "deletes"].map(|field| s[field].as_u64().unwrap())
        };
        assert_eq!(secrets[0]["name"], ALPHA);
        assert_eq!(counts(&secrets[0]), [3, 1, 2, 0]);
        assert_eq!(secrets[1]["name"], BETA);
        assert_eq!(counts(&secrets[1]), [2, 1, 0, 1]);

        // `--top` trims the per-secret rows, not the log-wide totals.
        let top = stats(true, 1, false, None).json();
        assert_eq!(top["total_events"], 5);
        assert_eq!(rows(&top["secrets"]).len(), 1);
        assert_eq!(top["secrets"][0]["name"], ALPHA);
    });
}

#[test]
fn stats_table_names_every_secret() {
    with_events(|_| {
        let table = stats(false, 0, false, None);
        assert!(table.result.is_ok(), "{:?}", table.result);
        assert!(table.out.contains("5 total events"), "{}", table.out);
        for column in [
            "SECRET",
            "TOTAL",
            "STORES",
            "FETCHES",
            "DELETES",
            "LAST SEEN",
        ] {
            assert!(table.out.contains(column), "no {column}: {}", table.out);
        }
        assert!(table.out.contains(ALPHA) && table.out.contains(BETA));
        assert!(table.err.is_empty(), "{}", table.err);

        let top = stats(false, 1, false, None).out;
        assert!(top.contains(ALPHA) && !top.contains(BETA), "{top}");
    });
}

#[test]
fn stats_on_an_empty_home_keeps_json_on_stdout_and_the_hint_off_it() {
    with_audit_home(|_| {
        let json = stats(true, 0, false, None);
        assert_eq!(json.json()["total_events"], 0);
        assert_eq!(json.json()["secrets"], serde_json::json!([]));
        assert!(json.err.contains("No audit events yet"), "{}", json.err);

        let human = stats(false, 0, false, None);
        assert!(human.out.contains("No audit events yet"), "{}", human.out);
        assert!(human.err.is_empty());
    });
}

#[test]
fn stats_analytics_scores_every_secret() {
    with_events(|_| {
        let report = stats(true, 0, true, None).json();
        let secrets = rows(&report["secrets"]);
        let mut names: Vec<&str> = secrets.iter().filter_map(|s| s["name"].as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, [ALPHA, BETA]);
        for secret in secrets {
            let score = secret["anomaly_score"].as_f64().expect("a score");
            assert!((0.0..=1.0).contains(&score), "{secret}");
        }
        let alpha = secrets.iter().find(|s| s["name"] == ALPHA).unwrap();
        assert_eq!(alpha["access_count"], 3);

        // `--min-anomaly-score` alone selects the analytics view, and every
        // row it keeps meets the floor.
        let floored = stats(true, 0, false, Some(1.0)).json();
        assert!(floored["generated_at"].is_string());
        assert!(rows(&floored["secrets"])
            .iter()
            .all(|s| s["anomaly_score"].as_f64() == Some(1.0)));
    });
}

#[test]
fn stats_refuses_a_log_that_fails_verification() {
    with_events(|home| {
        let log = home.join(".phantom/audit.log");
        let mut content = std::fs::read_to_string(&log).unwrap();
        content.push_str("{\"ts\":1,\"op\":\"vault.store\",\"name\":\"FORGED_ENTRY\"}\n");
        std::fs::write(&log, content).unwrap();

        for json in [false, true] {
            let refusal = stats(json, 0, false, None).refused();
            assert!(
                refusal.contains("integrity verification failed"),
                "{refusal}"
            );
            assert!(refusal.contains("phantom audit stats"), "{refusal}");
        }
    });
}

fn export(format: &str, period: &str) -> Ran {
    ran(|out, err| write_export(format, period, None, out, err))
}

#[test]
fn export_writes_one_record_per_event_in_both_formats() {
    with_events(|_| {
        let json = export("json", "30d").json();
        let records = rows(&json);
        assert_eq!(records.len(), 5);
        assert_eq!(records[0]["op"], "vault.store");
        assert_eq!(records[0]["name"], ALPHA);
        assert_eq!(records[4]["op"], "vault.delete");
        assert_eq!(records[4]["name"], BETA);

        for period in ["7d", "all"] {
            let csv = export("csv", period);
            assert!(csv.result.is_ok(), "{:?}", csv.result);
            let lines: Vec<&str> = csv.out.lines().collect();
            assert_eq!(lines[0], "ts,datetime,op,name,process");
            assert_eq!(lines.len(), 6, "{}", csv.out);
            assert_eq!(lines.iter().filter(|l| l.contains(ALPHA)).count(), 3);
            assert_eq!(lines.iter().filter(|l| l.contains(BETA)).count(), 2);
            assert!(csv.err.is_empty(), "{}", csv.err);
        }
    });
}

#[test]
fn export_with_no_records_stays_machine_readable() {
    with_audit_home(|_| {
        let json = export("json", "30d");
        assert_eq!(json.json(), serde_json::json!([]));
        assert!(json.err.contains("No access records found"), "{}", json.err);

        let csv = export("csv", "30d");
        assert!(csv.result.is_ok());
        assert!(csv.out.is_empty(), "{}", csv.out);
        assert!(csv.err.contains("No access records found"), "{}", csv.err);
    });
}

#[test]
fn export_rejects_an_unknown_period_or_format_without_output() {
    with_events(|_| {
        assert!(export("json", "1y").refused().contains("7d, 30d, or all"));
        assert!(export("xml", "30d").refused().contains("csv or json"));
    });
}

// ── audit export-range / audit report ───────────────────────────────────────

fn export_range(format: &str, from: &str, to: &str, fields: ExportRangeFields<'_>) -> Ran {
    ran(|out, err| write_export_range(format, from, to, fields, out, err))
}

const NO_FIELDS: ExportRangeFields<'static> = ExportRangeFields {
    name: None,
    op: None,
    pid: None,
};

#[test]
fn export_range_filters_narrow_the_rows() {
    with_events(|_| {
        let count = |from: &str, to: &str, name, op, pid| {
            let fields = ExportRangeFields { name, op, pid };
            rows(&export_range("json", from, to, fields).json()).len()
        };

        let all = export_range("json", "", "", NO_FIELDS).json();
        let all = rows(&all);
        assert_eq!(all.len(), 5);
        let stamps: Vec<u64> = all.iter().filter_map(|r| r["timestamp"].as_u64()).collect();
        assert!(stamps.windows(2).all(|w| w[0] <= w[1]), "{stamps:?}");
        assert_eq!(all[0]["operation"], "vault.store");
        assert_eq!(all[0]["secret_name"], ALPHA);
        for field in ["datetime", "pid", "hostname", "severity"] {
            assert!(!all[0][field].is_null(), "row lacks {field}: {}", all[0]);
        }

        assert_eq!(count("", "", Some(ALPHA), None, None), 3);
        assert_eq!(count("", "", Some("REPORT_ALPHA"), None, None), 0, "exact");
        assert_eq!(count("", "", None, Some("retrieve"), None), 2, "substring");
        assert_eq!(count("", "", Some(BETA), Some("vault.store"), None), 1);
        assert_eq!(count("2020-01-01", "", None, None, None), 5);
        assert_eq!(count("", "2020-01-01", None, None, None), 0);
        assert_eq!(count("2999-01-01", "", None, None, None), 0);

        let pid = all[0]["pid"].as_u64();
        assert_eq!(count("", "", None, None, pid), 5);
        assert_eq!(count("", "", None, None, Some(0)), 0);
    });
}

#[test]
fn export_range_csv_has_a_header_and_one_line_per_row() {
    with_events(|_| {
        let only = |name| ExportRangeFields {
            name: Some(name),
            ..NO_FIELDS
        };
        let csv = export_range("csv", "", "", only(BETA));
        assert!(csv.result.is_ok(), "{:?}", csv.result);
        let lines: Vec<&str> = csv.out.lines().collect();
        assert_eq!(
            lines[0],
            "timestamp,datetime,operation,secret_name,pid,hostname,severity"
        );
        assert_eq!(lines.len(), 3, "{}", csv.out);
        assert!(lines[1..].iter().all(|l| l.contains(BETA)), "{}", csv.out);
        assert!(csv.err.is_empty(), "{}", csv.err);

        // No match: stdout stays empty and the reason goes to stderr.
        let none = export_range("csv", "", "", only("ABSENT_NAME"));
        assert!(none.result.is_ok());
        assert!(none.out.is_empty(), "{}", none.out);
        assert!(none.err.contains("No audit rows match"), "{}", none.err);

        let bad = export_range("xml", "", "", NO_FIELDS).refused();
        assert!(bad.contains("csv and json"), "{bad}");
        assert!(bad.contains("--format csv"), "{bad}");
    });
}

fn report(report_type: &str, to: &str, save: bool, compact: bool) -> Ran {
    ran(|out, err| write_report(report_type, "", to, save, compact, out, err))
}

#[test]
fn report_summarises_the_requested_period() {
    with_events(|_| {
        let pretty = report("compliance", "", false, false).json();
        assert_eq!(pretty["total_events"], 5);
        assert_eq!(pretty["distinct_secrets"], 2);
        let heat: Vec<(&str, u64)> = rows(&pretty["heatmap"])
            .iter()
            .map(|h| {
                (
                    h["secret_name"].as_str().unwrap(),
                    h["total"].as_u64().unwrap(),
                )
            })
            .collect();
        assert!(
            heat.contains(&(ALPHA, 3)) && heat.contains(&(BETA, 2)),
            "{heat:?}"
        );

        // `--compact` is the same report on one line.
        let compact = report("compliance", "", false, true);
        assert_eq!(compact.out.trim_end().lines().count(), 1);
        for field in ["total_events", "distinct_secrets", "heatmap", "period_from"] {
            assert_eq!(compact.json()[field], pretty[field], "{field}");
        }

        // A period that ends before the first event reports nothing.
        let empty = report("compliance", "2020-01-01", false, false).json();
        assert_eq!(empty["total_events"], 0);
        assert_eq!(empty["distinct_secrets"], 0);
        assert_eq!(empty["period_to"], "2020-01-01T23:59:59Z");

        let bad = report("soc2", "", false, false).refused();
        assert!(bad.contains("Unknown report type 'soc2'"), "{bad}");
        assert!(bad.contains("only supported type is compliance"), "{bad}");
        assert!(bad.contains("`phantom audit report`"), "{bad}");
    });
}

/// `audit show`, `stats` and `analytics` refuse a symlinked audit log. A
/// compliance report or range export must not read through one either, nor
/// report a dangling one as an empty history.
#[cfg(unix)]
#[test]
fn report_and_export_range_refuse_a_symlinked_audit_log() {
    with_events(|home| {
        let log = home.join(".phantom/audit.log");
        let moved = home.join("moved.log");
        std::fs::rename(&log, &moved).unwrap();

        for target in [moved.clone(), home.join("absent.log")] {
            let _ = std::fs::remove_file(&log);
            std::os::unix::fs::symlink(&target, &log).unwrap();
            for format in ["json", "csv"] {
                let refusal = export_range(format, "", "", NO_FIELDS).refused();
                assert!(refusal.contains("phantom audit export-range"), "{refusal}");
            }
            let refusal = report("compliance", "", false, false).refused();
            assert!(refusal.contains("phantom audit report"), "{refusal}");
        }
    });
}

/// With no terminal the save ceremony cannot run, so nothing is saved. A
/// developer's attached terminal would prompt instead, so the test only runs
/// headless (as CI does).
#[test]
fn report_save_without_a_terminal_writes_nothing() {
    if crate::util::terminals_attached() {
        return;
    }
    with_events(|home| {
        let saved = report("compliance", "", true, false);
        let refusal = format!("{:#}", saved.result.expect_err("saved without a terminal"));
        assert!(refusal.contains("trusted terminal"), "{refusal}");
        assert!(!home.join(".phantom/reports").exists());
    });
}

// ── audit alerts / audit anomalies ──────────────────────────────────────────

fn alert_line(secret: &str, alerted_at: u64) -> String {
    serde_json::json!({
        "incident_id": format!("incident-{alerted_at}"),
        "secret_name": secret,
        "location_label": "body",
        "confidence": 0.95,
        "event_count": 2,
        "alerted_at": alerted_at,
        "backends_notified": ["webhook"],
        "remediation": "rotate at the provider",
    })
    .to_string()
}

fn alerts(last: usize, backfill: bool, json: bool) -> Ran {
    ran(|out, _| write_alerts(last, backfill, json, out))
}

#[test]
fn alerts_lists_the_newest_records_oldest_first() {
    with_audit_home(|home| {
        std::fs::create_dir_all(home.join(".phantom")).unwrap();
        let lines = [
            alert_line("ALERT_NEWEST", 300),
            "not an alert".to_string(),
            alert_line("ALERT_OLDEST", 100),
            alert_line("ALERT_MIDDLE", 200),
        ];
        std::fs::write(home.join(".phantom/leak-alerts.jsonl"), lines.join("\n")).unwrap();
        let names = |last| -> Vec<String> {
            rows(&alerts(last, false, true).json())
                .iter()
                .map(|a| a["secret_name"].as_str().unwrap().to_string())
                .collect()
        };

        assert_eq!(names(50), ["ALERT_OLDEST", "ALERT_MIDDLE", "ALERT_NEWEST"]);
        assert_eq!(names(2), ["ALERT_MIDDLE", "ALERT_NEWEST"]);

        let text = alerts(2, false, false).out;
        assert!(
            text.contains("3 leak alert(s) (most recent 2 shown)"),
            "{text}"
        );
        assert!(text.contains("secret=ALERT_NEWEST") && text.contains("location=body"));
        assert!(
            text.contains("remediation:  rotate at the provider"),
            "{text}"
        );
        assert!(!text.contains("ALERT_OLDEST"), "{text}");
    });
}

#[test]
fn alerts_on_a_fresh_home_is_an_empty_list_and_creates_nothing() {
    with_audit_home(|home| {
        assert_eq!(alerts(50, false, true).json(), serde_json::json!([]));
        assert!(alerts(50, false, false)
            .out
            .contains("No leak alerts found"));
        assert!(!home.join(".phantom/leak-alerts.jsonl").exists());
    });
}

#[cfg(unix)]
#[test]
fn alerts_refuses_a_symlinked_alert_file() {
    with_audit_home(|home| {
        let elsewhere = home.join("elsewhere.jsonl");
        std::fs::write(&elsewhere, alert_line("ALERT_ELSEWHERE", 100)).unwrap();
        std::fs::create_dir_all(home.join(".phantom")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".phantom/leak-alerts.jsonl")).unwrap();

        for json in [false, true] {
            let refusal = alerts(50, false, json).refused();
            assert!(
                refusal.contains("Failed to read the recorded alerts"),
                "{refusal}"
            );
            assert!(refusal.contains("leak-alerts.jsonl"), "{refusal}");
        }
    });
}

fn anomalies(name: Option<&str>, per_hour: Option<u64>, threshold: f64, json: bool) -> Ran {
    let thresholds = per_hour.map(|max| phantom_core::analytics::AuditThresholdConfig {
        max_accesses_per_hour: Some(max),
        max_consecutive_quiet_days: None,
        alert_on_anomaly_score: Some(threshold),
    });
    ran(|out, _| write_anomalies_once(name, thresholds.as_ref(), threshold, json, out))
}

#[test]
fn anomalies_lists_only_secrets_at_or_above_the_threshold() {
    with_events(|_| {
        // Threshold 0 admits every secret, highest score first.
        let all = anomalies(None, None, 0.0, true).json();
        let all = rows(&all);
        assert_eq!(all.len(), 2);
        let scores: Vec<f64> = all
            .iter()
            .filter_map(|r| r["anomaly_score"].as_f64())
            .collect();
        assert!(scores.windows(2).all(|w| w[0] >= w[1]), "{scores:?}");
        for field in [
            "alert",
            "reason",
            "accesses_last_hour",
            "max_quiet_gap_days",
        ] {
            assert!(!all[0][field].is_null(), "result lacks {field}: {}", all[0]);
        }

        let only = anomalies(Some(BETA), None, 0.0, true).json();
        assert_eq!(rows(&only).len(), 1);
        assert_eq!(only[0]["name"], BETA);

        // Three fetches and stores in the last hour exceed a ceiling of one.
        let loud = anomalies(Some(ALPHA), Some(1), 0.0, true).json();
        assert_eq!(loud[0]["accesses_last_hour"], 3);
        assert_eq!(loud[0]["alert"], true, "{loud}");
        let row = anomalies(Some(ALPHA), Some(1), 0.0, false).out;
        assert!(row.contains(ALPHA) && row.contains("per_hour=3"), "{row}");
        assert!(row.contains("[ALERT]"), "{row}");

        // Nothing here scores a full 1.0 without a ceiling.
        assert_eq!(
            anomalies(None, None, 1.0, true).json(),
            serde_json::json!([])
        );
        let quiet = anomalies(None, None, 1.0, false).out;
        assert!(
            quiet.contains("No secrets exceed threshold 1.00"),
            "{quiet}"
        );
    });
}

#[test]
fn anomalies_without_a_log_is_an_empty_list() {
    with_audit_home(|_| {
        assert_eq!(
            anomalies(None, None, 0.5, true).json(),
            serde_json::json!([])
        );
        let human = anomalies(None, None, 0.5, false).out;
        assert!(human.contains("No anomalies detected"), "{human}");
    });
}
