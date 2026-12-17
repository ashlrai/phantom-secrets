//! Behavior contracts for the everyday `phantom audit` readers: `show`
//! (filters and window), `stats` (per-secret counts), `export` (csv/json and
//! its argument validation) and `path`. Every run uses a throwaway HOME and
//! only secret *names* are ever written to the log.

mod common;

use assert_cmd::Command;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Append `events` (op, name) to the signed audit log under `home`.
fn write_events(home: &std::path::Path, events: &[(&str, Option<&str>)]) {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev_home = std::env::var("HOME").ok();
    let prev_audit = std::env::var("PHANTOM_AUDIT").ok();
    unsafe {
        std::env::set_var("HOME", home);
        std::env::set_var("PHANTOM_AUDIT", "1");
    }
    for (op, name) in events {
        phantom_core::audit::log_result(op, *name).expect("write audit event");
    }
    unsafe {
        match prev_home {
            Some(p) => std::env::set_var("HOME", p),
            None => std::env::remove_var("HOME"),
        }
        match prev_audit {
            Some(p) => std::env::set_var("PHANTOM_AUDIT", p),
            None => std::env::remove_var("PHANTOM_AUDIT"),
        }
    }
}

fn phantom(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::cargo_bin("phantom")
        .expect("binary not found")
        .current_dir(home)
        .env("HOME", home)
        .env_remove("PHANTOM_AUDIT")
        .args(args)
        .output()
        .expect("run phantom")
}

fn lines(out: &std::process::Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .unwrap_or_else(|e| panic!("not JSON ({e}): {l}"))
        })
        // The HMAC chain header ({"hmac_chain_started_at", "key_id"}) is not an event.
        .filter(|v| v.get("op").is_some())
        .collect()
}

fn seeded() -> tempfile::TempDir {
    let tmp = common::canonical_tempdir();
    write_events(
        tmp.path(),
        &[
            ("vault.store", Some("ALPHA_KEY")),
            ("vault.retrieve", Some("ALPHA_KEY")),
            ("vault.retrieve", Some("ALPHA_KEY")),
            ("vault.store", Some("BETA_KEY")),
            ("vault.delete", Some("BETA_KEY")),
        ],
    );
    tmp
}

#[test]
fn show_json_filters_by_op_and_name_and_keeps_chronological_order() {
    let tmp = seeded();

    let all = phantom(tmp.path(), &["audit", "show", "--json"]);
    assert!(all.status.success());
    assert_eq!(lines(&all).len(), 5);

    let by_op = phantom(
        tmp.path(),
        &["audit", "show", "--json", "--op", "vault.store"],
    );
    let events = lines(&by_op);
    let names: Vec<_> = events.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["ALPHA_KEY", "BETA_KEY"]);

    let by_name = phantom(
        tmp.path(),
        &["audit", "show", "--json", "--name", "BETA_KEY"],
    );
    let ops: Vec<_> = lines(&by_name)
        .iter()
        .map(|e| e["op"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ops, ["vault.store", "vault.delete"]);
}

#[test]
fn show_last_keeps_the_newest_events_in_original_order() {
    let tmp = seeded();
    let out = phantom(tmp.path(), &["audit", "show", "--json", "--last", "2"]);
    let events = lines(&out);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["op"], "vault.store");
    assert_eq!(events[0]["name"], "BETA_KEY");
    assert_eq!(events[1]["op"], "vault.delete");
}

#[test]
fn show_with_no_match_keeps_stdout_machine_readable() {
    let tmp = seeded();
    let out = phantom(
        tmp.path(),
        &["audit", "show", "--json", "--name", "MISSING_KEY"],
    );
    assert!(out.status.success());
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
    assert!(String::from_utf8_lossy(&out.stderr).contains("No matching audit events"));

    // Human mode prints the same hint on stdout instead.
    let human = phantom(tmp.path(), &["audit", "show", "--name", "MISSING_KEY"]);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("No matching audit events"));
}

#[test]
fn show_on_a_fresh_home_says_how_to_start_logging() {
    let tmp = common::canonical_tempdir();
    let out = phantom(tmp.path(), &["audit", "show", "--json"]);
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("PHANTOM_AUDIT=1"));
}

#[test]
fn leaked_secrets_flag_overrides_op_and_shows_only_response_leaks() {
    let tmp = common::canonical_tempdir();
    write_events(
        tmp.path(),
        &[
            ("vault.store", Some("ALPHA_KEY")),
            ("proxy.response_leak", Some("ALPHA_KEY")),
        ],
    );
    let out = phantom(
        tmp.path(),
        &[
            "audit",
            "show",
            "--json",
            "--leaked-secrets",
            "--op",
            "vault.store",
        ],
    );
    let events = lines(&out);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["op"], "proxy.response_leak");
}

#[test]
fn stats_json_counts_per_secret_and_top_limits_rows() {
    let tmp = seeded();
    let out = phantom(tmp.path(), &["audit", "stats", "--json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["total_events"], 5);
    assert_eq!(v["secret_events"], 5);
    let secrets = v["secrets"].as_array().unwrap();
    assert_eq!(secrets.len(), 2);
    let alpha = secrets.iter().find(|s| s["name"] == "ALPHA_KEY").unwrap();
    assert_eq!(alpha["total"], 3);
    assert_eq!(alpha["stores"], 1);
    assert_eq!(alpha["retrieves"], 2);
    assert_eq!(alpha["deletes"], 0);

    let top = phantom(tmp.path(), &["audit", "stats", "--json", "--top", "1"]);
    let v: serde_json::Value = serde_json::from_slice(&top.stdout).unwrap();
    let rows = v["secrets"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "ALPHA_KEY", "top-1 is the most accessed");
    assert_eq!(v["total_events"], 5, "--top limits rows, not the totals");
}

#[test]
fn stats_table_lists_each_secret_without_values() {
    let tmp = seeded();
    let out = phantom(tmp.path(), &["audit", "stats"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("5 total events"), "{stdout}");
    assert!(
        stdout.contains("ALPHA_KEY") && stdout.contains("BETA_KEY"),
        "{stdout}"
    );
}

#[test]
fn export_csv_has_a_header_and_one_row_per_event() {
    let tmp = seeded();
    let out = phantom(
        tmp.path(),
        &["audit", "export", "--format", "csv", "--period", "all"],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let rows: Vec<_> = stdout.lines().collect();
    assert_eq!(rows[0], "ts,datetime,op,name,process");
    assert_eq!(rows.len(), 6, "{stdout}");
    assert!(rows[1..].iter().all(|r| r.split(',').count() >= 5));
}

#[test]
fn export_json_is_an_array_and_empty_periods_stay_valid_json() {
    let tmp = seeded();
    let out = phantom(tmp.path(), &["audit", "export", "--period", "7d"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 5);
    assert_eq!(v[0]["name"], "ALPHA_KEY");

    let fresh = common::canonical_tempdir();
    let out = phantom(fresh.path(), &["audit", "export"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[]");
}

#[test]
fn export_rejects_unknown_period_and_format_with_the_valid_choices() {
    let tmp = seeded();
    let period = phantom(tmp.path(), &["audit", "export", "--period", "1y"]);
    assert!(!period.status.success());
    assert!(String::from_utf8_lossy(&period.stderr).contains("7d, 30d, or all"));

    let format = phantom(tmp.path(), &["audit", "export", "--format", "xml"]);
    assert!(!format.status.success());
    assert!(String::from_utf8_lossy(&format.stderr).contains("csv or json"));
}

#[test]
fn path_json_reports_the_log_location_under_home() {
    let tmp = common::canonical_tempdir();
    let human = phantom(tmp.path(), &["audit", "path"]);
    let printed = String::from_utf8_lossy(&human.stdout).trim().to_string();
    assert!(
        // Path::ends_with compares components, so Windows' backslashes match too.
        std::path::Path::new(&printed).ends_with(".phantom/audit.log"),
        "unexpected path: {printed}"
    );

    let json = phantom(tmp.path(), &["audit", "path", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v["path"], printed.as_str());
}
