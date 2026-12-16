//! Behavior contract of `phantom expiry enforce` and
//! `phantom secrets-expiring-soon` as a CI pipeline or operator runs them.
//!
//! `expiry enforce` is a deployment gate: its exit status is the contract.
//! Both commands read names and lifecycle metadata only. Every fixture value
//! below is fake, planted only so the tests can prove it never appears in
//! stdout or stderr.

mod common;

use assert_cmd::Command;
use serde_json::Value;
use std::process::Output;
use tempfile::TempDir;

const VAULT_PASS: &str = "test-integration-passphrase-expiry-cli";
const DAY: u64 = 86_400;

const EXPIRED_VALUE: &str = "fake-expiry-cli-expired-value-1";
const SOON_VALUE: &str = "fake-expiry-cli-soon-value-2";
const LATER_VALUE: &str = "fake-expiry-cli-later-value-3";
const NO_TTL_VALUE: &str = "fake-expiry-cli-no-ttl-value-4";

fn phantom(dir: &TempDir) -> Command {
    let mut command = common::phantom(dir, VAULT_PASS);
    command.env("NO_COLOR", "1");
    command
}

fn run(dir: &TempDir, args: &[&str]) -> Output {
    let output = phantom(dir).args(args).output().unwrap();
    assert_value_free(&output);
    output
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout is not JSON ({error}): {}", stdout(output)))
}

fn assert_value_free(output: &Output) {
    for needle in [
        EXPIRED_VALUE,
        SOON_VALUE,
        LATER_VALUE,
        NO_TTL_VALUE,
        VAULT_PASS,
    ] {
        assert!(!stdout(output).contains(needle), "stdout leaked {needle}");
        assert!(!stderr(output).contains(needle), "stderr leaked {needle}");
    }
    for stream in [stdout(output), stderr(output)] {
        assert!(!contains_phantom_token(&stream), "a phm_ token leaked");
    }
}

/// Guidance text names the `phm_` prefix itself; a token is the prefix
/// followed by its hex body.
fn contains_phantom_token(text: &str) -> bool {
    text.match_indices("phm_").any(|(at, _)| {
        text[at + 4..]
            .chars()
            .take(16)
            .filter(char::is_ascii_hexdigit)
            .count()
            == 16
    })
}

fn open_vault(dir: &TempDir) -> phantom_vault::file::FileVault {
    let config =
        phantom_core::config::PhantomConfig::load(&dir.path().join(".phantom.toml")).unwrap();
    let encrypted = common::encrypted_file(dir, config.local_project_id());
    let base = encrypted.parent().unwrap().parent().unwrap();
    phantom_vault::file::FileVault::new(base, config.local_project_id(), VAULT_PASS.to_string())
        .unwrap()
}

/// An initialized project whose vault holds `secrets`, each with an optional
/// expiry offset in seconds from now (negative means already expired).
fn project(secrets: &[(&str, &str, Option<i64>)]) -> TempDir {
    use phantom_vault::VaultBackend;
    let dir = common::canonical_tempdir();
    phantom(&dir).args(["init", "--empty"]).assert().success();
    let vault = open_vault(&dir);
    let now = phantom_vault::metadata::now_secs();
    for (name, value, offset) in secrets {
        vault.store(name, value).unwrap();
        vault
            .set_metadata(
                name,
                phantom_vault::SecretMetadata {
                    created_at: Some(now - DAY),
                    expires_at: offset.map(|offset| now.saturating_add_signed(offset)),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    dir
}

/// Expired two days ago, expiring in ~2 days, ~30 days, and no TTL at all.
fn mixed_project() -> TempDir {
    project(&[
        ("LATER_KEY", LATER_VALUE, Some(30 * DAY as i64 + 3_600)),
        ("EXPIRED_KEY", EXPIRED_VALUE, Some(-2 * DAY as i64 - 3_600)),
        ("NO_TTL_KEY", NO_TTL_VALUE, None),
        ("SOON_KEY", SOON_VALUE, Some(2 * DAY as i64 + 3_600)),
    ])
}

fn names(entries: &Value) -> Vec<&str> {
    entries
        .as_array()
        .unwrap_or_else(|| panic!("expected an array: {entries}"))
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect()
}

#[test]
fn enforce_passes_when_nothing_is_expired() {
    let dir = project(&[
        ("SOON_KEY", SOON_VALUE, Some(2 * DAY as i64)),
        ("NO_TTL_KEY", NO_TTL_VALUE, None),
    ]);

    let output = run(&dir, &["expiry", "enforce"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("All 1 secret(s) with expiry are within TTL (1 with no expiry)"),
        "{}",
        stdout(&output)
    );

    let report = json_stdout(&run(&dir, &["expiry", "enforce", "--json"]));
    assert_eq!(report["pass"], true);
    assert_eq!(report["ok_count"], 1);
    assert_eq!(report["no_expiry_count"], 1);
    assert_eq!(report["expired"], serde_json::json!([]));
}

#[test]
fn enforce_fails_the_gate_and_names_each_expired_secret() {
    let dir = mixed_project();

    let output = run(&dir, &["expiry", "enforce"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stdout(&output).is_empty(),
        "a failing gate prints only on stderr"
    );
    let err = stderr(&output);
    assert!(err.contains("1 expired secret(s) detected"), "{err}");
    assert!(err.contains("EXPIRED_KEY"), "{err}");
    assert!(err.contains("2 day(s) overdue"), "{err}");
    for healthy in ["SOON_KEY", "LATER_KEY", "NO_TTL_KEY"] {
        assert!(
            !err.contains(healthy),
            "{healthy} is not a violation: {err}"
        );
    }

    // The JSON form carries the same verdict and the same exit status.
    let output = run(&dir, &["expiry", "enforce", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_stdout(&output);
    assert_eq!(report["pass"], false);
    assert_eq!(report["fail_closed"], false);
    assert_eq!(names(&report["expired"]), ["EXPIRED_KEY"]);
    assert_eq!(report["no_expiry_policy"], serde_json::json!([]));
    assert_eq!(report["ok_count"], 2);
    assert_eq!(report["no_expiry_count"], 1);
}

#[test]
fn fail_closed_treats_a_missing_expiry_policy_as_a_violation() {
    let dir = project(&[
        ("SOON_KEY", SOON_VALUE, Some(2 * DAY as i64)),
        ("NO_TTL_KEY", NO_TTL_VALUE, None),
    ]);

    let output = run(&dir, &["expiry", "enforce", "--fail-closed"]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains("--fail-closed: 1 secret(s) have no expiry policy set"),
        "{err}"
    );
    assert!(err.contains("NO_TTL_KEY"), "{err}");
    assert!(!err.contains("SOON_KEY"), "{err}");

    let output = run(&dir, &["expiry", "enforce", "--fail-closed", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_stdout(&output);
    assert_eq!(report["pass"], false);
    assert_eq!(report["fail_closed"], true);
    assert_eq!(names(&report["no_expiry_policy"]), ["NO_TTL_KEY"]);
    assert_eq!(report["no_expiry_policy"][0]["status"], "no_expiry_policy");
}

#[test]
fn enforce_on_an_uninitialized_directory_fails_instead_of_passing() {
    let dir = common::canonical_tempdir();
    let output = run(&dir, &["expiry", "enforce"]);
    assert!(
        !output.status.success(),
        "a gate must not pass without a project"
    );
    assert!(stdout(&output).is_empty());
}

#[test]
fn expiring_soon_lists_expired_and_in_window_secrets_most_urgent_first() {
    let dir = mixed_project();

    let output = run(&dir, &["secrets-expiring-soon", "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let entries = json_stdout(&output);
    // Default window is 7 days: the 30-day and no-TTL secrets stay out.
    assert_eq!(names(&entries), ["EXPIRED_KEY", "SOON_KEY"]);
    assert_eq!(entries[0]["expired"], true);
    assert_eq!(entries[0]["status"], "EXPIRED");
    assert_eq!(entries[0]["days_remaining"], -3);
    assert_eq!(entries[1]["expired"], false);
    assert_eq!(entries[1]["days_remaining"], 2);
    assert_eq!(entries[1]["status"], "2 days remaining");

    // A wider window pulls in the 30-day secret, still sorted by urgency.
    let entries = json_stdout(&run(
        &dir,
        &["secrets-expiring-soon", "--days", "31", "--json"],
    ));
    assert_eq!(names(&entries), ["EXPIRED_KEY", "SOON_KEY", "LATER_KEY"]);

    // `--days 0` reports already-expired secrets only.
    let entries = json_stdout(&run(
        &dir,
        &["secrets-expiring-soon", "--days", "0", "--json"],
    ));
    assert_eq!(names(&entries), ["EXPIRED_KEY"]);

    let output = run(&dir, &["secrets-expiring-soon"]);
    assert!(output.status.success());
    let out = stdout(&output);
    assert!(
        out.contains("2 secret(s) expiring within 7 day(s)"),
        "{out}"
    );
    assert!(out.find("EXPIRED_KEY").unwrap() < out.find("SOON_KEY").unwrap());
    assert!(!out.contains("LATER_KEY"), "{out}");
}

#[test]
fn expiring_soon_with_nothing_due_reports_an_empty_list() {
    let dir = project(&[("LATER_KEY", LATER_VALUE, Some(30 * DAY as i64))]);

    let entries = json_stdout(&run(&dir, &["secrets-expiring-soon", "--json"]));
    assert_eq!(entries, serde_json::json!([]));

    let output = run(&dir, &["secrets-expiring-soon", "--days", "3"]);
    assert!(output.status.success());
    assert!(
        stdout(&output).contains("No secrets expiring within 3 day(s)."),
        "{}",
        stdout(&output)
    );
}

#[test]
fn expiring_soon_rejects_sync_after_a_token_remap_before_any_effect() {
    let dir = mixed_project();
    let env_before = std::fs::read(dir.path().join(".env")).ok();

    let output = run(&dir, &["secrets-expiring-soon", "--auto-rotate", "--sync"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("--sync is not valid with the deprecated --auto-rotate"),
        "{}",
        stderr(&output)
    );
    assert_eq!(std::fs::read(dir.path().join(".env")).ok(), env_before);

    // `--sync` alone is a usage error: it only ever applied after a remap.
    let output = run(&dir, &["secrets-expiring-soon", "--sync"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn headless_expiry_set_writes_no_policy() {
    use phantom_vault::VaultBackend;
    let dir = project(&[("NO_TTL_KEY", NO_TTL_VALUE, None)]);
    let before = open_vault(&dir).get_metadata("NO_TTL_KEY").unwrap();

    let output = run(&dir, &["expiry", "set", "NO_TTL_KEY", "30"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("no expiry policy was written"),
        "{}",
        stderr(&output)
    );
    assert_eq!(open_vault(&dir).get_metadata("NO_TTL_KEY").unwrap(), before);

    // The enforce gate still sees no policy, so the refusal had no effect.
    let report = json_stdout(&run(&dir, &["expiry", "enforce", "--json"]));
    assert_eq!(report["no_expiry_count"], 1);
}
