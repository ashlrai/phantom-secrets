//! Behavior contracts for `phantom sync`: the value-blind `--dry-run` preview
//! against configured `[[sync]]` targets, and the gates a live sync must pass
//! before any vault plaintext read or provider call.
//!
//! Every invocation runs headless under a throwaway HOME with a file vault,
//! so the trusted-terminal gate and the preflight receipt are exercised at
//! the CLI boundary a script sees.
mod common;

use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const PASS: &str = "placeholder-sync-dry-run-passphrase";
const TOKEN_ENV: &str = "PHANTOM_TEST_SYNC_TOKEN_7c4d2f";

fn phantom(dir: &TempDir) -> assert_cmd::Command {
    let mut command = common::phantom(dir, PASS);
    command
        .env("NO_COLOR", "1")
        .env_remove("PHANTOM_AUDIT")
        // Ambient provider tokens must never leak into a test outcome.
        .env_remove("VERCEL_TOKEN")
        .env_remove("RAILWAY_TOKEN")
        .env_remove(TOKEN_ENV);
    command
}

fn init_project(dir: &TempDir) {
    fs::write(
        dir.path().join(".env"),
        concat!(
            "OPENAI_API_KEY=placeholder-openai-sync-dry-run\n",
            "STRIPE_SECRET_KEY=sk_live_placeholder-stripe-sync-dry-run\n",
            "NODE_ENV=development\n",
        ),
    )
    .unwrap();
    common::init_project(dir, PASS);
}

fn add_sync_target(dir: &TempDir, block: &str) {
    let path = dir.path().join(".phantom.toml");
    let config = fs::read_to_string(&path).unwrap();
    assert!(config.contains("sync = []"), "{config}");
    fs::write(&path, config.replace("sync = []", block)).unwrap();
}

fn dry_run_json(dir: &TempDir, args: &[&str]) -> Value {
    let output = phantom(dir)
        .args(["sync", "--dry-run", "--json"])
        .args(args)
        .output()
        .expect("run sync --dry-run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("stdout is not JSON: {e}\n{stdout}"))
}

#[test]
fn dry_run_reports_each_configured_target_without_calling_any_api() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\ntargets = [\"production\"]\n",
    );

    let report = dry_run_json(&dir, &[]);
    assert_eq!(report["mode"], "dry-run");
    assert_eq!(report["secret_count"], 2);
    assert_eq!(report["target_count"], 1);
    assert_eq!(report["would_call_platform_api"], false);
    let target = &report["targets"][0];
    assert_eq!(target["platform"], "vercel");
    assert_eq!(target["project_id"], "prj_demo");
    assert_eq!(target["token_env"], TOKEN_ENV);
    assert_eq!(target["token_present"], false);
    assert_eq!(target["environments"], serde_json::json!(["production"]));
    assert_eq!(
        target["selected_keys"],
        serde_json::json!(["OPENAI_API_KEY", "STRIPE_SECRET_KEY"])
    );
    assert_eq!(target["selected_count"], 2);
    assert_eq!(target["skipped_keys"], serde_json::json!([]));
    assert!(
        target["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == &format!("{TOKEN_ENV} is not set")),
        "{target}"
    );
    // A missing deployment credential is a blocking condition: preview exit 1.
    assert_eq!(report["exit_code"], 1);
}

#[test]
fn dry_run_only_filters_union_cli_and_config_patterns() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\nonly = [\"OPENAI_*\"]\n",
    );

    // The config filter alone selects one secret; the CLI --only is OR-ed in.
    let report = dry_run_json(&dir, &[]);
    let target = &report["targets"][0];
    assert_eq!(
        target["selected_keys"],
        serde_json::json!(["OPENAI_API_KEY"])
    );
    assert_eq!(
        target["skipped_keys"],
        serde_json::json!(["STRIPE_SECRET_KEY"])
    );

    let report = dry_run_json(&dir, &["--only", "STRIPE_*"]);
    let target = &report["targets"][0];
    assert_eq!(
        target["filters"],
        serde_json::json!(["STRIPE_*", "OPENAI_*"])
    );
    assert_eq!(
        target["selected_keys"],
        serde_json::json!(["OPENAI_API_KEY", "STRIPE_SECRET_KEY"])
    );
    assert_eq!(target["skipped_keys"], serde_json::json!([]));
}

#[test]
fn dry_run_surfaces_an_invalid_only_pattern_without_selecting_anything() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\n",
    );

    let report = dry_run_json(&dir, &["--only", "["]);
    let target = &report["targets"][0];
    let invalid = target["invalid_filters"].as_array().unwrap();
    assert_eq!(invalid.len(), 1);
    assert_eq!(invalid[0]["pattern"], "[");
    assert!(invalid[0]["error"].is_string());
    // An invalid glob never matches, so it cannot widen the selection.
    assert_eq!(target["selected_keys"], serde_json::json!([]));
    assert_eq!(report["exit_code"], 1);
}

#[test]
fn dry_run_exit_zero_needs_a_token_a_selection_and_a_passing_gate() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\n",
    );

    let assert = phantom(&dir)
        .env(TOKEN_ENV, "placeholder-deploy-token")
        .args(["sync", "--dry-run", "--json"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["exit_code"], 0);
    assert_eq!(report["live_gate_refusal"], Value::Null);
    assert_eq!(report["targets"][0]["token_present"], true);
    assert_eq!(report["targets"][0]["warnings"], serde_json::json!([]));
}

#[test]
fn json_without_dry_run_is_refused_before_any_config_or_vault_work() {
    let dir = common::canonical_tempdir();
    // Deliberately uninitialized: the refusal must come first.
    let output = phantom(&dir).args(["sync", "--json"]).assert().failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("`phantom sync --json` only works with a dry run"),
        "{stderr}"
    );
    assert!(stderr.contains("phantom sync --dry-run --json"), "{stderr}");
}

#[test]
fn live_sync_refuses_headlessly_before_plaintext_or_network() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\n",
    );

    let managed_before = fs::read(dir.path().join(".env")).unwrap();
    let output = phantom(&dir)
        .env(TOKEN_ENV, "placeholder-deploy-token")
        .args(["sync"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("cannot run headlessly"), "{stderr}");
    assert!(
        stderr.contains("No vault plaintext was read and no provider request was sent"),
        "{stderr}"
    );
    assert!(stderr.contains("--dry-run"), "{stderr}");
    // The managed dotenv is byte-identical: nothing was rewritten or fetched.
    assert_eq!(fs::read(dir.path().join(".env")).unwrap(), managed_before);
}

#[test]
fn live_sync_with_a_missing_credential_fails_at_preflight() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\n",
    );

    let output = phantom(&dir).args(["sync"]).assert().failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    let receipt = stderr
        .lines()
        .find_map(|line| line.strip_prefix("stage_receipt: "))
        .unwrap_or_else(|| panic!("no stage receipt in stderr:\n{stderr}"));
    let receipt: Value = serde_json::from_str(receipt).unwrap();
    assert_eq!(receipt["mode"], "live");
    assert_eq!(receipt["fully_succeeded"], false);
    let stages = receipt["targets"][0]["stages"].as_array().unwrap();
    assert!(stages
        .iter()
        .any(|stage| { stage["key"] == TOKEN_ENV && stage["status"] == "missing_credential" }));
    assert!(
        stderr.contains("preflight failed before vault plaintext access or provider network calls"),
        "{stderr}"
    );
    assert!(stderr.contains("phantom sync --dry-run"), "{stderr}");
}

#[test]
fn platform_filter_that_matches_no_configured_target_is_a_clean_refusal() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\n",
    );

    let output = phantom(&dir)
        .args(["sync", "--platform", "railway"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("No matching sync targets"), "{stderr}");
    assert!(stderr.contains("phantom sync --dry-run"), "{stderr}");
}

#[test]
fn live_sync_with_an_empty_vault_names_the_command_that_stores_a_secret() {
    let dir = common::canonical_tempdir();
    // `init --from .env` would import secrets; the vault must stay empty.
    phantom(&dir).args(["init", "--empty"]).assert().success();

    let output = phantom(&dir).args(["sync"]).assert().failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("No secrets in vault to sync"), "{stderr}");
    assert!(stderr.contains("phantom add <NAME>"), "{stderr}");
}

#[test]
fn platform_without_a_project_names_the_full_command() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    let output = phantom(&dir)
        .args(["sync", "--platform", "vercel"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("No project ID specified"), "{stderr}");
    assert!(
        stderr.contains("phantom sync --platform vercel --project <project-id>"),
        "{stderr}"
    );
}

#[test]
fn dry_run_with_a_blocked_target_names_the_fix_and_the_retry() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    add_sync_target(
        &dir,
        "[[sync]]\nplatform = \"vercel\"\ntoken_env = \"PHANTOM_TEST_SYNC_TOKEN_7c4d2f\"\nproject_id = \"prj_demo\"\n",
    );
    let output = phantom(&dir).args(["sync", "--dry-run"]).assert().failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("blocking target conditions"), "{stderr}");
    assert!(stderr.contains("blocked targets listed above"), "{stderr}");
    assert!(
        stderr.contains("rerun `phantom sync --dry-run`"),
        "{stderr}"
    );
}
