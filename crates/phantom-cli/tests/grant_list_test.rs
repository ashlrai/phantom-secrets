mod common;

use assert_cmd::Command;
use phantom_core::config::PhantomConfig;
use phantom_core::rotation_provider::RotationProviderConfig;
use tempfile::TempDir;

const VAULT_PASS: &str = "grant-list-contract-test-passphrase";

fn command(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("phantom").unwrap();
    cmd.current_dir(dir.path())
        .env("PHANTOM_VAULT_PASSPHRASE", VAULT_PASS)
        .env("HOME", dir.path())
        .env_remove("PHANTOM_AUDIT");
    cmd
}

fn initialized(dir: &TempDir) {
    command(dir).args(["init", "--empty"]).assert().success();
}

fn configure_grants(dir: &TempDir, grants: &[(&str, &str)]) {
    let path = dir.path().join(".phantom.toml");
    let mut config = PhantomConfig::load(&path).unwrap();
    for (secret, provider) in grants {
        config
            .phantom
            .secrets
            .entry((*secret).to_string())
            .or_default()
            .rotation_provider = Some(RotationProviderConfig {
            provider: (*provider).to_string(),
            ..RotationProviderConfig::default()
        });
    }
    config.save(&path).unwrap();
}

#[test]
fn list_requires_an_initialized_project() {
    let dir = common::canonical_tempdir();
    let output = command(&dir).args(["grant", "list"]).output().unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("phantom init"), "stderr={stderr}");
}

#[test]
fn list_empty_names_the_guidance_and_no_values() {
    let dir = common::canonical_tempdir();
    initialized(&dir);

    let output = command(&dir).args(["grant", "list"]).output().unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No grants configured"), "stdout={stdout}");
    // The guidance points operators at the trusted-terminal store path.
    assert!(stdout.contains("phantom add <NAME>"), "stdout={stdout}");
}

#[test]
fn list_empty_json_is_an_empty_array() {
    let dir = common::canonical_tempdir();
    initialized(&dir);

    let output = command(&dir)
        .args(["grant", "list", "--json"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body, serde_json::json!([]));
}

#[test]
fn list_rows_show_secret_provider_and_state_names_only() {
    let dir = common::canonical_tempdir();
    initialized(&dir);
    configure_grants(
        &dir,
        &[("GITHUB_TOKEN", "github"), ("STRIPE_KEY", "stripe")],
    );

    let output = command(&dir).args(["grant", "list"]).output().unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Grants"), "stdout={stdout}");
    // BTreeMap secret order: GITHUB_TOKEN before STRIPE_KEY.
    let github = stdout.find("GITHUB_TOKEN").unwrap();
    let stripe = stdout.find("STRIPE_KEY").unwrap();
    assert!(github < stripe, "stdout={stdout}");
    assert!(stdout.contains("provider=github"), "stdout={stdout}");
    assert!(stdout.contains("provider=stripe"), "stdout={stdout}");
    // A scheduling-only provider reports its state, never a value.
    assert!(stdout.contains("state=manual"), "stdout={stdout}");
    assert!(stdout.contains("state=active"), "stdout={stdout}");
}

#[test]
fn list_json_rows_carry_names_state_and_no_unknown_fields() {
    let dir = common::canonical_tempdir();
    initialized(&dir);
    configure_grants(&dir, &[("GITHUB_TOKEN", "github")]);

    let output = command(&dir)
        .args(["grant", "list", "--json"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = body.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["secret"], "GITHUB_TOKEN");
    assert_eq!(rows[0]["provider"], "github");
    assert_eq!(rows[0]["state"], "active");
    // expires_at is absent until a renewal timestamp is recorded.
    let mut keys: Vec<_> = rows[0].as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["provider", "secret", "state"]);
}
