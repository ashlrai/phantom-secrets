//! Public contracts of the commands that refuse or guard before they act:
//! `watch`, `login`, `logout` and `mcp-approve`.
//!
//! Each test drives the real binary headlessly (no terminal, so the trusted-terminal
//! gates apply) and pins what a user or agent sees: the exit status, a stderr
//! message that names the next step, an untouched project tree, and no leaked
//! value.
mod common;

use std::fs;
use std::time::Duration;
use tempfile::TempDir;

const VAULT_PASS: &str = "placeholder-watch-login-approve-passphrase";
const SEED_VALUE: &str = "placeholder-seed-value-for-watch";

fn phantom(dir: &TempDir) -> assert_cmd::Command {
    let mut cmd = common::phantom(dir, VAULT_PASS);
    cmd.env("NO_COLOR", "1")
        .env_remove("PHANTOM_AUDIT")
        .timeout(Duration::from_secs(20));
    cmd
}

/// Run a failing invocation and return (stdout, stderr) after checking that
/// it exited non-zero and never echoed the seeded value.
fn fails(cmd: &mut assert_cmd::Command) -> (String, String) {
    let out = cmd.output().expect("run phantom");
    assert!(!out.status.success(), "expected a non-zero exit");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!stdout.contains(SEED_VALUE) && !stderr.contains(SEED_VALUE));
    (stdout, stderr)
}

fn snapshot(dir: &TempDir) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read(&path).unwrap_or_default())
        })
        .collect();
    files.sort();
    files
}

#[test]
fn watch_refuses_auto_modes_before_touching_the_project() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".env"), format!("API_KEY={SEED_VALUE}\n")).unwrap();
    let before = snapshot(&dir);

    let (_, stderr) = fails(phantom(&dir).args(["watch", "--auto"]));
    assert!(stderr.contains("--auto is disabled"), "stderr: {stderr}");
    assert!(
        stderr.contains("phantom init"),
        "names the next step: {stderr}"
    );

    let (_, stderr) = fails(phantom(&dir).args(["watch", "--auto-rotate"]));
    assert!(
        stderr.contains("--auto-rotate is deprecated"),
        "stderr: {stderr}"
    );

    assert_eq!(snapshot(&dir), before, "a refused watch must not write");
}

#[test]
fn watch_in_an_uninitialized_project_points_at_init() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".env"), format!("API_KEY={SEED_VALUE}\n")).unwrap();
    let before = snapshot(&dir);

    let (_, stderr) = fails(phantom(&dir).arg("watch"));
    assert!(stderr.contains("Not initialized"), "stderr: {stderr}");
    assert!(stderr.contains("phantom init"), "stderr: {stderr}");
    assert_eq!(snapshot(&dir), before);
}

#[test]
fn watch_without_any_dotenv_says_so_instead_of_idling() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".env"), format!("API_KEY={SEED_VALUE}\n")).unwrap();
    common::init_project(&dir, VAULT_PASS);
    // `init` rewrites .env in place; removing it leaves a configured project
    // with nothing to watch.
    fs::remove_file(dir.path().join(".env")).unwrap();

    let (_, stderr) = fails(phantom(&dir).arg("watch"));
    assert!(
        stderr.contains("No managed or conventional dotenv files"),
        "stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn watch_refuses_a_symlinked_dotenv_instead_of_following_it() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".env"), format!("API_KEY={SEED_VALUE}\n")).unwrap();
    common::init_project(&dir, VAULT_PASS);
    fs::remove_file(dir.path().join(".env")).unwrap();
    let target = dir.path().join("elsewhere.txt");
    fs::write(&target, "NOT_A_SECRET=1\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(".env")).unwrap();

    let (_, stderr) = fails(phantom(&dir).arg("watch"));
    assert!(
        stderr.contains("not a regular, non-symlink file"),
        "stderr: {stderr}"
    );
}

#[test]
fn login_and_logout_refuse_headless_without_side_effects() {
    let dir = common::canonical_tempdir();
    let before = snapshot(&dir);

    let (_, stderr) = fails(phantom(&dir).arg("login"));
    assert!(stderr.contains("cannot run headlessly"), "stderr: {stderr}");
    assert!(
        stderr.contains("no network request was sent"),
        "stderr: {stderr}"
    );

    let (_, stderr) = fails(phantom(&dir).arg("logout"));
    assert!(stderr.contains("cannot run headlessly"), "stderr: {stderr}");
    assert!(
        stderr.contains("keychain was not read or changed"),
        "stderr: {stderr}"
    );

    assert_eq!(snapshot(&dir), before);
}

#[test]
fn mcp_approve_needs_a_nonce_and_a_terminal() {
    let dir = common::canonical_tempdir();

    let (_, stderr) = fails(phantom(&dir).args(["mcp-approve", "   "]));
    assert!(
        stderr.contains("Usage: phantom mcp-approve"),
        "stderr: {stderr}"
    );

    let (stdout, stderr) = fails(phantom(&dir).args(["mcp-approve", "nonce-from-agent"]));
    assert!(stderr.contains("Approval refused"), "stderr: {stderr}");
    assert!(stderr.contains("interactive terminal"), "stderr: {stderr}");
    assert!(
        stdout.is_empty(),
        "a refusal must not print an approval: {stdout}"
    );
}
