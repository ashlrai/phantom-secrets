//! Integration tests verifying:
//! 1. Stack traces are hidden by default (even under RUST_BACKTRACE=1) and shown under `--debug`.
//! 2. The 15 most likely user-visible CLI errors explain what happened, why, and the exact fix.

mod common;

use std::fs;
use tempfile::TempDir;

const VAULT_PASS: &str = "test-integration-passphrase-errmsg";

fn init_project(dir: &TempDir) {
    fs::write(
        dir.path().join(".env"),
        "OPENAI_API_KEY=fixture-value-for-errmsg-tests-0001\n",
    )
    .expect("write seed .env");
    common::init_project(dir, VAULT_PASS);
}

fn phantom(dir: &TempDir) -> assert_cmd::Command {
    let mut cmd = common::phantom(dir, VAULT_PASS);
    cmd.env("NO_COLOR", "1");
    cmd
}

// ── Stack traces: off by default, on under --debug ──────────────────────────

#[test]
fn errors_suppress_stack_traces_by_default_even_with_rust_backtrace() {
    let dir = common::canonical_tempdir();
    let output = phantom(&dir)
        .arg("list")
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "full")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("Error: No .phantom.toml found"), "{stderr}");
    assert!(
        !stderr.contains("Stack backtrace:") && !stderr.contains("std::backtrace"),
        "default error output leaked a stack trace: {stderr}"
    );
}

#[test]
fn debug_flag_includes_stack_trace_even_without_rust_backtrace_env() {
    let dir = common::canonical_tempdir();
    for args in [&["--debug", "list"][..], &["list", "--debug"][..]] {
        let output = phantom(&dir)
            .args(args)
            .env_remove("RUST_BACKTRACE")
            .env_remove("RUST_LIB_BACKTRACE")
            .assert()
            .failure();
        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            stderr.contains("Error: No .phantom.toml found"),
            "args={args:?}: {stderr}"
        );
        assert!(
            stderr.contains("Stack backtrace:"),
            "--debug did not include stack trace for {args:?}: {stderr}"
        );
    }
}

#[test]
fn debug_flag_does_not_leak_rust_lib_backtrace_into_exec_child() {
    let dir = common::canonical_tempdir();
    init_project(&dir);
    let output = phantom(&dir)
        .args([
            "--debug",
            "exec",
            "--",
            "sh",
            "-c",
            "printf 'val=%s' \"${RUST_LIB_BACKTRACE:-unset}\"",
        ])
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert_eq!(stdout, "val=unset", "child inherited RUST_LIB_BACKTRACE");
}

// ── 1. Missing .phantom.toml (uninitialized dir & subdirectory) ─────────────

#[test]
fn missing_config_is_actionable_across_commands_and_subdirectories() {
    let outside = common::canonical_tempdir();
    for args in [
        &["list"][..],
        &["exec", "--", "true"][..],
        &["sync"][..],
        &["validate"][..],
        &["remove", "OPENAI_API_KEY"][..],
        &["add", "OPENAI_API_KEY", "--dry-run"][..],
    ] {
        let output = phantom(&outside).args(args).assert().failure();
        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            stderr.contains("No .phantom.toml found")
                && stderr.contains("not initialized as a Phantom project")
                && stderr.contains("phantom init")
                && stderr.contains("phantom init --empty"),
            "args={args:?} missing actionable guidance: {stderr}"
        );
    }

    // Running from a subdirectory of an initialized project names `cd <root>`.
    let root = common::canonical_tempdir();
    init_project(&root);
    let nested = root.path().join("packages").join("web");
    fs::create_dir_all(&nested).unwrap();
    for args in [&["list"][..], &["exec", "--", "true"][..], &["sync"][..]] {
        let output = phantom(&root)
            .current_dir(&nested)
            .args(args)
            .assert()
            .failure();
        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            stderr.contains("Phantom commands run from the project root")
                && stderr.contains("cd ")
                && !stderr.contains("phantom init"),
            "args={args:?} in subdir gave wrong guidance: {stderr}"
        );
    }
}

// ── 2. Malformed or non-regular .phantom.toml ───────────────────────────────

#[test]
fn malformed_config_explains_why_and_names_fix() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".phantom.toml"), "[phantom\nversion = ").unwrap();

    let output = phantom(&dir).arg("list").assert().failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("Failed to load .phantom.toml"), "{stderr}");
    assert!(
        stderr.contains("refuses to guess project settings"),
        "{stderr}"
    );
    assert!(stderr.contains("git checkout -- .phantom.toml"), "{stderr}");
    assert!(stderr.contains("phantom doctor"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn symlinked_config_explains_why_and_names_fix() {
    let outside = common::canonical_tempdir();
    fs::write(outside.path().join("other.toml"), "").unwrap();
    let dir = common::canonical_tempdir();
    std::os::unix::fs::symlink(
        outside.path().join("other.toml"),
        dir.path().join(".phantom.toml"),
    )
    .unwrap();

    let output = phantom(&dir).arg("status").assert().failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("non-symlink file"), "{stderr}");
    assert!(stderr.contains("external files cannot control"), "{stderr}");
    assert!(stderr.contains("phantom init"), "{stderr}");
}

// ── 3. Wrong vault passphrase / decryption failure ──────────────────────────

#[test]
fn wrong_vault_passphrase_is_actionable() {
    let dir = common::canonical_tempdir();
    init_project(&dir);

    let output = phantom(&dir)
        .arg("list")
        .env("PHANTOM_VAULT_PASSPHRASE", "wrong-passphrase-for-test")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(stderr.contains("Decryption failed"), "{stderr}");
    assert!(stderr.contains("passphrase did not match"), "{stderr}");
    assert!(stderr.contains("PHANTOM_VAULT_PASSPHRASE"), "{stderr}");
    assert!(
        stderr.contains("unset PHANTOM_VAULT_PASSPHRASE"),
        "{stderr}"
    );
    assert!(stderr.contains("phantom doctor"), "{stderr}");
}

// ── 4. Missing .env during phantom init & init --dry-run ────────────────────

#[test]
fn init_missing_dotenv_names_from_and_empty_fixes() {
    let dir = common::canonical_tempdir();
    for args in [&["init"][..], &["init", "--dry-run"][..]] {
        let output = phantom(&dir).args(args).assert().failure();
        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(stderr.contains("No .env file found"), "{stderr}");
        assert!(
            stderr.contains("imports existing secrets from a dotenv file"),
            "{stderr}"
        );
        assert!(stderr.contains("phantom init --from <path>"), "{stderr}");
        assert!(stderr.contains("phantom init --empty"), "{stderr}");
    }
}

// ── 5. Missing .env in phantom why and phantom env ──────────────────────────

#[test]
fn why_and_env_missing_dotenv_name_fix_commands() {
    let dir = common::canonical_tempdir();

    let why_out = phantom(&dir)
        .args(["why", "OPENAI_API_KEY"])
        .assert()
        .failure();
    let why_err = String::from_utf8_lossy(&why_out.get_output().stderr);
    assert!(why_err.contains("No .env file found"), "{why_err}");
    assert!(
        why_err.contains("inspects the project's managed dotenv file"),
        "{why_err}"
    );
    assert!(why_err.contains("phantom init"), "{why_err}");
    assert!(why_err.contains("phantom status"), "{why_err}");

    let env_out = phantom(&dir).arg("env").assert().failure();
    let env_err = String::from_utf8_lossy(&env_out.get_output().stderr);
    assert!(env_err.contains("No .env file found"), "{env_err}");
    assert!(
        env_err.contains("generates a template from your project's dotenv file"),
        "{env_err}"
    );
    assert!(env_err.contains("phantom init"), "{env_err}");
    assert!(env_err.contains("phantom env"), "{env_err}");
}

// ── 6. Malformed .env (syntax error & duplicate key) ────────────────────────

#[test]
fn malformed_and_duplicate_dotenv_explain_why_and_name_check() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".env"), "BROKEN_LINE_WITHOUT_EQUALS\n").unwrap();
    let out = phantom(&dir).arg("init").assert().failure();
    let err = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(err.contains("malformed dotenv at line 1"), "{err}");
    assert!(err.contains("cannot corrupt or drop secrets"), "{err}");
    assert!(err.contains("phantom check"), "{err}");

    let dup_dir = common::canonical_tempdir();
    fs::write(
        dup_dir.path().join(".env"),
        "OPENAI_API_KEY=fixture-val-one-1234\nOPENAI_API_KEY=fixture-val-two-5678\n",
    )
    .unwrap();
    let dup_out = phantom(&dup_dir).arg("init").assert().failure();
    let dup_err = String::from_utf8_lossy(&dup_out.get_output().stderr);
    assert!(
        dup_err.contains("duplicate mapping 'OPENAI_API_KEY'"),
        "{dup_err}"
    );
    assert!(
        dup_err.contains("Duplicate keys are ambiguous"),
        "{dup_err}"
    );
    assert!(dup_err.contains("phantom check"), "{dup_err}");
}

// ── 7. Secret not found in vault ────────────────────────────────────────────

#[test]
fn missing_secret_in_vault_names_list_and_add() {
    let dir = common::canonical_tempdir();
    init_project(&dir);

    let out = phantom(&dir)
        .args(["expiry", "set", "NO_SUCH_KEY", "30"])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(
        err.contains("Secret 'NO_SUCH_KEY' not found in vault"),
        "{err}"
    );
    assert!(err.contains("case-sensitive"), "{err}");
    assert!(err.contains("phantom list"), "{err}");
    assert!(err.contains("phantom add NO_SUCH_KEY"), "{err}");

    let rot_out = phantom(&dir)
        .args(["expiry", "rotate", "NO_SUCH_KEY"])
        .assert()
        .failure();
    let rot_err = String::from_utf8_lossy(&rot_out.get_output().stderr);
    assert!(
        rot_err.contains("Secret 'NO_SUCH_KEY' not found in vault"),
        "{rot_err}"
    );
    assert!(rot_err.contains("phantom list"), "{rot_err}");
    assert!(rot_err.contains("phantom add NO_SUCH_KEY"), "{rot_err}");
}

// ── 8. Invalid secret name (value-blind) ────────────────────────────────────

#[test]
fn invalid_secret_name_explains_env_var_rules_without_echoing_input() {
    let dir = common::canonical_tempdir();
    init_project(&dir);

    let out = phantom(&dir)
        .args(["add", "123-BAD-NAME"])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(err.contains("Invalid secret name"), "{err}");
    assert!(err.contains("shell environment variables"), "{err}");
    assert!(err.contains("phantom add OPENAI_API_KEY"), "{err}");
    assert!(
        !err.contains("123-BAD-NAME"),
        "invalid secret name must stay value-blind: {err}"
    );
}

// ── 9 & 10. Empty value & wrong input channel in phantom add ────────────────

#[test]
fn add_empty_stdin_non_tty_and_positional_value_are_actionable() {
    let dir = common::canonical_tempdir();
    init_project(&dir);

    // Empty stdin value
    let empty_out = phantom(&dir)
        .args(["add", "NEW_KEY", "--stdin"])
        .write_stdin("\n")
        .assert()
        .failure();
    let empty_err = String::from_utf8_lossy(&empty_out.get_output().stderr);
    assert!(
        empty_err.contains("Received empty value on stdin"),
        "{empty_err}"
    );
    assert!(empty_err.contains("break downstream auth"), "{empty_err}");
    assert!(
        empty_err.contains("phantom add <NAME> --stdin"),
        "{empty_err}"
    );
    assert!(
        empty_err.contains("phantom add <NAME> --generate"),
        "{empty_err}"
    );

    // Non-TTY without --stdin
    let nontty_out = phantom(&dir)
        .args(["add", "NEW_KEY"])
        .write_stdin("ignored\n")
        .assert()
        .failure();
    let nontty_err = String::from_utf8_lossy(&nontty_out.get_output().stderr);
    assert!(
        nontty_err.starts_with("Error: stdin is not a terminal"),
        "{nontty_err}"
    );
    assert!(
        nontty_err.contains("cannot open a hidden interactive prompt"),
        "{nontty_err}"
    );
    assert!(
        nontty_err.contains("phantom add <NAME> --stdin"),
        "{nontty_err}"
    );
    assert!(
        nontty_err.contains("phantom add <NAME> --generate"),
        "{nontty_err}"
    );

    // Positional secret value in argv (never leaks the value!)
    let canary = "synthetic-argv-canary-9911";
    let pos_out = phantom(&dir)
        .args(["add", "NEW_KEY", canary])
        .assert()
        .failure();
    let pos_err = String::from_utf8_lossy(&pos_out.get_output().stderr);
    assert!(
        pos_err.contains("Positional secret values are disabled"),
        "{pos_err}"
    );
    assert!(pos_err.contains("process inspection"), "{pos_err}");
    assert!(pos_err.contains("phantom add NEW_KEY"), "{pos_err}");
    assert!(pos_err.contains("phantom add NEW_KEY --stdin"), "{pos_err}");
    assert!(!pos_err.contains(canary), "secret value leaked: {pos_err}");
}

// ── 11. phantom reveal refusals ─────────────────────────────────────────────

#[test]
fn reveal_headless_and_yes_refusals_are_actionable() {
    let dir = common::canonical_tempdir();
    init_project(&dir);

    let headless = phantom(&dir)
        .args(["reveal", "OPENAI_API_KEY"])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&headless.get_output().stderr);
    assert!(
        err.contains("Refusing to reveal a secret without attached stdin and stderr terminals"),
        "{err}"
    );
    assert!(err.contains("interactive typed confirmation"), "{err}");
    assert!(err.contains("phantom reveal OPENAI_API_KEY"), "{err}");
    assert!(err.contains("phantom exec -- <command>"), "{err}");

    let legacy_yes = phantom(&dir)
        .args(["reveal", "OPENAI_API_KEY", "--yes"])
        .assert()
        .failure();
    let yes_err = String::from_utf8_lossy(&legacy_yes.get_output().stderr);
    assert!(
        yes_err.contains("--yes is no longer supported"),
        "{yes_err}"
    );
    assert!(
        yes_err.contains("phantom reveal OPENAI_API_KEY"),
        "{yes_err}"
    );
}

// ── 12. phantom exec child launch failures ──────────────────────────────────

#[test]
fn exec_missing_binary_and_refs_only_are_actionable() {
    let dir = common::canonical_tempdir();
    init_project(&dir);

    let missing_cmd = phantom(&dir)
        .args(["exec", "--", "phantom-nonexistent-binary-xyz-999"])
        .assert()
        .code(127);
    let err = String::from_utf8_lossy(&missing_cmd.get_output().stderr);
    assert!(err.contains("Command not found"), "{err}");
    assert!(err.contains("without a shell"), "{err}");
    assert!(err.contains("phantom exec -- /path/to/cmd"), "{err}");
    assert!(err.contains("phantom exec -- sh -c"), "{err}");

    let refs = phantom(&dir)
        .args(["exec", "--refs-only", "--", "true"])
        .assert()
        .failure();
    let refs_err = String::from_utf8_lossy(&refs.get_output().stderr);
    assert!(
        refs_err.contains("--refs-only needs at least one NAME=secret://NAME"),
        "{refs_err}"
    );
    assert!(refs_err.contains("ignores .env tokens"), "{refs_err}");
    assert!(
        refs_err.contains("OPENAI_API_KEY=secret://OPENAI_API_KEY phantom exec --refs-only"),
        "{refs_err}"
    );
}

// ── 13. phantom sync & pull failures ────────────────────────────────────────

#[test]
fn sync_and_pull_errors_explain_what_why_and_fix() {
    // Empty vault
    let empty = common::canonical_tempdir();
    phantom(&empty).args(["init", "--empty"]).assert().success();
    let empty_sync = phantom(&empty).arg("sync").assert().failure();
    let err = String::from_utf8_lossy(&empty_sync.get_output().stderr);
    assert!(err.contains("No secrets in vault to sync"), "{err}");
    assert!(err.contains("vault is currently empty"), "{err}");
    assert!(err.contains("phantom init"), "{err}");
    assert!(err.contains("phantom add <NAME>"), "{err}");

    // Populated vault: unknown platform, missing --project, live preflight missing token
    let dir = common::canonical_tempdir();
    init_project(&dir);

    let bad_plat = phantom(&dir)
        .args(["sync", "--platform", "heroku"])
        .assert()
        .failure();
    let bp_err = String::from_utf8_lossy(&bad_plat.get_output().stderr);
    assert!(bp_err.contains("Unknown --platform 'heroku'"), "{bp_err}");
    assert!(bp_err.contains("vercel and railway"), "{bp_err}");
    assert!(
        bp_err.contains("phantom sync --platform vercel --project <project-id>"),
        "{bp_err}"
    );

    let no_proj = phantom(&dir)
        .args(["sync", "--platform", "vercel"])
        .assert()
        .failure();
    let np_err = String::from_utf8_lossy(&no_proj.get_output().stderr);
    assert!(np_err.contains("No project ID specified"), "{np_err}");
    assert!(
        np_err.contains("phantom sync --platform vercel --project <project-id>"),
        "{np_err}"
    );

    let preflight = phantom(&dir)
        .args(["sync", "--platform", "vercel", "--project", "prj_test"])
        .env_remove("VERCEL_TOKEN")
        .assert()
        .failure();
    let pf_err = String::from_utf8_lossy(&preflight.get_output().stderr);
    assert!(
        pf_err.contains("missing deployment credential env var(s): VERCEL_TOKEN"),
        "{pf_err}"
    );
    assert!(pf_err.contains("export VERCEL_TOKEN=<token>"), "{pf_err}");
    assert!(pf_err.contains("phantom sync --dry-run"), "{pf_err}");

    // Configured [[sync]] for vercel, filtered with --platform railway
    let cfg_path = dir.path().join(".phantom.toml");
    let mut cfg = fs::read_to_string(&cfg_path)
        .unwrap()
        .replace("sync = []\r\n", "")
        .replace("sync = []\n", "");
    cfg.push_str(
        "\n[[sync]]\nplatform = \"vercel\"\ntoken_env = \"VERCEL_TOKEN\"\nproject_id = \"prj_1\"\n",
    );
    fs::write(&cfg_path, cfg).unwrap();

    let no_match = phantom(&dir)
        .args(["sync", "--platform", "railway"])
        .assert()
        .failure();
    let nm_err = String::from_utf8_lossy(&no_match.get_output().stderr);
    assert!(
        nm_err.contains("No matching sync targets for `--platform railway`"),
        "{nm_err}"
    );
    assert!(
        nm_err.contains("configures sync targets for: vercel"),
        "{nm_err}"
    );
    assert!(nm_err.contains("Run `phantom sync`"), "{nm_err}");

    // Pull with unknown --from
    let pull_bad = phantom(&dir)
        .args(["pull", "--from", "heroku", "--project", "prj_1"])
        .assert()
        .failure();
    let pb_err = String::from_utf8_lossy(&pull_bad.get_output().stderr);
    assert!(pb_err.contains("Unknown --from 'heroku'"), "{pb_err}");
    assert!(
        pb_err.contains("phantom pull --from vercel --project <project-id>"),
        "{pb_err}"
    );
}

// ── 14. phantom wrap / unwrap missing package.json ──────────────────────────

#[test]
fn wrap_and_unwrap_missing_package_json_are_actionable() {
    let dir = common::canonical_tempdir();

    let wrap = phantom(&dir).arg("wrap").assert().failure();
    let wrap_err = String::from_utf8_lossy(&wrap.get_output().stderr);
    assert!(wrap_err.contains("No package.json found"), "{wrap_err}");
    assert!(
        wrap_err.contains("only rewrites Node.js package.json scripts"),
        "{wrap_err}"
    );
    assert!(wrap_err.contains("phantom exec -- <command>"), "{wrap_err}");

    let unwrap = phantom(&dir).arg("unwrap").assert().failure();
    let unwrap_err = String::from_utf8_lossy(&unwrap.get_output().stderr);
    assert!(unwrap_err.contains("No package.json found"), "{unwrap_err}");
    assert!(
        unwrap_err.contains("only restores wrapped Node.js package.json scripts"),
        "{unwrap_err}"
    );
    assert!(unwrap_err.contains("phantom unwrap"), "{unwrap_err}");
}

// ── 15. phantom env existing output refusal ─────────────────────────────────

#[test]
fn env_existing_output_refusal_is_actionable() {
    let dir = common::canonical_tempdir();
    fs::write(dir.path().join(".env"), "APP_MODE=dev\n").unwrap();
    fs::write(dir.path().join(".env.example"), "APP_MODE=dev\n").unwrap();

    let out = phantom(&dir).arg("env").assert().failure();
    let err = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(
        err.contains("Refusing to overwrite existing output"),
        "{err}"
    );
    assert!(err.contains("avoid losing local edits"), "{err}");
    assert!(
        err.contains("phantom env --output .env.example.new"),
        "{err}"
    );
}
