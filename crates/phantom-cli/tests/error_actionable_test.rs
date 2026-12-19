//! Failure messages a user is likely to hit must say what happened and the
//! exact command to run next. Each case runs the real binary and checks stderr.

mod common;

fn stderr_of(dir: &tempfile::TempDir, args: &[&str]) -> String {
    let output = common::phantom(dir, "test-integration-passphrase-errmsg")
        .env("NO_COLOR", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const CANARY: &str = "sk-FAKE-errmsg-canary-7f3a9c1e5b";

fn assert_actionable(args: &[&str], needles: &[&str], init: bool) {
    let dir = common::canonical_tempdir();
    if init {
        // A secret-shaped line is required: `phantom init` exits 0 but writes
        // no config when every dotenv value is already public.
        std::fs::write(
            dir.path().join(".env"),
            format!("OPENAI_API_KEY={CANARY}\nPORT=3000\n"),
        )
        .unwrap();
        common::init_project(&dir, "test-integration-passphrase-errmsg");
    }
    let stderr = stderr_of(&dir, args);
    for needle in needles {
        assert!(
            stderr.contains(needle),
            "{args:?} missing {needle:?}: {stderr}"
        );
    }
    assert!(!stderr.contains("stack backtrace"), "{args:?}: {stderr}");
}

#[test]
fn rotate_shadow_without_name_names_the_full_command() {
    assert_actionable(
        &["rotate", "--shadow"],
        &["phantom rotate --shadow --name <NAME>", "phantom list"],
        false,
    );
}

#[test]
fn rotate_provider_without_name_names_the_full_command() {
    assert_actionable(
        &["rotate", "--provider", "openai"],
        &["phantom rotate --provider <PROVIDER> --name <NAME>"],
        false,
    );
}

#[test]
fn import_from_with_passphrase_file_explains_the_conflict() {
    assert_actionable(
        &["import", "--from", "env", "x.env", "--passphrase-file", "p"],
        &[
            "Drop --passphrase-file",
            "phantom import <FILE> --passphrase-file",
        ],
        false,
    );
}

#[test]
fn unwrap_without_package_json_says_where_to_run_it() {
    assert_actionable(
        &["unwrap"],
        &["No package.json found", "cd to the project root"],
        false,
    );
}

/// In a bare directory, `phantom env` and `phantom why` are the first errors
/// a new user sees; they must name the setup command.
#[test]
fn env_and_why_without_dotenv_name_the_setup_command() {
    for args in [&["env"][..], &["why", "OPENAI_API_KEY"][..]] {
        assert_actionable(args, &["No .env file found", "phantom init --empty"], false);
    }
}

/// `phantom check --log` on a missing file must name the path check and the
/// exact retry, not just "could not scan".
#[test]
fn check_log_on_a_missing_file_names_the_path_and_retry() {
    assert_actionable(
        &["check", "--log", "missing.log"],
        &[
            "Could not scan agent log",
            "readable regular file",
            "phantom check --log <PATH>",
        ],
        false,
    );
}

/// `phantom audit export-range` rejects an unknown format with the flag that
/// fixes it.
#[test]
fn audit_export_range_bad_format_names_the_flag() {
    assert_actionable(
        &["audit", "export-range", "--format", "xml"],
        &["Invalid format", "--format csv"],
        false,
    );
}

/// `phantom env` never replaces an existing file; the refusal names the flag
/// that chooses a different output name.
#[test]
fn env_existing_output_names_the_output_flag() {
    let dir = common::canonical_tempdir();
    std::fs::write(dir.path().join(".env.example"), "EXISTING=1\n").unwrap();
    let stderr = stderr_of(&dir, &["env", "--output", ".env.example"]);
    for needle in ["Refusing to overwrite", "phantom env --output <FILE>"] {
        assert!(stderr.contains(needle), "missing {needle:?}: {stderr}");
    }
    assert!(!stderr.contains("stack backtrace"), "{stderr}");
}

/// `phantom add` rejects a name that is not an environment-variable name with
/// the accepted shape and what to fix; the bad input is never echoed (it can
/// be a pasted value).
#[test]
fn add_rejects_a_non_env_name_with_the_shape_and_fix() {
    let stderr = stderr_of(&common::canonical_tempdir(), &["add", "bad name"]);
    for needle in [
        "Invalid secret name",
        "OPENAI_API_KEY",
        "spaces, dashes, or a leading digit",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?}: {stderr}");
    }
    assert!(!stderr.contains("bad name"), "{stderr}");
    assert!(!stderr.contains("stack backtrace"), "{stderr}");
}

/// `phantom sync` in a directory with no .phantom.toml names the setup
/// command, not just "not found".
#[test]
fn sync_without_config_names_the_init_command() {
    assert_actionable(
        &["sync"],
        &["No .phantom.toml found in", "phantom init"],
        false,
    );
}

/// `phantom pull` needs an initialized project; the refusal says so and names
/// the init command it expects.
#[test]
fn pull_without_config_names_the_init_command() {
    assert_actionable(
        &["pull", "--from", "vercel", "--project", "p"],
        &["No .phantom.toml found in", "phantom init --empty"],
        false,
    );
}

/// `phantom copy` refuses a target that is not a directory before touching
/// the vault; the message names the path and the init fix.
#[test]
fn copy_to_a_missing_directory_names_the_path_and_init() {
    let dir = common::canonical_tempdir();
    let missing = dir.path().join("no-such-dir");
    let arg = missing.to_string_lossy().into_owned();
    let stderr = stderr_of(&dir, &["copy", "SOME_KEY", "--to", &arg]);
    for needle in ["Target directory", "does not exist", "phantom init --empty"] {
        assert!(stderr.contains(needle), "missing {needle:?}: {stderr}");
    }
    assert!(stderr.contains("no-such-dir"), "{stderr}");
    assert!(!stderr.contains("stack backtrace"), "{stderr}");
}

/// `phantom open` refuses anything outside the reviewed alias set; the
/// message says what the command does and lists the aliases.
#[test]
fn open_unknown_alias_lists_the_reviewed_set() {
    assert_actionable(
        &["open", "random-page"],
        &[
            "Unknown browser alias",
            "fixed set of reviewed",
            "dashboard",
        ],
        false,
    );
}

/// `phantom expiry` paths on a name the vault does not hold must name
/// `phantom list` (exact stored names) and `phantom add` to store it first.
/// (`remove`/`reveal` refuse headless before the vault check.)
#[test]
fn expiry_on_a_missing_secret_names_the_next_command() {
    for args in [
        &["expiry", "set", "NOPE", "30"][..],
        &["expiry", "rotate", "NOPE"][..],
    ] {
        assert_actionable(
            args,
            &["not found in vault", "phantom list", "phantom add NOPE"],
            true,
        );
    }
}

/// `phantom why` on an unmanaged key names `phantom list` for the stored
/// names and `phantom add` to protect it.
#[test]
fn why_on_an_unknown_key_names_list_and_add() {
    assert_actionable(
        &["why", "NOPE"],
        &["NOPE not found", "phantom list", "phantom add NOPE"],
        true,
    );
}

/// A child that does not spawn gets the shell's 127 and the exact checks
/// (`command -v`, full path after `--`) — never the argv[0], which can carry
/// credentials.
#[test]
fn exec_of_a_missing_command_names_the_path_checks() {
    let dir = common::canonical_tempdir();
    std::fs::write(
        dir.path().join(".env"),
        format!("OPENAI_API_KEY={CANARY}\nPORT=3000\n"),
    )
    .unwrap();
    common::init_project(&dir, "test-integration-passphrase-errmsg");
    let output = common::phantom(&dir, "test-integration-passphrase-errmsg")
        .env("NO_COLOR", "1")
        .args(["exec", "--", "phantom-definitely-not-a-command-xyz"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "unexpectedly succeeded");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for needle in ["Command not found", "command -v <name>", "PATH"] {
        assert!(stderr.contains(needle), "missing {needle:?}: {stderr}");
    }
    assert!(!stderr.contains("stack backtrace"), "{stderr}");
}

/// `phantom reveal --yes` is refused before any vault access; the message
/// names the command that works instead.
#[test]
fn reveal_yes_names_the_interactive_command() {
    assert_actionable(
        &["reveal", "SOME_KEY", "--yes"],
        &["--yes is no longer supported", "phantom reveal <NAME>"],
        false,
    );
}

/// `--json` is only valid with `--dry-run`; the refusal names the working
/// command instead of just restating the limit.
#[test]
fn sync_json_without_dry_run_names_the_working_command() {
    assert_actionable(
        &["sync", "--json"],
        &["phantom sync --dry-run --json"],
        false,
    );
}

/// An initialized project with an empty vault has nothing to sync; both the
/// live and dry-run refusals say how to store a secret and what to re-run.
#[test]
fn sync_with_an_empty_vault_names_add_and_the_retry() {
    for (args, retry) in [
        (
            &["sync", "--platform", "vercel", "--project", "p"][..],
            "phantom sync`",
        ),
        (
            &[
                "sync",
                "--dry-run",
                "--platform",
                "vercel",
                "--project",
                "p",
            ][..],
            "phantom sync --dry-run`",
        ),
    ] {
        let dir = common::canonical_tempdir();
        let init = common::phantom(&dir, "test-integration-passphrase-errmsg")
            .args(["init", "--empty"])
            .output()
            .unwrap();
        assert!(init.status.success(), "init --empty failed");
        let stderr = stderr_of(&dir, args);
        for needle in ["phantom add <NAME>`", retry] {
            assert!(
                stderr.contains(needle),
                "{args:?} missing {needle:?}: {stderr}"
            );
        }
    }
}

/// A malformed `.phantom.toml` is reported with the same fix wherever it is
/// loaded, so `phantom sync` names the repair.
#[test]
fn malformed_config_names_the_repair_wherever_it_is_loaded() {
    let dir = common::canonical_tempdir();
    std::fs::write(dir.path().join(".phantom.toml"), "this is = = not toml\n").unwrap();
    let stderr = stderr_of(&dir, &["sync"]);
    assert!(
        stderr.contains("Failed to load .phantom.toml; check it is a readable regular file"),
        "{stderr}"
    );
    assert!(!stderr.contains("stack backtrace"), "{stderr}");
}
