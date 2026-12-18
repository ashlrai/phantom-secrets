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

fn assert_actionable(args: &[&str], needles: &[&str], init: bool) {
    let dir = common::canonical_tempdir();
    if init {
        std::fs::write(dir.path().join(".env"), "PORT=3000\n").unwrap();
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
