//! Behavior contract of `phantom wrap` and `phantom unwrap` on a real
//! package.json, run through the binary the way a user runs them.
//!
//! The promises pinned here: wrapping is reversible byte for byte, script
//! selection honors `--only`/`--skip`, shell command lines and user-owned
//! `:raw` scripts are never rewritten, and every refusal leaves package.json
//! exactly as it was.

mod common;

use assert_cmd::Command;
use std::path::Path;
use std::process::Output;
use tempfile::TempDir;

fn phantom(dir: &TempDir) -> Command {
    let mut command = common::phantom(dir, "test-integration-passphrase-wrap-cli");
    command.env("NO_COLOR", "1");
    command
}

fn run(dir: &TempDir, args: &[&str]) -> Output {
    phantom(dir).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn package(dir: &TempDir) -> std::path::PathBuf {
    dir.path().join("package.json")
}

fn scripts(path: &Path) -> serde_json::Value {
    let pkg: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    pkg["scripts"].clone()
}

/// Two-space indent, keys in the user's order, unrelated fields around
/// `scripts`, and a trailing newline: everything `unwrap` must give back.
const ORIGINAL: &str = r#"{
  "name": "demo-app",
  "version": "1.0.0",
  "scripts": {
    "dev": "next dev",
    "build": "next build",
    "lint": "eslint .",
    "start": "node server.js"
  },
  "dependencies": {
    "next": "15.0.0"
  }
}
"#;

#[test]
fn wrap_then_unwrap_restores_package_json_byte_for_byte() {
    let dir = common::canonical_tempdir();
    std::fs::write(package(&dir), ORIGINAL).unwrap();

    let output = run(&dir, &["wrap"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("Wrapped 3 script(s) in package.json"), "{out}");
    assert!(out.contains("phantom unwrap"), "wrap names its undo: {out}");

    let wrapped = scripts(&package(&dir));
    for (name, original) in [
        ("dev", "next dev"),
        ("build", "next build"),
        ("start", "node server.js"),
    ] {
        assert_eq!(wrapped[name], format!("phantom exec -- {original}"));
        assert_eq!(wrapped[format!("{name}:raw")], original);
    }
    // `lint` is not in the default selection and stays a plain script.
    assert_eq!(wrapped["lint"], "eslint .");
    assert!(wrapped.get("lint:raw").is_none());

    // Wrapping twice is a no-op, not a double prefix.
    let before_second = std::fs::read(package(&dir)).unwrap();
    let output = run(&dir, &["wrap"]);
    assert!(output.status.success());
    assert!(text(&output.stdout).contains("No scripts to wrap"));
    assert_eq!(std::fs::read(package(&dir)).unwrap(), before_second);

    let output = run(&dir, &["unwrap"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("Restored 3 script(s) to original values"));
    assert_eq!(std::fs::read_to_string(package(&dir)).unwrap(), ORIGINAL);
}

#[test]
fn only_and_skip_select_exactly_the_named_scripts() {
    let dir = common::canonical_tempdir();
    std::fs::write(package(&dir), ORIGINAL).unwrap();

    // `--only` can opt in a script outside the default selection.
    let output = run(&dir, &["wrap", "--only", "lint", "--only", "dev"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let wrapped = scripts(&package(&dir));
    assert_eq!(wrapped["lint"], "phantom exec -- eslint .");
    assert_eq!(wrapped["dev"], "phantom exec -- next dev");
    assert_eq!(wrapped["build"], "next build");
    assert_eq!(wrapped["start"], "node server.js");

    run(&dir, &["unwrap"]);
    assert_eq!(std::fs::read_to_string(package(&dir)).unwrap(), ORIGINAL);

    let output = run(&dir, &["wrap", "--skip", "build", "--skip", "start"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let wrapped = scripts(&package(&dir));
    assert_eq!(wrapped["dev"], "phantom exec -- next dev");
    assert_eq!(wrapped["build"], "next build");
    assert_eq!(wrapped["start"], "node server.js");
    assert!(wrapped.get("build:raw").is_none());
}

#[test]
fn shell_command_lines_are_reported_and_left_alone() {
    let dir = common::canonical_tempdir();
    let original = r#"{"scripts":{"dev":"npm run gen && next dev","build":"next build"}}"#;
    std::fs::write(package(&dir), original).unwrap();

    // The warning prints even under --quiet: the script still runs unprotected.
    let output = run(&dir, &["-q", "wrap"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    assert!(err.contains("Not wrapping 'dev'"), "{err}");
    assert!(err.contains("chains several shell commands"), "{err}");

    let wrapped = scripts(&package(&dir));
    assert_eq!(wrapped["dev"], "npm run gen && next dev");
    assert!(wrapped.get("dev:raw").is_none());
    assert_eq!(wrapped["build"], "phantom exec -- next build");
}

#[test]
fn an_existing_user_raw_script_blocks_wrap_without_any_edit() {
    let dir = common::canonical_tempdir();
    let original = r#"{"scripts":{"dev":"next dev","dev:raw":"my own dev","build":"next build"}}"#;
    std::fs::write(package(&dir), original).unwrap();

    let output = run(&dir, &["wrap"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("dev:raw"),
        "{}",
        text(&output.stderr)
    );
    // All-or-nothing: `build` was wrappable but is not wrapped either.
    assert_eq!(std::fs::read_to_string(package(&dir)).unwrap(), original);

    // `unwrap` never claims a `:raw` script that Phantom did not write.
    let output = run(&dir, &["unwrap"]);
    assert!(output.status.success());
    assert!(
        text(&output.stdout).contains("No Phantom-owned wrapped script pairs found"),
        "{}",
        text(&output.stdout)
    );
    assert_eq!(std::fs::read_to_string(package(&dir)).unwrap(), original);
}

#[test]
fn missing_or_invalid_package_json_fails_without_writing() {
    let dir = common::canonical_tempdir();
    for command in ["wrap", "unwrap"] {
        let output = run(&dir, &[command]);
        assert_eq!(output.status.code(), Some(1), "{command}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("No package.json found"),
            "{command}: {stderr}"
        );
        // The fix names the command to rerun and where to run it (wrap's
        // wording; unwrap keeps main's own next-step text).
        if command == "wrap" {
            assert!(
                stderr.contains(&format!(
                    "Run `phantom {command}` from the directory that holds your package.json"
                )),
                "{command}: {stderr}"
            );
        }
        assert!(!package(&dir).exists(), "{command} created package.json");
    }

    let invalid = "{\"scripts\": {\"dev\": \"next dev\",}\n";
    std::fs::write(package(&dir), invalid).unwrap();
    for command in ["wrap", "unwrap"] {
        let output = run(&dir, &[command]);
        assert_eq!(output.status.code(), Some(1), "{command}");
        let stderr = text(&output.stderr);
        // Where the JSON breaks, that nothing changed, and what to rerun;
        // never the file's content.
        assert!(
            stderr.contains("Failed to parse package.json"),
            "{command}: {stderr}"
        );
        if command == "wrap" {
            assert!(
                stderr.contains(&format!(
                    "Failed to parse package.json: invalid JSON at line 1 column 32; nothing was changed. Fix the syntax there, then rerun `phantom {command}`."
                )),
                "{command}: {stderr}"
            );
        }
        assert!(!stderr.contains("next dev"), "{command}: {stderr}");
        assert_eq!(std::fs::read_to_string(package(&dir)).unwrap(), invalid);
    }
}

#[test]
fn non_utf8_package_json_names_the_fix_and_is_left_alone() {
    let dir = common::canonical_tempdir();
    let invalid: &[u8] = b"{\"scripts\": {\"dev\": \"next \xff dev\"}}\n";
    std::fs::write(package(&dir), invalid).unwrap();
    for command in ["wrap", "unwrap"] {
        let output = run(&dir, &[command]);
        assert_eq!(output.status.code(), Some(1), "{command}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("package.json is not valid UTF-8"),
            "{command}: {stderr}"
        );
        if command == "wrap" {
            assert!(
                stderr.contains(&format!(
                    "package.json is not valid UTF-8; nothing was changed. Save it as UTF-8, then rerun `phantom {command}`."
                )),
                "{command}: {stderr}"
            );
        }
        assert_eq!(std::fs::read(package(&dir)).unwrap(), invalid);
    }
}

#[test]
fn scripts_that_cannot_be_edited_in_place_name_the_fix_and_are_left_alone() {
    let dir = common::canonical_tempdir();
    // Two members named "scripts": serde keeps the last, so there is a
    // script to wrap, but the file cannot be edited in place unambiguously.
    let ambiguous =
        "{\"scripts\": {\"dev\": \"next dev\"}, \"scripts\": {\"dev\": \"next dev\"}}\n";
    std::fs::write(package(&dir), ambiguous).unwrap();
    let output = run(&dir, &["wrap"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("package.json could not be edited in place"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "nothing was changed. Fix \"scripts\" in package.json, then rerun `phantom wrap`."
        ),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(package(&dir)).unwrap(), ambiguous);
}
