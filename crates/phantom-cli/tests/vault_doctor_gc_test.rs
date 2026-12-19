//! Behavior contracts for `phantom vault doctor` and `phantom vault gc`, the
//! keychain-hygiene commands users run to find and drop orphaned Phantom
//! keychain items. They are metadata-only: no secret value is read, and `gc`
//! deletes nothing without `--apply`.
//!
//! `phantom_vault::sprawl` implements the inventory on top of macOS
//! `security dump-keychain`/`delete-generic-password`; every other platform
//! refuses before touching a keychain. On macOS the only possible outcomes
//! are a well-formed summary or a refusal that names the keychain problem —
//! pinned here as a two-branch contract so restricted environments (sandboxes
//! that cannot spawn `security`) still pin the fail-closed shape.
//!
//! `--apply` is never exercised on macOS because it would delete real
//! keychain items — on other platforms the refusal precedes any deletion
//! attempt, so it is safe to invoke.
mod common;

use serde_json::Value;
use tempfile::TempDir;

fn phantom(dir: &TempDir, args: &[&str]) -> std::process::Output {
    common::phantom(dir, "unused-passphrase")
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("PHANTOM_AUDIT")
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("run phantom vault")
}

/// The command either answers or refuses with a keychain- or
/// `security`-naming message on stderr and nothing on stdout.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn assert_summary_or_keychain_refusal(output: &std::process::Output) -> Option<Value> {
    if output.status.success() {
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("--json output is not JSON: {e}"));
        Some(report)
    } else {
        assert!(
            output.stdout.is_empty(),
            "a refused vault command wrote stdout"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("keychain") || stderr.contains("security"),
            "refusal names what could not run: {stderr}"
        );
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    #[test]
    fn doctor_json_reports_the_summary_shape_or_refuses_cleanly() {
        let dir = common::canonical_tempdir();
        if let Some(report) =
            assert_summary_or_keychain_refusal(&phantom(&dir, &["vault", "doctor", "--json"]))
        {
            assert!(report["total_items"].is_u64(), "{report}");
            assert!(report["foreign_items_untouched"].is_u64(), "{report}");
            assert!(report["projects"].is_u64(), "{report}");
            for group in ["live", "orphaned", "unmapped", "superseded"] {
                assert!(report[group]["projects"].is_u64(), "{report}");
                assert!(report[group]["items"].is_u64(), "{report}");
            }
            assert!(report["superseded"]["retirable_items"].is_u64(), "{report}");
            assert!(report["superseded"]["kept_projects"].is_u64(), "{report}");
            assert!(report["stale_layout_items"].is_u64(), "{report}");
            assert!(
                report["plaintext_names_duplicated_across_projects"].is_object(),
                "{report}"
            );
        }
    }

    #[test]
    fn doctor_text_names_each_verdict_group_and_the_gc_next_step() {
        let dir = common::canonical_tempdir();
        let output = phantom(&dir, &["vault", "doctor"]);
        if !output.status.success() {
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("keychain") || stderr.contains("security"),
                "{stderr}"
            );
            return;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for fragment in [
            "Phantom keychain items:",
            "projects:",
            "live checkouts:",
            "orphaned:",
            "unmapped:",
            "superseded:",
            "stale layouts:",
            "phantom vault gc",
        ] {
            assert!(stdout.contains(fragment), "{fragment:?} missing:\n{stdout}");
        }
    }

    #[test]
    fn gc_without_apply_never_writes_a_manifest_or_deletes() {
        let dir = common::canonical_tempdir();
        let manifest = dir.path().join("gc.tsv");

        for args in [
            &["vault", "gc"][..],
            &["vault", "gc", "--json"][..],
            &["vault", "gc", "--manifest", manifest.to_str().unwrap()][..],
        ] {
            let output = phantom(&dir, args);
            // Both the summary path and the keychain refusal are accepted;
            // the contract is that no deletion is attempted and the manifest
            // is opened only by --apply.
            assert!(!manifest.exists(), "{args:?} created a manifest");
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if args.contains(&"--json") {
                    let report: Value = serde_json::from_str(&stdout).unwrap();
                    assert_eq!(report["dry_run"], true, "{report}");
                    assert!(report["would_delete"].is_u64(), "{report}");
                    assert!(report["keeping_live"].is_u64(), "{report}");
                    assert!(report["summary"]["total_items"].is_u64(), "{report}");
                } else {
                    assert!(stdout.contains("Dry run: would delete"), "{stdout}");
                    assert!(stdout.contains("Re-run with --apply"), "{stdout}");
                }
            } else {
                assert!(output.stdout.is_empty(), "{args:?} wrote stdout");
            }
        }
    }

    #[test]
    fn an_unreadable_paths_file_names_the_flag_when_the_inventory_runs() {
        let dir = common::canonical_tempdir();
        let output = phantom(
            &dir,
            &[
                "vault",
                "doctor",
                "--root",
                dir.path().to_str().unwrap(),
                "--paths-file",
                dir.path().join("missing.txt").to_str().unwrap(),
            ],
        );
        if output.status.success() {
            return; // Empty keychain: the unreadable file is never needed.
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--paths-file")
                || stderr.contains("keychain")
                || stderr.contains("security"),
            "{stderr}"
        );
    }
}

#[cfg(not(target_os = "macos"))]
mod other_platforms {
    use super::*;

    /// The inventory and deletion backends exist only on macOS; other
    /// platforms refuse before any keychain or deletion attempt.
    #[test]
    fn vault_hygiene_refuses_before_touching_anything() {
        let dir = common::canonical_tempdir();
        for args in [
            &["vault", "doctor"][..],
            &["vault", "doctor", "--json"][..],
            &["vault", "gc"][..],
            &["vault", "gc", "--apply"][..],
            &["vault", "gc", "--apply", "--include-superseded"][..],
            &["vault", "doctor", "--names-file", "names.txt"][..],
        ] {
            let output = phantom(&dir, args);
            assert!(!output.status.success(), "{args:?} unexpectedly passed");
            assert!(output.stdout.is_empty(), "{args:?} wrote stdout");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("keychain inventory is available only on macOS"),
                "{args:?}: {stderr}"
            );
        }
    }
}
