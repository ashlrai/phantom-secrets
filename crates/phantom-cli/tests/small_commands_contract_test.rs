//! Black-box contracts for three small commands whose only prior coverage was
//! unit-level: `completion`, `open` and `vault migrate-linux`. Each runs the
//! real binary headless (piped stdio) under a throwaway HOME.

mod common;

use common::{canonical_tempdir, phantom};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn completion_prints_a_script_naming_real_subcommands_on_stdout_only() {
    let dir = canonical_tempdir();
    for (shell, marker) in [
        ("bash", "_phantom"),
        ("zsh", "#compdef phantom"),
        ("fish", "complete -c phantom"),
        ("powershell", "Register-ArgumentCompleter"),
        ("elvish", "phantom"),
    ] {
        let out = phantom(&dir, "unused-passphrase")
            .args(["completion", shell])
            .output()
            .unwrap();
        assert!(out.status.success(), "{shell}: {}", text(&out.stderr));
        let script = text(&out.stdout);
        assert!(script.contains(marker), "{shell} script lacks {marker:?}");
        for subcommand in ["exec", "init", "doctor"] {
            assert!(script.contains(subcommand), "{shell} omits {subcommand}");
        }
        assert!(out.stderr.is_empty(), "{shell}: {}", text(&out.stderr));
    }
}

#[test]
fn completion_rejects_an_unknown_or_missing_shell_with_usage_help() {
    let dir = canonical_tempdir();
    for args in [&["completion", "tcsh"][..], &["completion"][..]] {
        let out = phantom(&dir, "unused-passphrase")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?} wrote a partial script");
        // clap names the valid shells and points at --help; a missing shell also prints Usage.
        assert!(text(&out.stderr).contains("--help"), "{args:?}");
    }
}

#[test]
fn open_headless_never_launches_a_browser_for_any_reviewed_alias() {
    let dir = canonical_tempdir();
    for alias in ["docs", "github", "teams", "home"] {
        let out = phantom(&dir, "unused-passphrase")
            .args(["open", alias])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{alias} opened headlessly");
        assert!(out.stdout.is_empty(), "{alias}: {}", text(&out.stdout));
        assert!(
            text(&out.stderr).contains("No browser process was started"),
            "{alias}: {}",
            text(&out.stderr)
        );
    }
}

#[test]
fn open_refuses_arbitrary_destinations_before_the_terminal_check() {
    let dir = canonical_tempdir();
    for target in [
        "https://example.com",
        "javascript:alert(1)",
        "user@example.com",
        "/etc/passwd",
    ] {
        let out = phantom(&dir, "unused-passphrase")
            .args(["open", target])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{target} accepted");
        let stderr = text(&out.stderr);
        // URL-shaped input is refused as not a reviewed alias; anything else
        // is refused as an unknown alias with the reviewed list.
        assert!(
            stderr.contains("reviewed alias") || stderr.contains("Unknown browser alias"),
            "{target}: {stderr}"
        );
        assert!(!stderr.contains("No browser process"), "{target}: {stderr}");
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn vault_migrate_linux_is_refused_off_linux_without_touching_the_project() {
    let dir = canonical_tempdir();
    let out = phantom(&dir, "unused-passphrase")
        .args(["vault", "migrate-linux"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("available only on Linux"));
    assert!(out.stdout.is_empty());
    assert!(!dir.path().join(".phantom.toml").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn vault_migrate_linux_requires_attached_terminals_before_reading_anything() {
    let dir = canonical_tempdir();
    let out = phantom(&dir, "unused-passphrase")
        .args(["vault", "migrate-linux"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("attached stdin, stdout, and stderr terminals"));
    assert!(out.stdout.is_empty());
}
