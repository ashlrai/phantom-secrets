//! Behavior contract of `phantom upgrade`: only a binary with an exact
//! standalone ownership receipt may self-replace. Every other install is
//! routed to its owner, or refused, before any release metadata is fetched
//! and without touching the binary on disk.
//!
//! Each case runs a copy of the built binary from the location an installer
//! would use. The ownership decision reads only the executable's own path
//! and `HOME`, so none of these cases reaches the network.

mod common;

use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;

fn built_binary() -> PathBuf {
    assert_cmd::cargo::cargo_bin("phantom")
}

/// Copy the built binary into `dir`, keeping its file name.
fn install_copy(dir: &Path) -> PathBuf {
    let source = built_binary();
    std::fs::create_dir_all(dir).unwrap();
    let target = dir.join(source.file_name().unwrap());
    std::fs::copy(&source, &target).unwrap();
    target
}

fn upgrade(exe: &Path, home: &TempDir, args: &[&str]) -> Output {
    std::process::Command::new(exe)
        .arg("upgrade")
        .args(args)
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("USERPROFILE", common::profile_path(home.path()))
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn force_is_refused_before_any_install_inspection() {
    let home = common::canonical_tempdir();
    let output = upgrade(&built_binary(), &home, &["--force"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        text(&output.stderr).contains("`phantom upgrade --force` is disabled"),
        "{}",
        text(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn a_binary_with_unknown_ownership_refuses_both_update_and_check() {
    let home = common::canonical_tempdir();
    // `~/.local/bin` is the standalone location, but without its ownership
    // receipt the install is unknown, not standalone.
    let exe = install_copy(&home.path().join(".local/bin"));
    let before = std::fs::read(&exe).unwrap();

    for (args, refused) in [
        (&[][..], "ambiguous self-replacement"),
        (&["--check-only"][..], "an ownership-ambiguous update check"),
    ] {
        let output = upgrade(&exe, &home, args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let err = text(&output.stderr);
        assert!(
            err.contains("Phantom install ownership is unknown"),
            "{args:?}: {err}"
        );
        assert!(err.contains(refused), "{args:?}: {err}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(std::fs::read(&exe).unwrap(), before, "binary was replaced");
}

#[cfg(unix)]
#[test]
fn package_manager_installs_are_routed_to_their_owner() {
    let home = common::canonical_tempdir();
    let cargo = install_copy(&home.path().join(".cargo/bin"));
    let brew = install_copy(&home.path().join("Cellar/phantom/0.0.0/bin"));

    for (exe, owner_hint) in [
        (&cargo, "phantom is Cargo-managed"),
        (&brew, "brew upgrade ashlrai/phantom/phantom"),
    ] {
        let before = std::fs::read(exe).unwrap();
        for args in [&[][..], &["--check-only"][..]] {
            let output = upgrade(exe, &home, args);
            assert!(
                output.status.success(),
                "{args:?}: {}",
                text(&output.stderr)
            );
            let out = text(&output.stdout);
            assert!(out.contains(owner_hint), "{args:?}: {out}");
            assert!(
                out.contains("refusing single-binary self-replacement"),
                "{out}"
            );
            if args == ["--check-only"] {
                // A managed install does not even query release metadata.
                assert!(out.contains("or a GitHub metadata check"), "{out}");
            }
        }
        assert_eq!(std::fs::read(exe).unwrap(), before, "binary was replaced");
    }
}
