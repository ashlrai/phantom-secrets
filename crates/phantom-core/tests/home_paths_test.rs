//! How Phantom names and resolves the machine-local home: the strings users
//! see in output and the directory under which vaults and audit logs live.

use phantom_core::home::{
    display_home_relative, home_dir, home_dir_with_platform_fallback, phantom_dir, tilde_path,
};
use std::path::Path;

#[test]
fn tilde_path_renders_home_relative_paths_with_forward_slashes() {
    let home = Path::new("/home/ada");
    assert_eq!(
        tilde_path(&home.join(".phantom").join("audit.log"), home).as_deref(),
        Some("~/.phantom/audit.log")
    );
    assert_eq!(
        tilde_path(&home.join("project"), home).as_deref(),
        Some("~/project")
    );
}

#[test]
fn tilde_path_is_none_outside_home_and_for_lookalike_siblings() {
    let home = Path::new("/home/ada");
    assert_eq!(tilde_path(Path::new("/etc/hosts"), home), None);
    // Component-wise, not string-prefix: `/home/ada2` is not under `/home/ada`.
    assert_eq!(tilde_path(Path::new("/home/ada2/x"), home), None);
}

#[test]
fn phantom_dir_is_the_dot_phantom_directory() {
    assert_eq!(phantom_dir().file_name().unwrap(), ".phantom");
}

/// One test owns the process environment for this binary, so the cases cannot
/// race each other.
#[test]
fn home_resolution_follows_an_absolute_override_and_never_a_relative_one() {
    let home = tempfile::tempdir().expect("tempdir");
    let profile = tempfile::tempdir().expect("tempdir");
    let outside = tempfile::tempdir().expect("tempdir");

    std::env::set_var("HOME", home.path());
    std::env::set_var("USERPROFILE", profile.path());
    assert_eq!(home_dir().unwrap(), home.path());
    assert_eq!(home_dir_with_platform_fallback().unwrap(), home.path());

    let inside = home.path().join(".phantom").join("vault");
    assert_eq!(display_home_relative(&inside), "~/.phantom/vault");
    let elsewhere = outside.path().join("note.txt");
    assert_eq!(
        display_home_relative(&elsewhere),
        elsewhere.display().to_string()
    );

    // A relative or empty HOME is skipped, not resolved against the cwd.
    for bad in ["relative-home", ""] {
        std::env::set_var("HOME", bad);
        assert_eq!(home_dir().unwrap(), profile.path(), "HOME={bad:?}");
    }

    // With nothing absolute, the strict resolver fails closed.
    std::env::set_var("HOME", "relative-home");
    std::env::set_var("USERPROFILE", "also-relative");
    let error = home_dir().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}
