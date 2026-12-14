use assert_cmd::Command;

/// Issue #1594: an unknown `phantom open` alias must name every working alias,
/// including the `teams`, `repo`, and `home` synonyms the resolver accepts.
#[test]
fn unknown_alias_error_lists_working_aliases() {
    let output = Command::cargo_bin("phantom")
        .expect("binary not found")
        .args(["open", "blog"])
        .output()
        .expect("run phantom open");

    assert!(
        output.status.code().is_some_and(|code| code != 0),
        "unknown alias did not exit with a non-zero code"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for alias in ["teams", "repo", "home"] {
        assert!(
            combined.contains(alias),
            "unknown alias error omits {alias}: {combined}"
        );
    }
}
