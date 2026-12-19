//! Guard: nothing in this repository may read Phantom keychain items by
//! shelling out to `security` (the `find-*` commands, or `dump-keychain -d`). Phantom is the only reader of its own items (see
//! `docs/vault-hygiene.md`); a direct `security find-generic-password -w`
//! raises a Keychain dialog on the owner's screen whenever the caller is not on
//! the item's access list, and agents that retry it produce endless prompts.

use std::path::{Path, PathBuf};

const FORBIDDEN: [&str; 3] = [
    "find-generic-password",
    "find-internet-password",
    "find-key",
];
const EXTENSIONS: [&str; 8] = ["rs", "ts", "js", "mjs", "sh", "py", "yml", "yaml"];
const SKIP_DIRS: [&str; 6] = ["target", "node_modules", ".git", "video", "seo", "eval"];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if !SKIP_DIRS.iter().any(|s| name == std::ffi::OsStr::new(s)) {
                walk(&path, out);
            }
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| EXTENSIONS.contains(&e))
        {
            out.push(path);
        }
    }
}

/// Whether `text` runs `dump-keychain` with `-d` (dump decrypted data), the
/// one form of that command that reads values. Metadata-only `dump-keychain`
/// (no `-d`), as `phantom vault doctor` uses, stays allowed. Flags may be
/// spread across quoted arguments, `args(["dump-keychain", "-d"])`, or
/// chained builder calls, `.arg("dump-keychain").arg("-d")`.
fn reads_keychain_data(text: &str) -> bool {
    // Glue between arguments of a `Command` builder: `).arg(`, `.args([`, `)`.
    fn is_builder_glue(token: &str) -> bool {
        token
            .replace(".args", "")
            .replace(".arg", "")
            .chars()
            .all(|c| matches!(c, '(' | ')' | '[' | ']' | ';'))
    }
    text.match_indices("dump-keychain").any(|(at, word)| {
        let rest = &text[at + word.len()..];
        let mut tokens = rest
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ','))
            .filter(|token| !token.is_empty() && !is_builder_glue(token));
        // Successive flag tokens right after the command: -d, -rd, -a -d ...
        tokens
            .by_ref()
            .take_while(|token| token.starts_with('-') && token.len() > 1)
            .any(|flag| {
                !flag.starts_with("--")
                    && flag[1..].chars().all(|c| c.is_ascii_alphabetic())
                    && flag.contains('d')
            })
    })
}

#[test]
fn value_dumps_are_told_apart_from_metadata_dumps() {
    for reads in [
        r#"Command::new("security").args(["dump-keychain", "-d"])"#,
        "security dump-keychain -d login.keychain-db",
        "security dump-keychain -r -d",
        "security dump-keychain -rd",
        "subprocess.run(['security', 'dump-keychain', '-d'])",
        r#"Command::new("security").arg("dump-keychain").arg("-d")"#,
        r#".arg("dump-keychain")
            .arg("-d")
            .stdin(std::process::Stdio::null())"#,
    ] {
        assert!(reads_keychain_data(reads), "missed: {reads}");
    }
    for metadata in [
        r#".arg("dump-keychain")
            .stdin(std::process::Stdio::null())"#,
        "security dump-keychain login.keychain-db",
        "security dump-keychain -r",
        r#".arg("dump-keychain").arg("login.keychain-db")"#,
        "//! `security dump-keychain` **without** `-d` (attributes only",
        "/// Parse `security dump-keychain` (no `-d`) output",
    ] {
        assert!(!reads_keychain_data(metadata), "false alarm: {metadata}");
    }
}

#[test]
fn no_source_file_calls_security_find_commands() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let this = Path::new(file!()).file_name().unwrap().to_owned();
    let mut files = Vec::new();
    walk(&root, &mut files);
    assert!(!files.is_empty(), "scan found no source files");
    let mut offenders = Vec::new();
    for file in files {
        if file.file_name() == Some(this.as_os_str()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        if let Some(word) = FORBIDDEN.iter().find(|w| text.contains(**w)) {
            offenders.push(format!("{} ({word})", file.display()));
        } else if reads_keychain_data(&text) {
            offenders.push(format!("{} (dump-keychain -d)", file.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "direct Keychain reads are forbidden; go through phantom (docs/vault-hygiene.md): {offenders:#?}"
    );
}

/// Keychain UI is turned off at process start, not only when a vault opens:
/// the cloud token and lease-key readers reach the keychain without one.
/// Each entrypoint must call `enforce()` before it dispatches any work.
#[test]
fn process_entrypoints_disable_keychain_ui_before_any_work() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (file, before) in [
        ("crates/phantom-cli/src/main.rs", ".spawn(dispatch::run)"),
        (
            "crates/phantom-mcp/src/lib.rs",
            "server::PhantomMcpServer::new()",
        ),
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let enforce = text
            .find("phantom_vault::noninteractive::enforce();")
            .unwrap_or_else(|| panic!("{file} never disables Keychain UI"));
        let work = text
            .find(before)
            .unwrap_or_else(|| panic!("{file} no longer contains {before}"));
        assert!(enforce < work, "{file} disables Keychain UI too late");
    }
}
