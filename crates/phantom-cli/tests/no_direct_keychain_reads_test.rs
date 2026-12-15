//! Guard: nothing in this repository may read Phantom keychain items by
//! shelling out to `security`. Phantom is the only reader of its own items (see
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
        }
    }
    assert!(
        offenders.is_empty(),
        "direct Keychain reads are forbidden; go through phantom (docs/vault-hygiene.md): {offenders:#?}"
    );
}
