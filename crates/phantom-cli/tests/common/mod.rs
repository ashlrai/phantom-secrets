use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The `phantom` binary built for this integration-test binary. Prefer the
/// runtime `CARGO_BIN_EXE_phantom` override, like `assert_cmd` does, so a
/// relocated binary can be exercised without recompiling the test target.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn phantom_binary() -> PathBuf {
    std::env::var_os("CARGO_BIN_EXE_phantom")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_phantom")))
}

/// Scope a test command to a project cwd and machine home with the vault
/// unlock passphrase — the same environment `phantom_command` installs.
/// Used for wrapper commands that exec the phantom binary themselves.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn phantom_test_env<'a>(
    command: &'a mut Command,
    project: &Path,
    home: &Path,
    passphrase: &str,
) -> &'a mut Command {
    command
        .current_dir(project)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PHANTOM_VAULT_PASSPHRASE", passphrase)
}

/// A `std::process::Command` for the `phantom` binary, scoped to a temporary
/// project and a separate machine home, with the vault unlock passphrase.
/// Tests that need more environment tweak the returned command (`.env`,
/// `.env_remove`) at the call site.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn phantom_command(project: &Path, home: &Path, passphrase: &str) -> Command {
    let mut command = Command::new(phantom_binary());
    phantom_test_env(&mut command, project, home, passphrase);
    command
}

/// Assert a `std::process::Output` succeeded, dumping both streams on failure.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn assert_success(output: &Output, action: &str) {
    assert!(
        output.status.success(),
        "{action} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Child stdout decoded as UTF-8 (lossy).
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Child stderr decoded as UTF-8 (lossy).
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Child stdout and stderr decoded as UTF-8 (lossy), in that order.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn streams(output: &Output) -> (String, String) {
    (stdout(output), stderr(output))
}

/// Parse a `phantom --json` child stdout into a `serde_json::Value`, panicking
/// with the raw output when it is not JSON.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn json_stdout(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

/// Seed `project` with `dotenv` as its `.env` and run `phantom init --from
/// .env` under `home`, asserting success.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn init_from_env(project: &Path, home: &Path, passphrase: &str, dotenv: &str) {
    std::fs::write(project.join(".env"), dotenv).unwrap();
    let output = phantom_command(project, home, passphrase)
        .args(["init", "--from", ".env"])
        .output()
        .unwrap();
    assert_success(&output, "phantom init");
}

/// A fresh temporary project+home pair already initialized from `dotenv`.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn initialized_project(passphrase: &str, dotenv: &str) -> (TempDir, TempDir) {
    let project = canonical_tempdir();
    let home = canonical_tempdir();
    init_from_env(project.path(), home.path(), passphrase, dotenv);
    (project, home)
}

/// Create an integration-test directory beneath the platform temp directory's
/// canonical path. On macOS, `temp_dir()` is commonly rooted at `/var`, which
/// is a symlink to `/private/var`; passing that lexical alias as `HOME` or cwd
/// makes Phantom's no-follow transaction-lock checks correctly reject it.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn canonical_tempdir() -> TempDir {
    let root = std::env::temp_dir()
        .canonicalize()
        .expect("resolve the platform temporary directory");
    tempfile::Builder::new()
        .prefix("phantom-cli-test-")
        .tempdir_in(root)
        .expect("create a temporary directory under its canonical root")
}

/// Poll a condition until it returns a value or the timeout expires.
/// Yielding between checks keeps process and filesystem waits responsive
/// without imposing a fixed sleep on the successful path.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn poll<T>(timeout: Duration, mut check: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(value) = check() {
            return Some(value);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::yield_now();
    }
}

/// Run `phantom init --from .env` for a prepared test project.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn init_project(dir: &TempDir, passphrase: &str) {
    phantom(dir, passphrase)
        .args(["init", "--from", ".env"])
        .assert()
        .success();
}

/// Build a CLI command scoped to a temporary project and test vault.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn phantom(dir: &TempDir, passphrase: &str) -> assert_cmd::Command {
    phantom_with_home(dir, dir, passphrase)
}

/// Build a CLI command whose machine profile lives in `home`, a directory
/// separate from the project directory in `dir`.
///
/// Tests that assert a rejected invocation leaves the project tree untouched
/// need this: the Windows Known-Folder resolver requires both AppData
/// folders to exist, so `phantom` creates them under the profile — which
/// must not be the project directory for those assertions to hold.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn phantom_with_home(dir: &TempDir, home: &TempDir, passphrase: &str) -> assert_cmd::Command {
    // Known Folders expands USERPROFILE and verifies both AppData folders.
    // Use an ordinary Win32 path: canonical temp roots may carry `\\?\`.
    let profile = profile_path(home.path());
    #[cfg(windows)]
    for folder in ["Roaming", "Local"] {
        std::fs::create_dir_all(profile.join("AppData").join(folder)).unwrap();
    }
    let mut command = assert_cmd::Command::cargo_bin("phantom").expect("binary not found");
    command
        .current_dir(dir.path())
        .env("PHANTOM_VAULT_PASSPHRASE", passphrase)
        .env("HOME", home.path())
        .env("USERPROFILE", &profile)
        .env("APPDATA", profile.join("AppData/Roaming"))
        .env("LOCALAPPDATA", profile.join("AppData/Local"))
        .env("XDG_DATA_HOME", home.path().join("data"));
    command
}

/// Windows profile APIs expect ordinary drive/UNC paths, unlike filesystem APIs
/// which also accept canonical verbatim paths. Preserve UNC's leading slashes.
#[allow(dead_code)]
pub fn profile_path(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut components = path.components();
        if let Some(Component::Prefix(prefix)) = components.next() {
            let ordinary = match prefix.kind() {
                Prefix::VerbatimDisk(drive) => format!("{}:", char::from(drive)),
                Prefix::VerbatimUNC(server, share) => {
                    let mut root = std::path::PathBuf::from(r"\\");
                    root.push(server);
                    root.push(share);
                    return root.join(components.as_path());
                }
                _ => return path.to_path_buf(),
            };
            return std::path::PathBuf::from(ordinary).join(components.as_path());
        }
    }
    path.to_path_buf()
}

/// Exact data directory selected by the environment in `phantom()`.
/// Never search the operator's vault or accept an unrelated fallback file.
#[allow(dead_code)]
pub fn encrypted_file(dir: &TempDir, project_id: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    let base = profile_path(dir.path()).join("AppData/Roaming/phantom/phantom-secrets/data");
    #[cfg(target_os = "macos")]
    let base = dir
        .path()
        .join("Library/Application Support/ai.phantom.phantom-secrets");
    #[cfg(not(any(windows, target_os = "macos")))]
    let base = dir.path().join("data/phantom-secrets");
    base.join("vaults").join(format!("{project_id}.vault"))
}

/// Open this test project's initialized file vault, asserting `init`
/// provisioned the encrypted-file vault directory and its lock file.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn open_vault(dir: &TempDir, passphrase: &str) -> phantom_vault::file::FileVault {
    let config =
        phantom_core::config::PhantomConfig::load(&dir.path().join(".phantom.toml")).unwrap();
    // <base>/vaults/<project>.vault — FileVault::new wants the base.
    let encrypted = encrypted_file(dir, config.local_project_id());
    let vaults = encrypted.parent().unwrap();
    assert!(
        vaults.is_dir(),
        "init created the encrypted-file vault directory"
    );
    assert!(
        encrypted.with_extension("lock").is_file(),
        "init provisioned this project's encrypted-file vault"
    );
    let base = vaults.parent().unwrap();
    phantom_vault::file::FileVault::new(base, config.local_project_id(), passphrase.to_string())
        .unwrap()
}

/// Holds `phantom_core::PROCESS_ENV_LOCK` and restores every overridden
/// environment variable on drop, including when a test panics.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub struct ScopedEnv {
    _guard: phantom_core::ProcessEnvGuard,
    previous: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

#[allow(dead_code)] // Common is compiled once per integration-test binary.
impl ScopedEnv {
    pub fn new(overrides: &[(&'static str, Option<&std::ffi::OsStr>)]) -> Self {
        let guard = phantom_core::PROCESS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut previous = Vec::with_capacity(overrides.len());
        for &(key, value) in overrides {
            previous.push((key, std::env::var_os(key)));
            // SAFETY: serialized process-wide via `PROCESS_ENV_LOCK`.
            unsafe {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
        Self {
            _guard: guard,
            previous,
        }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        for (key, value) in self.previous.drain(..).rev() {
            // SAFETY: `self._guard` is still held throughout `Drop::drop`.
            unsafe {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// Build a `git` command isolated from host global/system config (such as
/// `core.excludesfile` or `core.hooksPath`) and inherited `GIT_*` pointers.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn isolated_git(dir: &std::path::Path) -> std::process::Command {
    let mut command = std::process::Command::new("git");
    command
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR");
    command
}

/// Recursive content snapshot of a directory tree: relative path (a trailing
/// `/` marks directories; a symlink maps to its target text) to file bytes.
/// Comparing two snapshots asserts a run changed nothing on disk.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn tree_snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
            .map(|entry| entry.expect("directory entry"))
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .expect("child path")
                .to_string_lossy()
                .replace('\\', "/");
            let file_type = std::fs::symlink_metadata(&path)
                .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()))
                .file_type();
            if file_type.is_symlink() {
                let target = std::fs::read_link(&path).expect("read link");
                files.insert(relative, target.to_string_lossy().into_owned().into_bytes());
            } else if file_type.is_dir() {
                files.insert(format!("{relative}/"), Vec::new());
                walk(root, &path, files);
            } else {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
                files.insert(relative, bytes);
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files);
    files
}

/// Assert two `tree_snapshot` maps are identical, listing the paths that were
/// added, removed, or changed.
#[allow(dead_code)] // Common is compiled once per integration-test binary.
pub fn assert_tree_unchanged(
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
) {
    let mut changes = Vec::new();
    for (path, bytes) in before {
        match after.get(path) {
            Some(now) if now == bytes => {}
            Some(_) => changes.push(format!("changed {path}")),
            None => changes.push(format!("removed {path}")),
        }
    }
    for path in after.keys() {
        if !before.contains_key(path) {
            changes.push(format!("added {path}"));
        }
    }
    assert!(
        changes.is_empty(),
        "the filesystem tree changed: {changes:?}"
    );
}
