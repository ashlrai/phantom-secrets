use crate::config::PhantomConfig;
use crate::dotenv::DotenvFile;
use crate::token::PhantomToken;
use anyhow::{Context, Result};
use std::path::{Component, Path, PathBuf};

const KNOWN_DOTENV_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
];

/// What [`resolve_dotenv`] and `phantom env` refuse when the protected file
/// cannot be found: launching against a dotenv that holds real values.
pub const UNPROTECTED_DIRECT_LAUNCH: &str = "an unprotected direct launch";

#[derive(Debug)]
pub struct ResolvedDotenv {
    pub path: PathBuf,
    pub file: Option<DotenvFile>,
}

impl ResolvedDotenv {
    pub fn protected_keys(&self) -> Vec<String> {
        self.file
            .iter()
            .flat_map(DotenvFile::entries)
            .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
            .map(|entry| entry.key.clone())
            .collect()
    }
}

/// Convert an init target into one repository-safe filename beside config.
pub fn dotenv_basename(project_dir: &Path, env_path: &Path) -> Result<String> {
    let parent = env_path
        .parent()
        .context(DOTENV_DIR_UNRESOLVED)?
        .canonicalize()
        .context(DOTENV_DIR_UNRESOLVED)?;
    let project = project_dir.canonicalize().context(
        "Cannot resolve the project directory, so nothing was changed. It was moved or deleted, or a parent directory is not readable: `cd` to the project again, then rerun the command",
    )?;
    if parent != project {
        anyhow::bail!(
            "dotenv must be stored beside .phantom.toml: Phantom manages one dotenv in the project root so repository config cannot point it elsewhere. Run `phantom init` from the directory that holds the file, or move the file next to .phantom.toml"
        );
    }
    validate_dotenv_basename(
        env_path
            .file_name()
            .and_then(|name| name.to_str())
            .context("The dotenv filename is not valid UTF-8, so nothing was changed. Rename the file to a plain name such as `.env` or `.env.local`, then rerun the command")?,
    )
}

pub fn validate_dotenv_basename(name: &str) -> Result<String> {
    let mut components = Path::new(name).components();
    let single =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
    if !single
        || name.is_empty()
        || name.len() > 255
        || matches!(name, "." | ".." | ".phantom.toml")
        // The name is echoed into reports, agent-facing MCP results and a
        // `.gitignore` line, so a control character (a newline above all)
        // could forge extra lines in any of them.
        || name.chars().any(char::is_control)
        || !(name == ".env" || name.starts_with(".env.") || name.ends_with(".env"))
    {
        anyhow::bail!(
            "invalid phantom.dotenv_path: expected one safe filename beside .phantom.toml, named `.env`, `.env.<name>` or `<name>.env` (no directories). Set `dotenv_path = \".env\"` under [phantom] in .phantom.toml, or rerun `phantom init --from <file>`, then run `phantom doctor`"
        );
    }
    Ok(name.to_string())
}

/// Whether `name` is one of the files [`resolve_dotenv`] reads to choose the
/// managed dotenv when `.phantom.toml` names none.
pub fn is_resolver_candidate(name: &str) -> bool {
    KNOWN_DOTENV_NAMES.contains(&name)
}

/// Parse the dotenv `name` in `project_dir` when it is a regular file.
/// `Ok(None)` when it does not exist; a symlink or any other non-regular file
/// is refused without being read. Messages name the file by `name`, relative to
/// the project, never by its absolute path.
///
/// The check and the read cover the same file: it is opened without following
/// a final symlink, then judged on the opened handle, so a file swapped for a
/// symlink between a separate check and open cannot be followed.
pub fn parse_regular_dotenv(project_dir: &Path, name: &str) -> Result<Option<DotenvFile>> {
    let Some(file) = open_regular_file(&project_dir.join(name), name)? else {
        return Ok(None);
    };
    read_dotenv_handle(file, name).map(Some)
}

/// The dotenv's directory could not be resolved: a mistyped `--from` path.
const DOTENV_DIR_UNRESOLVED: &str = "Cannot resolve the directory that holds the dotenv file, so nothing was changed. The path is probably mistyped or the directory does not exist: check it with `ls -la`, then rerun the command with the file next to .phantom.toml";

/// A dotenv the operating system would not let Phantom `action` (open,
/// inspect, read). The OS error that follows names the cause; this says what
/// it means and the commands that show and fix it. Never includes content.
fn unreadable_dotenv_message(action: &str, shown: &str) -> String {
    format!(
        "Cannot {action} {shown}, so it was not parsed and nothing was changed. Your user probably lacks permission on the file or its directory: check with `ls -l {shown}`, fix it (`chmod u+rw {shown}`), then rerun the command"
    )
}

fn refuse_non_regular(shown: &str) -> anyhow::Error {
    anyhow::anyhow!("{}", non_regular_dotenv_message("path", shown))
}

/// The refusal for a dotenv that is a symlink, directory, or other non-regular
/// file. `role` says which check refused it ("path", "scan target", ...).
/// Shared so every reader gives the same reason and the same portable fix.
pub fn non_regular_dotenv_message(role: &str, shown: &str) -> String {
    format!(
        "Refusing dotenv {role} that is not a regular, non-symlink file: {shown}. Phantom reads dotenv files only as plain files so a link cannot redirect it to a file outside the project. Replace it with a regular file (for a symlink: `cp -L {shown} {shown}.tmp && mv {shown}.tmp {shown}`), then rerun the command"
    )
}

// Refusals shared by every managed-dotenv resolver: this module, `phantom env`,
// `phantom rotate` and the MCP server each resolve under their own lock, but
// a user sees one wording and one fix whichever surface refused. `name` is the
// dotenv basename, never an absolute path; `refusing` names what was refused.

/// `.phantom.toml` names a dotenv that is not there.
pub fn missing_configured_dotenv_message(name: &str) -> String {
    format!(
        "Configured protected dotenv does not exist: {name}. .phantom.toml names it as the file that holds this project's phantom tokens, so Phantom will not fall back to another file. Restore {name}, or record the file you use now with `phantom init --from <file>`, then run `phantom doctor`"
    )
}

/// The vault protects secrets, but the managed dotenv holds no phantom token.
pub fn tokenless_protected_dotenv_message(name: &str, refusing: &str) -> String {
    format!(
        "Protected vault/config state exists, but {name} contains no phantom tokens; refusing {refusing}. The vault holds secrets for this project, so a token-free {name} usually means real values were written back over the tokens. Re-protect it with `phantom init --from {name}`, then run `phantom doctor`"
    )
}

/// A legacy config (no `dotenv_path`) and more than one token-bearing file.
pub fn ambiguous_legacy_dotenv_message(count: usize) -> String {
    format!(
        "Legacy config has {count} token-bearing dotenv files, and .phantom.toml does not say which one is managed, so Phantom will not guess. Rerun `phantom init --from <file>` with the file your app loads (for example `phantom init --from .env.local`) to persist one explicit filename"
    )
}

/// Protected state, and no conventional dotenv holds a phantom token.
pub fn unresolved_protected_dotenv_message(refusing: &str) -> String {
    format!(
        "Protected vault/config state exists, but no token-bearing dotenv file could be resolved; refusing {refusing}. None of .env, .env.local, .env.development or .env.development.local holds a phantom token. Rerun `phantom init --from <file>` to persist the protected filename, then run `phantom doctor`"
    )
}

/// Open `path` read-only without following a final symlink, judged on the
/// opened handle; see [`crate::fs::open_regular_nofollow`], which
/// `crate::fs::read_regular_file` shares. `Ok(None)` when nothing is there.
/// `shown` is the name used in errors.
fn open_regular_file(path: &Path, shown: &str) -> Result<Option<std::fs::File>> {
    use crate::fs::RegularOpenError;
    crate::fs::open_regular_nofollow(path).map_err(|error| match error {
        RegularOpenError::NotRegular => refuse_non_regular(shown),
        RegularOpenError::Reopen(detail) => {
            refuse_non_regular(shown).context(format!("{detail}: {shown}"))
        }
        RegularOpenError::Open(error) => {
            anyhow::Error::new(error).context(unreadable_dotenv_message("open", shown))
        }
        RegularOpenError::Inspect(error) => {
            anyhow::Error::new(error).context(unreadable_dotenv_message("inspect", shown))
        }
    })
}

/// Read and parse an already-checked handle. The plaintext buffer is zeroized.
fn read_dotenv_handle(mut file: std::fs::File, shown: &str) -> Result<DotenvFile> {
    use std::io::Read;
    use zeroize::Zeroize;
    #[cfg(test)]
    tests::DOTENV_READS.with(|reads| reads.set(reads.get() + 1));
    let mut content = String::new();
    let read = file.read_to_string(&mut content);
    let parsed = read
        .map(|_| DotenvFile::parse_str(&content))
        .map_err(|error| {
            let message = if error.kind() == std::io::ErrorKind::InvalidData {
                format!("{shown} is not valid UTF-8 text, so it was not parsed and nothing was changed. Re-save it as UTF-8 (`file {shown}` shows the current encoding), then rerun the command")
            } else {
                unreadable_dotenv_message("read", shown)
            };
            anyhow::Error::new(error).context(message)
        });
    content.zeroize();
    parsed
}

/// Every dotenv name a plaintext scan judges, beyond the configured
/// `dotenv_path`. Wider than [`KNOWN_DOTENV_NAMES`], which is the set
/// `resolve_dotenv` may select a managed file from: a scan must also see the
/// files frameworks load for production and test. `phantom check` and the MCP
/// compliance `env_clean` check both scan exactly this list, so one cannot pass
/// a file the other fails.
pub const SCANNED_DOTENV_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.production",
    ".env.production.local",
    ".env.test",
    ".env.test.local",
];

/// The names a plaintext scan judges, whether or not they exist: each of
/// [`SCANNED_DOTENV_NAMES`], then the configured `dotenv_path` when one is set
/// and is not already among them. An invalid configured name is an error.
/// For a caller that must report each file on its own; others use
/// [`scanned_dotenv_paths`].
pub fn scanned_dotenv_names(configured: Option<&str>) -> Result<Vec<String>> {
    let mut names: Vec<String> = SCANNED_DOTENV_NAMES.iter().map(|n| n.to_string()).collect();
    if let Some(configured) = configured {
        let configured = validate_dotenv_basename(configured)?;
        if !names.contains(&configured) {
            names.push(configured);
        }
    }
    Ok(names)
}

/// The scan targets that exist: each of [`SCANNED_DOTENV_NAMES`], then the
/// configured `dotenv_path` when one is set and is not already among them. A
/// symlink, a non-regular file or an invalid configured name is an error,
/// never "absent".
pub fn scanned_dotenv_paths(project_dir: &Path, configured: Option<&str>) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for name in scanned_dotenv_names(configured)? {
        let path = project_dir.join(&name);
        // A listing only; whoever reads a listed file reads it with
        // `parse_regular_dotenv`, which re-checks on the opened handle.
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                anyhow::bail!("{}", non_regular_dotenv_message("scan target", &name))
            }
            Ok(_) => paths.push(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| unreadable_dotenv_message("inspect", &name))
            }
        }
    }
    Ok(paths)
}

/// The files of [`scanned_dotenv_names`] that exist, parsed. For checks that
/// must judge every file plaintext could sit in, not only the one that is
/// managed. Reads no vault.
pub fn known_regular_dotenvs(
    project_dir: &Path,
    configured: Option<&str>,
) -> Result<Vec<(PathBuf, DotenvFile)>> {
    let mut found = Vec::new();
    for name in scanned_dotenv_names(configured)? {
        if let Some(file) = parse_regular_dotenv(project_dir, &name)? {
            found.push((project_dir.join(&name), file));
        }
    }
    Ok(found)
}

fn has_tokens(dotenv: &DotenvFile) -> bool {
    dotenv
        .entries()
        .iter()
        .any(|entry| PhantomToken::is_phantom_token(&entry.value))
}

/// Resolve a managed dotenv. Repository config cannot escape the config
/// directory. Legacy configs may select exactly one token-bearing conventional
/// dotenv; protected state with no such file fails closed.
pub fn resolve_dotenv(
    project_dir: &Path,
    config: &PhantomConfig,
    vault_names: &[String],
) -> Result<ResolvedDotenv> {
    resolve_dotenv_with(
        project_dir,
        config,
        !vault_names.is_empty() || !config.phantom.secrets.is_empty(),
        UNPROTECTED_DIRECT_LAUNCH,
        |_, name| parse_regular_dotenv(project_dir, name),
        |message| anyhow::anyhow!("{message}"),
    )
}

/// The one managed-dotenv selection rule, with the file read and the error
/// type supplied by the caller: the plain resolver reads by name, the CLI and
/// MCP transaction paths read through their retained project capability.
///
/// `read(path, name)` returns the parsed file, or `None` when it is absent.
/// `refuse` turns a refusal message (a bad `dotenv_path`, a missing or
/// tokenless protected dotenv, an ambiguous legacy choice) into the caller's
/// error. `operation` names what the refusal protects, such as
/// [`UNPROTECTED_DIRECT_LAUNCH`].
pub fn resolve_dotenv_with<E>(
    project_dir: &Path,
    config: &PhantomConfig,
    protected_state: bool,
    operation: &str,
    mut read: impl FnMut(&Path, &str) -> std::result::Result<Option<DotenvFile>, E>,
    refuse: impl Fn(String) -> E,
) -> std::result::Result<ResolvedDotenv, E> {
    if let Some(configured) = config.phantom.dotenv_path.as_deref() {
        let name =
            validate_dotenv_basename(configured).map_err(|error| refuse(error.to_string()))?;
        let path = project_dir.join(&name);
        let file =
            read(&path, &name)?.ok_or_else(|| refuse(missing_configured_dotenv_message(&name)))?;
        if protected_state && !has_tokens(&file) {
            return Err(refuse(tokenless_protected_dotenv_message(&name, operation)));
        }
        return Ok(ResolvedDotenv {
            path,
            file: Some(file),
        });
    }

    let mut existing = Vec::new();
    let mut token_bearing = Vec::new();
    for name in KNOWN_DOTENV_NAMES {
        let path = project_dir.join(name);
        if let Some(file) = read(&path, name)? {
            if has_tokens(&file) {
                token_bearing.push(existing.len());
            }
            existing.push((path, file));
        }
    }
    match token_bearing.len() {
        1 => {
            // Reuse the copy already read and judged; a second read could see
            // a different file.
            let (path, file) = existing.swap_remove(token_bearing[0]);
            return Ok(ResolvedDotenv {
                path,
                file: Some(file),
            });
        }
        count if count > 1 => return Err(refuse(ambiguous_legacy_dotenv_message(count))),
        _ => {}
    }
    if protected_state {
        return Err(refuse(unresolved_protected_dotenv_message(operation)));
    }
    let (path, file) = existing
        .into_iter()
        .next()
        .map(|(path, file)| (path, Some(file)))
        .unwrap_or_else(|| (project_dir.join(".env"), None));
    Ok(ResolvedDotenv { path, file })
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Dotenv handles read on this thread; tests count reads with it.
        pub(super) static DOTENV_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn non_utf8_dotenv_names_the_encoding_fix_without_echoing_bytes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), b"KEY=sk-FAKE-canary\xff\xfe\n").unwrap();
        let error = parse_regular_dotenv(dir.path(), ".env").unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains(".env is not valid UTF-8 text"), "{text}");
        assert!(text.contains("nothing was changed"), "{text}");
        assert!(text.contains("`file .env`"), "{text}");
        assert!(text.contains("rerun the command"), "{text}");
        assert!(!text.contains("sk-FAKE-canary"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_dotenv_names_the_permission_check_and_fix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        std::fs::write(&path, "KEY=value\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads through mode 000; the wording is still checked below.
        if let Err(error) = parse_regular_dotenv(dir.path(), ".env") {
            let text = format!("{error:#}");
            assert!(text.contains("Cannot open .env"), "{text}");
            assert!(text.contains("`ls -l .env`"), "{text}");
            assert!(text.contains("`chmod u+rw .env`"), "{text}");
        }
        for action in ["open", "inspect", "read"] {
            let text = unreadable_dotenv_message(action, ".env.local");
            assert!(
                text.contains(&format!("Cannot {action} .env.local")),
                "{text}"
            );
            assert!(text.contains("nothing was changed"), "{text}");
            assert!(text.contains("`chmod u+rw .env.local`"), "{text}");
        }
    }

    #[test]
    fn dotenv_in_a_missing_directory_says_the_path_is_wrong() {
        let dir = tempfile::tempdir().unwrap();
        let error = dotenv_basename(dir.path(), &dir.path().join("missing/.env")).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("Cannot resolve the directory"), "{text}");
        assert!(text.contains("nothing was changed"), "{text}");
        assert!(text.contains("`ls -la`"), "{text}");
        assert!(text.contains("next to .phantom.toml"), "{text}");
    }

    #[test]
    fn caller_supplied_reader_and_error_follow_the_same_selection_rule() {
        let dir = tempfile::tempdir().unwrap();
        let token = format!("phm_{}", "a".repeat(64));
        std::fs::write(dir.path().join(".env.local"), format!("K={token}\n")).unwrap();
        std::fs::write(dir.path().join(".env"), "PORT=1\n").unwrap();
        let config = PhantomConfig::new_with_defaults("a".repeat(64));
        let read = |path: &Path, _: &str| -> std::result::Result<_, String> {
            Ok(std::fs::read_to_string(path)
                .ok()
                .map(|s| DotenvFile::parse_str(&s)))
        };
        let resolved =
            resolve_dotenv_with(dir.path(), &config, true, "a test", read, |m| m).unwrap();
        assert_eq!(resolved.path, dir.path().join(".env.local"));

        std::fs::remove_file(dir.path().join(".env.local")).unwrap();
        let refusal =
            resolve_dotenv_with(dir.path(), &config, true, "a test", read, |m| m).unwrap_err();
        assert!(refusal.contains("a test"), "{refusal}");
    }

    #[test]
    fn rejects_repository_controlled_path_traversal() {
        for bad in [
            "../.env",
            "nested/.env",
            "/tmp/.env",
            ".phantom.toml",
            "README.md",
            ".env.\nnext line",
            "custom\r.env",
            ".env.\u{1b}[2J",
        ] {
            assert!(validate_dotenv_basename(bad).is_err(), "accepted {bad:?}");
        }
        assert_eq!(
            validate_dotenv_basename("custom.env").unwrap(),
            "custom.env"
        );
    }

    #[test]
    fn protected_state_without_tokens_never_selects_direct_launch() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "OPENAI_API_KEY=plaintext\n").unwrap();
        let config = PhantomConfig::new_with_defaults("a".repeat(64));
        let error = resolve_dotenv(dir.path(), &config, &["default/OPENAI_API_KEY".into()])
            .unwrap_err()
            .to_string();
        assert!(error.contains("refusing an unprotected direct launch"));
    }

    /// Each resolver refusal says what happened, why, and the exact command
    /// that fixes it, and names the file by basename, never by absolute path.
    #[test]
    fn resolver_refusals_name_the_cause_and_the_fixing_command() {
        let dir = tempfile::tempdir().unwrap();
        let shown = dir.path().display().to_string();
        let protected = ["default/OPENAI_API_KEY".to_string()];
        let resolve = |config: &PhantomConfig| {
            format!(
                "{:#}",
                resolve_dotenv(dir.path(), config, &protected).unwrap_err()
            )
        };

        // Nothing token-bearing at all.
        let legacy = PhantomConfig::new_with_defaults("a".repeat(64));
        let error = resolve(&legacy);
        assert!(error.contains("no token-bearing dotenv file could be resolved"));
        assert!(error.contains("None of .env, .env.local"));
        assert!(error.contains("`phantom init --from <file>`"));

        // Two token-bearing conventional files and no `dotenv_path`.
        let token = format!("phm_{}", "b".repeat(64));
        std::fs::write(dir.path().join(".env"), format!("A={token}\n")).unwrap();
        std::fs::write(dir.path().join(".env.local"), format!("A={token}\n")).unwrap();
        let error = resolve(&legacy);
        assert!(error.contains("2 token-bearing dotenv files"));
        assert!(error.contains("will not guess"));
        assert!(error.contains("`phantom init --from .env.local`"));

        // A configured file that is missing.
        let mut configured = PhantomConfig::new_with_defaults("a".repeat(64));
        configured.phantom.dotenv_path = Some(".env.production".to_string());
        let error = resolve(&configured);
        assert!(error.starts_with("Configured protected dotenv does not exist: .env.production."));
        assert!(error.contains("will not fall back"));
        assert!(error.contains("`phantom init --from <file>`"));
        assert!(error.contains("`phantom doctor`"));

        // A configured file whose tokens were replaced by real values.
        std::fs::write(dir.path().join(".env.production"), "OPENAI_API_KEY=x\n").unwrap();
        let error = resolve(&configured);
        assert!(error.contains(".env.production contains no phantom tokens"));
        assert!(error.contains("real values were written back"));
        assert!(error.contains("`phantom init --from .env.production`"));

        for error in [
            resolve(&configured),
            missing_configured_dotenv_message(".env"),
            ambiguous_legacy_dotenv_message(3),
            unresolved_protected_dotenv_message("rotation"),
        ] {
            assert!(!error.contains(&shown), "absolute path leaked: {error}");
        }
    }

    #[test]
    fn invalid_dotenv_names_explain_the_accepted_shape_and_the_fix() {
        let error = validate_dotenv_basename("nested/.env")
            .unwrap_err()
            .to_string();
        assert!(error.contains("`.env`, `.env.<name>` or `<name>.env`"));
        assert!(error.contains("dotenv_path = \".env\""));
        assert!(error.contains("`phantom init --from <file>`"));

        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let error = dotenv_basename(project.path(), &elsewhere.path().join(".env"))
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("dotenv must be stored beside .phantom.toml"));
        assert!(error.contains("Run `phantom init` from the directory that holds the file"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_dotenv_refusal_gives_a_portable_replacement_command() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("shared.env"), "PORT=1\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("shared.env"), dir.path().join(".env"))
            .unwrap();

        let read = format!(
            "{:#}",
            parse_regular_dotenv(dir.path(), ".env").unwrap_err()
        );
        assert!(read.contains("not a regular, non-symlink file: .env."));
        assert!(read.contains("`cp -L .env .env.tmp && mv .env.tmp .env`"));

        let scan = format!("{:#}", scanned_dotenv_paths(dir.path(), None).unwrap_err());
        assert!(scan.starts_with("Refusing dotenv scan target"));
        assert!(scan.contains("`cp -L .env .env.tmp && mv .env.tmp .env`"));
    }

    #[test]
    fn known_regular_dotenvs_lists_every_conventional_and_configured_file() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            ".env.local",
            ".env.production",
            ".env.test.local",
            "custom.env",
            ".env.example",
        ] {
            std::fs::write(dir.path().join(name), "PORT=3000\n").unwrap();
        }
        let names = |configured| {
            known_regular_dotenvs(dir.path(), configured)
                .unwrap()
                .into_iter()
                .map(|(path, _)| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        // Templates are not dotenvs a process loads; only the configured file
        // joins the scanned names.
        let scanned = vec![".env.local", ".env.production", ".env.test.local"];
        assert_eq!(names(None), scanned);
        let mut with_custom = scanned.clone();
        with_custom.push("custom.env");
        assert_eq!(names(Some("custom.env")), with_custom);
        assert_eq!(names(Some(".env.local")), scanned);
        // The scan list is wider than what resolve_dotenv may select from.
        for name in KNOWN_DOTENV_NAMES {
            assert!(SCANNED_DOTENV_NAMES.contains(name), "{name}");
        }
        assert!(known_regular_dotenvs(dir.path(), Some("../.env")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn known_regular_dotenvs_refuses_a_symlink_rather_than_skipping_it() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("target"), "A=1\n").unwrap();
        symlink("target", dir.path().join(".env.development")).unwrap();
        assert!(known_regular_dotenvs(dir.path(), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_dotenv() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("target"), "A=1\n").unwrap();
        symlink("target", dir.path().join(".env")).unwrap();
        let message = format!(
            "{:#}",
            parse_regular_dotenv(dir.path(), ".env").unwrap_err()
        );
        assert!(message.contains("non-symlink"), "{message}");
        // Named relative to the project, never by absolute path.
        assert!(message.contains(": .env. "), "{message}");
        assert!(
            !message.contains(&*dir.path().to_string_lossy()),
            "{message}"
        );
    }

    /// The refusal comes from the open itself (O_NOFOLLOW), not from a
    /// separate path lookup that a swap could slip past.
    #[cfg(unix)]
    #[test]
    fn open_refuses_a_symlink_without_a_prior_lookup() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("target"), "A=1\n").unwrap();
        symlink("target", dir.path().join(".env")).unwrap();
        let error = open_regular_file(&dir.path().join(".env"), ".env").unwrap_err();
        assert!(error.to_string().contains("non-symlink"), "{error:#}");
    }

    /// A FIFO is refused on the opened handle (fstat), without blocking for a
    /// writer.
    #[cfg(unix)]
    #[test]
    fn open_refuses_a_fifo_on_the_handle_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(".env");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path for the call's duration.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let error = open_regular_file(&fifo, ".env").unwrap_err();
        assert!(error.to_string().contains("non-symlink"), "{error:#}");
    }

    /// Once checked, the handle is what is read: replacing the path with a
    /// symlink afterwards cannot redirect the read to the symlink's target.
    #[cfg(unix)]
    #[test]
    fn a_swap_after_the_check_does_not_change_what_is_read() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        std::fs::write(&path, "CHECKED=1\n").unwrap();
        std::fs::write(dir.path().join("elsewhere"), "SWAPPED_IN=1\n").unwrap();
        let file = open_regular_file(&path, ".env").unwrap().unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink("elsewhere", &path).unwrap();
        let parsed = read_dotenv_handle(file, ".env").unwrap();
        let keys: Vec<&str> = parsed.entries().iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, vec!["CHECKED"]);
    }

    /// Windows: a reparse point opened as itself is caught by the attribute
    /// check, not only by `is_symlink()`, and a plain file is not.
    #[cfg(windows)]
    #[test]
    fn windows_reparse_attribute_is_refused_and_plain_files_are_not() {
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join(".env.local");
        std::fs::write(&plain, "A=1\n").unwrap();
        let plain_meta = std::fs::File::open(&plain).unwrap().metadata().unwrap();
        assert!(!crate::fs::is_reparse_point(&plain_meta));
        assert!(parse_regular_dotenv(dir.path(), ".env.local")
            .unwrap()
            .is_some());

        // The reopen path: ReOpenFile on a handle opened with
        // FILE_FLAG_OPEN_REPARSE_POINT gives a regular-file handle that reads
        // the real contents. A non-name-surrogate reparse file (a Cloud Files
        // placeholder) cannot be created on a CI runner without a sync
        // provider, so the reopen itself is driven on a plain file here.
        let flagged = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(&plain)
            .unwrap();
        let mut reopened = crate::fs::windows_reopen_contents(&flagged).unwrap();
        let mut content = String::new();
        reopened.read_to_string(&mut content).unwrap();
        assert_eq!(content, "A=1\n");

        std::fs::write(dir.path().join("target"), "A=1\n").unwrap();
        // File symlinks need the create-symlink privilege (admin or Developer
        // Mode). CI runners have it; skip rather than fail where it is absent.
        if std::os::windows::fs::symlink_file("target", dir.path().join(".env")).is_err() {
            eprintln!("skipping: cannot create a file symlink here");
            return;
        }
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let link_meta = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.path().join(".env"))
            .unwrap()
            .metadata()
            .unwrap();
        assert!(crate::fs::is_reparse_point(&link_meta));
        let message = format!(
            "{:#}",
            parse_regular_dotenv(dir.path(), ".env").unwrap_err()
        );
        assert!(message.contains("non-symlink file: .env"), "{message}");
    }

    #[test]
    fn resolve_reuses_the_single_token_bearing_read() {
        let dir = tempfile::tempdir().unwrap();
        let token = PhantomToken::generate();
        std::fs::write(dir.path().join(".env"), "PORT=1\n").unwrap();
        std::fs::write(
            dir.path().join(".env.local"),
            format!("OPENAI_API_KEY={}\n", token.as_str()),
        )
        .unwrap();
        let config = PhantomConfig::new_with_defaults("resolve-reuse".to_string());
        DOTENV_READS.with(|reads| reads.set(0));
        let resolved = resolve_dotenv(dir.path(), &config, &[]).unwrap();
        // One read per existing file; a second read of the token-bearing
        // file would make this 3.
        assert_eq!(DOTENV_READS.with(|reads| reads.get()), 2);
        assert_eq!(resolved.path, dir.path().join(".env.local"));
        assert_eq!(
            resolved.protected_keys(),
            vec!["OPENAI_API_KEY".to_string()]
        );
    }

    #[test]
    fn resolve_messages_name_the_configured_file_relatively() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = PhantomConfig::new_with_defaults("resolve-rel".to_string());
        config.phantom.dotenv_path = Some("custom.env".to_string());
        let missing = format!(
            "{:#}",
            resolve_dotenv(dir.path(), &config, &[]).unwrap_err()
        );
        assert!(
            missing.contains("does not exist: custom.env. "),
            "{missing}"
        );

        std::fs::write(dir.path().join("custom.env"), "PORT=1\n").unwrap();
        let names = vec!["OPENAI_API_KEY".to_string()];
        let unprotected = format!(
            "{:#}",
            resolve_dotenv(dir.path(), &config, &names).unwrap_err()
        );
        assert!(
            unprotected.contains("but custom.env contains"),
            "{unprotected}"
        );
        assert!(
            !unprotected.contains(&*dir.path().to_string_lossy()),
            "{unprotected}"
        );
    }

    #[test]
    fn parse_regular_dotenv_reads_a_regular_file_and_reports_absence() {
        let dir = tempfile::tempdir().unwrap();
        assert!(parse_regular_dotenv(dir.path(), ".env").unwrap().is_none());
        std::fs::write(dir.path().join(".env"), "A=1\n").unwrap();
        let parsed = parse_regular_dotenv(dir.path(), ".env").unwrap().unwrap();
        assert_eq!(parsed.entries().len(), 1);
    }
}
