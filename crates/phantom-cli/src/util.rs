use colored::Colorize;
use phantom_vault::VaultBackend;
use std::path::PathBuf;

/// Render a "Docs: https://phm.dev/docs/<slug>" suffix in a consistent style.
/// Use as the trailing line of a user-visible error so people can self-serve
/// the fix without context-switching to search.
pub fn docs_url(slug: &str) -> String {
    format!(
        "Docs: {}",
        format!("https://phm.dev/docs/{slug}").cyan().underline()
    )
}

/// The refusal `phantom env` and `phantom why` give when neither a managed
/// dotenv nor a plain `./.env` exists at all: what to create or which
/// command to run.
pub fn missing_dotenv_message() -> String {
    format!(
        "No .env file found in current directory. Create one with your KEY=value entries, or run `phantom init --empty` to start protecting secrets without one.\n  {}",
        docs_url("getting-started")
    )
}

/// How to repair a dotenv file that does not parse. The parse error in the
/// same report names the line and column, or the duplicated name.
pub const DOTENV_LINE_FIX: &str = "Fix the line this error names (one KEY=value per line, each name once), then rerun the command";

/// The refusal for a managed dotenv that does not parse, prefixed by the
/// action that was skipped (`status is indeterminate`, `doctor made no
/// repairs`). One wording for every command that reads the managed dotenv.
pub fn malformed_dotenv_message(skipped: &str) -> String {
    format!(
        "Managed dotenv is malformed; {skipped}. {DOTENV_LINE_FIX}; `phantom doctor` reports the same line"
    )
}

/// The context for a project transaction lock that could not be taken. The
/// lock waits up to 120 seconds, so this almost always means another phantom
/// command is still writing to the project; the cause names anything else.
pub const PROJECT_LOCK_BUSY: &str = "Could not lock this project, so no further change was made. Another phantom command is probably still writing to it: wait for it to finish, then rerun the command";

/// Whether stdin, stdout, and stderr are all attached to a terminal; see
/// [`phantom_core::noninteractive::terminals_attached`].
pub use phantom_core::noninteractive::terminals_attached;

/// A fresh 128-bit hex nonce that binds a typed confirmation challenge to
/// one prompt, so a challenge captured from an earlier run cannot be replayed.
pub fn fresh_confirmation_nonce() -> String {
    phantom_core::digest::random_hex::<16>()
}

/// The leak-incident engine for the current HOME. It only fails when HOME
/// cannot be resolved, so the refusal says how to fix that.
pub fn leak_engine() -> anyhow::Result<phantom_core::leak_correlation::LeakCorrelationEngine> {
    phantom_core::leak_correlation::LeakCorrelationEngine::new().map_err(|error| {
        anyhow::anyhow!(
            "Cannot locate leak incidents: {error}. Phantom keeps them under ~/.phantom, so HOME must name your user directory: set it (for example `export HOME=/Users/you`), then retry."
        )
    })
}

/// A failure reading or updating the leak-incident store. The OS error names
/// the cause; neither file holds secret values.
pub fn leak_incidents_error(error: std::io::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "Cannot read leak incidents from ~/.phantom/audit.log and ~/.phantom/leak-incidents.jsonl: {error}. Check both are regular files you own (`ls -l ~/.phantom`) and that `phantom audit verify` passes, then retry."
    )
}

/// The trailing sentence on a trusted-terminal challenge mismatch: the exact
/// command that recreates the prompt. `command` is the invocation to retry
/// (for example "phantom sync"), so the user is never left searching for it.
pub fn challenge_retry(command: &str) -> String {
    format!("Re-run `{command}` and type the challenge exactly.")
}

/// Format a duration in seconds as a human-readable "X ago" string.
pub fn human_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

/// The async runtime for a one-shot command that `block_on`s one future.
/// Requests, child waiting and signal forwarding stay asynchronous on a
/// single thread, so there is no reason to start and join one worker per
/// CPU for every short-lived invocation. Long-lived servers (`start`,
/// `mcp`) keep their own multi-thread runtimes.
pub fn oneshot_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Whether `PHANTOM_PROXY_HEADER_AUTH_ONLY` turns off the SDK-compatible
/// `/_phantom/TOKEN/` URL form, so `phantom exec` and `phantom start` agree on
/// when the proxy accepts its token from the auth header alone.
pub fn proxy_header_auth_only() -> bool {
    matches!(
        std::env::var("PHANTOM_PROXY_HEADER_AUTH_ONLY")
            .ok()
            .as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Error for a local proxy that failed to start. The proxy binds an ephemeral
/// port on 127.0.0.1, so the usual cause is an environment that blocks local
/// listeners, not a bad config. The error text is the bind or setup failure,
/// which never carries vault values.
pub fn proxy_start_error(error: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "Failed to start the local proxy on 127.0.0.1: {error}. Check that this environment allows local TCP listeners, run `phantom doctor` for details, then retry."
    )
}

/// The project directory a command works on: the current directory. Tests
/// install their own with [`test_seam::TestProject`].
pub fn project_dir() -> anyhow::Result<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = test_seam::PROJECT.with(|project| project.borrow().clone()) {
        return Ok(dir);
    }
    Ok(std::env::current_dir()?)
}

/// The error for a command that needs `.phantom.toml` in `project_dir`.
///
/// Commands work on the current directory only. When an ancestor directory
/// holds a `.phantom.toml`, the error names it so a run from a project
/// subdirectory is not told to `phantom init` a second project.
pub fn missing_config_error(project_dir: &std::path::Path) -> anyhow::Error {
    let root = project_dir
        .ancestors()
        .skip(1)
        .find(|dir| config_presence(&dir.join(".phantom.toml")) == ConfigPresence::Regular);
    match root {
        Some(root) => anyhow::anyhow!(
            "No .phantom.toml in {}. Phantom commands run from the project root; this directory is inside the project at {}. Run {}, then retry.",
            project_dir.display(),
            root.display(),
            format!("cd {}", root.display()).cyan().bold()
        ),
        None => anyhow::anyhow!(
            "No .phantom.toml found in {}: this directory is not a Phantom project yet. Run {} here to protect it, or cd into a project that already has one.",
            project_dir.display(),
            "phantom init".cyan().bold()
        ),
    }
}

/// What is at a `.phantom.toml` path, judged as [`load_config_if_present`]
/// judges it, without reading it. Canonical classifier and refusal text live
/// in `phantom_core::config`; re-exported here for command callers.
pub use phantom_core::config::{config_presence, ConfigPresence, CONFIG_NOT_REGULAR};

/// The project's `.phantom.toml` at `path`, or `None` only when nothing
/// exists there.
///
/// A config that exists but cannot be read or parsed is an error. Callers
/// that report readiness or derive repairs from the config must not read it
/// as "not initialized": that silently swaps the managed dotenv for `./.env`
/// and drops every config-derived check.
///
/// The file is read only as a regular, non-symlink file (as `phantom check`
/// does). A symlink, dangling or not, is refused rather than followed or
/// read as absent: its target may lie outside the project and would choose
/// the managed dotenv and routes. A FIFO or device is refused before it is
/// opened, so it cannot block the command.
pub fn load_config_if_present(
    path: &std::path::Path,
) -> phantom_core::error::Result<Option<phantom_core::config::PhantomConfig>> {
    phantom_core::config::PhantomConfig::read_regular(path)
        .map(|found| found.map(|(config, _)| config))
        .map_err(Into::into)
}

/// The exact bytes of a file a transaction will compare or replace later,
/// read only as a regular, non-symlink file. `Ok(None)` when absent; a
/// symlink, directory or other non-regular object is refused.
pub fn snapshot_regular_file(path: &std::path::Path) -> anyhow::Result<Option<Vec<u8>>> {
    use anyhow::Context;
    phantom_core::fs::read_regular_file(path).with_context(|| inspect_file_fix(path))
}

/// The `.phantom.toml` in `project_dir` for a command that needs one.
///
/// Absent is [`missing_config_error`]. A config that is not a readable
/// regular, non-symlink file, or that does not parse, is an error too, never
/// "not initialized" and never followed (see [`load_config_if_present`]).
pub fn load_project_config(
    project_dir: &std::path::Path,
) -> anyhow::Result<phantom_core::config::PhantomConfig> {
    load_project_config_exact(project_dir).map(|(config, _)| config)
}

/// [`load_project_config`] plus the exact bytes it parsed: the before-image a
/// transaction binds to and later rechecks with
/// `phantom_core::fs::file_unchanged`.
pub fn load_project_config_exact(
    project_dir: &std::path::Path,
) -> anyhow::Result<(phantom_core::config::PhantomConfig, Vec<u8>)> {
    use anyhow::Context;
    phantom_core::config::PhantomConfig::read_regular(&project_dir.join(".phantom.toml"))
        .map_err(phantom_core::error::PhantomError::from)
        .context(LOAD_CONFIG_FIX)?
        .ok_or_else(|| missing_config_error(project_dir))
}

/// The `.phantom.toml` in `project_dir` for a preflight that later binds to its
/// exact bytes: read as a regular, non-symlink file ([`CONFIG_READ_FIX`] on a
/// read failure, [`missing_config_error`] when absent), parsed
/// ([`LOAD_CONFIG_FIX`]), then rechecked once so a concurrent writer is
/// refused with `changed_refusal` before any effect.
pub fn load_project_config_rechecked(
    project_dir: &std::path::Path,
    changed_refusal: &str,
) -> anyhow::Result<(
    std::path::PathBuf,
    Vec<u8>,
    phantom_core::config::PhantomConfig,
)> {
    use anyhow::Context;
    let path = project_dir.join(".phantom.toml");
    let before = phantom_core::fs::read_regular_file(&path)
        .context(CONFIG_READ_FIX)?
        .ok_or_else(|| missing_config_error(project_dir))?;
    let config = phantom_core::config::PhantomConfig::load_from_bytes(&path, &before)
        .context(LOAD_CONFIG_FIX)?;
    if !phantom_core::fs::file_unchanged(&path, Some(before.as_slice())).context(CONFIG_READ_FIX)? {
        anyhow::bail!("{changed_refusal}");
    }
    Ok((path, before, config))
}

/// The `load_project_config` failure headline. The cause under it says what
/// was found (a non-regular file, a TOML parse error with its line/column);
/// this adds the fix: make it a regular file again, or repair the syntax.
pub const LOAD_CONFIG_FIX: &str = "Failed to load .phantom.toml; check it is a readable \
     regular file (never a symlink) and fix the reported problem, then retry";

/// The "could not list vault names" headline shared by every command that
/// starts from the vault inventory. The cause under it says what failed; this
/// adds the value-free diagnosis command.
/// Context for a project directory that cannot be resolved (deleted or unreadable cwd).
pub const PROJECT_DIR_FIX: &str = "Failed to resolve the current project directory; it may have been deleted or be unreadable. Run `cd <your-project>` (the folder with .phantom.toml), then retry";

/// Context for a vault metadata read that failed.
pub const VAULT_METADATA_FIX: &str =
    "Failed to read vault metadata; check the vault backend with `phantom doctor`, then retry";

/// Context for a `.phantom.toml` that could not be read safely.
pub const CONFIG_READ_FIX: &str = "Failed to safely read .phantom.toml; check it is a regular file you can read (`ls -l .phantom.toml`), not a symlink, then run `phantom doctor`";

/// Context for a managed dotenv that could not be resolved or read safely.
pub const DOTENV_RESOLVE_FIX: &str = "Failed to resolve the managed dotenv; check the file named in .phantom.toml is a regular file you can read (not a symlink), then run `phantom doctor`";

/// Context for a dotenv that is not valid UTF-8.
pub const DOTENV_UTF8_FIX: &str = "Failed to read the dotenv file: it is not valid UTF-8. Re-save it as UTF-8 (or remove the stray bytes), then run `phantom doctor`";

/// Context for an exact `.phantom.toml` snapshot that no longer parses.
pub const CONFIG_SNAPSHOT_FIX: &str = "Failed to parse .phantom.toml; nothing was changed. Fix the TOML at the position named, run `phantom doctor` to re-check it, then retry";

/// Context for a config or dotenv mapping that could not be rendered for
/// writing. Nothing has been written when it fires.
pub const CONFIG_RENDER_FIX: &str = "Failed to render the updated .phantom.toml; nothing was written. Run `phantom doctor` to check the config, then retry";

/// Context for a dotenv the command must rewrite but cannot read as UTF-8.
pub const DOTENV_UTF8_REFUSAL_FIX: &str = "Failed to update the managed dotenv: it is not valid UTF-8, so it was left untouched. Re-save it as UTF-8 (or remove the stray bytes), then run `phantom doctor` and retry";

/// Context for a failed typed-confirmation read.
pub const CONFIRM_READ_FIX: &str = "Failed to read the typed confirmation; run this command in an interactive terminal (stdin and stderr attached, not piped), then retry";

/// Context for an audit write that failed while `PHANTOM_AUDIT=required`.
pub const AUDIT_REQUIRED_FIX: &str = "Failed to write the audit log that PHANTOM_AUDIT=required demands; no secret value was read or moved. Make ~/.phantom/audit.log writable, or unset PHANTOM_AUDIT, then retry";

/// Context for lifecycle metadata that could not be read from the vault.
pub const METADATA_READ_FIX: &str = "Failed to read secret lifecycle metadata; nothing was changed. Check the vault backend with `phantom doctor`, then retry";

/// Context for a file the project path needs but cannot inspect safely.
pub fn inspect_file_fix(path: &std::path::Path) -> String {
    format!(
        "Failed to safely inspect {}; check it is a regular file you can read (not a symlink), then retry",
        path.display()
    )
}

pub const LIST_VAULT_FIX: &str =
    "Failed to list secrets; check the vault backend with `phantom doctor`, then retry";

/// Context for a vault that could not be opened. The cause follows it.
pub const VAULT_OPEN_FIX: &str = "Failed to open the vault; nothing was changed. Run `phantom doctor` to see which vault this project uses and whether it is locked (an encrypted-file vault needs PHANTOM_VAULT_PASSPHRASE), then retry";

/// Open the vault for `project_id`. Tests install a stub backend with
/// [`test_seam::TestProject`].
pub fn open_vault(project_id: &str) -> anyhow::Result<Box<dyn VaultBackend>> {
    #[cfg(test)]
    if let Some(make) = test_seam::VAULT.with(std::cell::Cell::get) {
        return Ok(make());
    }
    Ok(phantom_vault::try_create_vault(project_id)?)
}

/// Judge an answer built from the opened vault's inventory (`listed` names).
///
/// When this process could not open the project's encrypted-file vault (no
/// `PHANTOM_VAULT_PASSPHRASE` here) it selects the OS keychain instead. An
/// empty keychain listing would then read as "no secrets", "nothing expires"
/// or "nothing to validate", so it is refused with the unlock step. A
/// non-empty keychain listing covers only the keychain; the returned note says
/// so. `Ok(None)` when the listing is the whole inventory.
pub fn inventory_guard(
    vault: &dyn VaultBackend,
    project_id: &str,
    listed: usize,
) -> anyhow::Result<Option<String>> {
    let Some(notice) = locked_vault_notice(vault, project_id) else {
        return Ok(None);
    };
    if listed == 0 {
        anyhow::bail!("{VAULT_LOCKED}, so an empty answer here would be wrong. {notice}");
    }
    Ok(Some(format!(
        "This covers only the OS keychain ({listed} secret(s)); secrets in the encrypted-file \
         vault are not included. {notice}"
    )))
}

/// Lead of every refusal caused by a locked encrypted-file vault.
pub const VAULT_LOCKED: &str =
    "Vault locked: this project's secrets are in an encrypted-file vault this process cannot open";

/// The locked-vault notice (with its unlock step) when `vault` is the OS
/// keychain this process selected beside an encrypted-file vault for
/// `project_id` that it cannot open. `None` when `vault` is that file vault
/// or no such file exists.
pub fn locked_vault_notice(vault: &dyn VaultBackend, project_id: &str) -> Option<String> {
    if vault.backend_name() == "encrypted-file" {
        return None;
    }
    phantom_vault::locked_file_vault_notice(project_id)
}

/// The error for a protected key the opened vault does not hold. Beside a
/// locked encrypted-file vault the key is most likely in that file, so the
/// error names the locked vault and the unlock step instead of claiming the
/// key has no entry. Either way the caller refuses: `missing` is the message
/// for a vault that really lacks the key, and `refusal` ends both messages.
/// `default_env` adds the `phantom add` next step, which stores the key for
/// the default environment only.
pub fn missing_protected_entry(
    vault: &dyn VaultBackend,
    project_id: &str,
    key: &str,
    missing: String,
    refusal: &str,
    default_env: bool,
) -> anyhow::Error {
    match locked_vault_notice(vault, project_id) {
        Some(notice) => anyhow::anyhow!(
            "{VAULT_LOCKED}, so protected dotenv key '{key}' cannot be read from it; {refusal}. {notice}"
        ),
        None if default_env => anyhow::anyhow!(
            "{missing}; {refusal}. Next step: store it from a trusted terminal with `phantom add {key}`, or remove {key} from the dotenv if the project no longer uses it."
        ),
        None => anyhow::anyhow!("{missing}; {refusal}"),
    }
}

/// Require that the opened vault lists `name`, judged from names only (no
/// value is read). When it does not, `missing` is the error, except beside a
/// locked encrypted-file vault: the name is most likely in that file, so the
/// error names the locked vault and the unlock step instead of claiming the
/// secret does not exist.
pub fn require_listed_secret(
    vault: &dyn VaultBackend,
    project_id: &str,
    name: &str,
    missing: impl FnOnce() -> String,
) -> anyhow::Result<()> {
    if vault.exists(name)? {
        return Ok(());
    }
    Err(missing_secret_error(vault, project_id, name, missing()))
}

/// Retrieve `name`. A name the opened vault lacks is `missing`, except beside
/// a locked encrypted-file vault, where the error names the locked vault and
/// the unlock step (see [`missing_secret_error`]). Other read errors keep
/// their cause under `missing` as context.
pub fn retrieve_secret(
    vault: &dyn VaultBackend,
    project_id: &str,
    name: &str,
    missing: impl FnOnce() -> String,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    match vault.retrieve(name) {
        Ok(value) => Ok(value),
        Err(phantom_core::error::PhantomError::SecretNotFound(_)) => {
            Err(missing_secret_error(vault, project_id, name, missing()))
        }
        Err(error) => Err(anyhow::Error::new(error).context(missing())),
    }
}

/// The error for a secret `name` the opened vault does not hold: `missing`,
/// or the locked-vault refusal when this process selected the OS keychain
/// beside an encrypted-file vault it cannot open.
pub fn missing_secret_error(
    vault: &dyn VaultBackend,
    project_id: &str,
    name: &str,
    missing: String,
) -> anyhow::Error {
    match locked_vault_notice(vault, project_id) {
        Some(notice) => anyhow::anyhow!(
            "{VAULT_LOCKED}, so secret '{name}' could not be looked up there (the OS keychain does not hold it). {notice}"
        ),
        None => anyhow::anyhow!(missing),
    }
}

/// [`inventory_guard`] for a use that must see every secret: a push that
/// replaces a remote copy with the local inventory (which would drop every
/// secret in the locked file vault), or a gate such as `expiry enforce` (which
/// would pass without judging them). A keychain-only listing is refused too.
/// `what` names the use, e.g. "push to the cloud vault".
pub fn require_complete_inventory(
    vault: &dyn VaultBackend,
    project_id: &str,
    listed: usize,
    what: &str,
) -> anyhow::Result<()> {
    if let Some(note) = inventory_guard(vault, project_id, listed)? {
        anyhow::bail!("Refusing to {what} from a partial inventory. {note}");
    }
    Ok(())
}

/// Open the vault for `project_id`, list its names, and refuse a partial
/// inventory ([`require_complete_inventory`]). Returns the vault and the
/// names exactly as the backend listed them.
pub fn open_complete_vault(
    project_id: &str,
    what: &str,
) -> anyhow::Result<(Box<dyn VaultBackend>, Vec<String>)> {
    let vault = open_vault(project_id)?;
    let names = vault.list()?;
    require_complete_inventory(vault.as_ref(), project_id, names.len(), what)?;
    Ok((vault, names))
}

/// Print an [`inventory_guard`] note as a warning on stderr.
pub fn warn_inventory_note(note: Option<&str>) {
    if let Some(note) = note {
        eprintln!("{} {note}", "warn".yellow().bold());
    }
}

#[cfg(test)]
pub(crate) mod test_seam {
    use phantom_vault::VaultBackend;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;

    pub(crate) type MakeVault = fn() -> Box<dyn VaultBackend>;

    thread_local! {
        pub(crate) static PROJECT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        pub(crate) static VAULT: Cell<Option<MakeVault>> = const { Cell::new(None) };
    }

    /// Point `project_dir()` and `open_vault()` at a test project and stub
    /// vault on this thread until dropped.
    pub(crate) struct TestProject;

    impl TestProject {
        pub(crate) fn install(dir: PathBuf, vault: MakeVault) -> Self {
            PROJECT.with(|project| *project.borrow_mut() = Some(dir));
            VAULT.with(|slot| slot.set(Some(vault)));
            TestProject
        }
    }

    impl Drop for TestProject {
        fn drop(&mut self) {
            PROJECT.with(|project| *project.borrow_mut() = None);
            VAULT.with(|slot| slot.set(None));
        }
    }

    /// The OS keychain this process selects when it cannot open the file
    /// vault, with nothing in it.
    pub(crate) struct EmptyKeychain;

    impl VaultBackend for EmptyKeychain {
        fn store(&self, _: &str, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("inventory reads never store")
        }
        fn retrieve(&self, name: &str) -> phantom_core::error::Result<zeroize::Zeroizing<String>> {
            Err(phantom_core::error::PhantomError::SecretNotFound(
                name.to_string(),
            ))
        }
        fn delete(&self, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("inventory reads never delete")
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn backend_name(&self) -> &str {
            "keychain"
        }
    }

    /// The OS keychain holding one secret of its own.
    #[cfg(unix)]
    pub(crate) struct KeychainWithOne;

    #[cfg(unix)]
    impl VaultBackend for KeychainWithOne {
        fn store(&self, _: &str, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("inventory reads never store")
        }
        fn retrieve(&self, _: &str) -> phantom_core::error::Result<zeroize::Zeroizing<String>> {
            panic!("a value was read from a keychain-only view")
        }
        fn delete(&self, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("inventory reads never delete")
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            Ok(vec!["KEYCHAIN_ONLY_KEY".to_string()])
        }
        fn backend_name(&self) -> &str {
            "keychain"
        }
    }

    pub(crate) fn empty_keychain() -> Box<dyn VaultBackend> {
        Box::new(EmptyKeychain)
    }

    /// Keychain stand-in that panics on every read or write. A dry run that
    /// reaches the vault fails the test instead of creating a passphrase entry.
    pub(crate) struct UntouchedKeychain;

    impl VaultBackend for UntouchedKeychain {
        fn store(&self, _: &str, _: &str) -> phantom_core::error::Result<()> {
            panic!("keychain write path reached");
        }
        fn retrieve(&self, _: &str) -> phantom_core::error::Result<zeroize::Zeroizing<String>> {
            panic!("keychain read path reached");
        }
        fn delete(&self, _: &str) -> phantom_core::error::Result<()> {
            panic!("keychain write path reached");
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            panic!("keychain read path reached");
        }
        fn exists(&self, _: &str) -> phantom_core::error::Result<bool> {
            panic!("keychain read path reached");
        }
        fn backend_name(&self) -> &str {
            "keychain"
        }
    }

    pub(crate) fn untouched_keychain() -> Box<dyn VaultBackend> {
        Box::new(UntouchedKeychain)
    }

    /// Restores process environment variables on drop. `apply` points `HOME`
    /// and the XDG directories at `home` and clears Phantom's vault env
    /// overrides, so a path that would create app-data directories does so
    /// under `home` where a tree snapshot can see it.
    pub(crate) struct EnvRestore {
        previous: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvRestore {
        pub(crate) fn apply(home: &std::path::Path) -> Self {
            let keys = [
                "HOME",
                "XDG_DATA_HOME",
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
                "PHANTOM_VAULT_PASSPHRASE",
                "PHANTOM_REQUIRE_KEYCHAIN",
            ];
            let previous = keys
                .into_iter()
                .map(|key| (key, std::env::var_os(key)))
                .collect();
            unsafe {
                std::env::set_var("HOME", home);
                std::env::set_var("XDG_DATA_HOME", home.join("xdg-data"));
                std::env::set_var("XDG_CONFIG_HOME", home.join("xdg-config"));
                std::env::set_var("XDG_STATE_HOME", home.join("xdg-state"));
                std::env::set_var("XDG_CACHE_HOME", home.join("xdg-cache"));
                std::env::remove_var("PHANTOM_VAULT_PASSPHRASE");
                std::env::remove_var("PHANTOM_REQUIRE_KEYCHAIN");
            }
            Self { previous }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (key, value) in &self.previous {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    /// Recursive content map of `root`: `dir/` entries for directories,
    /// symlink targets as contents. Asserts a run changed nothing on disk.
    pub(crate) fn tree_snapshot(
        root: &std::path::Path,
    ) -> std::collections::BTreeMap<String, Vec<u8>> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            files: &mut std::collections::BTreeMap<String, Vec<u8>>,
        ) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap())
                .collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let file_type = std::fs::symlink_metadata(&path).unwrap().file_type();
                if file_type.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    files.insert(relative, target.to_string_lossy().into_owned().into_bytes());
                } else if file_type.is_dir() {
                    files.insert(format!("{relative}/"), Vec::new());
                    walk(root, &path, files);
                } else {
                    files.insert(relative, std::fs::read(&path).unwrap());
                }
            }
        }
        let mut files = std::collections::BTreeMap::new();
        walk(root, root, &mut files);
        files
    }

    /// An opened encrypted-file vault holding one entry, `DEMOTED_KEY`, whose
    /// lifecycle metadata is read-only (`demoted: true`) or cannot be read
    /// (`demoted: false`). A plain `retrieve` panics: a path that propagates
    /// values must refuse from metadata alone.
    pub(crate) struct LifecycleBlockedVault {
        demoted: bool,
    }

    impl VaultBackend for LifecycleBlockedVault {
        fn store(&self, _: &str, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("a refused push never stores")
        }
        fn retrieve(&self, _: &str) -> phantom_core::error::Result<zeroize::Zeroizing<String>> {
            panic!("a value was read from a lifecycle-blocked entry")
        }
        fn delete(&self, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("a refused push never deletes")
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            Ok(vec!["DEMOTED_KEY".to_string()])
        }
        fn backend_name(&self) -> &str {
            "encrypted-file"
        }
        fn get_metadata(
            &self,
            _: &str,
        ) -> phantom_core::error::Result<Option<phantom_vault::SecretMetadata>> {
            if !self.demoted {
                return Err(phantom_core::error::PhantomError::VaultError(
                    "metadata unavailable".to_string(),
                ));
            }
            Ok(Some(phantom_vault::SecretMetadata {
                created_at: Some(1_800_000_000),
                vault_mode: phantom_vault::metadata::VaultMode::ReadOnly,
                ..phantom_vault::SecretMetadata::default()
            }))
        }
    }

    pub(crate) fn demoted_vault() -> Box<dyn VaultBackend> {
        Box::new(LifecycleBlockedVault { demoted: true })
    }

    pub(crate) fn metadata_unreadable_vault() -> Box<dyn VaultBackend> {
        Box::new(LifecycleBlockedVault { demoted: false })
    }

    /// An initialized project (default `.phantom.toml`) with `vault` standing
    /// in for the opened vault on this thread until dropped.
    pub(crate) struct SeamProject {
        pub(crate) dir: PathBuf,
        _project: tempfile::TempDir,
        _seam: TestProject,
    }

    impl SeamProject {
        pub(crate) fn new(vault: MakeVault) -> Self {
            let project = tempfile::tempdir().unwrap();
            let dir = project.path().canonicalize().unwrap();
            phantom_core::config::PhantomConfig::new_with_defaults(
                phantom_core::config::PhantomConfig::project_id_from_path(&dir),
            )
            .save(&dir.join(".phantom.toml"))
            .unwrap();
            let seam = TestProject::install(dir.clone(), vault);
            SeamProject {
                dir,
                _project: project,
                _seam: seam,
            }
        }
    }

    #[cfg(unix)]
    pub(crate) fn keychain_with_one() -> Box<dyn VaultBackend> {
        Box::new(KeychainWithOne)
    }

    /// An initialized project whose secret is in an encrypted-file vault this
    /// process cannot open (no `PHANTOM_VAULT_PASSPHRASE`), with `vault`
    /// standing in for the OS keychain. Holds the process environment lock
    /// and restores `HOME`, `XDG_DATA_HOME` and the passphrase on drop.
    /// Unix only: the file vault lives under `HOME` there.
    #[cfg(unix)]
    pub(crate) struct LockedProject {
        pub(crate) dir: PathBuf,
        pub(crate) project_id: String,
        _project: tempfile::TempDir,
        _home: tempfile::TempDir,
        previous: Vec<(&'static str, Option<std::ffi::OsString>)>,
        _seam: TestProject,
        _guard: phantom_core::ProcessEnvGuard,
    }

    #[cfg(unix)]
    impl LockedProject {
        pub(crate) fn new(vault: MakeVault) -> Self {
            let guard = crate::test_support::env_lock();
            let previous = ["HOME", "XDG_DATA_HOME", "PHANTOM_VAULT_PASSPHRASE"]
                .into_iter()
                .map(|key| (key, std::env::var_os(key)))
                .collect();
            let home = tempfile::tempdir().unwrap();
            let project = tempfile::tempdir().unwrap();
            unsafe {
                std::env::set_var("HOME", home.path());
                std::env::remove_var("XDG_DATA_HOME");
                std::env::set_var(
                    "PHANTOM_VAULT_PASSPHRASE",
                    format!(
                        "fixture-{}",
                        phantom_core::token::PhantomToken::generate().as_str()
                    ),
                );
            }
            let dir = project.path().canonicalize().unwrap();
            let config = phantom_core::config::PhantomConfig::new_with_defaults(
                phantom_core::config::PhantomConfig::project_id_from_path(&dir),
            );
            config.save(&dir.join(".phantom.toml")).unwrap();
            let value = format!(
                "stored-{}",
                phantom_core::token::PhantomToken::generate().as_str()
            );
            phantom_vault::try_create_vault(config.local_project_id())
                .unwrap()
                .store("OPENAI_API_KEY", &value)
                .unwrap();
            unsafe { std::env::remove_var("PHANTOM_VAULT_PASSPHRASE") };
            assert!(
                phantom_vault::locked_file_vault_notice(config.local_project_id()).is_some(),
                "fixture: the file vault must read as locked"
            );
            let project_id = config.local_project_id().to_string();
            let seam = TestProject::install(dir.clone(), vault);
            LockedProject {
                dir,
                project_id,
                _project: project,
                _home: home,
                previous,
                _seam: seam,
                _guard: guard,
            }
        }
    }

    #[cfg(unix)]
    impl Drop for LockedProject {
        fn drop(&mut self) {
            for (key, value) in &self.previous {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::test_seam::{empty_keychain, keychain_with_one, LockedProject};
    use super::*;

    #[test]
    fn vault_open_context_names_the_diagnosis_and_the_unlock_variable() {
        assert!(VAULT_OPEN_FIX.contains("`phantom doctor`"));
        assert!(VAULT_OPEN_FIX.contains("PHANTOM_VAULT_PASSPHRASE"));
        assert!(VAULT_OPEN_FIX.contains("nothing was changed"));
    }

    #[test]
    fn leak_incidents_error_names_the_files_and_the_check() {
        let error =
            leak_incidents_error(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                .to_string();
        assert!(error.contains("~/.phantom/leak-incidents.jsonl"), "{error}");
        assert!(error.contains("`ls -l ~/.phantom`"), "{error}");
        assert!(error.contains("`phantom audit verify`"), "{error}");
    }

    #[test]
    fn confirmation_nonce_is_fresh_128_bit_lowercase_hex() {
        let first = fresh_confirmation_nonce();
        assert_eq!(first.len(), 32);
        assert!(first
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        assert_ne!(first, fresh_confirmation_nonce());
    }

    /// Run `load_config_if_present` on `project/.phantom.toml` in a thread
    /// and fail instead of hanging if it blocks (a FIFO opened for reading
    /// waits for a writer).
    fn load_with_deadline(
        project: &std::path::Path,
    ) -> Result<Option<phantom_core::config::PhantomConfig>, String> {
        let path = project.join(".phantom.toml");
        let (send, receive) = std::sync::mpsc::channel();
        let target = path.clone();
        std::thread::spawn(move || {
            let outcome = load_config_if_present(&target).map_err(|error| error.to_string());
            let _ = send.send(outcome);
        });
        match receive.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(outcome) => outcome,
            Err(_) => {
                // Release the blocked reader so the test process can finish.
                drop(std::fs::OpenOptions::new().write(true).open(&path));
                panic!("load_config_if_present blocked on .phantom.toml");
            }
        }
    }

    #[test]
    fn config_loads_when_regular_and_is_none_only_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_with_deadline(dir.path()).unwrap().is_none());
        phantom_core::config::PhantomConfig::new_with_defaults("util-regular".to_string())
            .save(&dir.path().join(".phantom.toml"))
            .unwrap();
        assert!(load_with_deadline(dir.path()).unwrap().is_some());
    }

    /// A dangling `.phantom.toml` symlink used to read as "not initialized",
    /// so doctor judged `./.env` and exec/sync said "run phantom init".
    #[test]
    fn dangling_config_symlink_is_an_error_not_absent() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("missing.toml", dir.path().join(".phantom.toml")).unwrap();
        let message = load_with_deadline(dir.path()).unwrap_err();
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
        assert!(message.contains("non-symlink"), "unexpected refusal text");
    }

    /// A `.phantom.toml` symlink to a file outside the project used to be
    /// followed: that file's `dotenv_path` and routes chose what exec
    /// protected, what doctor --fix repaired, and what sync pushed.
    #[test]
    fn config_symlink_outside_the_project_is_not_followed() {
        let outside = tempfile::tempdir().unwrap();
        let mut config =
            phantom_core::config::PhantomConfig::new_with_defaults("util-outside".to_string());
        config.phantom.dotenv_path = Some("prod.env".to_string());
        config.save(&outside.path().join(".phantom.toml")).unwrap();

        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            outside.path().join(".phantom.toml"),
            dir.path().join(".phantom.toml"),
        )
        .unwrap();
        let message = load_with_deadline(dir.path()).unwrap_err();
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
        assert!(
            !message.contains(&outside.path().display().to_string()),
            "refusal names the outside path"
        );
        assert!(
            !message.contains(&dir.path().display().to_string()),
            "refusal names an absolute path"
        );
    }

    #[test]
    fn config_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(dir.path().join(".phantom.toml"))
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");
        let message = load_with_deadline(dir.path()).unwrap_err();
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
    }

    #[test]
    fn config_directory_is_an_error_not_absent() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".phantom.toml")).unwrap();
        let message = load_with_deadline(dir.path()).unwrap_err();
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
    }

    /// `load_project_config` wraps every read failure with the fix: a
    /// non-regular `.phantom.toml` and a malformed one both name the check to
    /// run and the retry, instead of a bare "Failed to load".
    #[test]
    fn load_project_config_failure_names_the_fix() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".phantom.toml")).unwrap();
        let message = format!("{:#}", load_project_config(dir.path()).unwrap_err());
        assert!(
            message.starts_with("Failed to load .phantom.toml"),
            "{message}"
        );
        assert!(message.contains("never a symlink"), "{message}");
        assert!(message.contains("retry"), "{message}");

        std::fs::remove_dir(dir.path().join(".phantom.toml")).unwrap();
        std::fs::write(dir.path().join(".phantom.toml"), "[phantom\n").unwrap();
        let message = format!("{:#}", load_project_config(dir.path()).unwrap_err());
        assert!(
            message.starts_with("Failed to load .phantom.toml"),
            "{message}"
        );
        assert!(message.contains("TOML parse error"), "{message}");
    }

    /// The exact loader is the same refusal with the before-image attached:
    /// commands that bind a transaction to the config bytes report a missing
    /// or broken `.phantom.toml` exactly as read-only commands do.
    #[test]
    fn load_project_config_exact_returns_the_bytes_and_shares_the_refusals() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_project_config_exact(dir.path())
                .unwrap_err()
                .to_string(),
            load_project_config(dir.path()).unwrap_err().to_string()
        );
        let message = load_project_config_exact(dir.path())
            .unwrap_err()
            .to_string();
        assert!(message.contains("No .phantom.toml found in"), "{message}");
        assert!(message.contains("phantom init"), "{message}");

        let path = dir.path().join(".phantom.toml");
        std::fs::write(&path, "[phantom\n").unwrap();
        let message = format!("{:#}", load_project_config_exact(dir.path()).unwrap_err());
        assert!(message.starts_with(LOAD_CONFIG_FIX), "{message}");
        assert!(message.contains("TOML parse error"), "{message}");

        phantom_core::config::PhantomConfig::new_with_defaults("exact".into())
            .save(&path)
            .unwrap();
        let (config, bytes) = load_project_config_exact(dir.path()).unwrap();
        assert_eq!(bytes, std::fs::read(&path).unwrap());
        assert_eq!(
            config.local_project_id(),
            load_project_config(dir.path()).unwrap().local_project_id()
        );
    }

    #[test]
    fn load_project_config_rechecked_names_each_refusal_and_returns_the_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let message = load_project_config_rechecked(dir.path(), "changed")
            .unwrap_err()
            .to_string();
        assert!(message.contains("No .phantom.toml found in"), "{message}");

        let path = dir.path().join(".phantom.toml");
        std::fs::write(&path, "[phantom\n").unwrap();
        let message = format!(
            "{:#}",
            load_project_config_rechecked(dir.path(), "changed").unwrap_err()
        );
        assert!(message.starts_with(LOAD_CONFIG_FIX), "{message}");

        phantom_core::config::PhantomConfig::new_with_defaults("rechecked".into())
            .save(&path)
            .unwrap();
        let (found, bytes, config) = load_project_config_rechecked(dir.path(), "changed").unwrap();
        assert_eq!(found, path);
        assert_eq!(bytes, std::fs::read(&path).unwrap());
        assert_eq!(
            config.local_project_id(),
            phantom_core::config::PhantomConfig::load(&path)
                .unwrap()
                .local_project_id()
        );

        #[cfg(unix)]
        {
            let target = dir.path().join("elsewhere.toml");
            std::fs::rename(&path, &target).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let message = format!(
                "{:#}",
                load_project_config_rechecked(dir.path(), "changed").unwrap_err()
            );
            assert!(message.starts_with(CONFIG_READ_FIX), "{message}");
        }
    }

    #[test]
    fn an_empty_keychain_beside_a_locked_file_vault_is_refused() {
        let project = LockedProject::new(empty_keychain);
        let vault = open_vault("unused").unwrap();
        let config =
            phantom_core::config::PhantomConfig::load(&project.dir.join(".phantom.toml")).unwrap();
        let error = inventory_guard(vault.as_ref(), config.local_project_id(), 0).unwrap_err();
        let message = error.to_string();
        assert!(message.starts_with("Vault locked:"), "{message}");
        assert!(message.contains("PHANTOM_VAULT_PASSPHRASE"), "{message}");
    }

    #[test]
    fn a_keychain_only_listing_is_noted_and_refused_for_a_push() {
        let project = LockedProject::new(keychain_with_one);
        let vault = open_vault("unused").unwrap();
        let config =
            phantom_core::config::PhantomConfig::load(&project.dir.join(".phantom.toml")).unwrap();
        let id = config.local_project_id();
        let note = inventory_guard(vault.as_ref(), id, 1).unwrap().unwrap();
        assert!(
            note.contains("covers only the OS keychain (1 secret(s))"),
            "{note}"
        );
        let error = require_complete_inventory(vault.as_ref(), id, 1, "push to the cloud vault")
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("Refusing to push to the cloud vault from a partial inventory"),
            "{error}"
        );
    }

    /// With `PHANTOM_REQUIRE_KEYCHAIN=1` the vault is the OS keychain even
    /// when `PHANTOM_VAULT_PASSPHRASE` is set, so the file vault is never
    /// read. The passphrase used to silence the notice, and an empty keychain
    /// listing read as "no secrets".
    #[test]
    fn a_required_keychain_beside_a_file_vault_is_refused_with_a_passphrase_set() {
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(value) => unsafe { std::env::set_var("PHANTOM_REQUIRE_KEYCHAIN", value) },
                    None => unsafe { std::env::remove_var("PHANTOM_REQUIRE_KEYCHAIN") },
                }
            }
        }

        let project = LockedProject::new(empty_keychain);
        let _restore = Restore(std::env::var_os("PHANTOM_REQUIRE_KEYCHAIN"));
        unsafe {
            std::env::set_var("PHANTOM_REQUIRE_KEYCHAIN", "1");
            // Restored by `LockedProject` on drop.
            std::env::set_var(
                "PHANTOM_VAULT_PASSPHRASE",
                format!(
                    "fixture-{}",
                    phantom_core::token::PhantomToken::generate().as_str()
                ),
            );
        }
        let vault = open_vault("unused").unwrap();
        let message = inventory_guard(vault.as_ref(), &project.project_id, 0)
            .unwrap_err()
            .to_string();
        assert!(message.starts_with("Vault locked:"), "{message}");
        assert!(
            message.contains("PHANTOM_REQUIRE_KEYCHAIN is set"),
            "{message}"
        );
    }

    #[test]
    fn an_unlocked_project_passes_the_guard() {
        let _project = LockedProject::new(empty_keychain);
        let vault = open_vault("unused").unwrap();
        // Another project id has no file vault: nothing is locked for it.
        assert!(inventory_guard(vault.as_ref(), "another-project", 0)
            .unwrap()
            .is_none());
    }

    /// The ancestor search names a project root only when that root holds a
    /// regular, non-symlink `.phantom.toml`, the same file `load_project_config`
    /// would accept there. Fails on main, where `is_file()` followed an
    /// ancestor symlink and sent the user to a root whose config is refused.
    #[cfg(unix)]
    #[test]
    fn missing_config_error_ignores_a_symlinked_ancestor_config() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("phantom.toml");
        std::fs::write(&target, "[phantom]\n").unwrap();
        std::os::unix::fs::symlink(&target, root.path().join(".phantom.toml")).unwrap();
        let sub = root.path().join("sub");
        std::fs::create_dir(&sub).unwrap();

        let rendered = missing_config_error(&sub).to_string();
        assert!(!rendered.contains("inside the project"));
    }

    /// A directory named `.phantom.toml` in an ancestor is not a project root.
    #[test]
    fn missing_config_error_ignores_a_directory_ancestor_config() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(".phantom.toml")).unwrap();
        let sub = root.path().join("sub");
        std::fs::create_dir(&sub).unwrap();

        let rendered = missing_config_error(&sub).to_string();
        assert!(!rendered.contains("inside the project"));
    }

    /// A regular ancestor `.phantom.toml` is still named as the project root.
    #[test]
    fn missing_config_error_names_a_regular_ancestor_config() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(".phantom.toml"), "[phantom]\n").unwrap();
        let sub = root.path().join("sub");
        std::fs::create_dir(&sub).unwrap();

        let rendered = missing_config_error(&sub).to_string();
        assert!(rendered.contains("inside the project"));
    }

    /// `config_presence` agrees with `load_config_if_present`: absent is
    /// absent, a regular file is present, and anything else that exists
    /// (directory, symlink, dangling symlink) is a refusal, never absent.
    #[cfg(unix)]
    #[test]
    fn config_presence_matches_the_regular_file_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".phantom.toml");
        assert_eq!(config_presence(&path), ConfigPresence::Absent);
        assert!(matches!(load_config_if_present(&path), Ok(None)));

        std::os::unix::fs::symlink(dir.path().join("absent.toml"), &path).unwrap();
        assert_eq!(config_presence(&path), ConfigPresence::NotRegular);
        assert!(load_config_if_present(&path).is_err());
        std::fs::remove_file(&path).unwrap();

        std::fs::create_dir(&path).unwrap();
        assert_eq!(config_presence(&path), ConfigPresence::NotRegular);
        assert!(load_config_if_present(&path).is_err());
        std::fs::remove_dir(&path).unwrap();

        phantom_core::config::PhantomConfig::new_with_defaults("presence".to_string())
            .save(&path)
            .unwrap();
        assert_eq!(config_presence(&path), ConfigPresence::Regular);
        assert!(matches!(load_config_if_present(&path), Ok(Some(_))));
    }
}

/// Every command that needs the project config reads `.phantom.toml` only as
/// a regular, non-symlink file, through [`load_config_if_present`] or
/// [`load_project_config`].
#[cfg(all(test, unix))]
mod config_gate_tests {
    use super::test_seam::TestProject;
    use super::CONFIG_NOT_REGULAR;
    use phantom_vault::VaultBackend;
    use std::path::{Path, PathBuf};

    /// A vault that fails the test if a command reaches it: every command
    /// here must refuse the config before it opens the vault.
    struct UnreachableVault;

    impl VaultBackend for UnreachableVault {
        fn store(&self, _: &str, _: &str) -> phantom_core::error::Result<()> {
            panic!("vault reached past a refused .phantom.toml")
        }
        fn retrieve(&self, _: &str) -> phantom_core::error::Result<zeroize::Zeroizing<String>> {
            panic!("vault reached past a refused .phantom.toml")
        }
        fn delete(&self, _: &str) -> phantom_core::error::Result<()> {
            panic!("vault reached past a refused .phantom.toml")
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            panic!("vault reached past a refused .phantom.toml")
        }
        fn backend_name(&self) -> &str {
            panic!("vault reached past a refused .phantom.toml")
        }
    }

    fn unreachable_vault() -> Box<dyn VaultBackend> {
        Box::new(UnreachableVault)
    }

    type Command = (&'static str, fn() -> anyhow::Result<()>);

    /// The commands under test, each run with `project_dir()` pointing at a
    /// project whose `.phantom.toml` is not a regular file.
    fn commands() -> Vec<Command> {
        use crate::commands::*;
        vec![
            ("list", || list::run_with_expiry(false, false, None)),
            ("reveal", || reveal::run("FIXTURE_NAME", false, false)),
            ("status --oneline", || status::run(true, false)),
            ("watch", || watch::run_with_rotate(false, false)),
            ("add", || {
                add::run(
                    "FIXTURE_NAME",
                    None,
                    true,
                    add::StdinLines::SingleOnly,
                    false,
                    false,
                    false,
                )
            }),
            ("expiry", || expiry::run(30, false, false, false)),
            ("expiry set", || expiry::run_set("FIXTURE_NAME", 30)),
            ("expiry enforce", || expiry::run_enforce(false, false)),
            ("expiry rotate", || expiry::run_rotate("FIXTURE_NAME")),
            ("rotate --all", || rotate::run_batch(30, false, false)),
            ("validate", || validate::run(false, None, false)),
            ("validate schedule --status", || {
                validation_scheduler::run_schedule(None, true, false, false)
            }),
            ("validate history", || {
                validation_scheduler::run_history(None, false)
            }),
            ("grant list", || grant::list::run_list(false)),
            ("grant status", || grant::status::run_status(None, false)),
            ("grant revoke", || {
                grant::revoke::run_revoke("openai", false)
            }),
            ("leaks plan", || leaks::run_plan(0.0, false)),
        ]
    }

    /// Commands that load the config through `load_project_config` or
    /// `load_project_config_exact` and so share one wording for a missing or
    /// unparseable `.phantom.toml`. Each used to carry its own copy ("Not
    /// initialized.", "No .phantom.toml found.", a bare "Failed to load").
    fn shared_wording_commands() -> Vec<Command> {
        use crate::commands::*;
        vec![
            ("list", || list::run_with_expiry(false, false, None)),
            ("watch", || watch::run_with_rotate(false, false)),
            ("expiry set", || expiry::run_set("FIXTURE_NAME", 30)),
            ("validate", || validate::run(false, None, false)),
            ("validate schedule --status", || {
                validation_scheduler::run_schedule(None, true, false, false)
            }),
            ("validate history", || {
                validation_scheduler::run_history(None, false)
            }),
        ]
    }

    /// Every shared-wording command's refusal for `project`, rendered as the
    /// CLI prints it (headline, then causes), with the vault unreachable.
    fn refusals(project: &Path) -> Vec<(&'static str, String)> {
        shared_wording_commands()
            .into_iter()
            .map(|(label, command)| {
                let dir = project.to_path_buf();
                let message = std::thread::spawn(move || {
                    let _seam = TestProject::install(dir, unreachable_vault);
                    format!("{:#}", command().expect_err("command must refuse"))
                })
                .join()
                .unwrap_or_else(|_| panic!("{label} reached the vault"));
                (label, message)
            })
            .collect()
    }

    #[test]
    fn a_missing_config_gets_one_message_from_every_command() {
        colored::control::set_override(false);
        let (_dir, project) = project();
        for (label, message) in refusals(&project) {
            assert!(
                message.starts_with("No .phantom.toml found in "),
                "{label}: {message}"
            );
            assert!(message.contains("phantom init"), "{label}: {message}");
            assert!(
                message.contains("cd into a project that already has one"),
                "{label}: {message}"
            );
        }
    }

    /// Run from a subdirectory of a project, the fix is `cd` to the project
    /// root, never a second `phantom init`.
    #[test]
    fn a_project_subdirectory_is_sent_to_the_project_root_by_every_command() {
        colored::control::set_override(false);
        let (_dir, project) = project();
        phantom_core::config::PhantomConfig::new_with_defaults("gate-root".to_string())
            .save(&project.join(".phantom.toml"))
            .unwrap();
        let sub = project.join("packages").join("web");
        std::fs::create_dir_all(&sub).unwrap();
        for (label, message) in refusals(&sub) {
            assert!(
                message.contains("this directory is inside the project at"),
                "{label}: {message}"
            );
            assert!(
                message.ends_with(&format!("Run cd {}, then retry.", project.display())),
                "{label}: {message}"
            );
            assert!(!message.contains("phantom init"), "{label}: {message}");
        }
    }

    /// A config that does not parse is never "not initialized": every
    /// command names the fix and the TOML position, and stops before the
    /// vault.
    #[test]
    fn a_broken_config_gets_the_fix_and_the_parse_position_from_every_command() {
        let (_dir, project) = project();
        std::fs::write(project.join(".phantom.toml"), "[phantom\n").unwrap();
        for (label, message) in refusals(&project) {
            assert!(
                message.starts_with(super::LOAD_CONFIG_FIX),
                "{label}: {message}"
            );
            assert!(message.contains("TOML parse error"), "{label}: {message}");
            assert!(!message.contains("phantom init"), "{label}: {message}");
        }
    }

    /// Run `command` against `project` on a fresh thread and judge it: it
    /// must fail with the non-regular refusal, without blocking (a FIFO
    /// opened for reading waits for a writer) and without reaching the vault.
    /// `Err` names what went wrong.
    fn judge(project: &Path, command: fn() -> anyhow::Result<()>) -> Result<(), &'static str> {
        let (send, receive) = std::sync::mpsc::channel();
        let dir = project.to_path_buf();
        std::thread::spawn(move || {
            let _seam = TestProject::install(dir, unreachable_vault);
            let outcome = command().map_err(|error| format!("{error:#}"));
            let _ = send.send(outcome);
        });
        match receive.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(Ok(())) => Err("accepted it"),
            Ok(Err(message)) if message.contains(CONFIG_NOT_REGULAR) => Ok(()),
            Ok(Err(_)) => Err("failed without the non-regular refusal"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Release the blocked reader so the thread can finish.
                drop(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(project.join(".phantom.toml")),
                );
                Err("blocked on it")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("panicked (reached the vault)")
            }
        }
    }

    fn assert_every_command_refuses(project: &Path, case: &str) {
        let failures: Vec<String> = commands()
            .into_iter()
            .filter_map(|(label, command)| {
                judge(project, command)
                    .err()
                    .map(|what| format!("{label}: {what}"))
            })
            .collect();
        assert!(
            failures.is_empty(),
            ".phantom.toml as a {case}, commands that did not refuse it:\n  {}",
            failures.join("\n  ")
        );
    }

    fn project() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        (dir, path)
    }

    /// A symlink to a config outside the project used to be followed: its
    /// `dotenv_path`, services and project id chose which dotenv, vault and
    /// policy the command used.
    #[test]
    fn config_symlink_outside_the_project_is_refused_by_every_command() {
        let outside = tempfile::tempdir().unwrap();
        let mut config =
            phantom_core::config::PhantomConfig::new_with_defaults("gate-outside".to_string());
        config.phantom.dotenv_path = Some("prod.env".to_string());
        config.save(&outside.path().join(".phantom.toml")).unwrap();
        let (_dir, project) = project();
        std::os::unix::fs::symlink(
            outside.path().join(".phantom.toml"),
            project.join(".phantom.toml"),
        )
        .unwrap();
        assert_every_command_refuses(&project, "outside symlink");
    }

    /// A dangling symlink used to read as "not initialized" (or, for
    /// `leaks plan`, as the default policy).
    #[test]
    fn dangling_config_symlink_is_refused_by_every_command() {
        let (_dir, project) = project();
        std::os::unix::fs::symlink("missing.toml", project.join(".phantom.toml")).unwrap();
        assert_every_command_refuses(&project, "dangling symlink");
    }

    #[test]
    fn config_fifo_is_refused_by_every_command_without_blocking() {
        let (_dir, project) = project();
        let status = std::process::Command::new("mkfifo")
            .arg(project.join(".phantom.toml"))
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");
        assert_every_command_refuses(&project, "fifo");
    }

    #[test]
    fn config_directory_is_refused_by_every_command() {
        let (_dir, project) = project();
        std::fs::create_dir(project.join(".phantom.toml")).unwrap();
        assert_every_command_refuses(&project, "directory");
    }
}

#[cfg(test)]
mod proxy_start_error_tests {
    use super::*;

    #[test]
    fn proxy_start_error_says_what_failed_and_what_to_do() {
        let message = proxy_start_error("address already in use").to_string();
        assert!(
            message.starts_with(
                "Failed to start the local proxy on 127.0.0.1: address already in use."
            ),
            "{message}"
        );
        assert!(message.contains("allows local TCP listeners"), "{message}");
        assert!(message.contains("`phantom doctor`"), "{message}");
    }
}

#[cfg(test)]
mod challenge_retry_tests {
    use super::*;

    #[test]
    fn shared_inventory_and_config_failures_name_the_diagnosis_command() {
        assert!(LIST_VAULT_FIX.starts_with("Failed to list secrets"));
        assert!(LIST_VAULT_FIX.contains("`phantom doctor`"));
        assert!(LOAD_CONFIG_FIX.contains("never a symlink"));
        for fix in [PROJECT_DIR_FIX, VAULT_METADATA_FIX, CONFIG_READ_FIX] {
            assert!(fix.starts_with("Failed to"), "{fix}");
            assert!(fix.contains('`'), "{fix}");
        }
        assert!(PROJECT_DIR_FIX.contains("`cd <your-project>`"));
        assert!(VAULT_METADATA_FIX.contains("`phantom doctor`"));
        assert!(CONFIG_READ_FIX.contains("`phantom doctor`"));
        for fix in [
            DOTENV_RESOLVE_FIX,
            DOTENV_UTF8_FIX,
            CONFIRM_READ_FIX,
            AUDIT_REQUIRED_FIX,
            METADATA_READ_FIX,
            CONFIG_SNAPSHOT_FIX,
            CONFIG_RENDER_FIX,
            DOTENV_UTF8_REFUSAL_FIX,
        ] {
            assert!(fix.starts_with("Failed to"), "{fix}");
            assert!(
                fix.contains('`')
                    || fix.contains("PHANTOM_AUDIT")
                    || fix.contains("interactive terminal"),
                "{fix}"
            );
        }
        assert!(DOTENV_RESOLVE_FIX.contains("`phantom doctor`"));
        assert!(DOTENV_UTF8_FIX.contains("UTF-8"));
        assert!(CONFIRM_READ_FIX.contains("interactive terminal"));
        assert!(AUDIT_REQUIRED_FIX.contains("unset PHANTOM_AUDIT"));
        assert!(AUDIT_REQUIRED_FIX.contains("no secret value was read"));
        assert!(METADATA_READ_FIX.contains("`phantom doctor`"));
        assert!(CONFIG_SNAPSHOT_FIX.contains("`phantom doctor`"));
        assert!(CONFIG_RENDER_FIX.contains("nothing was written"));
        assert!(DOTENV_UTF8_REFUSAL_FIX.contains("UTF-8"));
        let inspect = inspect_file_fix(std::path::Path::new(".env.example"));
        assert!(inspect.starts_with("Failed to safely inspect .env.example"));
        assert!(inspect.contains("not a symlink"));
    }

    #[test]
    fn challenge_retry_names_the_exact_command() {
        assert_eq!(
            challenge_retry("phantom sync"),
            "Re-run `phantom sync` and type the challenge exactly."
        );
        assert_eq!(
            challenge_retry("phantom open <TARGET>"),
            "Re-run `phantom open <TARGET>` and type the challenge exactly."
        );
    }
}

#[cfg(test)]
mod missing_dotenv_tests {
    use super::*;

    /// The two refusals most commands share each say what stopped, why, and
    /// what to do next, in one wording.
    #[test]
    fn shared_dotenv_and_lock_refusals_name_the_next_step() {
        let malformed = malformed_dotenv_message("status is indeterminate");
        assert!(
            malformed.starts_with("Managed dotenv is malformed; status is indeterminate. "),
            "{malformed}"
        );
        assert!(malformed.contains(DOTENV_LINE_FIX), "{malformed}");
        assert!(malformed.contains("`phantom doctor`"), "{malformed}");
        assert!(DOTENV_LINE_FIX.contains("one KEY=value per line"));
        assert!(DOTENV_LINE_FIX.contains("rerun the command"));

        assert!(PROJECT_LOCK_BUSY.starts_with("Could not lock this project"));
        assert!(PROJECT_LOCK_BUSY.contains("Another phantom command"));
        assert!(PROJECT_LOCK_BUSY.contains("wait for it to finish, then rerun the command"));
    }

    #[test]
    fn missing_dotenv_names_what_to_create_or_run() {
        let message = missing_dotenv_message();
        assert!(message.starts_with("No .env file found"), "{message}");
        assert!(message.contains("KEY=value"), "{message}");
        assert!(message.contains("`phantom init --empty`"), "{message}");
        assert!(
            message.contains("https://phm.dev/docs/getting-started"),
            "{message}"
        );
    }
}

#[cfg(test)]
mod human_age_tests {
    use super::*;

    #[test]
    fn human_age_picks_the_largest_whole_unit() {
        for (secs, want) in [
            (0, "0s ago"),
            (59, "59s ago"),
            (60, "1m ago"),
            (3599, "59m ago"),
            (3600, "1h ago"),
            (86_399, "23h ago"),
            (86_400, "1d ago"),
            (86_400 * 400, "400d ago"),
        ] {
            assert_eq!(human_age(secs), want);
        }
    }

    #[test]
    fn snapshot_of_a_non_regular_file_names_the_fix() {
        let dir = tempfile::tempdir().unwrap();
        let error = snapshot_regular_file(dir.path()).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("Failed to safely inspect"), "{message}");
        assert!(message.contains("not a symlink"), "{message}");
    }
}
