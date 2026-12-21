use crate::commands::report_json::with_schema_pretty;
use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::DotenvFile;
use phantom_core::error::PhantomError;
use phantom_core::token::TokenMap;
use phantom_vault::{InitFile, InitSecret, VaultBackend};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

fn stdin_is_tty() -> bool {
    std::io::stdin().is_terminal()
}

struct AddPlan {
    mutation: InitSecret,
    files: Vec<InitFile>,
    env_path: PathBuf,
}

/// Add one secret through a single exact-before project transaction.
/// How `phantom add --stdin` treats input with more than one line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdinLines {
    /// Default: a single line is stored; more than one line is refused.
    SingleOnly,
    /// `--multiline`: store the whole value, inner line breaks kept.
    Multiline,
    /// `--first-line`: store only line 1 (pass/gopass put metadata after it).
    FirstLine,
}

pub fn run(
    name: &str,
    value_arg: Option<String>,
    from_stdin: bool,
    lines: StdinLines,
    dry_run: bool,
    generate: bool,
    json: bool,
) -> Result<()> {
    if let Some(mut value) = value_arg {
        value.zeroize();
        anyhow::bail!(
            "Positional secret values are disabled because command-line arguments can be exposed by process inspection. Omit the value for a hidden terminal prompt (`phantom add NAME`), or pipe it in (`phantom add NAME --stdin < file`)."
        );
    }
    validate_secret_name(name)?;

    let project_dir = crate::util::project_dir()?
        .canonicalize()
        .context("Failed to resolve the current project directory")?;
    let config_path = project_dir.join(".phantom.toml");
    let (config, config_before) = load_config_exact(&config_path).map_err(|error| {
        if error.downcast_ref::<NotInitialized>().is_some() {
            anyhow::anyhow!(
                "Project is not initialized. Run `phantom init --empty` first; `phantom add` will not create config, gitignore, or vault state outside its secret transaction."
            )
        } else {
            error
        }
    })?;
    validate_managed_dotenv_preflight(&project_dir, &config)?;
    if dry_run {
        return dry_run_add(&project_dir, &config_path, &config, name);
    }
    if !generate {
        // Refuse an unusable value source before opening the vault: opening
        // it takes project locks and creates app-data directories, so an
        // argument-level rejection must not leave profile files behind.
        ensure_readable_value_source(from_stdin)?;
    }
    let vault = crate::util::open_vault(config.local_project_id())?;
    ensure_secret_absent(vault.as_ref(), config.local_project_id(), name)?;

    if generate {
        // Quiet stderr only while the JSON receipt is the durability record.
        // Human `phantom add --generate` still prints the warning.
        let receipt = {
            let _quiet = json.then(phantom_core::interactive_warn::SuppressGuard::arm);
            phantom_mcp::generate_secret(&project_dir, vault.as_ref(), &config_before, name)?
        };
        if json {
            println!(
                "{}",
                with_schema_pretty(
                    serde_json::to_string_pretty(&phantom_mcp::add_v1_body(&receipt))?,
                    "add.v1",
                )?
            );
        } else {
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "name": receipt.name,
                    "fingerprint": receipt.fingerprint,
                }))?
            );
        }
        return Ok(());
    }

    // Existing-name authority is resolved from value-blind vault metadata
    // before stdin or the hidden prompt is touched. A second check in
    // `prepare_add_plan` closes the race between this preflight and commit.
    let value = read_secret_value(name, from_stdin, lines)?;
    let plan = prepare_add_plan(
        &project_dir,
        &config_path,
        config,
        config_before,
        vault.as_ref(),
        name,
        value.as_str(),
    )?;

    phantom_vault::commit_init(
        &project_dir,
        vault.as_ref(),
        vec![plan.mutation],
        plan.files,
    )
    .context(
        "Add transaction failed; exact transaction-owned state was rolled back where verifiable. Inspect the vault and managed dotenv before retrying.",
    )?;

    println!(
        "{} Stored {} in vault ({}) and updated {} (value never printed)",
        "ok".green().bold(),
        name.bold(),
        vault.backend_name().dimmed(),
        plan.env_path
            .file_name()
            .and_then(|part| part.to_str())
            .unwrap_or("managed dotenv")
            .cyan()
    );
    Ok(())
}

/// Plan an add from the config and dotenv only. Vault membership is not
/// listed: opening the vault can take the project lock and create app-data
/// directories.
fn dry_run_add(
    project_dir: &Path,
    config_path: &Path,
    config: &PhantomConfig,
    name: &str,
) -> Result<()> {
    let resolved = phantom_core::managed_dotenv::resolve_dotenv(project_dir, config, &[])
        .context("Failed to resolve the managed dotenv")?;
    crate::commands::plan_print::print_plan(
        "add",
        &[name.to_string()],
        &[],
        &[config_path.to_path_buf(), resolved.path],
        project_dir,
        false,
        &[],
        true,
        false,
    );
    Ok(())
}

pub(super) fn validate_managed_dotenv_preflight(
    project_dir: &Path,
    config: &PhantomConfig,
) -> Result<()> {
    let resolved = phantom_core::managed_dotenv::resolve_dotenv(project_dir, config, &[])
        .context("Failed to resolve the managed dotenv before vault access or secret input")?;
    if let Some(dotenv) = resolved.file.as_ref() {
        dotenv.validate_for_mutation().with_context(|| {
            crate::util::malformed_dotenv_message("add stopped before vault access or secret input")
        })?;
    }
    Ok(())
}

/// Refuse a name the vault already holds, before any value is read. Beside an
/// encrypted-file vault this process cannot open, the listing covers only the
/// OS keychain, so absence cannot be established: the name may be in that
/// file, and storing it would split the project's secrets across two vaults.
fn ensure_secret_absent(vault: &dyn VaultBackend, project_id: &str, name: &str) -> Result<()> {
    let vault_names = vault.list().context(crate::util::LIST_VAULT_FIX)?;
    crate::util::require_complete_inventory(vault, project_id, vault_names.len(), "add a secret")?;
    if vault_names.iter().any(|existing| existing == name) {
        anyhow::bail!(
            "Secret '{name}' is already protected. `phantom add` creates new names only and refuses replacement before reading a value. Use the trusted-terminal `phantom remove {name}` ceremony first if you explicitly intend a separate, non-atomic remove-and-add sequence."
        );
    }
    Ok(())
}

/// Upper bound on a value piped through `phantom add --stdin`. Generous for
/// any real credential (a 4096-bit PEM private key or a cloud service-account
/// JSON document is a few KiB) while keeping a runaway producer such as
/// `/dev/zero` from growing memory without limit.
const MAX_STDIN_VALUE_BYTES: usize = 64 * 1024;

/// Refuse an add whose value source cannot work, before any vault or file
/// state is touched: `--stdin` requires a pipe (a terminal would echo typed
/// input), and without it the hidden prompt requires a terminal.
fn ensure_readable_value_source(from_stdin: bool) -> Result<()> {
    if from_stdin {
        if stdin_is_tty() {
            anyhow::bail!(
                "--stdin reads from a pipe, but stdin is a terminal, where typed input would echo. Omit {} for the hidden prompt.",
                "--stdin".cyan().bold()
            );
        }
    } else if !stdin_is_tty() {
        anyhow::bail!(
            "stdin is not a terminal. Omit the value for a hidden prompt, or use {} to read it from a pipe.",
            "--stdin".cyan().bold()
        );
    }
    Ok(())
}

fn read_secret_value(name: &str, from_stdin: bool, lines: StdinLines) -> Result<Zeroizing<String>> {
    // Re-checked here so the contract holds for every caller, not only the
    // preflight `run` performs before the vault is opened.
    ensure_readable_value_source(from_stdin)?;
    if from_stdin {
        return read_stdin_value(std::io::stdin().lock(), lines);
    }
    let secret = rpassword::prompt_password(format!("Value for {name}: "))
        .context("Could not read the hidden secret prompt. Run `phantom add <NAME>` from an interactive terminal, or pipe the value with `phantom add <NAME> --stdin`")?;
    if secret.is_empty() {
        anyhow::bail!(
            "Empty value; nothing was stored. Re-run `phantom add {name}` and type or paste the value at the hidden prompt."
        );
    }
    Ok(Zeroizing::new(secret))
}

/// Read one value from a piped producer, up to EOF.
///
/// Trailing line endings are dropped first, so `echo "$VALUE" |` is one line.
/// Input that still spans more than one line is refused unless the caller
/// said what to store: `--multiline` keeps every line exactly (a PEM key or
/// service-account JSON, as `phantom init` stores quoted multi-line values),
/// `--first-line` keeps only line 1 (pass/gopass metadata follows it).
/// Guessing either way would silently store a broken credential, and `add`
/// is create-only, so it cannot be redone in place. Oversized, multi-line
/// and non-UTF-8 input is refused before any vault write, and no refusal
/// contains input bytes.
fn read_stdin_value(reader: impl std::io::Read, lines: StdinLines) -> Result<Zeroizing<String>> {
    use std::io::Read;

    // Sized once so the buffer never regrows and leaves unwiped copies.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_STDIN_VALUE_BYTES + 1));
    reader
        .take(MAX_STDIN_VALUE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("Could not read the secret from stdin. Check that the producing command succeeded, then rerun `phantom add <NAME> --stdin`")?;
    if bytes.len() > MAX_STDIN_VALUE_BYTES {
        anyhow::bail!(
            "Value on stdin exceeds {} KiB, the limit for one secret; nothing was stored. Pipe only the value itself, for example `printf %s \"$VALUE\" | phantom add NAME --stdin`, not a whole file or a command's full output.",
            MAX_STDIN_VALUE_BYTES / 1024
        );
    }
    while bytes.ends_with(b"\n") || bytes.ends_with(b"\r") {
        bytes.pop();
    }
    let line_count = count_lines(&bytes);
    if line_count > 1 {
        match lines {
            StdinLines::Multiline => {}
            StdinLines::FirstLine => {
                let end = bytes
                    .iter()
                    .position(|byte| *byte == b'\n' || *byte == b'\r')
                    .unwrap_or(bytes.len());
                // Truncate in place: the dropped tail stays inside the
                // zeroizing allocation and is wiped with it.
                bytes.truncate(end);
            }
            StdinLines::SingleOnly => anyhow::bail!(
                "Input on stdin has {line_count} lines; pass --multiline to store all of it or --first-line to store only the first; nothing was stored. For example: `phantom add NAME --stdin --multiline < key.pem`."
            ),
        }
    }
    if bytes.is_empty() {
        anyhow::bail!(
            "Received empty value on stdin; nothing was stored. The variable or command piped in produced nothing: check it is set, for example `printf %s \"$VALUE\" | phantom add NAME --stdin`."
        );
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| {
            anyhow::anyhow!(
                "Value on stdin is not valid UTF-8; nothing was stored. Secrets are stored as text: re-save the source as UTF-8, or pipe a text encoding of binary data (for example `base64 < key.bin | phantom add NAME --stdin`)."
            )
        })?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Count lines, treating `\n`, `\r\n` and a lone `\r` as one break each.
fn count_lines(bytes: &[u8]) -> usize {
    let mut breaks = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\n' => breaks += 1,
            b'\r' => {
                breaks += 1;
                if bytes.get(index + 1) == Some(&b'\n') {
                    index += 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    breaks + 1
}

#[allow(clippy::too_many_arguments)]
fn prepare_add_plan(
    project_dir: &Path,
    config_path: &Path,
    mut config: PhantomConfig,
    config_before: Vec<u8>,
    vault: &dyn VaultBackend,
    name: &str,
    value: &str,
) -> Result<AddPlan> {
    let vault_names = vault.list().context(crate::util::LIST_VAULT_FIX)?;
    if vault_names.iter().any(|existing| existing == name) {
        anyhow::bail!(
            "Secret '{name}' became protected during add preflight; refusing replacement. Another phantom process added it first: check `phantom list`, and use that value or `phantom remove {name}` before adding again"
        );
    }
    let resolved =
        phantom_core::managed_dotenv::resolve_dotenv(project_dir, &config, &vault_names)?;
    let env_path = resolved.path;
    let env_before = crate::util::snapshot_regular_file(&env_path)?;
    let env_after = rewrite_dotenv(env_before.as_deref(), name)?;
    let before = snapshot_secret(vault, name)?;
    if before.is_some() {
        anyhow::bail!(
            "Secret '{name}' became protected during add preflight; refusing replacement. Another phantom process added it first: check `phantom list`, and use that value or `phantom remove {name}` before adding again"
        );
    }

    let mutation = InitSecret::replace_if_unchanged(name, None::<String>, value);
    let config_after = if config.phantom.dotenv_path.is_none() && vault_names.is_empty() {
        config.phantom.dotenv_path = Some(
            phantom_core::managed_dotenv::dotenv_basename(project_dir, &env_path)
                .context("Failed to persist the managed dotenv mapping")?,
        );
        toml::to_string_pretty(&config)
            .context("Failed to serialize managed dotenv configuration")?
            .into_bytes()
    } else {
        config_before.clone()
    };
    // Even when no config field changes, the exact no-op replacement keeps
    // config identity/lifecycle policy inside the same transaction boundary.
    let mut files = vec![InitFile::replace_if_unchanged(
        config_path,
        Some(config_before),
        config_after,
    )];
    files.push(InitFile::replace_if_unchanged(&env_path, env_before, env_after).commit_last());
    Ok(AddPlan {
        mutation,
        files,
        env_path,
    })
}

/// Reject a name that is not a canonical environment-variable name. The bad
/// input is never echoed: a name typed by mistake can be a pasted value, and
/// this refusal is safe to log verbatim.
pub(super) fn validate_secret_name(name: &str) -> Result<()> {
    if !phantom_core::dotenv::is_canonical_env_name(name) {
        anyhow::bail!(
            "Invalid secret name: names are environment-variable names like OPENAI_API_KEY — only letters, digits, and '_', and they may not start with a digit. Check for spaces, dashes, or a leading digit, then retry with the corrected name"
        );
    }
    Ok(())
}

/// No `.phantom.toml` exists at the path [`load_config_exact`] was given.
#[derive(Debug)]
struct NotInitialized;

impl std::fmt::Display for NotInitialized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Project is not initialized. Run `phantom init --empty` first.")
    }
}

impl std::error::Error for NotInitialized {}

/// The config at `path` and its exact bytes, read only as a regular,
/// non-symlink file (see [`crate::util::load_config_if_present`]).
pub(super) fn load_config_exact(path: &Path) -> Result<(PhantomConfig, Vec<u8>)> {
    let (config, before) = PhantomConfig::read_regular(path)
        .map_err(phantom_core::error::PhantomError::from)
        .context(crate::util::LOAD_CONFIG_FIX)?
        .ok_or(NotInitialized)?;
    if !phantom_core::fs::file_unchanged(path, Some(before.as_slice()))
        .context("Failed to recheck .phantom.toml")?
    {
        anyhow::bail!(".phantom.toml changed while `phantom add` was preparing; no secret was read or stored. Make sure no other phantom command or editor is writing it, then rerun `phantom add <NAME>`");
    }
    Ok((config, before))
}

pub(super) fn snapshot_secret(
    vault: &dyn VaultBackend,
    name: &str,
) -> Result<Option<Zeroizing<String>>> {
    match vault.retrieve(name) {
        Ok(value) => Ok(Some(value)),
        Err(PhantomError::SecretNotFound(_)) => Ok(None),
        Err(error) => Err(anyhow::anyhow!(
            "Failed to snapshot destination secret '{name}': {error}"
        )),
    }
}

pub(super) fn rewrite_dotenv(before: Option<&[u8]>, name: &str) -> Result<Vec<u8>> {
    let content = Zeroizing::new(match before {
        Some(bytes) => String::from_utf8(bytes.to_vec())
            .context("Managed dotenv is not valid UTF-8, so `phantom add` will not rewrite it. Re-save the file as UTF-8 (or point `.phantom.toml` at another dotenv), then rerun `phantom add <NAME>`")?,
        None => String::new(),
    });
    let dotenv = DotenvFile::parse_str(content.as_str());
    dotenv
        .validate_for_mutation()
        .context("Managed dotenv is malformed; nothing was changed. Fix the line it names (KEY=value form), or run `phantom doctor`, then rerun `phantom add <NAME>`")?;
    let mut tokens = TokenMap::new();
    tokens.insert(name.to_string());
    let (rewritten, mut originals) = dotenv
        .upsert_with_phantoms(&tokens)
        .context("Managed dotenv cannot be rewritten safely; nothing was changed. Run `phantom doctor` to see which entry blocks it, fix that line, then rerun `phantom add <NAME>`")?;
    for original in originals.values_mut() {
        original.zeroize();
    }
    originals.clear();
    let mut after = Zeroizing::new(rewritten);
    Ok(std::mem::take(&mut *after).into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_value_error_shows_the_working_commands() {
        let error = run(
            "API_KEY",
            Some("not-a-real-value".into()),
            false,
            StdinLines::SingleOnly,
            false,
            false,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("`phantom add NAME`"), "{error}");
        assert!(
            error.contains("`phantom add NAME --stdin < file`"),
            "{error}"
        );
        assert!(!error.contains("not-a-real-value"), "{error}");
    }
    use crate::util::test_seam::{tree_snapshot, EnvRestore};
    use phantom_core::error::Result as PhantomResult;
    use phantom_vault::file::FileVault;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct AmbiguousCasVault {
        inner: FileVault,
        calls: AtomicUsize,
    }

    impl VaultBackend for AmbiguousCasVault {
        fn store(&self, name: &str, value: &str) -> PhantomResult<()> {
            self.inner.store(name, value)
        }
        fn retrieve(&self, name: &str) -> PhantomResult<Zeroizing<String>> {
            self.inner.retrieve(name)
        }
        fn delete(&self, name: &str) -> PhantomResult<()> {
            self.inner.delete(name)
        }
        fn compare_and_swap(
            &self,
            name: &str,
            expected: Option<&str>,
            replacement: Option<&str>,
        ) -> PhantomResult<bool> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                let _ = self.inner.compare_and_swap(name, expected, replacement)?;
                return Err(PhantomError::VaultError(
                    "injected ambiguous CAS failure".to_string(),
                ));
            }
            self.inner.compare_and_swap(name, expected, replacement)
        }
        fn list(&self) -> PhantomResult<Vec<String>> {
            self.inner.list()
        }
        fn backend_name(&self) -> &str {
            "ambiguous-cas"
        }
    }

    fn initialized(dir: &TempDir) -> (PathBuf, PhantomConfig, Vec<u8>, FileVault) {
        let project = dir.path().canonicalize().unwrap();
        let config_path = project.join(".phantom.toml");
        PhantomConfig::new_with_defaults(PhantomConfig::project_id_from_path(&project))
            .save(&config_path)
            .unwrap();
        let (config, before) = load_config_exact(&config_path).unwrap();
        let vault = FileVault::new(
            &crate::test_support::canonical_tempdir_path(dir),
            "add-test",
            "passphrase".to_string(),
        )
        .unwrap();
        (config_path, config, before, vault)
    }

    /// Beside an encrypted-file vault this process cannot open, the vault is
    /// the OS keychain: add read the name as absent and would store it there,
    /// beside the copy in the locked file.
    #[cfg(unix)]
    #[test]
    fn add_beside_a_locked_file_vault_refuses_before_reading_a_value() {
        use crate::util::test_seam::{empty_keychain, keychain_with_one, LockedProject};
        for (make, lead) in [
            (
                empty_keychain as crate::util::test_seam::MakeVault,
                "Vault locked:",
            ),
            (
                keychain_with_one,
                "Refusing to add a secret from a partial inventory",
            ),
        ] {
            let project = LockedProject::new(make);
            let vault = crate::util::open_vault(&project.project_id).unwrap();

            let outcome = ensure_secret_absent(vault.as_ref(), &project.project_id, "NEW_KEY");

            assert!(outcome.is_err(), "absence cannot be established");
            let message = outcome.err().unwrap().to_string();
            assert!(message.starts_with(lead));
            assert!(message.contains("PHANTOM_VAULT_PASSPHRASE"));
        }
    }

    #[test]
    fn stdin_tty_check_does_not_panic() {
        let _ = stdin_is_tty();
    }

    /// Runtime-generated, credential-free fixture text so no secret-shaped
    /// literal lands in history.
    fn fixture_line(label: &str) -> String {
        format!("{label}-{:016x}", std::process::id() as u64 ^ 0x5eed_5eed)
    }

    #[test]
    fn stdin_value_keeps_every_line_of_a_multi_line_value() {
        let first = fixture_line("first");
        let middle = fixture_line("middle");
        let last = fixture_line("last");
        let piped = format!("{first}\n{middle}\r\n{last}\n");

        let value = read_stdin_value(
            std::io::Cursor::new(piped.into_bytes()),
            StdinLines::Multiline,
        )
        .unwrap();

        assert_eq!(value.as_str(), format!("{first}\n{middle}\r\n{last}"));
    }

    #[test]
    fn multi_line_stdin_value_without_a_flag_is_refused_without_echoing_input() {
        let first = fixture_line("alpha");
        let second = fixture_line("bravo");
        for piped in [
            format!("{first}\n{second}\n"),
            format!("{first}\r\n{second}"),
            format!("{first}\r{second}\r\n"),
        ] {
            let error = read_stdin_value(
                std::io::Cursor::new(piped.into_bytes()),
                StdinLines::SingleOnly,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("has 2 lines"), "{error}");
            assert!(error.contains("--multiline"), "{error}");
            assert!(error.contains("--first-line"), "{error}");
            assert!(error.contains("nothing was stored"), "{error}");
            assert!(!error.contains("alpha-"), "refusal must not echo input");
            assert!(!error.contains("bravo-"), "refusal must not echo input");
        }
    }

    #[test]
    fn first_line_flag_stores_only_the_first_line() {
        let first = fixture_line("first");
        let metadata = fixture_line("login");
        for piped in [
            format!("{first}\n{metadata}\nurl: {metadata}\n"),
            format!("{first}\r\n{metadata}\r\n"),
        ] {
            let value = read_stdin_value(
                std::io::Cursor::new(piped.into_bytes()),
                StdinLines::FirstLine,
            )
            .unwrap();
            assert_eq!(value.as_str(), first);
        }
        // A single line is unaffected by either flag.
        for lines in [StdinLines::FirstLine, StdinLines::Multiline] {
            let value = read_stdin_value(
                std::io::Cursor::new(format!("{first}\n").into_bytes()),
                lines,
            )
            .unwrap();
            assert_eq!(value.as_str(), first);
        }
    }

    /// `std::io::repeat` that panics if asked for bytes past the cap, so the
    /// test fails (instead of hanging) if the reader is not bounded.
    struct EndlessProducer {
        inner: std::io::Repeat,
        served: usize,
    }

    impl std::io::Read for EndlessProducer {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            assert!(
                self.served <= MAX_STDIN_VALUE_BYTES,
                "stdin was read past the {MAX_STDIN_VALUE_BYTES}-byte cap"
            );
            let read = self.inner.read(buf)?;
            self.served += read;
            Ok(read)
        }
    }

    #[test]
    fn endless_stdin_producer_is_cut_off_at_the_cap() {
        let producer = EndlessProducer {
            inner: std::io::repeat(b'a'),
            served: 0,
        };

        let error = read_stdin_value(producer, StdinLines::Multiline)
            .unwrap_err()
            .to_string();

        assert!(error.contains("exceeds 64 KiB"), "{error}");
    }

    #[test]
    fn stdin_value_drops_only_trailing_line_endings() {
        let line = fixture_line("single");
        for piped in [
            line.clone(),
            format!("{line}\n"),
            format!("{line}\r\n"),
            format!("{line}\n\n"),
        ] {
            let value = read_stdin_value(
                std::io::Cursor::new(piped.into_bytes()),
                StdinLines::SingleOnly,
            )
            .unwrap();
            assert_eq!(value.as_str(), line);
        }
        for piped in ["", "\n", "\r\n\n"] {
            let error = read_stdin_value(
                std::io::Cursor::new(piped.as_bytes().to_vec()),
                StdinLines::SingleOnly,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("empty value"), "{error}");
            assert!(error.contains("nothing was stored"), "{error}");
            assert!(error.contains("check it is set"), "{error}");
        }
    }

    #[test]
    fn stdin_value_over_the_cap_is_refused_without_echoing_input() {
        let marker = b'q';
        let oversized = vec![marker; MAX_STDIN_VALUE_BYTES + 1];

        let error = read_stdin_value(std::io::Cursor::new(oversized), StdinLines::SingleOnly)
            .unwrap_err()
            .to_string();

        assert!(error.contains("exceeds 64 KiB"), "{error}");
        assert!(error.contains("nothing was stored"), "{error}");
        assert!(error.contains("| phantom add NAME --stdin`"), "{error}");
        assert!(!error.contains("qqqq"), "refusal must not echo input");

        let at_cap = vec![marker; MAX_STDIN_VALUE_BYTES];
        let value = read_stdin_value(std::io::Cursor::new(at_cap), StdinLines::SingleOnly).unwrap();
        assert_eq!(value.len(), MAX_STDIN_VALUE_BYTES);
    }

    #[test]
    fn stdin_value_that_is_not_utf8_is_refused_without_echoing_input() {
        let mut piped = fixture_line("prefix").into_bytes();
        piped.extend_from_slice(&[0xff, 0xfe, b'\n']);

        let error = read_stdin_value(std::io::Cursor::new(piped), StdinLines::SingleOnly)
            .unwrap_err()
            .to_string();

        assert!(error.contains("not valid UTF-8"), "{error}");
        assert!(error.contains("re-save the source as UTF-8"), "{error}");
        assert!(
            error.contains("`base64 < key.bin | phantom add NAME --stdin`"),
            "{error}"
        );
        assert!(!error.contains("prefix-"), "refusal must not echo input");
    }

    #[test]
    fn rejects_names_that_can_inject_dotenv_lines() {
        for name in ["", "A=B", "A\nB", "../A", "1KEY"] {
            assert!(validate_secret_name(name).is_err());
        }
        assert!(validate_secret_name("API_KEY_2").is_ok());
    }

    #[test]
    fn malformed_dotenv_refuses_append_and_rewrite_plans() {
        for source in [
            b"API_KEY=plaintext\nBROKEN_RECORD\n".as_slice(),
            b"OTHER=plaintext\nBROKEN_RECORD\n".as_slice(),
        ] {
            let error = rewrite_dotenv(Some(source), "API_KEY").unwrap_err();
            assert!(error.to_string().contains("malformed"));
        }
    }

    /// The preflight shared by `add`, `expiry` and provider rotation stops on
    /// a dotenv that does not parse, before any vault access, with the repair.
    #[test]
    fn managed_dotenv_preflight_refusal_names_the_fix() {
        let project = tempfile::tempdir().unwrap();
        let config = PhantomConfig::new_with_defaults("add-preflight-malformed".into());
        std::fs::write(project.path().join(".env"), "BROKEN_RECORD\n").unwrap();

        let error = validate_managed_dotenv_preflight(project.path(), &config).unwrap_err();
        let text = format!("{error:#}");

        assert!(
            text.starts_with("Managed dotenv is malformed; add stopped before vault access"),
            "{text}"
        );
        assert!(text.contains(crate::util::DOTENV_LINE_FIX), "{text}");
        assert!(text.contains("line 1"), "{text}");
    }

    #[test]
    fn dotenv_rewrite_refusals_name_the_next_command() {
        let non_utf8 = rewrite_dotenv(Some(&[0xff, 0xfe, b'=']), "API_KEY")
            .unwrap_err()
            .to_string();
        assert!(non_utf8.contains("not valid UTF-8"), "{non_utf8}");
        assert!(
            non_utf8.contains("rerun `phantom add <NAME>`"),
            "{non_utf8}"
        );

        let malformed = rewrite_dotenv(Some(b"BROKEN_RECORD\n"), "API_KEY")
            .unwrap_err()
            .to_string();
        assert!(malformed.contains("nothing was changed"), "{malformed}");
        assert!(malformed.contains("`phantom doctor`"), "{malformed}");
    }

    #[test]
    fn add_validates_dotenv_before_vault_access_and_secret_input() {
        let source = include_str!("add.rs");
        let validate = source
            .find("validate_managed_dotenv_preflight(&project_dir, &config)?")
            .unwrap();
        let vault = source
            .find("crate::util::open_vault(config.local_project_id())?")
            .unwrap();
        let input = source
            .find("let value = read_secret_value(name, from_stdin, lines)?")
            .unwrap();
        assert!(validate < vault);
        assert!(validate < input);
        let dry = source.find("if dry_run {").unwrap();
        assert!(
            dry < vault,
            "dry-run must return before the vault is opened"
        );
        let source_preflight = source
            .find("ensure_readable_value_source(from_stdin)?")
            .unwrap();
        assert!(
            dry < source_preflight && source_preflight < vault,
            "the unusable-value-source refusal must run after dry-run and before the vault is opened"
        );
        let dry_fn = source
            .split("fn dry_run_add(")
            .nth(1)
            .unwrap()
            .split("pub(super) fn validate_managed_dotenv_preflight(")
            .next()
            .unwrap();
        assert!(!dry_fn.contains("try_create_vault"));
        assert!(!dry_fn.contains("open_vault"));
        assert!(!dry_fn.contains("acquire_project_lock"));
        assert!(!dry_fn.contains("get_or_create_passphrase"));
        assert!(!dry_fn.contains("if from_stdin"));
    }

    #[test]
    fn dry_run_add_does_not_reach_the_keychain_or_create_app_data() {
        let _guard = crate::test_support::env_lock();
        let home = TempDir::new().unwrap();
        let project = home.path().canonicalize().unwrap();
        let restore = EnvRestore::apply(&project);
        std::fs::create_dir(project.join("empty-meta")).unwrap();
        std::fs::write(project.join(".hidden-lock"), b"lock").unwrap();
        std::fs::write(project.join("project.lock"), b"lock").unwrap();
        PhantomConfig::new_with_defaults(PhantomConfig::project_id_from_path(&project))
            .save(&project.join(".phantom.toml"))
            .unwrap();
        std::fs::write(project.join(".env"), "PORT=3000\n").unwrap();
        let _seam = crate::util::test_seam::TestProject::install(
            project.clone(),
            crate::util::test_seam::untouched_keychain,
        );
        let before = tree_snapshot(&project);

        run(
            "NEW_SERVICE_TOKEN",
            None,
            false,
            StdinLines::SingleOnly,
            true,
            false,
            false,
        )
        .unwrap();

        assert_eq!(before, tree_snapshot(&project));
        assert!(!project.join("xdg-data").exists());
        assert!(!project.join(".local").exists());
        drop(_seam);
        drop(restore);
    }

    #[test]
    fn ambiguous_first_cas_rolls_back_config_and_new_dotenv() {
        let dir = TempDir::new().unwrap();
        let (config_path, config, before, inner) = initialized(&dir);
        let project = dir.path().canonicalize().unwrap();
        let original_config = std::fs::read(&config_path).unwrap();
        let vault = AmbiguousCasVault {
            inner,
            calls: AtomicUsize::new(0),
        };
        let plan = prepare_add_plan(
            &project,
            &config_path,
            config,
            before,
            &vault,
            "API_KEY",
            "secret-value",
        )
        .unwrap();

        assert!(
            phantom_vault::commit_init(&project, &vault, vec![plan.mutation], plan.files).is_err()
        );
        assert!(matches!(
            vault.retrieve("API_KEY"),
            Err(PhantomError::SecretNotFound(_))
        ));
        assert_eq!(std::fs::read(&config_path).unwrap(), original_config);
        assert!(!project.join(".env").exists());
    }

    #[test]
    fn dotenv_create_race_is_detected_before_vault_cas() {
        let dir = TempDir::new().unwrap();
        let (config_path, config, before, vault) = initialized(&dir);
        let project = dir.path().canonicalize().unwrap();
        let plan = prepare_add_plan(
            &project,
            &config_path,
            config,
            before,
            &vault,
            "API_KEY",
            "secret-value",
        )
        .unwrap();
        std::fs::write(project.join(".env"), "FOREIGN=owner\n").unwrap();

        assert!(
            phantom_vault::commit_init(&project, &vault, vec![plan.mutation], plan.files).is_err()
        );
        assert_eq!(
            std::fs::read_to_string(project.join(".env")).unwrap(),
            "FOREIGN=owner\n"
        );
        assert!(matches!(
            vault.retrieve("API_KEY"),
            Err(PhantomError::SecretNotFound(_))
        ));
    }

    #[test]
    fn config_drift_aborts_before_vault_or_dotenv_mutation() {
        let dir = TempDir::new().unwrap();
        let (config_path, config, before, vault) = initialized(&dir);
        let project = dir.path().canonicalize().unwrap();
        let plan = prepare_add_plan(
            &project,
            &config_path,
            config,
            before,
            &vault,
            "API_KEY",
            "secret-value",
        )
        .unwrap();
        let mut concurrent_config = std::fs::read(&config_path).unwrap();
        concurrent_config.extend_from_slice(b"\n# concurrent owner\n");
        std::fs::write(&config_path, &concurrent_config).unwrap();

        assert!(
            phantom_vault::commit_init(&project, &vault, vec![plan.mutation], plan.files).is_err()
        );
        assert_eq!(std::fs::read(&config_path).unwrap(), concurrent_config);
        assert!(!project.join(".env").exists());
        assert!(matches!(
            vault.retrieve("API_KEY"),
            Err(PhantomError::SecretNotFound(_))
        ));
    }

    #[test]
    fn plan_refuses_existing_name_without_rewriting_project_state() {
        let dir = TempDir::new().unwrap();
        let (config_path, config, before, vault) = initialized(&dir);
        let project = dir.path().canonicalize().unwrap();
        vault.store("API_KEY", "original-value").unwrap();
        let original_config = std::fs::read(&config_path).unwrap();

        let error = prepare_add_plan(
            &project,
            &config_path,
            config,
            before,
            &vault,
            "API_KEY",
            "unapproved-replacement",
        )
        .err()
        .expect("existing names must be denied");

        assert!(error.to_string().contains("refusing replacement"));
        assert_eq!(
            vault.retrieve("API_KEY").unwrap().as_str(),
            "original-value"
        );
        assert_eq!(std::fs::read(&config_path).unwrap(), original_config);
        assert!(!project.join(".env").exists());
    }
}
