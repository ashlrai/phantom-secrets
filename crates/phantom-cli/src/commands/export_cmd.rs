use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(not(windows))]
use std::io::Read;

use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::digest::{names_digest, sha256_hex};
use zeroize::{Zeroize, Zeroizing};

const MAX_PASSPHRASE_BYTES: u64 = 4 * 1024;
const MIN_PASSPHRASE_BYTES: usize = 12;
pub(crate) const MAX_ENCRYPTED_BACKUP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONSENT_NAMES: usize = 10_000;
const MAX_CONSENT_NAME_BYTES: usize = 512;
const MAX_CONSENT_SET_BYTES: usize = 32 * 1024;
const MAX_CONSENT_TEXT_BYTES: usize = 256 * 1024;

/// The hidden-prompt read failed even though terminal admission passed (the
/// input stream was closed or exhausted mid-ceremony). The fix is a working
/// interactive read; for import, `--passphrase-file` is the scripted
/// alternative.
const TERMINAL_PASSPHRASE_FIX: &str = "Failed to read the passphrase from the terminal; the \
     hidden prompt needs a working terminal input — run the command interactively, or for \
     import use --passphrase-file with a private regular file";

/// The reviewed `.phantom.toml` snapshot did not parse: the cause names the
/// syntax problem, this names the fix and the retry.
const REVIEWED_CONFIG_PARSE_FIX: &str = "Failed to parse the reviewed .phantom.toml snapshot; \
     fix the reported TOML problem or restore the file, then re-run the command";

/// The vault's name listing could not be read for a backup. The fix is the
/// value-free vault diagnosis plus a retry.
const VAULT_NAMES_FIX: &str = "run `phantom doctor` to check the vault backend, then re-run \
     `phantom export`";

/// A machine failure inside the backup build itself (serialization or
/// encryption), which no user state can fix: retry, then report.
const INTERNAL_BACKUP_FIX: &str = "re-run `phantom export`; if it recurs, report it at \
     https://github.com/ashlrai/phantom-secrets/issues";

/// A disk-level write failure while publishing the backup file: almost
/// always a full device or a directory that stopped being writable.
const BACKUP_WRITE_FIX: &str = "check free disk space and that the --output directory is still \
     writable by you, then re-run `phantom export`";
/// The passphrase file was replaced between the permission check and the
/// open, so the bytes read might not be the file that was checked.
#[cfg(not(windows))]
const PASSPHRASE_FILE_SWAPPED_FIX: &str = "It was replaced between the permission check and the read, so it was not used and nothing was read from the vault. Stop whatever is rewriting it, confirm it is your private regular file (`ls -l <file>`, mode 0600), then re-run the command";
#[cfg(any(windows, test))]
const WINDOWS_PASSPHRASE_FILE_ERROR: &str = "--passphrase-file is disabled on Windows because Phantom cannot yet verify a no-reparse opened handle and its effective private ACL safely. Omit --passphrase-file and enter the passphrase at the hidden terminal prompt.";

#[derive(Clone, Copy)]
pub(crate) enum PassphrasePurpose {
    Export,
    Import,
}

impl PassphrasePurpose {
    fn verb(self) -> &'static str {
        match self {
            Self::Export => "encrypt",
            Self::Import => "decrypt",
        }
    }
}

/// Export an encrypted backup after an informed trusted-terminal ceremony.
/// Export passphrases are accepted only through the hidden terminal prompt.
pub fn run(
    output: Option<&str>,
    legacy_passphrase: Option<String>,
    passphrase_file: Option<&str>,
    json: bool,
    allow_plaintext: bool,
) -> Result<()> {
    reject_legacy_passphrase(legacy_passphrase)?;

    if json {
        return run_json(allow_plaintext);
    }

    if passphrase_file.is_some() {
        anyhow::bail!(
            "--passphrase-file is disabled for export because it can make the resulting backup agent-decryptable. Omit it and enter a dedicated passphrase at the hidden trusted-terminal prompt."
        );
    }

    let output = output.unwrap_or("phantom-export.enc");
    require_attached_terminals("Encrypted backup export")?;
    let plan = prepare_export(output)?;
    require_trusted_terminal_effect(&plan.effect, &plan.challenge)?;
    verify_export_plan(&plan)?;
    let passphrase = acquire_passphrase(None, PassphrasePurpose::Export)?;
    verify_export_plan(&plan)?;
    run_encrypted(&plan, passphrase.as_str())
}

/// The argv form cannot be made confidential: even immediate zeroization cannot
/// erase copies held by the shell or operating system process table.
pub(crate) fn reject_legacy_passphrase(legacy_passphrase: Option<String>) -> Result<()> {
    if let Some(mut passphrase) = legacy_passphrase {
        passphrase.zeroize();
        anyhow::bail!(
            "--passphrase is no longer supported because command-line arguments can be exposed by process inspection. Omit it for a hidden terminal prompt. Encrypted export also rejects --passphrase-file; import may use a private bounded file on supported platforms only after trusted-terminal consent."
        );
    }
    Ok(())
}

pub(crate) fn acquire_passphrase(
    passphrase_file: Option<&str>,
    purpose: PassphrasePurpose,
) -> Result<Zeroizing<String>> {
    if let Some(path) = passphrase_file {
        if matches!(purpose, PassphrasePurpose::Export) {
            anyhow::bail!(
                "--passphrase-file is disabled for export because it can make the resulting backup agent-decryptable. Omit it and enter a dedicated passphrase at the hidden trusted-terminal prompt."
            );
        }
        return read_passphrase_file(Path::new(path));
    }

    if !crate::util::terminals_attached() {
        #[cfg(windows)]
        anyhow::bail!(
            "A hidden passphrase prompt requires attached stdin, stdout, and stderr terminals. --passphrase-file is disabled on Windows; rerun from an attached trusted terminal."
        );
        #[cfg(not(windows))]
        anyhow::bail!(
            "A hidden passphrase prompt requires attached stdin, stdout, and stderr terminals. Import may use --passphrase-file with a private regular file (mode 0600 on Unix), but export requires terminal entry."
        );
    }

    let prompt = format!("Passphrase to {} backup: ", purpose.verb());
    let passphrase =
        Zeroizing::new(rpassword::prompt_password(prompt).context(TERMINAL_PASSPHRASE_FIX)?);
    validate_passphrase(passphrase.as_str())?;

    if matches!(purpose, PassphrasePurpose::Export) {
        let confirmation = Zeroizing::new(
            rpassword::prompt_password("Confirm backup passphrase: ")
                .context(TERMINAL_PASSPHRASE_FIX)?,
        );
        if passphrase.as_str() != confirmation.as_str() {
            anyhow::bail!("Backup passphrases did not match, so nothing was written. Run `phantom export` again and type the same passphrase at both prompts.");
        }
    }

    Ok(passphrase)
}

#[cfg(windows)]
fn read_passphrase_file(_path: &Path) -> Result<Zeroizing<String>> {
    // CreateFileW's FILE_FLAG_OPEN_REPARSE_POINT covers only the final path
    // component, while raw DACL enumeration cannot reliably establish
    // effective read access for every conditional, callback, and object ACE.
    // Until Phantom has a handle-relative no-reparse open plus a complete
    // effective-access check, accepting secret-bearing files here would make
    // a platform security promise that the implementation cannot uphold.
    anyhow::bail!(WINDOWS_PASSPHRASE_FILE_ERROR)
}

#[cfg(not(windows))]
fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    if path.as_os_str() == "-" {
        anyhow::bail!(
            "--passphrase-file does not accept stdin; pass a path to a private regular file (mode 0600), for example `--passphrase-file ~/.phantom-passphrase`"
        );
    }

    let before = std::fs::symlink_metadata(path).with_context(|| {
        format!(
            "Failed to inspect passphrase file: {}. Check --passphrase-file names a readable \
             regular file you own, then retry",
            path.display()
        )
    })?;
    if before.file_type().is_symlink() || !before.is_file() {
        anyhow::bail!(
            "Passphrase file must be a regular file and must not be a symlink: {}. Create a private one with `install -m 600 /dev/null <file>`, write the passphrase on one line, and retry.",
            path.display()
        );
    }
    if before.len() > MAX_PASSPHRASE_BYTES {
        anyhow::bail!(
            "Passphrase file exceeds the {}-byte limit. It should hold one passphrase on one line; shorten it and retry.",
            MAX_PASSPHRASE_BYTES
        );
    }
    ensure_private_permissions(path, &before)?;

    let mut file = match open_passphrase_file(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!(
                "Passphrase file must not be a symlink: {}. Point --passphrase-file at the regular file itself, with mode 0600 (`chmod 600 <file>`).",
                path.display()
            )
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to open passphrase file: {}. Check it is a regular file you can \
                     read (`ls -l {}`), then retry",
                    path.display(),
                    path.display()
                )
            })
        }
    };
    ensure_opened_same_file(path, &before, &file.metadata()?)?;

    let mut bytes = Zeroizing::new(Vec::with_capacity(before.len() as usize + 1));
    Read::by_ref(&mut file)
        .take(MAX_PASSPHRASE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| {
            format!(
                "Failed to read passphrase file: {}. Check it is still the same readable \
                 regular file, then retry",
                path.display()
            )
        })?;
    if bytes.len() as u64 > MAX_PASSPHRASE_BYTES {
        anyhow::bail!(
            "Passphrase file exceeds the {}-byte limit. It should hold one passphrase on one line; shorten it and retry.",
            MAX_PASSPHRASE_BYTES
        );
    }

    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') || bytes.contains(&0) {
        anyhow::bail!("Passphrase file must contain exactly one text line without NUL bytes. Rewrite it with `printf '%s\\n' '<passphrase>' > <file>` (or edit it down to one line), then retry.");
    }

    let text = std::str::from_utf8(&bytes).context("Passphrase file is not valid UTF-8. Re-save it as plain UTF-8 text on one line, then retry")?;
    validate_passphrase(text)?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(unix)]
fn open_passphrase_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    options.open(path)
}

#[cfg(all(not(unix), not(windows)))]
fn open_passphrase_file(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.len() < MIN_PASSPHRASE_BYTES {
        anyhow::bail!(
            "Backup passphrase must be at least {} bytes; nothing was written. Re-run the command and enter a longer, dedicated passphrase at the prompt.",
            MIN_PASSPHRASE_BYTES
        );
    }
    if passphrase.len() as u64 > MAX_PASSPHRASE_BYTES {
        anyhow::bail!(
            "Backup passphrase exceeds the {}-byte limit; nothing was written. Re-run the command and enter a shorter passphrase (a few random words is plenty).",
            MAX_PASSPHRASE_BYTES
        );
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_permissions(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "Passphrase file permissions are {:03o}; expected 0600 or stricter: {}. Run `chmod 600 {}`, then retry.",
            mode,
            path.display(),
            path.display()
        );
    }
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn ensure_private_permissions(_path: &Path, _metadata: &std::fs::Metadata) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn ensure_opened_same_file(
    path: &Path,
    before: &std::fs::Metadata,
    opened: &std::fs::Metadata,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if before.dev() != opened.dev() || before.ino() != opened.ino() || !opened.is_file() {
        anyhow::bail!(
            "Passphrase file changed while it was being opened: {}. {PASSPHRASE_FILE_SWAPPED_FIX}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn ensure_opened_same_file(
    path: &Path,
    _before: &std::fs::Metadata,
    opened: &std::fs::Metadata,
) -> Result<()> {
    if !opened.is_file() {
        anyhow::bail!(
            "Passphrase file changed while it was being opened: {}. {PASSPHRASE_FILE_SWAPPED_FIX}",
            path.display()
        );
    }
    Ok(())
}

/// Legacy plaintext mode is retained only to return a stable fail-closed error.
fn run_json(_allow_plaintext: bool) -> Result<()> {
    anyhow::bail!(
        "{} Plaintext JSON export is disabled because it would write every secret value unprotected. Run `phantom export --output backup.phantom` from your own terminal for an encrypted backup.",
        "!".red().bold(),
    )
}

struct SecretMap(BTreeMap<String, String>);

impl Drop for SecretMap {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
        }
    }
}

/// "Refusing to ..." wording for the rotation gate on backup export.
const EXPORT_ACTION: &str = "export a backup";

struct ExportPlan {
    project_dir: PathBuf,
    output_request: String,
    config_path: PathBuf,
    config_before: Vec<u8>,
    local_project_id: String,
    output_path: PathBuf,
    names: Vec<String>,
    names_digest: String,
    effect: String,
    challenge: String,
}

fn prepare_export(output: &str) -> Result<ExportPlan> {
    let project_dir = crate::util::project_dir()?.canonicalize()?;
    let config_path = project_dir.join(".phantom.toml");
    let config_before = phantom_core::fs::read_regular_file(&config_path)
        .context(crate::util::LOAD_CONFIG_FIX)?
        .ok_or_else(|| crate::util::missing_config_error(&project_dir))?;
    let config = PhantomConfig::load_from_bytes(&config_path, &config_before)
        .context(REVIEWED_CONFIG_PARSE_FIX)?;
    recheck_exact_file(&config_path, &config_before, ".phantom.toml")?;
    let local_project_id = config.local_project_id().to_string();
    let output_path = resolve_export_destination(&project_dir, output)?;
    let vault = crate::util::open_vault(&local_project_id)?;
    let mut names = vault
        .list()
        .with_context(|| format!("Failed to list secrets; {VAULT_NAMES_FIX}"))?;
    // A backup taken from a keychain-only view would silently leave out every
    // secret in a locked encrypted-file vault.
    crate::util::require_complete_inventory(
        vault.as_ref(),
        &local_project_id,
        names.len(),
        "export a backup",
    )?;
    names.sort();
    names.dedup();
    validate_consent_names(&names)?;
    // A backup carries every value out, and a later restore would stamp it
    // fresh: refuse an overdue enforced secret before the review.
    super::rotation_gate::enforce_rotation_on_entries(
        &config,
        vault.as_ref(),
        names.iter().map(String::as_str),
        EXPORT_ACTION,
        phantom_core::clock::now_unix(),
    )?;
    let names_digest = names_digest(b"", &names);
    let rendered_names = render_names(&names)?;
    let config_digest = sha256_hex(&config_before);
    let output_digest = digest_path(&output_path);
    let effect = format!(
        "Export {} secret name(s) (set sha256 {}) from project {} at {} to a new encrypted file {}. Exact secret-name set: {}. Passphrase source: hidden trusted-terminal entry only.",
        names.len(), names_digest, local_project_id, project_dir.display(), output_path.display(), rendered_names
    );
    let challenge = format!(
        "export {} {} {} {}",
        local_project_id, config_digest, names_digest, output_digest
    );
    validate_consent_text(&challenge)?;
    Ok(ExportPlan {
        project_dir,
        output_request: output.to_string(),
        config_path,
        config_before,
        local_project_id,
        output_path,
        names,
        names_digest,
        effect,
        challenge,
    })
}

fn verify_export_plan(plan: &ExportPlan) -> Result<()> {
    recheck_exact_file(&plan.config_path, &plan.config_before, ".phantom.toml")?;
    let current_output = resolve_export_destination(&plan.project_dir, &plan.output_request)?;
    if current_output != plan.output_path {
        anyhow::bail!(
            "Backup output identity changed after export review; no backup was written. \
             Do not move, rename, or replace the output path while the export runs — \
             re-run `phantom export`"
        );
    }
    let vault = phantom_vault::try_create_vault(&plan.local_project_id)?;
    let mut current_names = vault
        .list()
        .with_context(|| format!("Failed to recheck secret names; {VAULT_NAMES_FIX}"))?;
    current_names.sort();
    current_names.dedup();
    validate_consent_names(&current_names)?;
    if names_digest(b"", &current_names) != plan.names_digest || current_names != plan.names {
        anyhow::bail!(
            "Vault secret-name set changed after export review; no secret values were read. \
             Another `phantom add` or `phantom remove` ran at the same time — let it finish, \
             then re-run `phantom export`"
        );
    }
    Ok(())
}

fn run_encrypted(plan: &ExportPlan, passphrase: &str) -> Result<()> {
    if plan.names.is_empty() {
        println!("{} No secrets to export.", "!".yellow().bold());
        return Ok(());
    }

    verify_export_plan(plan)?;
    let vault = phantom_vault::try_create_vault(&plan.local_project_id)?;
    let config = PhantomConfig::load_from_bytes(&plan.config_path, &plan.config_before)
        .context(REVIEWED_CONFIG_PARSE_FIX)?;
    super::rotation_gate::enforce_rotation_on_entries(
        &config,
        vault.as_ref(),
        plan.names.iter().map(String::as_str),
        EXPORT_ACTION,
        phantom_core::clock::now_unix(),
    )?;

    let mut secrets = SecretMap(BTreeMap::new());
    for name in &plan.names {
        let value = vault
            .retrieve(name)
            .with_context(|| format!("Failed to retrieve secret {name}; {VAULT_NAMES_FIX}"))?;
        secrets.0.insert(name.clone(), String::from(value.as_str()));
    }

    let json = Zeroizing::new(serde_json::to_vec(&secrets.0).with_context(|| {
        format!("Failed to serialize secrets for backup; {INTERNAL_BACKUP_FIX}")
    })?);
    let encrypted = phantom_vault::crypto::encrypt(&json, passphrase)
        .with_context(|| format!("Failed to encrypt backup data; {INTERNAL_BACKUP_FIX}"))?;
    if encrypted.len() as u64 > MAX_ENCRYPTED_BACKUP_BYTES {
        anyhow::bail!(
            "Encrypted backup exceeds the supported {}-byte recovery limit, so `phantom import` could not restore it; nothing was written. Remove secrets you no longer need (`phantom list`, then `phantom remove NAME`) and re-run `phantom export`.",
            MAX_ENCRYPTED_BACKUP_BYTES
        );
    }

    verify_export_plan(plan)?;
    atomic_create_private(&plan.output_path, &encrypted).with_context(|| {
        format!(
            "Failed to create backup file: {}",
            plan.output_path.display()
        )
    })?;

    phantom_core::audit::log_result("vault.export_encrypted", None).with_context(|| {
        format!(
            "Backup exists at {}, but its encrypted export audit event could not be written. \
             Check that ~/.phantom is a writable directory you own (`phantom audit verify` \
             reports log problems), then re-run `phantom export`",
            plan.output_path.display()
        )
    })?;

    // The reviewed destination and secret-name set were shown before the
    // trusted-terminal challenge. Keep the post-decryption completion line
    // constant so neither sensitive values nor metadata derived from the
    // vault can enter captured stdout.
    println!("{} Encrypted backup export complete.", "ok".green().bold());

    Ok(())
}

pub(crate) fn require_attached_terminals(effect: &str) -> Result<()> {
    if !crate::util::terminals_attached() {
        anyhow::bail!(
            "{effect} requires stdin, stdout, and stderr attached to a trusted terminal before reading secret-bearing input or vault values. {}",
            crate::util::TRUSTED_TERMINAL_FIX
        );
    }
    Ok(())
}

pub(crate) fn require_trusted_terminal_effect(effect: &str, challenge: &str) -> Result<()> {
    require_attached_terminals(effect)?;
    let stdin = std::io::stdin();
    let stderr = std::io::stderr();
    confirm_effect(
        effect,
        challenge,
        true,
        &mut stdin.lock(),
        &mut stderr.lock(),
    )
}

pub(crate) fn confirm_effect(
    effect: &str,
    challenge: &str,
    attached: bool,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<()> {
    if !attached {
        anyhow::bail!(
            "This secret transfer requires stdin, stdout, and stderr attached to a trusted terminal before secret access. Nothing was read or written. {}",
            crate::util::TRUSTED_TERMINAL_FIX
        );
    }
    validate_consent_text(effect)?;
    validate_consent_text(challenge)?;
    let response = crate::challenge::read_typed_effect_response(
        reader,
        writer,
        &format!("Secret transfer: {effect}"),
        challenge,
    )?;
    if response.trim_end_matches(['\r', '\n']) != challenge {
        anyhow::bail!("Secret transfer cancelled: typed confirmation did not match, so nothing was transferred. Re-run the command and type the challenge exactly as printed.");
    }
    Ok(())
}

fn validate_consent_text(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_CONSENT_TEXT_BYTES
        || value.chars().any(char::is_control)
    {
        anyhow::bail!(
            "Consent identifiers must be non-empty, bounded, and contain no control characters"
        );
    }
    Ok(())
}

pub(crate) fn validate_consent_names(names: &[String]) -> Result<()> {
    let total = names.iter().map(String::len).sum::<usize>();
    if names.len() > MAX_CONSENT_NAMES
        || total > MAX_CONSENT_SET_BYTES
        || names.iter().any(|name| {
            name.is_empty()
                || name.len() > MAX_CONSENT_NAME_BYTES
                || name.chars().any(char::is_control)
        })
    {
        anyhow::bail!(
            "Secret-name set is too large or contains unsafe consent text. Every stored name \
             must be non-empty, at most {MAX_CONSENT_NAME_BYTES} bytes, and free of control \
             characters — run `phantom list` to review them, remove an offending one with \
             `phantom remove <NAME>`, then retry"
        );
    }
    Ok(())
}

pub(crate) fn render_names(names: &[String]) -> Result<String> {
    validate_consent_names(names)?;
    serde_json::to_string(names).context("Failed to render the value-blind secret-name set")
}

#[cfg(unix)]
pub(crate) fn digest_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;

    sha256_hex(path.as_os_str().as_bytes())
}

#[cfg(windows)]
pub(crate) fn digest_path(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;

    let mut bytes = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    sha256_hex(&bytes)
}

#[cfg(all(not(unix), not(windows)))]
pub(crate) fn digest_path(path: &Path) -> String {
    sha256_hex(path.as_os_str().to_string_lossy().as_bytes())
}

fn recheck_exact_file(path: &Path, before: &[u8], label: &str) -> Result<()> {
    if !phantom_core::fs::file_unchanged(path, Some(before)).with_context(|| {
        format!(
            "Failed to safely recheck {label}; check it is still a readable regular file \
                 you own, then re-run the command"
        )
    })? {
        anyhow::bail!(
            "{label} changed during secret-transfer review; no transfer was committed. Another \
             process or editor wrote to it — let that finish, then re-run the command"
        );
    }
    Ok(())
}

fn resolve_export_destination(project_dir: &Path, output: &str) -> Result<PathBuf> {
    validate_consent_text(output)?;
    let relative = Path::new(output);
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        anyhow::bail!(
            "Backup output must be a relative path inside the current project without '..'. Pass a file path inside this project, e.g. `phantom export --output backups/phantom-backup.enc`"
        );
    }
    let file_name = relative
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Backup output must name a file, not a directory. Pass a file name such as `--output phantom-backup.enc`."))?;
    let mut current = project_dir.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let Component::Normal(component) = component else {
                continue;
            };
            current.push(component);
            let metadata = std::fs::symlink_metadata(&current).with_context(|| {
                format!(
                    "Backup parent directory does not exist: {}. Create it with `mkdir -p <dir>`, or choose another --output path.",
                    current.display()
                )
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                anyhow::bail!(
                    "Backup parent components must be real directories, not symlinks: {}. Choose a different --output path inside the project",
                    current.display()
                );
            }
        }
    }
    let canonical_parent = current.canonicalize()?;
    if !canonical_parent.starts_with(project_dir) {
        anyhow::bail!("Backup output must remain inside the current project. Pick a path under the project directory, for example `phantom export --output backups/phantom.enc`.");
    }
    let path = canonical_parent.join(file_name);
    validate_new_destination(&path)?;
    Ok(path)
}

fn validate_new_destination(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = std::fs::metadata(parent).with_context(|| {
        format!(
            "Backup parent directory does not exist: {}. Create it with `mkdir -p <dir>`, or choose another --output path.",
            parent.display()
        )
    })?;
    if !parent_meta.is_dir() {
        anyhow::bail!(
            "Backup parent is not a directory: {}. Choose --output inside a real directory, or rename the file in the way.",
            parent.display()
        );
    }
    if path.file_name().is_none() {
        anyhow::bail!("Backup output must name a file, not a directory. Pass a file name such as `--output phantom-backup.enc`.");
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!(
                "Refusing symlink backup target: {}. Remove the link or choose a different --output path.",
                path.display()
            )
        }
        Ok(_) => anyhow::bail!(
            "Backup target already exists; refusing to overwrite it: {}. Choose a new --output path, or move the old backup away first.",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "Failed to inspect {}; check the --output directory is one you can read, then \
                 retry",
                path.display()
            )
        }),
    }
}

fn atomic_create_private(path: &Path, contents: &[u8]) -> Result<()> {
    validate_new_destination(path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut temp = tempfile::Builder::new()
        .prefix(".phantom-backup-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .with_context(|| {
            format!(
                "Failed to create private backup staging file in {}; check the --output \
                 directory is writable by you, then re-run `phantom export`",
                parent.display()
            )
        })?;
    temp.write_all(contents)
        .with_context(|| format!("Failed to write backup data; {BACKUP_WRITE_FIX}"))?;
    temp.as_file()
        .sync_all()
        .with_context(|| format!("Failed to sync backup data; {BACKUP_WRITE_FIX}"))?;

    std::fs::hard_link(temp.path(), path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!(
                "Backup target appeared during creation; refusing to overwrite it: {}. \
                 Another process created it — move it away or choose a different --output \
                 path, then retry",
                path.display()
            )
        } else {
            anyhow::Error::new(error).context(format!(
                "Failed to publish backup without overwriting {}; {BACKUP_WRITE_FIX}",
                path.display()
            ))
        }
    })?;

    temp.close()
        .with_context(|| format!("Failed to remove backup staging link; {BACKUP_WRITE_FIX}"))?;
    phantom_core::fs::sync_parent_dir(parent)
        .with_context(|| format!("Failed to sync backup directory; {BACKUP_WRITE_FIX}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn plaintext_export_refusal_names_the_encrypted_command() {
        let error = run_json(true).unwrap_err().to_string();
        assert!(error.contains("`phantom export --output"), "{error}");
        assert!(error.contains("encrypted backup"), "{error}");
    }

    #[test]
    fn passphrase_file_stdin_refusal_shows_a_working_flag_value() {
        let error = read_passphrase_file(Path::new("-"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("--passphrase-file ~/"), "{error}");
    }

    use super::*;

    #[test]
    fn oversized_passphrase_error_says_what_to_do() {
        let long = "x".repeat(MAX_PASSPHRASE_BYTES as usize + 1);
        let error = validate_passphrase(&long).unwrap_err().to_string();
        assert!(error.contains("nothing was written"), "{error}");
        assert!(error.contains("enter a shorter passphrase"), "{error}");
        assert!(!error.contains("xxxx"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn swapped_passphrase_file_error_says_it_was_not_used_and_how_to_retry() {
        let dir = tempfile::tempdir().unwrap();
        let (checked, opened) = (dir.path().join("checked"), dir.path().join("opened"));
        std::fs::write(&checked, b"x").unwrap();
        std::fs::write(&opened, b"x").unwrap();
        let error = ensure_opened_same_file(
            &checked,
            &std::fs::metadata(&checked).unwrap(),
            &std::fs::metadata(&opened).unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("changed while it was being opened"),
            "{error}"
        );
        assert!(error.contains("it was not used"), "{error}");
        assert!(error.contains("`ls -l <file>`"), "{error}");
        assert!(error.contains("re-run the command"), "{error}");
    }

    #[test]
    fn short_passphrase_error_says_what_to_do() {
        let error = validate_passphrase("short").unwrap_err().to_string();
        assert!(error.contains("nothing was written"), "{error}");
        assert!(error.contains("enter a longer"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn loose_passphrase_file_error_names_the_chmod_fix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pass");
        std::fs::write(&path, b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let error = ensure_private_permissions(&path, &metadata)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("chmod 600 {}", path.display())),
            "{error}"
        );
    }

    /// An encrypted backup carried every vault value out, overdue enforced
    /// secrets included, and a later restore stamped them fresh. Export now
    /// applies the rotation gate before the trusted-terminal review and again
    /// before any value is read.
    #[test]
    fn export_gates_rotation_before_review_and_before_any_value_read() {
        let source = include_str!("export_cmd.rs");
        let prepare = &source[source.find("fn prepare_export(").unwrap()..];
        let prepare = &prepare[..prepare.find("fn verify_export_plan(").unwrap()];
        let gate = prepare
            .find("EXPORT_ACTION")
            .expect("export must gate rotation before review");
        assert!(gate < prepare.find("Ok(ExportPlan {").unwrap());

        let encrypted = &source[source.find("fn run_encrypted(").unwrap()..];
        let gate = encrypted
            .find("EXPORT_ACTION")
            .expect("export must re-gate before reading values");
        assert!(gate < encrypted.find(".retrieve(name)").unwrap());
    }
    use tempfile::tempdir;

    #[test]
    fn encrypted_export_source_uses_a_constant_completion_line() {
        let source = include_str!("export_cmd.rs");
        let previous = ["Exported {}", " secret(s) to {}"].concat();
        assert!(source.contains("Encrypted backup export complete."));
        assert!(!source.contains(&previous));
    }

    #[test]
    fn legacy_argv_passphrase_is_rejected() {
        let err = run(
            Some("out.enc"),
            Some("secret".to_string()),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no longer supported"));
    }

    #[test]
    fn json_mode_always_refuses() {
        assert!(run(None, None, None, true, false).is_err());
        assert!(run(None, None, None, true, true).is_err());
    }

    #[test]
    fn weak_backup_passphrase_is_rejected() {
        let err = validate_passphrase("short").unwrap_err();
        assert!(err.to_string().contains("at least 12 bytes"));
    }

    #[test]
    fn export_passphrase_file_is_denied_before_path_access() {
        let error = acquire_passphrase(
            Some("/definitely/missing/agent-readable-passphrase"),
            PassphrasePurpose::Export,
        )
        .unwrap_err();
        assert!(error.to_string().contains("disabled for export"));
        assert!(error.to_string().contains("agent-decryptable"));
    }

    #[test]
    fn headless_consent_fails_before_reading_a_response() {
        let mut reader = std::io::Cursor::new(b"exact challenge\n");
        let mut writer = Vec::new();
        let error = confirm_effect(
            "Export reviewed names",
            "exact challenge",
            false,
            &mut reader,
            &mut writer,
        )
        .unwrap_err();
        assert!(error.to_string().contains("trusted terminal"));
        assert!(error
            .to_string()
            .contains("not a pipe, CI job, or agent shell"));
        assert_eq!(reader.position(), 0, "headless denial must not read stdin");
        assert!(writer.is_empty());
    }

    #[test]
    fn consent_requires_the_exact_value_blind_challenge() {
        let mut reader = std::io::Cursor::new(b"different challenge\n");
        let mut writer = Vec::new();
        let error = confirm_effect(
            "Export one reviewed name",
            "export project digest output",
            true,
            &mut reader,
            &mut writer,
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not match"));
        assert!(error.to_string().contains("Re-run the command"), "{error}");
        let output = String::from_utf8(writer).unwrap();
        assert!(output.contains("same-user shell"));
        assert!(!output.contains("different challenge"));
    }

    /// Every refusal on the export path names the next command or flag, and
    /// none echoes anything beyond the path the user supplied.
    #[test]
    fn export_destination_errors_name_the_fix() {
        let dir = tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();

        let escape = resolve_export_destination(&project, "../escape.enc")
            .unwrap_err()
            .to_string();
        assert!(escape.contains("relative path inside the current project"));

        std::fs::write(project.join("taken.enc"), b"x").unwrap();
        let taken = resolve_export_destination(&project, "taken.enc")
            .unwrap_err()
            .to_string();
        assert!(taken.contains("Choose a new --output path"), "{taken}");

        let missing = resolve_export_destination(&project, "nope/backup.enc")
            .unwrap_err()
            .to_string();
        assert!(missing.contains("mkdir -p"), "{missing}");

        let not_dir = validate_new_destination(&project.join("taken.enc").join("b.enc"))
            .unwrap_err()
            .to_string();
        assert!(not_dir.contains("--output"), "{not_dir}");
    }

    #[cfg(unix)]
    #[test]
    fn passphrase_file_errors_name_the_fix() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempdir().unwrap();

        let target = dir.path().join("real");
        std::fs::write(&target, b"one line\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        let linked = read_passphrase_file(&link).unwrap_err().to_string();
        assert!(linked.contains("must not be a symlink"), "{linked}");
        assert!(
            linked.contains("chmod 600") || linked.contains("install -m 600"),
            "{linked}"
        );

        let multi = dir.path().join("multi");
        std::fs::write(&multi, b"first\nsecond\n").unwrap();
        std::fs::set_permissions(&multi, std::fs::Permissions::from_mode(0o600)).unwrap();
        let multi_error = read_passphrase_file(&multi).unwrap_err().to_string();
        assert!(
            multi_error.contains("exactly one text line"),
            "{multi_error}"
        );
        assert!(multi_error.contains("one line"), "{multi_error}");
        assert!(!multi_error.contains("second"), "{multi_error}");
    }

    #[test]
    fn export_destination_must_be_new_and_inside_project() {
        let dir = tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();
        let escape = resolve_export_destination(&project, "../escape.enc").unwrap_err();
        assert!(
            escape
                .to_string()
                .contains("--output backups/phantom-backup.enc"),
            "{escape}"
        );
        assert!(resolve_export_destination(&project, "/tmp/escape.enc").is_err());

        let nested = project.join("backups");
        std::fs::create_dir(&nested).unwrap();
        let resolved = resolve_export_destination(&project, "backups/safe.enc").unwrap();
        assert_eq!(resolved, nested.canonicalize().unwrap().join("safe.enc"));
        std::fs::write(&resolved, b"existing").unwrap();
        let existing = resolve_export_destination(&project, "backups/safe.enc").unwrap_err();
        assert!(
            existing.to_string().contains("already exists"),
            "{existing}"
        );
        assert!(
            existing
                .to_string()
                .contains("move the old backup away first"),
            "{existing}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn export_destination_rejects_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), dir.path().join("linked")).unwrap();
        let project = dir.path().canonicalize().unwrap();
        let error = resolve_export_destination(&project, "linked/escape.enc").unwrap_err();
        assert!(error.to_string().contains("not symlinks"));
        assert!(error.to_string().contains("--output"), "{error}");
        assert!(!outside.path().join("escape.enc").exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_passphrase_file_contract_is_fail_closed_and_actionable() {
        assert!(WINDOWS_PASSPHRASE_FILE_ERROR.contains("disabled on Windows"));
        assert!(WINDOWS_PASSPHRASE_FILE_ERROR.contains("no-reparse opened handle"));
        assert!(WINDOWS_PASSPHRASE_FILE_ERROR.contains("effective private ACL"));
        assert!(WINDOWS_PASSPHRASE_FILE_ERROR.contains("hidden terminal prompt"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_passphrase_file_fails_before_path_traversal() {
        let err =
            read_passphrase_file(Path::new(r"C:\\definitely-missing\\passphrase.txt")).unwrap_err();
        assert_eq!(err.to_string(), WINDOWS_PASSPHRASE_FILE_ERROR);
    }

    #[test]
    fn atomic_writer_refuses_existing_target_and_cleans_staging() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("backup.enc");
        std::fs::write(&target, b"existing").unwrap();

        let err = atomic_create_private(&target, b"ciphertext").unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert_eq!(std::fs::read(&target).unwrap(), b"existing");
        assert_no_staging_files(dir.path());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writer_refuses_symlink_target() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let victim = dir.path().join("victim");
        let target = dir.path().join("backup.enc");
        std::fs::write(&victim, b"do-not-touch").unwrap();
        symlink(&victim, &target).unwrap();

        let err = atomic_create_private(&target, b"ciphertext").unwrap_err();
        assert!(err.to_string().contains("symlink"));
        assert_eq!(std::fs::read(&victim).unwrap(), b"do-not-touch");
        assert_no_staging_files(dir.path());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writer_creates_private_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let target = dir.path().join("backup.enc");
        atomic_create_private(&target, b"ciphertext").unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"ciphertext");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_no_staging_files(dir.path());
    }

    /// Every export failure text must name the fix, not just what broke: the
    /// constants keep the phrasing stable so the tests can pin it.
    #[test]
    fn export_failure_text_names_the_next_step() {
        for (text, needles) in [
            (
                TERMINAL_PASSPHRASE_FIX,
                ["run the command interactively", "--passphrase-file"].as_slice(),
            ),
            (
                REVIEWED_CONFIG_PARSE_FIX,
                ["fix the reported TOML problem", "re-run the command"].as_slice(),
            ),
            (
                VAULT_NAMES_FIX,
                ["phantom doctor", "re-run `phantom export`"].as_slice(),
            ),
            (
                INTERNAL_BACKUP_FIX,
                ["re-run `phantom export`", "issues"].as_slice(),
            ),
            (
                BACKUP_WRITE_FIX,
                ["disk space", "re-run `phantom export`"].as_slice(),
            ),
        ] {
            for needle in needles {
                assert!(text.contains(needle), "{text:?} missing {needle:?}");
            }
        }
    }

    /// A drift refusal during the review names what changed and the safe
    /// retry, so a user who moved the file mid-export is not left guessing.
    #[test]
    fn drift_refusal_names_the_change_and_retry() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("watched.toml");
        let before = b"one";
        std::fs::write(&path, before).unwrap();
        std::fs::write(&path, b"two").unwrap();

        let message = format!(
            "{:#}",
            recheck_exact_file(&path, before, ".phantom.toml").unwrap_err()
        );
        assert!(
            message.contains("changed during secret-transfer review"),
            "{message}"
        );
        assert!(message.contains("re-run the command"), "{message}");
    }

    fn assert_no_staging_files(dir: &Path) {
        let names = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(
            names
                .iter()
                .all(|name| !name.starts_with(".phantom-backup-")),
            "staging files remained: {names:?}"
        );
    }

    /// A backup prepared from the OS keychain beside a locked encrypted-file
    /// vault would leave out every secret in that file while reporting a
    /// complete-looking name set, so the export is refused before review.
    #[cfg(unix)]
    #[test]
    fn export_refuses_a_partial_inventory_beside_a_locked_file_vault() {
        use crate::util::test_seam::{empty_keychain, keychain_with_one, LockedProject};
        for make in [empty_keychain, keychain_with_one] {
            let project = LockedProject::new(make);
            let error = match prepare_export("backup.phantom") {
                Ok(_) => panic!("export prepared from a partial inventory"),
                Err(error) => error.to_string(),
            };
            assert!(
                error.starts_with("Vault locked:")
                    || error.starts_with("Refusing to export a backup from a partial inventory"),
                "{error}"
            );
            assert!(error.contains("PHANTOM_VAULT_PASSPHRASE"), "{error}");
            assert!(!project.dir.join("backup.phantom").exists());
        }
    }
}
