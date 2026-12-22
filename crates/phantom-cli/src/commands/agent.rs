use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::agent::{self, AgentReadinessOptions, AgentReadinessReport, VaultProbe};
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::DotenvFile;

/// `apply_setup` stops before any change when `.phantom.toml` cannot be
/// loaded; the fix is the file, not the command flags.
const AGENT_CONFIG_FIX: &str = "Failed to load .phantom.toml; agent setup made no changes. Fix or restore it — `phantom doctor` shows the failing check — then retry";

/// Readiness report for the current directory, for the combined doctor.
pub fn readiness_for_cwd() -> Result<AgentReadinessReport> {
    Ok(readiness_report(&std::env::current_dir()?))
}

pub fn report(json: bool) -> Result<()> {
    let project_dir = std::env::current_dir()?;
    let report = readiness_report(&project_dir);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human_report(&report);
    }

    if report.exit_code != 0 {
        std::process::exit(report.exit_code);
    }
    Ok(())
}

/// `phantom agent status`: value-free, read-only view of MCP approval state.
///
/// Reads `~/.phantom/mcp-approvals.jsonl` without locking or creating anything.
/// Never prints nonces, argument hashes, parameter summaries, or key material.
pub fn status(json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(&status_json()?)?);
        return Ok(());
    }
    let snapshot = ApprovalSnapshot::read()?;
    print!(
        "{}",
        render_status(&snapshot, phantom_core::clock::now_unix())
    );
    Ok(())
}

/// Read-only view of `~/.phantom` approval state shared by the human and JSON
/// forms of `phantom agent status`.
struct ApprovalSnapshot {
    entries: Vec<phantom_core::mcp_approval::ApprovalStatusEntry>,
    key_present: bool,
}

impl ApprovalSnapshot {
    fn read() -> Result<Self> {
        use phantom_core::mcp_approval;
        let entries = mcp_approval::read_approval_status().context(
            "Failed to read MCP approval state; fix or remove ~/.phantom/mcp-approvals.jsonl, then retry",
        )?;
        let key_present = mcp_approval::approval_key_present().context(
            "Failed to check the MCP approval key; check ~/.phantom is readable, then retry",
        )?;
        Ok(Self {
            entries,
            key_present,
        })
    }

    fn count(&self, state: &str) -> usize {
        self.entries
            .iter()
            .filter(|e| approval_state(e) == state)
            .count()
    }
}

fn render_status(snapshot: &ApprovalSnapshot, now: u64) -> String {
    let mut out = format!("{}\n\n", "Phantom Agent Status".bold().underline());
    out.push_str(&format!(
        "  {} {} pending, {} approved and unused, {} expired\n",
        "mcp approvals:".dimmed(),
        snapshot.count("pending"),
        snapshot.count("approved_unused"),
        snapshot.count("expired")
    ));
    out.push_str(&format!(
        "  {} {}\n",
        "approval key:".dimmed(),
        if snapshot.key_present {
            "present"
        } else {
            "not created yet"
        }
    ));
    for e in &snapshot.entries {
        let left = e
            .expires_at
            .map(|x| format!("{}s left", x.saturating_sub(now)))
            .unwrap_or_else(|| "no expiry".to_string());
        out.push_str(&format!(
            "    {} {} ({}, {})\n",
            "-".dimmed(),
            e.tool_name,
            approval_state(e),
            left
        ));
    }
    out.push_str(&format!(
        "  {} not available (the lease broker is not wired into the CLI)\n\n",
        "leases:".dimmed()
    ));
    out.push_str("Approve a pending request yourself with: phantom mcp-approve <NONCE>\n");
    out
}

/// The `phantom agent status --json` document, for the combined doctor.
/// Read-only and value-free, like `status`.
pub fn status_json() -> Result<serde_json::Value> {
    let snapshot = ApprovalSnapshot::read()?;
    let now = phantom_core::clock::now_unix();
    let approvals: Vec<_> = snapshot
        .entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "tool_name": e.tool_name,
                "project_id": e.project_id,
                "state": approval_state(e),
                "created_at": e.created_at,
                "expires_at": e.expires_at,
                "remaining_secs": e.expires_at.map(|x| x.saturating_sub(now)),
                "approved_at": e.approved_at,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "approvals": {
            "pending": snapshot.count("pending"),
            "approved_unused": snapshot.count("approved_unused"),
            "expired": snapshot.count("expired"),
            "key_present": snapshot.key_present,
            "records": approvals,
        },
        "leases": {
            "available": false,
            "reason": "the lease broker is not wired into the CLI; no lease state is read",
        },
    }))
}

fn approval_state(e: &phantom_core::mcp_approval::ApprovalStatusEntry) -> &'static str {
    if e.expired {
        "expired"
    } else if e.approved {
        "approved_unused"
    } else {
        "pending"
    }
}

pub fn doctor(json: bool, vault: bool, strict: bool) -> Result<()> {
    if json {
        return doctor_preflight(vault, strict);
    }
    if vault || strict {
        anyhow::bail!(
            "`--vault` and `--strict` apply to `phantom agent doctor --json`; run that form, or drop them. Nothing was done."
        );
    }
    let project_dir = std::env::current_dir()?;
    let report = readiness_report(&project_dir);
    print_human_report(&report);

    if report.exit_code != 0 {
        std::process::exit(report.exit_code);
    }
    Ok(())
}

pub fn setup(dry_run: bool, apply: bool) -> Result<()> {
    if !dry_run && !apply {
        anyhow::bail!(
            "Choose either `phantom agent setup --dry-run` or `phantom agent setup --apply`. Nothing was changed; preview first with --dry-run."
        );
    }

    let project_dir = std::env::current_dir()?;
    let before = readiness_report(&project_dir);

    if dry_run {
        println!("{}", "Phantom Agent Setup Dry Run".bold().underline());
        println!();
        if before.commands.is_empty() {
            println!("{} No setup actions needed.", "ok".green().bold());
        } else {
            println!("Would run:");
            for command in &before.commands {
                println!("  {} {}", "-".dimmed(), command.cyan());
            }
        }
        println!();
        println!("{}", serde_json::to_string_pretty(&before)?);
        return Ok(());
    }

    apply_setup(&project_dir, &before)?;

    let after = readiness_report(&project_dir);
    println!();
    println!("{}", "Agent readiness report".bold());
    println!("{}", serde_json::to_string_pretty(&after)?);

    if after.exit_code != 0 {
        std::process::exit(after.exit_code);
    }
    Ok(())
}

fn readiness_report(project_dir: &std::path::Path) -> AgentReadinessReport {
    // The probe resolves inside the report, after the dotenv scan clears
    // parse errors — one scan per call instead of a throwaway first pass.
    agent::build_report_with_vault_probe(
        project_dir,
        AgentReadinessOptions {
            vault: None,
            cloud_logged_in: phantom_core::auth::load_token().is_some(),
            audit_enabled: phantom_core::audit::enabled(),
            vault_probe_skipped: false,
        },
        || vault_probe(project_dir),
    )
}

fn vault_probe(project_dir: &std::path::Path) -> Option<VaultProbe> {
    let config_path = project_dir.join(".phantom.toml");
    let config = crate::util::load_config_if_present(&config_path).ok()??;
    let vault = match crate::util::open_vault(config.local_project_id()) {
        Ok(vault) => vault,
        Err(error) => {
            return Some(VaultProbe {
                accessible: false,
                backend: None,
                secret_count: None,
                error: Some(error.to_string()),
            });
        }
    };
    let backend = vault.backend_name().to_string();
    match vault.list() {
        // The project's encrypted-file vault cannot be opened here, so the
        // secrets agents run with are not reachable: not accessible, whether
        // the keychain this process selected is empty or not.
        Ok(names) => match crate::util::inventory_guard(
            vault.as_ref(),
            config.local_project_id(),
            names.len(),
        ) {
            Ok(None) => Some(VaultProbe {
                accessible: true,
                backend: Some(backend),
                secret_count: Some(names.len()),
                error: None,
            }),
            Ok(Some(note)) => Some(VaultProbe {
                accessible: false,
                backend: Some(backend),
                secret_count: Some(names.len()),
                error: Some(note),
            }),
            Err(locked) => Some(VaultProbe {
                accessible: false,
                backend: Some(backend),
                secret_count: None,
                error: Some(locked.to_string()),
            }),
        },
        Err(err) => Some(VaultProbe {
            accessible: false,
            backend: Some(backend),
            secret_count: None,
            error: Some(err.to_string()),
        }),
    }
}

fn apply_setup(project_dir: &std::path::Path, before: &AgentReadinessReport) -> Result<()> {
    println!("{}", "Applying Phantom agent setup".bold().underline());
    println!();

    if before
        .findings
        .iter()
        .any(|finding| finding.id == "env-parse-error")
    {
        anyhow::bail!(
            "Managed dotenv is malformed; agent setup made no gitignore, example, config, vault, or client changes. Run `phantom doctor` to see the line that does not parse, fix it, then rerun `phantom agent setup --apply`"
        );
    }

    if before
        .findings
        .iter()
        .any(|finding| finding.id == "invalid-config")
    {
        anyhow::bail!(
            ".phantom.toml exists but could not be loaded; agent setup made no gitignore, example, config, vault, or client changes. Fix or restore it, then run `phantom doctor`"
        );
    }

    let config_path = project_dir.join(".phantom.toml");
    let config = crate::util::load_config_if_present(&config_path).context(AGENT_CONFIG_FIX)?;
    let env_path = match config.as_ref() {
        Some(config) => {
            phantom_core::managed_dotenv::resolve_dotenv(project_dir, config, &[])?.path
        }
        None => project_dir.join(".env"),
    };

    if env_path.exists()
        && (config.is_none()
            || before
                .findings
                .iter()
                .any(|f| f.id == "unprotected-env-secrets"))
    {
        println!(
            "{} Protecting env secrets with phantom tokens",
            "->".blue().bold()
        );
        crate::commands::init::run(env_path.to_string_lossy().as_ref())?;
        println!(
            "{} Re-run `phantom agent setup --apply` to apply the next reviewed setup action",
            "next".blue().bold()
        );
        return Ok(());
    } else {
        println!(
            "{} Env protection already initialized or no .env found",
            "-".dimmed()
        );
    }

    if ensure_gitignore(project_dir)? || ensure_env_example(project_dir)? {
        println!(
            "{} Re-run `phantom agent setup --apply` to apply the next reviewed setup action",
            "next".blue().bold()
        );
        return Ok(());
    }

    println!("{} Wiring Claude Code MCP defaults", "->".blue().bold());
    crate::commands::setup::run(
        Some(crate::commands::setup::Client::ClaudeCode),
        false,
        None,
        false,
    )?;

    if project_dir.join("package.json").exists() {
        println!(
            "{} package.json detected; review `phantom wrap` before changing scripts",
            "note".yellow().bold()
        );
    }

    Ok(())
}

fn agent_dotenv_guard(
    lock: &phantom_vault::ProjectTransactionLock,
    project_dir: &std::path::Path,
    config: Option<&PhantomConfig>,
) -> Result<(
    phantom_core::fs::AnchoredTarget,
    Option<phantom_core::fs::AnchoredRead>,
)> {
    let env_path = match config {
        Some(config) => super::env::resolve_dotenv_anchored(lock, project_dir, config)?.0,
        None => project_dir.join(".env"),
    };
    let target = lock.target(&env_path)?;
    let before = target.read_regular().with_context(|| {
        format!(
            "Failed to retain managed dotenv {}; check it is a regular file you can read, then rerun `phantom agent setup --apply`",
            env_path.display()
        )
    })?;
    if let Some(bytes) = before.as_ref() {
        let text = std::str::from_utf8(bytes.bytes()).context(
            "Managed dotenv is not valid UTF-8; agent setup made no changes. Re-save it as UTF-8 or move it aside, then rerun `phantom agent setup --apply`",
        )?;
        DotenvFile::parse_str(text)
            .validate_for_mutation()
            .with_context(|| {
                crate::util::malformed_dotenv_message("agent setup made no changes")
            })?;
    }
    Ok((target, before))
}

fn ensure_agent_dotenv_unchanged(
    target: &phantom_core::fs::AnchoredTarget,
    expected: Option<&phantom_core::fs::AnchoredRead>,
) -> Result<()> {
    let current = target.read_regular().context(
        "Failed to re-read managed dotenv before agent setup mutation; it may have been moved or replaced while setup ran. Rerun `phantom agent setup --apply`",
    )?;
    let matches = match (expected, current.as_ref()) {
        (Some(expected), Some(current)) => {
            expected.identity() == current.identity()
                && expected.bytes() == current.bytes()
                && expected.permissions() == current.permissions()
        }
        (None, None) => true,
        _ => false,
    };
    if !matches {
        anyhow::bail!(
            "Managed dotenv changed after agent setup preflight; no further change was attempted. Another process or an editor wrote to it during setup: let that finish, then rerun `phantom agent setup --apply`"
        );
    }
    Ok(())
}

fn ensure_gitignore(project_dir: &std::path::Path) -> Result<bool> {
    let path = project_dir.join(".gitignore");
    let lock = phantom_vault::acquire_project_transaction_lock(project_dir)
        .context(crate::util::PROJECT_LOCK_BUSY)?;
    let config_path = project_dir.join(".phantom.toml");
    let config = lock
        .target(&config_path)?
        .read_regular()?
        .map(|bytes| PhantomConfig::load_from_bytes(&config_path, bytes.bytes()))
        .transpose()
        .context(AGENT_CONFIG_FIX)?;
    let (dotenv_target, dotenv_before) = agent_dotenv_guard(&lock, project_dir, config.as_ref())?;
    let target = lock.target(&path)?;
    let before = target.read_regular().with_context(|| {
        format!(
            "Refusing unsafe .gitignore target {}. {}",
            path.display(),
            super::doctor::UNSAFE_GITIGNORE_FIX
        )
    })?;
    let mut content = match before.as_ref().map(phantom_core::fs::AnchoredRead::bytes) {
        Some(bytes) => String::from_utf8(bytes.to_vec())
            .with_context(|| super::doctor::non_utf8_gitignore_message(".env"))?,
        None => String::new(),
    };
    // A literal `.env` line means these patterns were written before; skip
    // only while no later `!` rule has un-ignored it.
    if content.lines().any(|line| line.trim() == ".env")
        && phantom_core::gitignore::dotenv_ignore_state(&content, ".env")
            == phantom_core::gitignore::DotenvIgnore::Ignored
    {
        return Ok(false);
    }
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(".env\n.env.local\n.env.*.local\n.env.backup\n");
    ensure_agent_dotenv_unchanged(&dotenv_target, dotenv_before.as_ref())?;
    replace_agent_target(&target, before.as_ref(), content.as_bytes(), &path)?;
    println!(
        "{} Updated .gitignore with env patterns",
        "ok".green().bold()
    );
    Ok(true)
}

fn ensure_env_example(project_dir: &std::path::Path) -> Result<bool> {
    let lock = phantom_vault::acquire_project_transaction_lock(project_dir)
        .context(crate::util::PROJECT_LOCK_BUSY)?;
    let config_path = project_dir.join(".phantom.toml");
    let config = lock
        .target(&config_path)?
        .read_regular()?
        .map(|bytes| PhantomConfig::load_from_bytes(&config_path, bytes.bytes()))
        .transpose()
        .context(AGENT_CONFIG_FIX)?;
    let (dotenv_target, dotenv_before) = agent_dotenv_guard(&lock, project_dir, config.as_ref())?;
    let Some(dotenv_before) = dotenv_before else {
        return Ok(false);
    };
    let dotenv = DotenvFile::parse_str(
        std::str::from_utf8(dotenv_before.bytes()).context(
            "Managed dotenv is not valid UTF-8; no .env.example was written. Re-save it as UTF-8 or move it aside, then rerun `phantom agent setup --apply`",
        )?,
    );
    let example_path = project_dir.join(".env.example");
    let example_target = lock.target(&example_path)?;
    let example_before = example_target.read_regular().with_context(|| {
        format!(
            "Refusing unsafe .env.example target {}. {}",
            example_path.display(),
            super::doctor::UNSAFE_ENV_EXAMPLE_FIX
        )
    })?;
    if example_before.is_some() {
        return Ok(false);
    }

    let content = dotenv
        .generate_example_content(config.as_ref())
        .with_context(|| crate::util::malformed_dotenv_message("no .env.example was written"))?;
    ensure_agent_dotenv_unchanged(&dotenv_target, Some(&dotenv_before))?;
    replace_agent_target(&example_target, None, content.as_bytes(), &example_path)?;
    println!("{} Generated .env.example", "ok".green().bold());
    Ok(true)
}

#[cfg(test)]
fn write_agent_file_exact(
    project_dir: &std::path::Path,
    path: &std::path::Path,
    before: Option<&[u8]>,
    content: &[u8],
) -> Result<()> {
    write_agent_file_exact_with(project_dir, path, before, content, || {})
}

#[cfg(test)]
fn write_agent_file_exact_with(
    project_dir: &std::path::Path,
    path: &std::path::Path,
    before: Option<&[u8]>,
    content: &[u8],
    before_commit: impl FnOnce(),
) -> Result<()> {
    let lock = phantom_vault::acquire_project_transaction_lock(project_dir)
        .context(crate::util::PROJECT_LOCK_BUSY)?;
    let target = lock.target(path)?;
    let reviewed = target.read_regular().with_context(|| {
        format!(
            "Failed to inspect {} through the retained project root; check it is a regular file you can read, then rerun `phantom agent setup --apply`",
            path.display()
        )
    })?;
    if reviewed.as_ref().map(phantom_core::fs::AnchoredRead::bytes) != before {
        anyhow::bail!(
            "{} changed during agent setup; refusing to overwrite it. Another process or an editor wrote to it: let that finish, then rerun `phantom agent setup --apply`",
            path.display()
        );
    }
    before_commit();
    replace_agent_target(&target, reviewed.as_ref(), content, path)
}

fn replace_agent_target(
    target: &phantom_core::fs::AnchoredTarget,
    reviewed: Option<&phantom_core::fs::AnchoredRead>,
    content: &[u8],
    path: &std::path::Path,
) -> Result<()> {
    let permissions = reviewed
        .map(phantom_core::fs::AnchoredRead::permissions)
        .unwrap_or_else(phantom_core::fs::AnchoredFilePermissions::private);
    match target.replace_if_exact_with_permissions(reviewed, content, permissions)? {
        phantom_core::fs::AnchoredEffect::Durable(_) => Ok(()),
        phantom_core::fs::AnchoredEffect::CommittedVerifiedButDurabilityUncertain { .. } => {
            eprintln!(
                "warning: {} was replaced and verified, but directory crash durability is not provable on this platform",
                path.display()
            );
            Ok(())
        }
        phantom_core::fs::AnchoredEffect::CommittedButUncertain { error, .. } => {
            anyhow::bail!(
                "{} was replaced, but durability could not be verified: {error}. Check the file's contents before relying on it; rerun `phantom agent setup --apply` to retry",
                path.display()
            )
        }
    }
}

fn print_human_report(report: &AgentReadinessReport) {
    println!("{}", "Phantom Agent Readiness".bold().underline());
    println!();
    println!(
        "  {} {}  {} {}",
        "status:".dimmed(),
        report.status.as_str(),
        "risk:".dimmed(),
        report.risk_level.as_str()
    );
    println!();

    if report.findings.is_empty() {
        println!("{} No findings.", "ok".green().bold());
    } else {
        for finding in &report.findings {
            let label = match finding.severity {
                phantom_core::agent::FindingSeverity::Critical => "fail".red().bold(),
                phantom_core::agent::FindingSeverity::Warning => "warn".yellow().bold(),
                phantom_core::agent::FindingSeverity::Info => "info".blue().bold(),
            };
            println!("  {} {}", label, finding.message);
            if let Some(command) = &finding.command {
                println!("       {} {}", "Run:".dimmed(), command.cyan());
            }
        }
    }

    if !report.files.is_empty() {
        println!();
        println!("{} {}", "files:".dimmed(), report.files.join(", "));
    }
}

#[cfg(test)]
mod tests {
    /// The readiness vault probe used to follow a `.phantom.toml` symlink and
    /// open the vault of whatever project the outside config named.
    #[cfg(unix)]
    #[test]
    fn vault_probe_does_not_follow_a_config_symlink() {
        let outside = tempfile::tempdir().unwrap();
        phantom_core::config::PhantomConfig::new_with_defaults("agent-outside".to_string())
            .save(&outside.path().join(".phantom.toml"))
            .unwrap();
        let project = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            outside.path().join(".phantom.toml"),
            project.path().join(".phantom.toml"),
        )
        .unwrap();
        let _seam = crate::util::test_seam::TestProject::install(
            project.path().to_path_buf(),
            crate::util::test_seam::empty_keychain,
        );
        assert!(
            super::vault_probe(project.path()).is_none(),
            "vault probe opened a vault through a symlinked config"
        );
    }

    #[test]
    fn malformed_dotenv_blocks_all_agent_setup_mutations() {
        let project = tempfile::tempdir().unwrap();
        let source = b"API_KEY=plaintext-must-not-escape\nBROKEN_RECORD\n";
        std::fs::write(project.path().join(".env"), source).unwrap();
        let report = super::readiness_report(project.path());

        let error = super::apply_setup(project.path(), &report).unwrap_err();

        assert!(error.to_string().contains("malformed"));
        assert_eq!(std::fs::read(project.path().join(".env")).unwrap(), source);
        for path in [".gitignore", ".env.example", ".phantom.toml", ".claude"] {
            assert!(
                !project.path().join(path).exists(),
                "unexpected mutation: {path}"
            );
        }
    }

    /// Agent setup skips its env patterns only when a literal `.env` line is
    /// present and still in force: a later `!.env` no longer counts, and
    /// `/.env` alone still gets `.env.local` and the other patterns.
    #[test]
    fn gitignore_setup_skips_only_a_literal_dotenv_still_in_force() {
        for (body, changed) in [
            (".env\n", false),
            (".env\n!.env\n", true),
            ("/.env\n", true),
        ] {
            let project = tempfile::tempdir().unwrap();
            std::fs::write(project.path().join(".env"), b"APP_NAME=demo\n").unwrap();
            std::fs::write(project.path().join(".gitignore"), body).unwrap();

            assert_eq!(
                super::ensure_gitignore(project.path()).unwrap(),
                changed,
                "{body:?}"
            );
            let after = std::fs::read_to_string(project.path().join(".gitignore")).unwrap();
            assert_eq!(
                phantom_core::gitignore::dotenv_ignore_state(&after, ".env"),
                phantom_core::gitignore::DotenvIgnore::Ignored,
                "{body:?} -> {after:?}"
            );
            assert_eq!(
                after.contains(".env.local"),
                changed,
                "{body:?} -> {after:?}"
            );
        }
    }

    /// A `.phantom.toml` that exists but does not parse read as "not
    /// initialized": `agent setup --apply` judged `./.env` and wrote
    /// `.gitignore`. It now refuses before any change, and the helpers that
    /// read the config under the project lock refuse too.
    #[test]
    fn malformed_config_blocks_all_agent_setup_mutations() {
        let project = tempfile::tempdir().unwrap();
        let config = b"[phantom\nversion = ";
        std::fs::write(project.path().join(".phantom.toml"), config).unwrap();
        std::fs::write(project.path().join(".env"), b"APP_NAME=demo\n").unwrap();
        let report = super::readiness_report(project.path());
        assert!(report.findings.iter().any(|f| f.id == "invalid-config"));

        let error = super::apply_setup(project.path(), &report).unwrap_err();

        assert!(
            error.to_string().contains("could not be loaded"),
            "unexpected refusal"
        );
        assert!(super::ensure_gitignore(project.path()).is_err());
        assert!(super::ensure_env_example(project.path()).is_err());
        assert_eq!(
            std::fs::read(project.path().join(".phantom.toml")).unwrap(),
            config
        );
        for path in [".gitignore", ".env.example", ".claude", ".mcp.json"] {
            assert!(
                !project.path().join(path).exists(),
                "unexpected mutation: {path}"
            );
        }
    }

    /// Flag misuse and a missing --apply/--dry-run both refuse before any
    /// work; each refusal names the form that would have been accepted.
    #[test]
    fn usage_refusals_name_the_accepted_form() {
        let error = super::doctor(false, true, false).unwrap_err().to_string();
        assert!(error.contains("phantom agent doctor --json"), "{error}");
        assert!(error.contains("Nothing was done"), "{error}");

        let error = super::setup(false, false).unwrap_err().to_string();
        assert!(error.contains("--dry-run"), "{error}");
        assert!(error.contains("--apply"), "{error}");
        assert!(error.contains("Nothing was changed"), "{error}");
    }

    /// `phantom agent status` reads `~/.phantom/mcp-approvals.jsonl`; when it
    /// cannot, the error names the file to fix or remove.
    #[test]
    fn unreadable_approval_state_names_the_file_to_fix() {
        crate::test_support::with_temp_home(|home| {
            let approvals = home.path().join(".phantom/mcp-approvals.jsonl");
            std::fs::create_dir_all(&approvals).unwrap();

            for json in [false, true] {
                let error = super::status(json).unwrap_err().to_string();
                assert!(error.contains("MCP approval state"), "{error}");
                assert!(error.contains("mcp-approvals.jsonl"), "{error}");
                assert!(error.contains("retry"), "{error}");
            }
            std::fs::remove_dir(&approvals).unwrap();
        });
    }

    /// A malformed managed dotenv stops `ensure_gitignore` before any write,
    /// with the same `phantom doctor` fix `apply_setup` names.
    #[test]
    fn malformed_dotenv_guard_names_the_check_to_run() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".env"), b"A=1\nA=2\n").unwrap();

        let error = super::ensure_gitignore(project.path()).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("malformed"), "{message}");
        assert!(message.contains("agent setup made no changes"), "{message}");
        assert!(message.contains("`phantom doctor`"), "{message}");
        assert!(!project.path().join(".gitignore").exists());
    }

    /// A file swapped between inspection and commit names who likely wrote
    /// it and the re-run, instead of a bare "changed during agent setup".
    #[test]
    fn agent_writer_refusal_says_why_it_changed_and_what_to_rerun() {
        let project = tempfile::tempdir().unwrap();
        let target = project.path().join(".gitignore");
        std::fs::write(&target, b"concurrent\n").unwrap();

        let error =
            super::write_agent_file_exact(project.path(), &target, Some(b"before\n"), b"phantom\n")
                .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("changed during agent setup"), "{message}");
        assert!(
            message.contains("rerun `phantom agent setup --apply`"),
            "{message}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"concurrent\n");
    }

    #[test]
    fn agent_writer_preserves_concurrent_owner() {
        let project = tempfile::tempdir().unwrap();
        let target = project.path().join(".gitignore");
        std::fs::write(&target, b"before\n").unwrap();
        let before = phantom_core::fs::read_regular_file(&target)
            .unwrap()
            .unwrap();
        std::fs::write(&target, b"concurrent\n").unwrap();

        assert!(super::write_agent_file_exact(
            project.path(),
            &target,
            Some(&before),
            b"phantom\n"
        )
        .is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"concurrent\n");
    }

    #[cfg(unix)]
    #[test]
    fn agent_writer_refuses_symlink_target() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let owner = project.path().join("owner");
        let target = project.path().join(".gitignore");
        std::fs::write(&owner, b"owner").unwrap();
        symlink(&owner, &target).unwrap();

        assert!(super::write_agent_file_exact(project.path(), &target, None, b"phantom").is_err());
        assert_eq!(std::fs::read(owner).unwrap(), b"owner");
    }

    #[cfg(unix)]
    #[test]
    fn agent_writer_uses_retained_root_after_rename() {
        let container = tempfile::tempdir().unwrap();
        let project = container.path().join("project");
        let moved = container.path().join("moved");
        std::fs::create_dir(&project).unwrap();
        let target = project.join(".gitignore");
        std::fs::write(&target, b"before\n").unwrap();

        super::write_agent_file_exact_with(
            &project,
            &target,
            Some(b"before\n"),
            b"after\n",
            || {
                std::fs::rename(&project, &moved).unwrap();
                std::fs::create_dir(&project).unwrap();
                std::fs::write(project.join(".gitignore"), b"decoy\n").unwrap();
            },
        )
        .unwrap();

        assert_eq!(std::fs::read(moved.join(".gitignore")).unwrap(), b"after\n");
        assert_eq!(
            std::fs::read(project.join(".gitignore")).unwrap(),
            b"decoy\n"
        );
    }
}

#[cfg(all(test, unix))]
mod locked_vault_tests {
    use crate::util::test_seam::{empty_keychain, keychain_with_one, LockedProject};

    /// `phantom agent report` called a locked file vault accessible (status
    /// Protected) because the keychain it fell back to listed without error.
    #[test]
    fn vault_probe_reports_a_locked_file_vault_as_not_accessible() {
        for make in [empty_keychain, keychain_with_one] {
            let project = LockedProject::new(make);
            let probe = super::vault_probe(&project.dir).unwrap();
            assert!(!probe.accessible);
            let error = probe.error.unwrap();
            assert!(error.contains("PHANTOM_VAULT_PASSPHRASE"), "{error}");
        }
    }
}

/// Value-free preflight emitted by `phantom agent doctor --json`.
///
/// Contract: docs/agent-preflight-contract.md. Only fixed vocabulary appears:
/// no messages, file paths, commands, secret names, or error strings.
#[derive(Debug, serde::Serialize)]
struct Preflight {
    schema_version: u32,
    kind: &'static str,
    verdict: &'static str,
    readiness: Option<agent::ReadinessStatus>,
    risk_level: Option<agent::RiskLevel>,
    vault_probed: bool,
    checks: Vec<PreflightCheck>,
    wrap: PreflightWrap,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct PreflightCheck {
    id: String,
    severity: agent::FindingSeverity,
    requires_approval: bool,
}

#[derive(Debug, serde::Serialize)]
struct PreflightWrap {
    exec_ready: bool,
    blocked_by: Vec<String>,
}

/// Map a finding id to the fixed preflight vocabulary. Ids that embed
/// user-chosen names (a service key) collapse to their fixed prefix.
fn preflight_check_id(id: &str) -> String {
    if id.starts_with("service-route-risk-") {
        "service-route-risk".to_string()
    } else {
        id.to_string()
    }
}

fn build_preflight(report: &AgentReadinessReport, vault_probed: bool) -> Preflight {
    use agent::FindingSeverity as S;
    let mut checks: Vec<PreflightCheck> = report
        .findings
        .iter()
        .map(|f| PreflightCheck {
            id: preflight_check_id(&f.id),
            severity: f.severity,
            requires_approval: f.requires_approval,
        })
        .collect();
    let rank = |s: S| match s {
        S::Critical => 0,
        S::Warning => 1,
        S::Info => 2,
    };
    checks.sort_by(|a, b| {
        (rank(a.severity), &a.id, a.requires_approval).cmp(&(
            rank(b.severity),
            &b.id,
            b.requires_approval,
        ))
    });
    checks.dedup();
    let mut blocked_by: Vec<String> = checks
        .iter()
        .filter(|c| c.severity == S::Critical)
        .map(|c| c.id.clone())
        .collect();
    blocked_by.dedup();
    let verdict = if !blocked_by.is_empty() {
        "blocked"
    } else if checks.iter().any(|c| c.severity == S::Warning) {
        "degraded"
    } else {
        "ready"
    };
    Preflight {
        schema_version: 1,
        kind: "phantom.agent.preflight",
        verdict,
        readiness: Some(report.status),
        risk_level: Some(report.risk_level),
        vault_probed,
        checks,
        wrap: PreflightWrap {
            exec_ready: blocked_by.is_empty(),
            blocked_by,
        },
    }
}

/// `--strict` uses the shared table in
/// [`crate::commands::report_json::STRICT_ISSUES_FOUND`]: 0 when the verdict
/// is `ready`, otherwise exit 2 (`degraded`, `blocked`, or `unknown`).
/// Exit 1 stays a command error.
fn strict_exit_code(verdict: &str) -> i32 {
    match verdict {
        "ready" => 0,
        _ => crate::commands::report_json::STRICT_ISSUES_FOUND,
    }
}

/// Without `--vault` this never opens the vault or the OS keychain (no cloud
/// token lookup either) and therefore writes no audit lines.
fn doctor_preflight(vault: bool, strict: bool) -> Result<()> {
    let preflight = match std::env::current_dir() {
        Ok(project_dir) => {
            let report = if vault {
                readiness_report(&project_dir)
            } else {
                agent::build_report(
                    &project_dir,
                    AgentReadinessOptions {
                        vault: None,
                        cloud_logged_in: false,
                        audit_enabled: phantom_core::audit::enabled(),
                        vault_probe_skipped: true,
                    },
                )
            };
            build_preflight(&report, vault)
        }
        Err(_) => Preflight {
            schema_version: 1,
            kind: "phantom.agent.preflight",
            verdict: "unknown",
            readiness: None,
            risk_level: None,
            vault_probed: false,
            checks: Vec::new(),
            wrap: PreflightWrap {
                exec_ready: false,
                blocked_by: Vec::new(),
            },
        },
    };
    let pretty = serde_json::to_string_pretty(&preflight)?;
    println!(
        "{}",
        crate::commands::report_json::with_schema_pretty(
            pretty,
            crate::commands::report_json::AGENT_DOCTOR_SCHEMA
        )?
    );
    if strict {
        let code = strict_exit_code(preflight.verdict);
        if code != 0 {
            std::process::exit(code);
        }
    }
    Ok(())
}

#[cfg(test)]
mod status_and_preflight_tests {
    use super::*;
    use phantom_core::agent::{FindingSeverity as S, ReadinessFinding, ReadinessStatus, RiskLevel};

    fn finding(id: &str, severity: S, requires_approval: bool) -> ReadinessFinding {
        ReadinessFinding {
            id: id.to_string(),
            severity,
            message: "message with /private/path and SECRET_NAME".to_string(),
            file: Some("/private/path/.env".to_string()),
            command: Some("phantom fix SECRET_NAME".to_string()),
            requires_approval,
        }
    }

    fn report(findings: Vec<ReadinessFinding>) -> AgentReadinessReport {
        AgentReadinessReport {
            status: ReadinessStatus::Protected,
            risk_level: RiskLevel::Low,
            findings,
            fixes: Vec::new(),
            commands: Vec::new(),
            files: Vec::new(),
            requires_approval: false,
            exit_code: 0,
        }
    }

    #[test]
    fn preflight_is_ready_without_findings_and_exec_ready() {
        let preflight = build_preflight(&report(Vec::new()), false);
        assert_eq!(preflight.verdict, "ready");
        assert!(preflight.wrap.exec_ready);
        assert!(preflight.wrap.blocked_by.is_empty());
        assert!(!preflight.vault_probed);
    }

    #[test]
    fn preflight_verdict_follows_the_worst_finding() {
        let degraded = build_preflight(&report(vec![finding("a", S::Warning, false)]), true);
        assert_eq!(degraded.verdict, "degraded");
        assert!(degraded.wrap.exec_ready, "a warning does not block exec");
        assert!(degraded.vault_probed);

        let info = build_preflight(&report(vec![finding("a", S::Info, false)]), false);
        assert_eq!(info.verdict, "ready");

        let blocked = build_preflight(
            &report(vec![
                finding("w", S::Warning, false),
                finding("c", S::Critical, true),
            ]),
            false,
        );
        assert_eq!(blocked.verdict, "blocked");
        assert!(!blocked.wrap.exec_ready);
        assert_eq!(blocked.wrap.blocked_by, vec!["c".to_string()]);
    }

    #[test]
    fn preflight_orders_checks_by_severity_and_drops_duplicates() {
        let preflight = build_preflight(
            &report(vec![
                finding("z-info", S::Info, false),
                finding("b-warn", S::Warning, false),
                finding("a-crit", S::Critical, false),
                finding("a-crit", S::Critical, false),
            ]),
            false,
        );
        let ids: Vec<&str> = preflight.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["a-crit", "b-warn", "z-info"]);
        assert_eq!(preflight.wrap.blocked_by, ["a-crit"]);
    }

    /// The preflight contract is value-free: a service key embedded in a
    /// finding id collapses to its fixed prefix, and no message, path or
    /// command reaches the serialized document.
    #[test]
    fn preflight_json_is_value_free() {
        let preflight = build_preflight(
            &report(vec![
                finding("service-route-risk-my_private_service", S::Critical, true),
                finding("service-route-risk-other_service", S::Critical, true),
            ]),
            false,
        );
        assert_eq!(preflight.checks.len(), 1, "collapsed ids are deduplicated");
        assert_eq!(preflight.checks[0].id, "service-route-risk");
        let json = serde_json::to_string(&preflight).unwrap();
        for leaked in [
            "my_private_service",
            "/private/path",
            "SECRET_NAME",
            "phantom fix",
        ] {
            assert!(!json.contains(leaked), "preflight leaked {leaked}: {json}");
        }
        assert!(json.contains("\"kind\":\"phantom.agent.preflight\""));
    }

    #[test]
    fn strict_mode_exits_nonzero_for_anything_but_ready() {
        assert_eq!(strict_exit_code("ready"), 0);
        for verdict in ["degraded", "blocked", "unknown"] {
            assert_eq!(
                strict_exit_code(verdict),
                crate::commands::report_json::STRICT_ISSUES_FOUND
            );
        }
    }

    #[test]
    fn doctor_flags_without_json_are_refused_with_the_fix() {
        for (vault, strict) in [(true, false), (false, true)] {
            let error = doctor(false, vault, strict).unwrap_err().to_string();
            assert!(error.contains("--json"), "{error}");
            assert!(error.contains("Nothing was done"), "{error}");
        }
    }

    #[test]
    fn setup_without_a_mode_changes_nothing_and_names_both_modes() {
        let error = setup(false, false).unwrap_err().to_string();
        assert!(
            error.contains("--dry-run") && error.contains("--apply"),
            "{error}"
        );
    }

    #[test]
    fn status_on_a_fresh_machine_reports_nothing_and_creates_nothing() {
        crate::test_support::with_temp_home(|home| {
            let json = status_json().unwrap();
            assert_eq!(json["approvals"]["pending"], 0);
            assert_eq!(json["approvals"]["approved_unused"], 0);
            assert_eq!(json["approvals"]["expired"], 0);
            assert_eq!(json["approvals"]["key_present"], false);
            assert_eq!(json["approvals"]["records"].as_array().unwrap().len(), 0);
            assert_eq!(json["leases"]["available"], false);
            assert!(
                !home.path().join(".phantom").exists(),
                "a read-only status must not create ~/.phantom"
            );
        });
    }

    #[test]
    fn status_counts_pending_and_approved_requests_without_leaking_nonces() {
        crate::test_support::with_temp_home(|_home| {
            let pending = phantom_core::mcp_approval::generate_pending_approval(
                "phantom_doctor",
                "{}",
                "proj",
            )
            .unwrap();
            let approved =
                phantom_core::mcp_approval::generate_pending_approval("phantom_wrap", "{}", "proj")
                    .unwrap();
            phantom_core::mcp_approval::approve_nonce(&approved).unwrap();

            let json = status_json().unwrap();
            assert_eq!(json["approvals"]["pending"], 1);
            assert_eq!(json["approvals"]["approved_unused"], 1);
            assert_eq!(json["approvals"]["expired"], 0);
            assert_eq!(json["approvals"]["key_present"], true);
            let states: Vec<&str> = json["approvals"]["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["state"].as_str().unwrap())
                .collect();
            assert_eq!(states.len(), 2);
            assert!(states.contains(&"pending") && states.contains(&"approved_unused"));

            let snapshot = ApprovalSnapshot::read().unwrap();
            let text = render_status(&snapshot, phantom_core::clock::now_unix());
            assert!(
                text.contains("1 pending, 1 approved and unused, 0 expired"),
                "{text}"
            );
            assert!(text.contains("phantom_doctor") && text.contains("phantom_wrap"));
            assert!(text.contains("phantom mcp-approve <NONCE>"));

            // Value-free: neither form prints a nonce, an argument hash or a
            // project identifier.
            let rendered = format!("{text}{json}");
            for nonce in [&pending, &approved] {
                assert!(!rendered.contains(nonce.as_str()), "status leaked a nonce");
            }
        });
    }

    #[test]
    fn status_reports_a_symlinked_state_directory_with_the_fix() {
        #[cfg(unix)]
        crate::test_support::with_temp_home(|home| {
            let target = home.path().join("elsewhere");
            std::fs::create_dir(&target).unwrap();
            std::os::unix::fs::symlink(&target, home.path().join(".phantom")).unwrap();
            let error = format!("{:#}", status_json().unwrap_err());
            assert!(
                error.contains("Failed to read MCP approval state"),
                "{error}"
            );
            assert!(error.contains("then retry"), "{error}");
        });
    }
}
