use crate::commands::report_json::with_schema_pretty;
use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::DotenvFile;
use phantom_core::token::PhantomToken;
use serde_json::{json, to_string_pretty};

/// Generate a .env.example file from the current .env.
/// Secret values are replaced with descriptive placeholders.
/// Non-secret values and public keys are preserved as-is.
pub fn run(output: &str, json: bool) -> Result<()> {
    let project_dir = std::env::current_dir()?;
    run_in(&project_dir, output, json, || {})
}

fn run_in(
    project_dir: &std::path::Path,
    output: &str,
    json: bool,
    after_lock: impl FnOnce(),
) -> Result<()> {
    let output_path = validated_output_path(project_dir, output)?;
    let transaction_lock = phantom_vault::acquire_project_transaction_lock(project_dir)
        .context("Failed to acquire the project transaction lock; another phantom command may be writing to this project — wait for it to finish, then retry")?;
    after_lock();
    let output_target = transaction_lock.target(&output_path)?;
    if output_target
        .read_regular()
        .with_context(|| format!("Refusing unsafe output target: {}", output_path.display()))?
        .is_some()
    {
        anyhow::bail!(
            "Refusing to overwrite existing output {}. This command never replaces an existing file; pass a different name with `phantom env --output <FILE>`, or move the existing file aside, then retry.",
            output_path.display()
        );
    }
    let config_path = project_dir.join(".phantom.toml");
    let config = transaction_lock
        .target(&config_path)?
        .read_regular()?
        .map(|bytes| PhantomConfig::load_from_bytes(&config_path, bytes.bytes()))
        .transpose()
        .context("Failed to load .phantom.toml; no .env.example was written. Fix or restore it, then retry (`phantom doctor` shows the parse problem)")?;
    let (_env_path, dotenv) = match config.as_ref() {
        Some(config) => resolve_dotenv_anchored(&transaction_lock, project_dir, config)?,
        None => {
            let path = project_dir.join(".env");
            let bytes = transaction_lock
                .target(&path)?
                .read_regular()?
                .ok_or_else(|| anyhow::anyhow!("{}", crate::util::missing_dotenv_message()))?;
            let content = std::str::from_utf8(bytes.bytes()).context("Failed to read .env")?;
            (path, Some(DotenvFile::parse_str(content)))
        }
    };
    let dotenv =
        dotenv.ok_or_else(|| anyhow::anyhow!("{}", crate::util::missing_dotenv_message()))?;
    dotenv.validate_for_mutation().context(
        "Managed dotenv is malformed; no example was written. Fix the reported line, then retry (`phantom doctor` lists the problems)",
    )?;
    let entries = dotenv.entries();

    if entries.is_empty() {
        if json {
            println!(
                "{}",
                with_schema_pretty(
                    to_string_pretty(&env_json_body(false, None, 0, 0, true, &[]))?,
                    "env.v1",
                )?
            );
        } else {
            println!("{} .env is empty.", "!".yellow().bold());
        }
        return Ok(());
    }

    // Load config for service info if available
    // Use shared generation logic from phantom-core
    let content = dotenv
        .generate_example_content(config.as_ref())
        .context("Managed dotenv is malformed; no example was written. Fix the reported line, then retry (`phantom doctor` lists the problems)")?;
    let (durability_verified, warnings) = match output_target
        .replace_if_exact(None, content.as_bytes())?
    {
        phantom_core::fs::AnchoredEffect::Durable(_) => durability_signal(false, String::new()),
        phantom_core::fs::AnchoredEffect::CommittedVerifiedButDurabilityUncertain { .. } => {
            // JSON carries the warning. Human output still prints it.
            // The filename stays in the JSON `output` field and the human
            // success line, not in this sentence.
            if !json {
                phantom_core::interactive_warn::emit(EXAMPLE_DURABILITY_WARNING);
            }
            durability_signal(true, EXAMPLE_DURABILITY_WARNING.to_string())
        }
        phantom_core::fs::AnchoredEffect::CommittedButUncertain { error, .. } => anyhow::bail!(
            "{} was created, but durability could not be verified: {error}. Verify its contents (`cat {}`) before relying on it, or delete it and rerun `phantom env`",
            output_path.display(),
            output_path.display()
        ),
    };

    let secret_count =
        dotenv.real_secret_entries().len() + entries.iter().filter(|e| e.is_phantom).count();
    let config_count = entries.len() - secret_count;

    if json {
        println!(
            "{}",
            with_schema_pretty(
                to_string_pretty(&env_json_body(
                    true,
                    Some(output),
                    secret_count,
                    config_count,
                    durability_verified,
                    &warnings,
                ))?,
                "env.v1",
            )?
        );
        return Ok(());
    }

    println!(
        "{} Generated {} ({} secrets masked, {} config values preserved)",
        "ok".green().bold(),
        output.cyan(),
        secret_count,
        config_count
    );
    println!(
        "{} Share this file with your team for onboarding.",
        "->".blue().bold()
    );

    Ok(())
}

/// Stderr and `env.v1` `warnings` text when an example file committed and
/// verified, but directory crash durability is not provable. The filename
/// stays in the `output` field. This sentence never includes a path.
pub(crate) const EXAMPLE_DURABILITY_WARNING: &str =
    "warning: example file was created and verified, but directory crash durability is not provable on this platform";

/// `uncertain` is the `CommittedVerifiedButDurabilityUncertain` effect.
/// The warning string is kept for the JSON `warnings` array and is empty
/// when durability was verified.
pub(crate) fn durability_signal(uncertain: bool, warning: String) -> (bool, Vec<String>) {
    if uncertain {
        (false, vec![warning])
    } else {
        (true, Vec::new())
    }
}

pub(crate) fn env_json_body(
    written: bool,
    output: Option<&str>,
    secrets_masked: usize,
    config_preserved: usize,
    durability_verified: bool,
    warnings: &[String],
) -> serde_json::Value {
    let mut body = json!({
        "written": written,
        "durability_verified": durability_verified,
        "warnings": warnings,
    });
    if written {
        body["output"] = json!(output.unwrap_or_default());
        body["secrets_masked"] = json!(secrets_masked);
        body["config_preserved"] = json!(config_preserved);
    }
    body
}

pub(super) fn resolve_dotenv_anchored(
    lock: &phantom_vault::ProjectTransactionLock,
    project_dir: &std::path::Path,
    config: &PhantomConfig,
) -> Result<(std::path::PathBuf, Option<DotenvFile>)> {
    let protected_state = !config.phantom.secrets.is_empty();
    if let Some(name) = config.phantom.dotenv_path.as_deref() {
        let name = phantom_core::managed_dotenv::validate_dotenv_basename(name)?;
        let (path, dotenv) = read_dotenv_anchored(lock, project_dir.join(&name), &name)?;
        if protected_state && !has_tokens(&dotenv) {
            anyhow::bail!(
                "{}",
                phantom_core::managed_dotenv::tokenless_protected_dotenv_message(
                    &name,
                    phantom_core::managed_dotenv::UNPROTECTED_DIRECT_LAUNCH,
                )
            );
        }
        return Ok((path, Some(dotenv)));
    }

    let mut existing = Vec::new();
    let mut token_bearing = Vec::new();
    for name in [
        ".env",
        ".env.local",
        ".env.development",
        ".env.development.local",
    ] {
        let path = project_dir.join(name);
        let Some(bytes) = lock.target(&path)?.read_regular()? else {
            continue;
        };
        let content = std::str::from_utf8(bytes.bytes())
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let dotenv = DotenvFile::parse_str(content);
        if dotenv
            .entries()
            .iter()
            .any(|entry| PhantomToken::is_phantom_token(&entry.value))
        {
            token_bearing.push((path.clone(), DotenvFile::parse_str(content)));
        }
        existing.push((path, dotenv));
    }
    if token_bearing.len() == 1 {
        let (path, dotenv) = token_bearing.pop().expect("length checked");
        return Ok((path, Some(dotenv)));
    }
    if token_bearing.len() > 1 {
        anyhow::bail!(
            "{}",
            phantom_core::managed_dotenv::ambiguous_legacy_dotenv_message(token_bearing.len())
        );
    }
    if protected_state {
        anyhow::bail!(
            "{}",
            phantom_core::managed_dotenv::unresolved_protected_dotenv_message(
                phantom_core::managed_dotenv::UNPROTECTED_DIRECT_LAUNCH,
            )
        );
    }
    Ok(existing
        .into_iter()
        .next()
        .map(|(path, dotenv)| (path, Some(dotenv)))
        .unwrap_or_else(|| (project_dir.join(".env"), None)))
}

fn has_tokens(dotenv: &DotenvFile) -> bool {
    dotenv
        .entries()
        .iter()
        .any(|entry| PhantomToken::is_phantom_token(&entry.value))
}

fn read_dotenv_anchored(
    lock: &phantom_vault::ProjectTransactionLock,
    path: std::path::PathBuf,
    name: &str,
) -> Result<(std::path::PathBuf, DotenvFile)> {
    let bytes = lock.target(&path)?.read_regular()?.ok_or_else(|| {
        anyhow::anyhow!(
            "{}",
            phantom_core::managed_dotenv::missing_configured_dotenv_message(name)
        )
    })?;
    let content = std::str::from_utf8(bytes.bytes())
        .with_context(|| format!("Failed to read {}", path.display()))?;
    Ok((path, DotenvFile::parse_str(content)))
}

fn validated_output_path(
    project_dir: &std::path::Path,
    output: &str,
) -> Result<std::path::PathBuf> {
    phantom_core::fs::validate_project_filename(output).context(
        "Invalid env-example output path; pass one filename in the project directory, like `.env.example`, then retry",
    )?;
    Ok(project_dir.join(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_masks_managed_mappings_without_opening_a_vault() {
        let project = tempfile::tempdir().unwrap();
        let mapping = format!("phm_{}", "a".repeat(64));
        std::fs::write(
            project.path().join(".env"),
            format!("API_KEY={mapping}\nAPP_MODE=development\n"),
        )
        .unwrap();
        run_in(
            &crate::test_support::canonical_tempdir_path(&project),
            ".env.example",
            false,
            || {},
        )
        .unwrap();
        let example = std::fs::read_to_string(project.path().join(".env.example")).unwrap();
        assert!(
            !example.contains(&mapping),
            "persistent mapping must remain private"
        );
        assert!(example.contains("API_KEY=your_api_key_here"));
        assert!(example.contains("APP_MODE=development"));
    }

    #[test]
    fn output_is_one_project_relative_filename() {
        let root = std::path::Path::new("/project");
        assert_eq!(
            validated_output_path(root, ".env.example").unwrap(),
            root.join(".env.example")
        );
        for invalid in ["../owner", "nested/file", "nested\\file", "/tmp/owner"] {
            assert!(validated_output_path(root, invalid).is_err());
        }
        let error = format!("{:#}", validated_output_path(root, "../owner").unwrap_err());
        assert!(error.contains("Invalid env-example output path"), "{error}");
        assert!(error.contains("`.env.example`"), "{error}");
    }

    /// Every refusal a user hits in `phantom env` names the next command, not
    /// just the cause.
    #[test]
    fn env_failures_name_the_next_command() {
        // No .env at all: name the setup command.
        let project = tempfile::tempdir().unwrap();
        let error = format!(
            "{:#}",
            run_in(project.path(), ".env.example", false, || {}).unwrap_err()
        );
        assert!(error.contains("No .env file found"), "{error}");
        assert!(error.contains("`phantom init --empty`"), "{error}");

        // An existing output file: name the flag that picks a new name.
        std::fs::write(project.path().join(".env"), "PORT=3000\n").unwrap();
        std::fs::write(project.path().join(".env.example"), "exists\n").unwrap();
        let error = format!(
            "{:#}",
            run_in(project.path(), ".env.example", false, || {}).unwrap_err()
        );
        assert!(error.contains("Refusing to overwrite"), "{error}");
        assert!(error.contains("`phantom env --output <FILE>`"), "{error}");

        // A malformed dotenv: name the inspection command.
        std::fs::remove_file(project.path().join(".env.example")).unwrap();
        std::fs::write(project.path().join(".env"), "BROKEN_RECORD\n").unwrap();
        let error = format!(
            "{:#}",
            run_in(project.path(), ".env.example", false, || {}).unwrap_err()
        );
        assert!(error.contains("malformed"), "{error}");
        assert!(error.contains("`phantom doctor`"), "{error}");
    }

    #[test]
    fn configured_protected_dotenv_without_tokens_fails_closed() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("custom.env"), "API_KEY=plaintext\n").unwrap();
        let mut config = PhantomConfig::new_with_defaults("a".repeat(64));
        config.phantom.dotenv_path = Some("custom.env".to_string());
        config.phantom.secrets.insert(
            "API_KEY".to_string(),
            phantom_core::config::SecretOverride::default(),
        );
        let lock = phantom_vault::acquire_project_transaction_lock(project.path()).unwrap();

        let error = resolve_dotenv_anchored(&lock, project.path(), &config)
            .unwrap_err()
            .to_string();
        assert!(error.contains("refusing an unprotected direct launch"));
    }

    #[test]
    fn legacy_unprotected_config_preserves_missing_dotenv_result() {
        let project = tempfile::tempdir().unwrap();
        let config = PhantomConfig::new_with_defaults("a".repeat(64));
        let lock = phantom_vault::acquire_project_transaction_lock(project.path()).unwrap();

        let (path, dotenv) = resolve_dotenv_anchored(&lock, project.path(), &config).unwrap();
        assert_eq!(path, project.path().join(".env"));
        assert!(dotenv.is_none());
    }

    #[test]
    fn malformed_dotenv_writes_no_example_or_plaintext() {
        let project = tempfile::tempdir().unwrap();
        let source = "API_KEY=plaintext-must-not-escape\nBROKEN_RECORD\n";
        std::fs::write(project.path().join(".env"), source).unwrap();

        let error = run_in(project.path(), ".env.example", false, || {}).unwrap_err();

        assert!(error.to_string().contains("malformed"));
        assert!(!project.path().join(".env.example").exists());
        assert_eq!(
            std::fs::read_to_string(project.path().join(".env")).unwrap(),
            source
        );
    }

    /// A `.phantom.toml` that exists but does not parse used to read as "not
    /// initialized": the example was generated from `./.env` with no config,
    /// not from the managed dotenv the config names.
    #[test]
    fn malformed_config_writes_no_example() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".env"), "APP_NAME=demo\n").unwrap();
        std::fs::write(project.path().join(".phantom.toml"), "[phantom\nversion = ").unwrap();

        let error = run_in(project.path(), ".env.example", false, || {}).unwrap_err();

        assert!(format!("{error:#}").contains("Failed to load .phantom.toml"));
        assert!(!project.path().join(".env.example").exists());
    }

    #[test]
    fn malformed_only_dotenv_is_not_reported_as_empty_success() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".env"), "BROKEN_RECORD\n").unwrap();

        let error = run_in(project.path(), ".env.example", false, || {}).unwrap_err();

        assert!(error.to_string().contains("malformed"));
        assert!(!project.path().join(".env.example").exists());
    }

    #[cfg(unix)]
    #[test]
    fn generation_uses_retained_root_after_rename() {
        let container = tempfile::tempdir().unwrap();
        let project = container.path().join("project");
        let moved = container.path().join("moved");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join(".env"), "API_KEY=sk_test_value\n").unwrap();

        run_in(&project, ".env.example", false, || {
            std::fs::rename(&project, &moved).unwrap();
            std::fs::create_dir(&project).unwrap();
            std::fs::write(project.join(".env"), "API_KEY=decoy\n").unwrap();
        })
        .unwrap();

        assert!(moved.join(".env.example").exists());
        assert!(!project.join(".env.example").exists());
        assert_eq!(
            std::fs::read_to_string(project.join(".env")).unwrap(),
            "API_KEY=decoy\n"
        );
    }

    #[test]
    fn json_env_reports_uncertain_and_verified_durability() {
        let warning = super::EXAMPLE_DURABILITY_WARNING.to_string();
        let (verified, warnings) = super::durability_signal(true, warning.clone());
        assert!(!verified);
        assert_eq!(warnings, vec![warning.clone()]);
        let body = super::env_json_body(
            true,
            Some("/tmp/project/.env.example"),
            1,
            1,
            verified,
            &warnings,
        );
        assert_eq!(body["durability_verified"], false);
        assert_eq!(body["output"], "/tmp/project/.env.example");
        assert_eq!(body["warnings"].as_array().unwrap().len(), 1);
        let warning_text = body["warnings"][0].as_str().unwrap();
        assert_eq!(warning_text, super::EXAMPLE_DURABILITY_WARNING);
        assert!(warning_text.contains("durability"));
        assert!(!warning_text.contains("sk-"));
        assert!(!warning_text.contains('/'));
        assert!(!warning_text.contains('\\'));
        assert!(!warning_text.contains(".env"));
        assert!(!warning_text.contains("tmp"));

        let (verified, warnings) = super::durability_signal(false, warning);
        assert!(verified);
        assert!(warnings.is_empty());
        let body = super::env_json_body(true, Some(".env.example"), 1, 1, verified, &warnings);
        assert_eq!(body["durability_verified"], true);
        assert!(body["warnings"].as_array().unwrap().is_empty());
    }
}
