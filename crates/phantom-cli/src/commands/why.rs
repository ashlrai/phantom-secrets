use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::{classify_with_reason, is_public_key, DotenvFile, SecretClassification};
use phantom_core::why::Surface;
use std::io::Write;

/// Human output for how `phantom exec` treats a protected key. It prints only
/// fixed labels and sentences: the service and host are already shown on the
/// `Service:` line, and `phantom why --json` carries the names.
fn write_exec_verdict(
    verdict: &phantom_core::why::ExecVerdict<'_>,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    use phantom_core::config::{ExecBlocker, ExecDelivery};
    let delivery: &'static str = match verdict.delivery {
        ExecDelivery::Proxied { .. } => "proxied (the real value is injected for its provider)",
        ExecDelivery::NoRoute => "no route (the child gets a session token no provider accepts)",
        ExecDelivery::Withheld => "withheld (exec never hands this key to the child)",
        ExecDelivery::ConnectionStringRefused { .. } => {
            "refused (a connection string needs a protocol-aware broker)"
        }
        ExecDelivery::CustomRouteRefused { .. } => {
            "refused (its service is not Phantom's built-in route)"
        }
    };
    let blocked: Option<&'static str> = verdict.blocked_by.map(|blocker| match blocker {
        ExecBlocker::ConnectionString { .. } => {
            "exec will not start for any key while a connection string is protected in the dotenv; run database commands from a trusted terminal outside `phantom exec`"
        }
        ExecBlocker::CustomRoute { .. } => {
            "exec will not start for any key while .phantom.toml has a custom proxy route; removing it is the user's decision in a trusted terminal"
        }
        ExecBlocker::AlteredBuiltinRoute { .. } => {
            "exec will not start for any key until every built-in service in .phantom.toml matches Phantom's route again"
        }
    });
    let ok = blocked.is_none() && matches!(verdict.delivery, ExecDelivery::Proxied { .. });
    if ok {
        return writeln!(out, "   Exec:   {}", delivery.green());
    }
    writeln!(out, "   Exec:   {}", delivery.yellow())?;
    if let Some(blocked) = blocked {
        writeln!(out, "   {} {}", "!".yellow().bold(), blocked)?;
    }
    writeln!(
        out,
        "   {} Run {} for the service and next step.",
        "->".blue().bold(),
        "phantom why <KEY> --json".cyan()
    )
}

/// The `Vault:` line for a protected key. Beside an encrypted-file vault this
/// process cannot open, the selected backend is the OS keychain, and naming
/// it alone read as "the value is in the keychain" next to a proxied exec
/// verdict; a warning line names the locked vault and the unlock step.
fn vault_lines(vault: &dyn phantom_vault::VaultBackend, project_id: &str) -> Vec<String> {
    let mut lines = vec![format!("   Vault:  {}", vault.backend_name().cyan())];
    if let Some(notice) = crate::util::locked_vault_notice(vault, project_id) {
        lines.push(format!(
            "   {} {}; this key may be stored there, and `phantom exec` refuses a protected key it cannot read. {notice}",
            "!".yellow().bold(),
            crate::util::VAULT_LOCKED
        ));
    }
    lines
}

/// Refuse an empty or whitespace-only key. It can never match a dotenv
/// entry, so answering "not found" (exit 0) sent agents chasing spelling.
fn validate_key_argument(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        anyhow::bail!(
            "No key name given. Pass the exact dotenv key name, for example `phantom why OPENAI_API_KEY`; `phantom status` lists the managed dotenv."
        );
    }
    Ok(())
}

/// Shown when `./.env` exists but was not read, so no verdict is given.
const UNREADABLE_DOTENV: &str = "./.env was not read, so `phantom why` cannot say whether the key is protected. Fix what the cause below names, then rerun `phantom why <KEY>`; `phantom doctor` checks the whole project";

/// The dotenv `why` classifies: the managed dotenv when the project has a
/// config, else `./.env`, matching MCP `phantom_why`. Either way a symlinked
/// or non-regular file is refused before it is read; `None` when it is absent.
fn read_dotenv(
    project_dir: &std::path::Path,
    config: Option<&PhantomConfig>,
) -> Result<Option<DotenvFile>> {
    match config {
        Some(config) => {
            Ok(phantom_core::managed_dotenv::resolve_dotenv(project_dir, config, &[])?.file)
        }
        None => phantom_core::managed_dotenv::parse_regular_dotenv(project_dir, ".env")
            .context(UNREADABLE_DOTENV),
    }
}

/// The project's `.phantom.toml`, or `None` only when it does not exist.
///
/// A config that exists but cannot be read or parsed is an error, matching
/// MCP `phantom_why`: treating it as "not initialized" would classify
/// `./.env` instead of the managed dotenv and drop the exec verdict, so a
/// protected key read as fine while `phantom exec` refuses to start.
fn load_config(project_dir: &std::path::Path) -> Result<Option<PhantomConfig>> {
    crate::util::load_config_if_present(&project_dir.join(".phantom.toml")).map_err(|error| {
        anyhow::Error::new(error).context(
            "Failed to load .phantom.toml; protection status is indeterminate. Fix or restore it, then retry",
        )
    })
}

fn write_why_json(report: &serde_json::Value, out: &mut dyn Write) -> Result<bool> {
    let pretty = serde_json::to_string_pretty(report)?;
    writeln!(
        out,
        "{}",
        crate::commands::report_json::with_schema_pretty(
            pretty,
            crate::commands::report_json::WHY_SCHEMA
        )?
    )?;
    Ok(report["protected"].as_bool() == Some(true))
}

/// Explain why a specific key is or isn't protected by Phantom.
///
/// With `json`, prints the value-free report shared with the MCP `phantom_why`
/// tool instead of the human explanation.
pub fn run(key: &str, json: bool, strict: bool) -> Result<()> {
    let protected = run_in(
        &std::env::current_dir()?,
        key,
        json,
        &mut std::io::stdout().lock(),
    )?;
    if strict && !protected {
        std::process::exit(crate::commands::report_json::STRICT_ISSUES_FOUND);
    }
    Ok(())
}

/// Write the explanation for `key` to `out` and return whether the key is
/// protected, the verdict `--strict` exits on. The human and `--json` answers
/// agree on it; a key missing from the dotenv is an error, not a verdict.
fn run_in(
    project_dir: &std::path::Path,
    key: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<bool> {
    validate_key_argument(key)?;
    let config = load_config(project_dir)?;
    let dotenv = read_dotenv(project_dir, config.as_ref())?;

    if json && dotenv.is_none() {
        let report = phantom_core::why::why_report_for(Surface::Cli, key, None, config.as_ref());
        return write_why_json(&report, out);
    }

    let Some(dotenv) = dotenv else {
        anyhow::bail!("{}", crate::util::missing_dotenv_message());
    };

    dotenv.validate_for_mutation().with_context(|| {
        crate::util::malformed_dotenv_message("protection status is indeterminate")
    })?;
    if json {
        let report =
            phantom_core::why::why_report_for(Surface::Cli, key, Some(&dotenv), config.as_ref());
        return write_why_json(&report, out);
    }
    // Find the entry
    let entry = dotenv.entries().into_iter().find(|e| e.key == key);

    match entry {
        Some(entry) => {
            if entry.is_phantom {
                // Already protected
                writeln!(
                    out,
                    "{} {} is {}",
                    "->".blue().bold(),
                    key.bold(),
                    "PROTECTED".green().bold()
                )?;
                writeln!(
                    out,
                    "   Token:  {}",
                    entry.value.get(..12).unwrap_or(&entry.value).dimmed()
                )?;

                // Show service mapping if available
                if let Some(ref cfg) = config {
                    for (svc_name, svc) in &cfg.services {
                        if svc.secret_key == key {
                            writeln!(
                                out,
                                "   Service: {} ({})",
                                svc_name.cyan(),
                                svc.pattern.as_deref().unwrap_or("env var")
                            )?;
                            break;
                        }
                    }
                    write_exec_verdict(
                        &phantom_core::why::ExecVerdict::new(key, &dotenv, cfg),
                        out,
                    )?;
                    let vault = crate::util::open_vault(cfg.local_project_id())?;
                    for line in vault_lines(vault.as_ref(), cfg.local_project_id()) {
                        writeln!(out, "{line}")?;
                    }
                }
            } else {
                // The reason shown is the rule the classifier decided by.
                let (classification, reason) = classify_with_reason(entry);
                match classification {
                    SecretClassification::PublicKey => {
                        writeln!(
                            out,
                            "{} {} is {} (public key)",
                            "->".blue().bold(),
                            key.bold(),
                            "NOT PROTECTED".yellow().bold()
                        )?;
                        writeln!(out, "   Reason: {}", reason.explanation())?;
                        writeln!(
                            out,
                            "   Override: {}",
                            format!("phantom add {key}").dimmed()
                        )?;
                    }
                    SecretClassification::Secret => {
                        writeln!(
                            out,
                            "{} {} is {} (detected as secret but not yet phantomized)",
                            "!".yellow().bold(),
                            key.bold(),
                            "UNPROTECTED".red().bold()
                        )?;
                        writeln!(out, "   Reason: {}", reason.explanation())?;
                        writeln!(out, "   Fix: {}", "phantom init".cyan().bold())?;
                    }
                    SecretClassification::NotSecret => {
                        writeln!(
                            out,
                            "{} {} is {} (non-secret config)",
                            "->".blue().bold(),
                            key.bold(),
                            "NOT PROTECTED".dimmed()
                        )?;
                        writeln!(out, "   Reason: {}", reason.explanation())?;
                        writeln!(
                            out,
                            "   Override: {}",
                            format!("phantom add {key}").dimmed()
                        )?;
                    }
                }
                return Ok(false);
            }
        }
        None => {
            // A name that is not in the dotenv has nothing to explain; fail so
            // a typo is not mistaken for an answer.
            let public = if is_public_key(key) {
                " (its prefix would classify it as a browser-safe public key)"
            } else {
                ""
            };
            anyhow::bail!(
                "{key} not found in the dotenv{public}.\n  Key names are case-sensitive; run {} for the exact stored names. To protect it, run `phantom add {key}` from a trusted terminal.",
                "phantom list".cyan().bold()
            );
        }
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn why(project: &std::path::Path, key: &str, json: bool) -> (bool, String) {
        colored::control::set_override(false);
        let mut out = Vec::new();
        let protected = run_in(project, key, json, &mut out).unwrap();
        (protected, String::from_utf8(out).unwrap())
    }

    /// An initialized project with one protected key and one of each other
    /// classification. Values are plain canaries no output may echo.
    fn initialized_project() -> (tempfile::TempDir, phantom_core::token::PhantomToken) {
        let project = tempfile::tempdir().unwrap();
        let token = phantom_core::token::PhantomToken::generate();
        PhantomConfig::new_with_defaults("why-human".to_string())
            .save(&project.path().join(".phantom.toml"))
            .unwrap();
        std::fs::write(
            project.path().join(".env"),
            format!(
                "OPENAI_API_KEY={}\n\
                 STRIPE_SECRET_KEY=plain-value-canary\n\
                 NEXT_PUBLIC_SITE_KEY=public-value-canary\n\
                 NODE_ENV=production\n",
                token.as_str()
            ),
        )
        .unwrap();
        (project, token)
    }

    /// `--strict` exits on the returned verdict, so the human answer and the
    /// `--json` answer must agree on it for every classification.
    #[test]
    fn human_and_json_answers_agree_on_protection() {
        let (project, _token) = initialized_project();
        let _seam = crate::util::test_seam::TestProject::install(
            project.path().to_path_buf(),
            crate::util::test_seam::empty_keychain,
        );
        for (key, expected) in [
            ("OPENAI_API_KEY", true),
            ("STRIPE_SECRET_KEY", false),
            ("NEXT_PUBLIC_SITE_KEY", false),
            ("NODE_ENV", false),
        ] {
            let (human, _) = why(project.path(), key, false);
            let (json, text) = why(project.path(), key, true);
            assert_eq!(human, expected, "human verdict for {key}");
            assert_eq!(json, expected, "json verdict for {key}");
            let report: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(report["protected"], expected, "{key}: {text}");
        }
    }

    #[test]
    fn a_protected_key_names_its_service_exec_route_and_vault_but_not_its_token() {
        let (project, token) = initialized_project();
        let _seam = crate::util::test_seam::TestProject::install(
            project.path().to_path_buf(),
            crate::util::test_seam::empty_keychain,
        );
        let (_, text) = why(project.path(), "OPENAI_API_KEY", false);

        assert!(
            text.starts_with("-> OPENAI_API_KEY is PROTECTED\n"),
            "{text}"
        );
        assert!(text.contains("   Token:  phm_"), "{text}");
        assert!(!text.contains(token.as_str()), "the full token was printed");
        assert!(text.contains("   Service: openai ("), "{text}");
        assert!(
            text.contains("   Exec:   proxied (the real value is injected for its provider)\n"),
            "{text}"
        );
        assert!(text.contains("   Vault:  keychain"), "{text}");
    }

    /// Each unprotected classification says why, and names the one command
    /// that changes it; no value from the dotenv is echoed.
    #[test]
    fn unprotected_keys_name_the_reason_and_the_next_command() {
        let (project, _token) = initialized_project();
        let (_, secret) = why(project.path(), "STRIPE_SECRET_KEY", false);
        assert!(
            secret.starts_with("! STRIPE_SECRET_KEY is UNPROTECTED (detected as secret"),
            "{secret}"
        );
        assert!(secret.contains("   Reason: "), "{secret}");
        assert!(secret.contains("   Fix: phantom init\n"), "{secret}");

        let (_, public) = why(project.path(), "NEXT_PUBLIC_SITE_KEY", false);
        assert!(
            public.starts_with("-> NEXT_PUBLIC_SITE_KEY is NOT PROTECTED (public key)"),
            "{public}"
        );
        assert!(
            public.contains("   Override: phantom add NEXT_PUBLIC_SITE_KEY\n"),
            "{public}"
        );

        let (_, config) = why(project.path(), "NODE_ENV", false);
        assert!(
            config.starts_with("-> NODE_ENV is NOT PROTECTED (non-secret config)"),
            "{config}"
        );
        assert!(
            config.contains("   Override: phantom add NODE_ENV\n"),
            "{config}"
        );

        for text in [secret, public, config] {
            assert!(
                !text.contains("canary"),
                "a dotenv value was echoed: {text}"
            );
        }
    }

    /// A key the dotenv does not hold is an error in human mode (so a typo is
    /// not read as an answer) and a `found: false` report in `--json` mode.
    #[test]
    fn a_missing_key_fails_in_human_mode_and_reports_not_found_in_json() {
        colored::control::set_override(false);
        let (project, _token) = initialized_project();
        let mut out = Vec::new();
        let error = format!(
            "{:#}",
            run_in(project.path(), "OPENAI_API_KEYS", false, &mut out).unwrap_err()
        );
        assert!(out.is_empty(), "a refusal also printed an answer");
        assert!(
            error.starts_with("OPENAI_API_KEYS not found in the dotenv."),
            "{error}"
        );
        assert!(error.contains("case-sensitive"), "{error}");
        assert!(error.contains("phantom list"), "{error}");

        let error = format!(
            "{:#}",
            run_in(project.path(), "NEXT_PUBLIC_OTHER", false, &mut out).unwrap_err()
        );
        assert!(error.contains("browser-safe public key"), "{error}");

        let (protected, text) = why(project.path(), "OPENAI_API_KEYS", true);
        assert!(!protected);
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["found"], false);
        assert!(
            report["next_step"]
                .as_str()
                .unwrap()
                .contains("`phantom list`"),
            "{text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unread_dotenv_says_no_verdict_was_given_and_how_to_retry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real"), "K=v\n").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join(".env")).unwrap();
        let error = read_dotenv(dir.path(), None).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("./.env was not read"), "{text}");
        assert!(text.contains("`phantom why <KEY>`"), "{text}");
        assert!(text.contains("`phantom doctor`"), "{text}");
        // The cause carries the concrete fix for the symlink.
        assert!(text.contains("not a regular, non-symlink file"), "{text}");
    }

    /// Beside an encrypted-file vault this process cannot open, `why` named
    /// the OS keychain as the vault with no word that the project's secrets
    /// are in a locked file `phantom exec` cannot read.
    #[cfg(unix)]
    #[test]
    fn why_names_a_locked_file_vault_beside_the_keychain() {
        let project =
            crate::util::test_seam::LockedProject::new(crate::util::test_seam::empty_keychain);
        let vault = crate::util::open_vault(&project.project_id).unwrap();

        let lines = vault_lines(vault.as_ref(), &project.project_id);

        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("Vault locked:"));
        assert!(lines[1].contains("PHANTOM_VAULT_PASSPHRASE"));
        // Another project id has no file vault: only the backend line.
        assert_eq!(vault_lines(vault.as_ref(), "another-project").len(), 1);
    }

    /// `why` cannot classify a key in a dotenv that does not parse; the
    /// refusal names the line and the repair without echoing the text.
    #[test]
    fn malformed_dotenv_names_the_line_and_the_fix() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(".env"),
            "OK=1\nnot-a-pair canary-text\n",
        )
        .unwrap();

        let error = run_in(project.path(), "OK", true, &mut std::io::sink()).unwrap_err();
        let text = format!("{error:#}");

        assert!(
            text.starts_with("Managed dotenv is malformed; protection status is indeterminate. "),
            "{text}"
        );
        assert!(text.contains(crate::util::DOTENV_LINE_FIX), "{text}");
        assert!(text.contains("line 2"), "{text}");
        assert!(!text.contains("canary-text"), "{text}");
    }

    #[test]
    fn empty_or_blank_key_is_refused_with_an_example() {
        for key in ["", "   ", "\t"] {
            let error = format!("{:#}", run(key, true, false).unwrap_err());
            assert!(error.contains("No key name given"), "{error}");
            assert!(error.contains("phantom why OPENAI_API_KEY"), "{error}");
        }
        assert!(validate_key_argument("OPENAI_API_KEY").is_ok());
    }

    /// Before any init or dotenv exists, `why` must name the setup command —
    /// this is the first error a brand-new user sees.
    #[test]
    fn missing_dotenv_names_the_setup_command() {
        let project = tempfile::tempdir().unwrap();
        let error = format!(
            "{:#}",
            run_in(
                project.path(),
                "OPENAI_API_KEY",
                false,
                &mut std::io::sink()
            )
            .unwrap_err()
        );
        assert!(error.contains("No .env file found"), "{error}");
        assert!(error.contains("`phantom init --empty`"), "{error}");
    }

    #[test]
    fn not_found_next_step_names_the_cli_command() {
        let dotenv = DotenvFile::parse_str("NODE_ENV=production\n");
        let report = phantom_core::why::why_report("MISSING_KEY", Some(&dotenv), None);
        let step = report["next_step"].as_str().unwrap();
        assert!(step.contains("phantom_list_secrets"), "{step}");
    }

    #[test]
    fn malformed_config_is_an_error_not_an_uninitialized_project() {
        let project = tempfile::tempdir().unwrap();
        let token = phantom_core::token::PhantomToken::generate();
        std::fs::write(
            project.path().join(".env"),
            format!("OPENAI_API_KEY={}\n", token.as_str()),
        )
        .unwrap();
        std::fs::write(project.path().join(".phantom.toml"), "[phantom\nversion = ").unwrap();

        for json in [true, false] {
            let error =
                run_in(project.path(), "OPENAI_API_KEY", json, &mut std::io::sink()).unwrap_err();
            assert!(
                format!("{error:#}").contains("Failed to load .phantom.toml"),
                "malformed config must not read as not initialized (json={json})"
            );
        }
        assert!(load_config(project.path()).is_err());

        // Only a missing config means "not initialized".
        std::fs::remove_file(project.path().join(".phantom.toml")).unwrap();
        assert!(load_config(project.path()).unwrap().is_none());
        assert!(run_in(project.path(), "OPENAI_API_KEY", true, &mut std::io::sink()).is_ok());
    }

    /// A dangling `.phantom.toml` symlink is not "not initialized", and a
    /// symlink to another project's config is not followed: either would
    /// classify a dotenv this project does not manage.
    #[cfg(unix)]
    #[test]
    fn symlinked_config_is_indeterminate_not_absent() {
        let outside = tempfile::tempdir().unwrap();
        PhantomConfig::new_with_defaults("why-outside".to_string())
            .save(&outside.path().join(".phantom.toml"))
            .unwrap();
        let project = tempfile::tempdir().unwrap();
        let link = project.path().join(".phantom.toml");
        std::os::unix::fs::symlink("missing.toml", &link).unwrap();
        assert!(load_config(project.path()).is_err());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(outside.path().join(".phantom.toml"), &link).unwrap();
        let message = format!("{:#}", load_config(project.path()).unwrap_err());
        assert!(
            message.contains("protection status is indeterminate"),
            "unexpected refusal text"
        );
        assert!(
            !message.contains(&outside.path().display().to_string()),
            "refusal names the outside path"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_dotenv_refuses_a_symlinked_env_before_init() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("elsewhere.env");
        std::fs::write(&target, "NODE_ENV=production\n").unwrap();
        std::os::unix::fs::symlink(&target, project.path().join(".env")).unwrap();

        let error = read_dotenv(project.path(), None).unwrap_err();
        assert!(
            format!("{error:#}").contains("not a regular, non-symlink file"),
            "{error:#}"
        );

        // A regular ./.env is still read, and a missing one is None.
        std::fs::remove_file(project.path().join(".env")).unwrap();
        assert!(read_dotenv(project.path(), None).unwrap().is_none());
        std::fs::write(project.path().join(".env"), "NODE_ENV=production\n").unwrap();
        let dotenv = read_dotenv(project.path(), None).unwrap().unwrap();
        assert_eq!(dotenv.entries().len(), 1);
    }
}
