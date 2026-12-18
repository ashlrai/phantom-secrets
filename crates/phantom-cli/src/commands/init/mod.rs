mod config;
mod docs;
pub(crate) mod dry_run;
pub(crate) mod env;
mod hooks;
pub mod multi;
mod prompts;

use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::dotenv::{DotenvFile, SecretClassification};
use phantom_core::error::PhantomError;
use phantom_core::fs::{AnchoredRead, FileIdentity, TrustedAnchor};
use phantom_core::token::TokenMap;
use phantom_vault::{InitFile, InitReceipt, InitSecret, VaultBackend};
use std::path::{Component, Path};
#[cfg(test)]
use zeroize::Zeroizing;

fn read_reviewed_project_file(
    project: &TrustedAnchor,
    relative: &Path,
    display_path: &Path,
) -> Result<Option<AnchoredRead>> {
    let mut components = relative.components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        anyhow::bail!(
            "Initialization target {} is not one direct reviewed project child. Pass a file that sits directly in the project directory, for example `phantom init --from .env.local`",
            display_path.display()
        );
    }
    project
        .target(relative)
        .with_context(|| format!("Failed to retain {}", display_path.display()))?
        .read_regular()
        .with_context(|| format!("Failed to safely inspect {}", display_path.display()))
}

fn commit_after_vault_provisioning(
    project_dir: &Path,
    reviewed_project_identity: FileIdentity,
    vault: phantom_core::error::Result<Box<dyn VaultBackend>>,
    secrets: Vec<InitSecret>,
    files: Vec<InitFile>,
    commit_error: &'static str,
) -> Result<(InitReceipt, String)> {
    commit_after_vault_provisioning_with(
        project_dir,
        reviewed_project_identity,
        vault,
        secrets,
        files,
        commit_error,
        || {},
    )
}

fn commit_after_vault_provisioning_with(
    project_dir: &Path,
    reviewed_project_identity: FileIdentity,
    vault: phantom_core::error::Result<Box<dyn VaultBackend>>,
    secrets: Vec<InitSecret>,
    files: Vec<InitFile>,
    commit_error: &'static str,
    before_commit: impl FnOnce(),
) -> Result<(InitReceipt, String)> {
    let vault = vault.context(
        "Vault provisioning failed before any project files were changed. Set \
         PHANTOM_VAULT_PASSPHRASE to a durable secret value and retry",
    )?;
    let backend_name = vault.backend_name().to_string();
    before_commit();
    let receipt = phantom_vault::commit_init_if_project_identity(
        project_dir,
        reviewed_project_identity,
        vault.as_ref(),
        secrets,
        files,
    )
    .with_context(|| commit_error)?;
    Ok((receipt, backend_name))
}

/// `phantom init --empty`
///
/// Creates a valid `.phantom.toml` and an empty vault in the current directory
/// without requiring a `.env` file. Use this to bootstrap a brand-new project
/// before any secrets exist — then add secrets one at a time with `phantom add`.
pub fn run_empty() -> Result<()> {
    let cwd = std::env::current_dir()?.canonicalize()?;
    let reviewed_project = TrustedAnchor::open(&cwd).context(
        "Failed to retain the reviewed project root for empty initialization; check the directory exists and is readable, then retry",
    )?;
    let reviewed_project_identity = reviewed_project.identity();
    let config_path = cwd.join(".phantom.toml");
    let config_before =
        read_reviewed_project_file(&reviewed_project, Path::new(".phantom.toml"), &config_path)?;
    if config_before.is_some() {
        println!(
            "{} .phantom.toml already exists — nothing to do.",
            "!".yellow().bold()
        );
        return Ok(());
    }

    let project_id = phantom_core::config::PhantomConfig::project_id_from_path(&cwd);
    let phantom_config = phantom_core::config::PhantomConfig::new_with_defaults(project_id.clone());

    let mut files = vec![InitFile::replace_if_exact_snapshot(
        &config_path,
        None,
        toml::to_string_pretty(&phantom_config)?.into_bytes(),
    )];
    if let Some(file) = env::prepare_gitignore(&cwd)? {
        files.push(file);
    }
    commit_after_vault_provisioning(
        &cwd,
        reviewed_project_identity,
        phantom_vault::try_create_vault(&project_id),
        Vec::new(),
        files,
        "Empty initialization failed; prior project state was preserved",
    )?;
    println!("{} Created .phantom.toml", "ok".green().bold());

    println!(
        "\n{} Empty vault initialised. Add secrets with:\n     {}",
        "done".green().bold(),
        "phantom add <NAME>".cyan().bold()
    );

    Ok(())
}

pub fn run(env_path_arg: &str) -> Result<()> {
    let cwd = std::env::current_dir()?;

    // Auto-detect .env file if the default wasn't found
    let env_path = if Path::new(env_path_arg).exists() {
        std::path::PathBuf::from(env_path_arg)
    } else {
        env::find_env_file(&cwd, env_path_arg).ok_or_else(|| {
            anyhow::anyhow!(
                "No .env file found.\n\
                 Checked: .env, .env.local, .env.development, .env.development.local\n\
                 (also searched immediate subdirectories)\n\n\
                 Create a .env file with your secrets, or specify one:\n\
                 {}",
                "phantom init --from .env.local".cyan().bold()
            )
        })?
    };
    // Transactions require stable, process-independent targets. Keep the
    // original dotenv path absolute instead of staging a relative `.env`
    // whose empty parent cannot be safely preflighted.
    let env_path = if env_path.is_absolute() {
        env_path
    } else {
        cwd.join(env_path)
    };

    // Config and project dir are based on where the .env file lives (not cwd)
    // Canonicalize for stable project IDs regardless of which directory user runs from
    let project_dir = env_path.parent().unwrap_or(&cwd).to_path_buf();
    let project_dir = project_dir
        .canonicalize()
        .context("Failed to resolve the initialization project root; check the directory exists and is accessible, then retry")?;
    let reviewed_project = TrustedAnchor::open(&project_dir).context(
        "Failed to retain the reviewed initialization project root; check the directory is accessible and owned by you, then retry",
    )?;
    let reviewed_project_identity = reviewed_project.identity();
    let config_path = project_dir.join(".phantom.toml");

    let env_name = env_path.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "Dotenv path has no reviewed direct-child name. Pass the dotenv as a file directly inside the project directory, for example `phantom init --from .env.local`"
        )
    })?;
    let env_before = read_reviewed_project_file(&reviewed_project, Path::new(env_name), &env_path)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Dotenv disappeared during preflight: it was moved or deleted while init ran. Restore it, then rerun `phantom init`"
            )
        })?;
    // Bind the transaction target to the canonical retained project spelling.
    // Windows can represent the same file as both `C:\...` and `\\?\C:\...`;
    // carrying the ambient spelling into the lexical containment check would
    // reject a file that was already reviewed as this exact direct child.
    let env_transaction_path = project_dir.join(env_name);
    let dotenv_basename =
        phantom_core::managed_dotenv::dotenv_basename(&project_dir, &env_transaction_path)?;

    println!("{} Reading {}...", "->".blue().bold(), env_path.display());
    let env_text = std::str::from_utf8(env_before.bytes()).context(
        "Managed dotenv is not valid UTF-8. Re-save it as UTF-8, then rerun `phantom init`",
    )?;
    let dotenv = DotenvFile::parse_str(env_text);
    dotenv.validate_for_mutation().context(
        "Managed dotenv is malformed; initialization made no changes. Fix the reported line, then rerun `phantom init`",
    )?;
    // dotenvx 1.x in-place ciphertext cannot be decrypted here; refuse
    // before any vault write, project file, or integration change.
    if let Some(entry) = dotenv.dotenvx_encrypted_entry() {
        anyhow::bail!(phantom_core::dotenv::dotenvx_ciphertext_refusal(entry));
    }

    // Classify all entries
    let classified = dotenv.classified_entries();
    let real_entries: Vec<_> = classified
        .iter()
        .filter(|(_, c)| *c == SecretClassification::Secret)
        .map(|(e, _)| *e)
        .collect();
    let public_entries: Vec<_> = classified
        .iter()
        .filter(|(_, c)| *c == SecretClassification::PublicKey)
        .map(|(e, _)| *e)
        .collect();

    let config_before =
        read_reviewed_project_file(&reviewed_project, Path::new(".phantom.toml"), &config_path)?;
    let existing_protected_setup =
        config_before.is_some() || dotenv.entries().iter().any(|e| e.is_phantom);
    // Preflight migration of any project-local Claude settings before touching
    // either a new secret or an already-protected project. This keeps reruns
    // useful for removing legacy network-capable MCP entries.
    let claude_setup = if !real_entries.is_empty() || existing_protected_setup {
        prompts::prepare_auto_setup_claude_code(&project_dir)?
    } else {
        None
    };

    let env_label = env_name.to_string_lossy().into_owned();
    if real_entries.is_empty() {
        let commented_notes = commented_entry_notes(&dotenv, &env_label);
        println!(
            "{} No real secrets found in {} (all values are already phantom tokens, public keys, or config)",
            "!".yellow().bold(),
            env_path.display()
        );
        if !public_entries.is_empty() {
            println!(
                "\n{} {} public key(s) detected (safe for browser bundles, not protected):",
                "->".blue().bold(),
                public_entries.len()
            );
            for entry in &public_entries {
                println!("   {} {}", "·".dimmed(), entry.key);
            }
        }

        if existing_protected_setup {
            let mut files = Vec::new();
            let mut existing_config = config::load_or_create(
                &project_dir,
                &config_path,
                config_before.as_ref().map(AnchoredRead::bytes),
            )?;
            existing_config.phantom.dotenv_path = Some(dotenv_basename.clone());
            let vault_project_id = existing_config.local_project_id().to_string();
            files.push(InitFile::replace_if_exact_snapshot(
                &config_path,
                config_before.as_ref(),
                toml::to_string_pretty(&existing_config)?.into_bytes(),
            ));
            if let Some(file) = env::prepare_gitignore(&project_dir)? {
                files.push(file);
            }
            let mut prepared_hook = hooks::prepare_precommit_hook(&project_dir)?;
            if let Some(prepared) = &claude_setup {
                files.extend(prepared.transaction_files());
            }
            let vault = phantom_vault::try_create_vault(&vault_project_id);
            let backend = vault.as_ref().ok().map(|vault| vault.backend_name());
            let mut guidance = docs::prepare_guidance(&project_dir, backend)?;
            files.extend(guidance.take_files());
            commit_after_vault_provisioning(
                &project_dir,
                reviewed_project_identity,
                vault,
                Vec::new(),
                files,
                "Existing Phantom state was preserved, but local integration refresh is incomplete",
            )?;
            prepared_hook.commit().with_context(|| {
                "Project files were committed, but the separate Git pre-commit hook transaction is incomplete; project changes were not rolled back"
            })?;
            prepared_hook.finish();
            if let Some(prepared) = &claude_setup {
                prompts::finish_auto_setup_claude_code(prepared);
            }
            guidance.finish();
            prompts::detect_platforms(&project_dir, &cwd);
            print_next_steps(&config_path);
            println!(
                "{} Existing Phantom setup checked and local integrations refreshed without rotating tokens.",
                "ok".green().bold()
            );
        }
        print_commented_entry_notes(&commented_notes);
        return Ok(());
    }

    println!(
        "{} Found {} secret(s) to protect:",
        "->".blue().bold(),
        real_entries.len()
    );
    for entry in &real_entries {
        println!("   {} {}", "+".cyan().bold(), entry.key.bold());
    }

    if !public_entries.is_empty() {
        println!(
            "\n{} Skipping {} public key(s) (safe for browser bundles):",
            "->".blue().bold(),
            public_entries.len()
        );
        for entry in &public_entries {
            println!("   {} {}", "·".dimmed(), entry.key);
        }
        println!("   Override with: {}", "phantom add <KEY>".dimmed());
    }

    // Load or create config, then auto-detect services
    let mut phantom_config = config::load_or_create(
        &project_dir,
        &config_path,
        config_before.as_ref().map(AnchoredRead::bytes),
    )?;
    phantom_config.phantom.dotenv_path = Some(dotenv_basename);
    config::apply_detected_services(&mut phantom_config, &real_entries);
    let connection_string_keys =
        config::protected_connection_string_keys(&phantom_config, &real_entries);

    // Persist public key classifications
    if !public_entries.is_empty() {
        phantom_config.public_keys = public_entries.iter().map(|e| e.key.clone()).collect();
    }

    // Fully prepare every vault and file change before mutating any target.
    let mut token_map = TokenMap::new();
    for entry in &real_entries {
        token_map.insert(entry.key.clone());
    }
    let (phantomized_env, mut originals) = dotenv
        .rewrite_with_phantoms(&token_map)
        .context("Managed dotenv cannot be rewritten safely; fix the reported line, then rerun `phantom init`")?;
    for value in originals.values_mut() {
        use zeroize::Zeroize;
        value.zeroize();
    }
    originals.clear();
    // Line numbers are taken from the rewritten text, which is what the
    // file holds once init commits: a multi-line value becomes one token line.
    let commented_notes =
        commented_entry_notes(&DotenvFile::parse_str(&phantomized_env), &env_label);

    let mut files = vec![
        InitFile::replace_if_exact_snapshot(
            &env_transaction_path,
            Some(&env_before),
            phantomized_env.into_bytes(),
        )
        .commit_last(),
        InitFile::replace_if_exact_snapshot(
            &config_path,
            config_before.as_ref(),
            toml::to_string_pretty(&phantom_config)?.into_bytes(),
        ),
    ];
    if let Some(file) = env::prepare_gitignore(&project_dir)? {
        files.push(file);
    }
    let example_path = project_dir.join(".env.example");
    let example_content = dotenv.generate_example_content(Some(&phantom_config)).context(
        "Managed dotenv cannot be used to generate a plaintext-safe example; fix the reported line, then rerun `phantom init`",
    )?;
    let example_before = phantom_core::fs::read_regular_file(&example_path)
        .with_context(|| format!("Failed to safely inspect {}", example_path.display()))?;
    // An existing .env.example belongs to the project, is often hand-written
    // and committed, and replacing it with a generated stub silently destroys
    // it. Only create one where none exists; the absent snapshot makes the
    // transaction refuse if one appears before commit. `phantom check --staged`
    // still scans an existing example for real values before it is committed.
    let example_kept = example_before.is_some();
    if !example_kept {
        files.push(InitFile::replace_if_unchanged(
            &example_path,
            None::<Vec<u8>>,
            example_content.into_bytes(),
        ));
    }

    let mut prepared_hook = hooks::prepare_precommit_hook(&project_dir)?;
    if let Some(prepared) = &claude_setup {
        files.extend(prepared.transaction_files());
    }
    let vault = crate::util::open_vault(phantom_config.local_project_id()).context(
        "Vault provisioning failed before any project files were changed. Set PHANTOM_VAULT_PASSPHRASE to a durable secret value and retry",
    )?;
    // Beside an encrypted-file vault this process cannot open, the vault is
    // the OS keychain: storing the new secrets there would split the project
    // across two vaults and miss names the locked file already holds.
    let listed = vault
        .list()
        .context("Failed to list protected secrets; run `phantom doctor` to inspect the vault, then retry")?
        .len();
    crate::util::require_complete_inventory(
        vault.as_ref(),
        phantom_config.local_project_id(),
        listed,
        "protect new secrets",
    )?;
    let mut guidance = docs::prepare_guidance(&project_dir, Some(vault.backend_name()))?;
    files.extend(guidance.take_files());

    let secrets = real_entries
        .iter()
        .map(|entry| {
            let before = match vault.retrieve(&entry.key) {
                Ok(value) => Some(value),
                Err(PhantomError::SecretNotFound(_)) => None,
                Err(error) => {
                    return Err(anyhow::anyhow!(
                        "Failed to snapshot vault entry '{}': {error}. Run `phantom doctor` to inspect the vault, then rerun `phantom init`",
                        entry.key
                    ));
                }
            };
            Ok(InitSecret::replace_if_unchanged(
                entry.key.clone(),
                before.as_ref().map(|value| value.as_str().to_string()),
                entry.value.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let (receipt, backend_name) = commit_after_vault_provisioning(
        &project_dir,
        reviewed_project_identity,
        Ok(vault),
        secrets,
        files,
        "Initialization failed; inspect the reported rollback status before retrying",
    )?;
    println!(
        "{} Using {} vault backend",
        "->".blue().bold(),
        backend_name.cyan()
    );
    for name in &receipt.secret_names {
        let token = token_map
            .get_token(name)
            .expect("every committed secret has a staged token");
        println!(
            "   {} {} -> {}",
            "+".green().bold(),
            name.bold(),
            token.as_str()[..12].dimmed()
        );
    }
    println!(
        "\n{} Rewrote {} with phantom tokens",
        "ok".green().bold(),
        env_path.display()
    );
    println!("{} Saved .phantom.toml", "ok".green().bold());
    if example_kept {
        println!(
            "{} Left the existing {} unchanged; `phantom env --output <file>` writes a generated example to a new file",
            "->".blue().bold(),
            ".env.example".cyan()
        );
        if let Some(warning) = example_before.as_deref().and_then(kept_example_warning) {
            println!("{} {}", "warn".yellow().bold(), warning);
        }
    } else {
        println!(
            "{} Generated {} (commit this for team onboarding)",
            "ok".green().bold(),
            ".env.example".cyan()
        );
    }

    prepared_hook.commit().with_context(|| {
        "Project files and vault entries were committed, but the separate Git pre-commit hook transaction is incomplete; project changes were not rolled back"
    })?;
    prepared_hook.finish();

    println!(
        "\n{} {} secret(s) are now protected!",
        "done".green().bold(),
        real_entries.len()
    );
    if !connection_string_keys.is_empty() {
        // Say this now rather than letting the first `phantom exec` be the
        // surprise: connection strings are vaulted but not proxied.
        println!(
            "{} {} {} a connection string. It is vaulted, but {} will not start in this project while it is protected (no database broker yet). See https://phm.dev/docs/getting-started before relying on it.",
            "note".yellow().bold(),
            connection_string_keys.join(", ").bold(),
            if connection_string_keys.len() == 1 { "is" } else { "are each" },
            "phantom exec".cyan()
        );
    }

    if let Some([headline, desktop, headless]) = volatile_backend_notice(&backend_name) {
        println!("{} {}", "warn".yellow().bold(), headline);
        println!("{}", desktop.dimmed());
        println!("{}", headless.dimmed());
    }

    print_commented_entry_notes(&commented_notes);

    if let Some(prepared) = &claude_setup {
        prompts::finish_auto_setup_claude_code(prepared);
    }
    guidance.finish();

    // Detect deployment platforms and suggest sync setup
    prompts::detect_platforms(&project_dir, &cwd);

    print_next_steps(&config_path);

    Ok(())
}

/// One warning line per commented-out assignment in `dotenv` that still holds
/// a secret. init protects live entries only and never edits comments, so
/// such a value stays as plaintext in the file. Key names and line numbers
/// only; the values are never printed.
fn commented_entry_notes(dotenv: &DotenvFile, file_label: &str) -> Vec<String> {
    dotenv
        .commented_secret_assignments()
        .into_iter()
        .map(|(key_name, line)| {
            format!(
                "{file_label} line {line}: commented-out {key_name} is still plaintext; delete the line, or store the value under an unused name with `phantom add <NAME> --stdin`"
            )
        })
        .collect()
}

fn print_commented_entry_notes(lines: &[String]) {
    for line in lines {
        println!("{} {}", "warn".yellow().bold(), line);
    }
}

/// init keeps an existing `.env.example`, so it must not keep it quietly when
/// it holds what `phantom check --staged` would refuse to commit. Same rule as
/// that check: a real-looking value that is not an empty or `your_<name>_here`
/// placeholder. Names only; the values are never printed.
fn kept_example_warning(content: &[u8]) -> Option<String> {
    let Ok(text) = std::str::from_utf8(content) else {
        return Some(format!(
            "The kept {} is not UTF-8 text, so it could not be scanned for real values; check it before committing (`phantom check --staged` refuses it)",
            ".env.example".cyan()
        ));
    };
    let example = DotenvFile::parse_str(text);
    if example.validate_for_mutation().is_err() {
        return Some(format!(
            "The kept {} could not be parsed, so it could not be scanned for real values; check it before committing (`phantom check --staged` refuses it)",
            ".env.example".cyan()
        ));
    }
    let names: Vec<&str> = example
        .real_secret_entries()
        .into_iter()
        .filter(|entry| !phantom_core::dotenv::is_example_placeholder(&entry.value))
        .map(|entry| entry.key.as_str())
        .collect();
    if names.is_empty() {
        return None;
    }
    Some(format!(
        "The kept {} has values that look like real secrets: {}. Replace them with placeholders; `phantom check --staged` refuses to commit them",
        ".env.example".cyan(),
        names.join(", ")
    ))
}

/// Printed right after the backend line when init landed on Linux keyutils.
/// The kernel keyring is cleared on reboot, and init has just replaced the
/// dotenv values with tokens, so this is the moment the user must decide.
fn volatile_backend_notice(backend_name: &str) -> Option<[&'static str; 3]> {
    backend_name.contains("keyutils").then_some([
        "The Linux kernel keyring does not survive a reboot. Keep your provider or password-manager copy of these secrets until you switch to a persistent backend:",
        "  desktop with an unlocked Secret Service:  phantom vault migrate-linux",
        "  headless, WSL, or CI:  export PHANTOM_VAULT_PASSPHRASE before `phantom init` to use the encrypted-file vault (https://phm.dev/docs/troubleshooting)",
    ])
}

/// First-run next steps. Ordered by what a new user needs first: verify the
/// boundary, connect an AI client, then run work through the proxy. Cloud
/// backup is suggested only to users who already chose to sign in.
fn next_steps(logged_in: bool, has_cloud_version: bool) -> Vec<(&'static str, &'static str)> {
    let mut steps = vec![
        (
            "Check that this repo is ready for AI agents:",
            "phantom agent doctor",
        ),
        (
            "Connect your AI client (writes its MCP config):",
            "phantom setup --client claude|cursor|windsurf|codex|gemini   # --print to stdout",
        ),
        (
            "Run your app or agent with secret injection:",
            "phantom exec -- <your-command>",
        ),
    ];
    if logged_in && !has_cloud_version {
        steps.push(("Back up this vault to Phantom Cloud:", "phantom cloud push"));
    }
    steps
}

/// Print a contextual "what's next?" block.
fn print_next_steps(config_path: &Path) {
    use phantom_core::auth;

    let logged_in = auth::load_token().is_some();
    let has_cloud_version = crate::util::load_config_if_present(config_path)
        .ok()
        .flatten()
        .and_then(|c| c.cloud)
        .is_some();

    println!("\n{}", "What's next?".bold());
    for (index, (label, command)) in next_steps(logged_in, has_cloud_version)
        .into_iter()
        .enumerate()
    {
        println!(
            "  {}. {}\n     {}",
            (index + 1).to_string().bold(),
            label,
            command.cyan().bold()
        );
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_warns_about_commented_out_secrets_by_key_and_line() {
        // init leaves comments alone, so a commented-out credential would
        // stay as plaintext with nothing said about it.
        let old = ["sk", "-proj-", "1n1tC0mmentedValue0123456789abcdefgh"].concat();
        let text = format!("OPENAI_API_KEY=phm_x\n\n# OPENAI_API_KEY={old}\n# PORT=8080\n");
        let dotenv = DotenvFile::parse_str(&text);
        let lines = commented_entry_notes(&dotenv, ".env");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("OPENAI_API_KEY"), "{}", lines[0]);
        assert!(lines[0].contains(".env line 3"), "{}", lines[0]);
        assert!(!lines[0].contains(&old));
        assert!(commented_entry_notes(&DotenvFile::parse_str("PORT=1\n"), ".env").is_empty());
    }

    #[test]
    fn first_run_next_steps_lead_with_local_checks_not_hosted_surfaces() {
        let steps = next_steps(false, false);
        let commands: Vec<&str> = steps.iter().map(|(_, command)| *command).collect();
        assert_eq!(commands[0], "phantom agent doctor");
        assert!(commands[1].starts_with("phantom setup --client "));
        assert_eq!(commands[2], "phantom exec -- <your-command>");
        for command in &commands {
            // Init already installed the native hook; the dashboard and
            // cloud sign-in are hosted surfaces a first run cannot rely on.
            assert!(!command.contains("pre-commit install"), "{command}");
            assert!(!command.contains("phantom open"), "{command}");
            assert!(!command.contains("phantom login"), "{command}");
        }
    }

    #[test]
    fn cloud_push_is_suggested_only_to_signed_in_users_without_a_cloud_copy() {
        let has_push = |logged_in, has_cloud| {
            next_steps(logged_in, has_cloud)
                .iter()
                .any(|(_, command)| *command == "phantom cloud push")
        };
        assert!(!has_push(false, false));
        assert!(has_push(true, false));
        assert!(!has_push(true, true));
    }

    #[test]
    fn volatile_keyutils_backend_gets_a_persistence_warning() {
        let notice = volatile_backend_notice("linux-keyutils (volatile across reboot)")
            .expect("keyutils must warn");
        assert!(notice[0].contains("does not survive a reboot"));
        assert!(notice[1].contains("phantom vault migrate-linux"));
        assert!(notice[2].contains("PHANTOM_VAULT_PASSPHRASE"));
        for persistent in [
            "os-keychain",
            "encrypted-file",
            "linux-secret-service (persistent)",
        ] {
            assert!(
                volatile_backend_notice(persistent).is_none(),
                "{persistent}"
            );
        }
    }
    use phantom_core::error::{PhantomError, Result as PhantomResult};
    use phantom_vault::file::FileVault;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;

    struct FailNthCasVault {
        inner: FileVault,
        calls: AtomicUsize,
        fail_at: usize,
    }

    impl VaultBackend for FailNthCasVault {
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
            let result = self.inner.compare_and_swap(name, expected, replacement)?;
            if call == self.fail_at {
                return Err(PhantomError::VaultError(
                    "injected ambiguous init CAS failure".to_string(),
                ));
            }
            Ok(result)
        }
        fn list(&self) -> PhantomResult<Vec<String>> {
            self.inner.list()
        }
        fn backend_name(&self) -> &str {
            "fail-nth-init"
        }
    }

    /// A non-child `--from` target or a race/lifecycle failure must name the
    /// command to rerun, not just the internal check that refused.
    #[test]
    fn init_failures_name_the_fix_and_rerun() {
        let project = tempdir().unwrap();
        let anchor = TrustedAnchor::open(project.path()).unwrap();
        let display = project.path().join("nested").join(".env");
        let error = format!(
            "{:#}",
            read_reviewed_project_file(&anchor, Path::new("nested/.env"), &display).unwrap_err()
        );
        assert!(
            error.contains("not one direct reviewed project child"),
            "{error}"
        );
        assert!(
            error.contains("`phantom init --from .env.local`"),
            "{error}"
        );

        let source = include_str!("mod.rs");
        for text in [
            "Re-save it as UTF-8, then rerun `phantom init`",
            "it was moved or deleted while init ran. Restore it, then rerun `phantom init`",
            "Run `phantom doctor` to inspect the vault, then rerun `phantom init`",
            "fix the reported line, then rerun `phantom init`",
        ] {
            assert!(source.contains(text), "missing: {text}");
        }
    }

    #[test]
    fn init_entrypoints_bind_commit_to_the_preopened_project_identity() {
        let source = include_str!("mod.rs");
        let empty = source
            .split("pub fn run_empty()")
            .nth(1)
            .unwrap()
            .split("pub fn run(env_path_arg")
            .next()
            .unwrap();
        assert!(empty.contains("TrustedAnchor::open(&cwd)"));
        assert!(empty.contains("reviewed_project_identity"));

        let regular = source
            .split("pub fn run(env_path_arg")
            .nth(1)
            .unwrap()
            .split("/// Print a contextual")
            .next()
            .unwrap();
        assert!(regular.contains("TrustedAnchor::open(&project_dir)"));
        assert!(regular.contains("prepare_auto_setup_claude_code(&project_dir)"));
        assert_eq!(
            regular.matches("prepare_guidance(&project_dir, ").count(),
            2,
            "both init branches must keep mutating guidance inside the reviewed project"
        );
        assert!(!regular.contains("prepare_guidance(&project_dir, &cwd)"));
        assert!(!regular.contains("prepare_guidance(&cwd"));
        assert_eq!(
            regular.matches("reviewed_project_identity,").count(),
            2,
            "both protected-state refresh and secret-bearing init must bind the reviewed root"
        );
    }

    #[test]
    fn vault_provisioning_failure_cannot_commit_tokenized_dotenv() {
        let directory = tempdir().unwrap();
        let env_path = directory.path().join(".env");
        let original = b"API_KEY=real-provider-value\n";
        std::fs::write(&env_path, original).unwrap();
        let staged_files =
            vec![InitFile::replace(&env_path, b"API_KEY=phm_staged\n".to_vec()).commit_last()];
        let provisioning_failure = Err(PhantomError::VaultError(
            "secure passphrase persistence failed".to_string(),
        ));

        let error = commit_after_vault_provisioning(
            directory.path(),
            TrustedAnchor::open(directory.path()).unwrap().identity(),
            provisioning_failure,
            vec![InitSecret::new("API_KEY", "real-provider-value")],
            staged_files,
            "transaction must not start",
        )
        .unwrap_err();

        assert!(error
            .to_string()
            .contains("before any project files were changed"));
        assert_eq!(std::fs::read(&env_path).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn empty_init_rejects_a_same_path_root_replacement_before_create() {
        let container = tempdir().unwrap();
        let project = container.path().join("project");
        let moved = container.path().join("moved");
        let vault_dir = container.path().join("vault");
        std::fs::create_dir(&project).unwrap();
        let reviewed = TrustedAnchor::open(&project).unwrap();
        let vault = FileVault::new(
            &vault_dir,
            "empty-root-replacement",
            "passphrase".to_string(),
        )
        .unwrap();

        let error = commit_after_vault_provisioning_with(
            &project,
            reviewed.identity(),
            Ok(Box::new(vault)),
            Vec::new(),
            vec![InitFile::replace_if_unchanged(
                project.join(".phantom.toml"),
                None::<Vec<u8>>,
                b"[phantom]\nproject_id = \"reviewed\"\n".to_vec(),
            )],
            "empty init rejected root replacement",
            || {
                std::fs::rename(&project, &moved).unwrap();
                std::fs::create_dir(&project).unwrap();
            },
        )
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("project root identity changed"),
            "{error:#}"
        );
        assert!(!project.join(".phantom.toml").exists());
        assert!(!moved.join(".phantom.toml").exists());
    }

    #[cfg(unix)]
    #[test]
    fn dotenv_init_rejects_a_byte_identical_same_path_root_decoy() {
        let container = tempdir().unwrap();
        let project = container.path().join("project");
        let moved = container.path().join("moved");
        let vault_dir = container.path().join("vault");
        std::fs::create_dir(&project).unwrap();
        let env_path = project.join(".env");
        let before = b"API_KEY=real-provider-value\n".to_vec();
        std::fs::write(&env_path, &before).unwrap();
        let reviewed = TrustedAnchor::open(&project).unwrap();
        let vault = FileVault::new(
            &vault_dir,
            "dotenv-root-replacement",
            "passphrase".to_string(),
        )
        .unwrap();

        let error = commit_after_vault_provisioning_with(
            &project,
            reviewed.identity(),
            Ok(Box::new(vault)),
            vec![InitSecret::replace_if_unchanged(
                "API_KEY",
                None::<String>,
                "real-provider-value",
            )],
            vec![InitFile::replace_if_unchanged(
                &env_path,
                Some(before.clone()),
                b"API_KEY=phm_staged\n".to_vec(),
            )
            .commit_last()],
            "dotenv init rejected root replacement",
            || {
                std::fs::rename(&project, &moved).unwrap();
                std::fs::create_dir(&project).unwrap();
                std::fs::write(project.join(".env"), &before).unwrap();
            },
        )
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("project root identity changed"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(project.join(".env")).unwrap(), before);
        assert_eq!(std::fs::read(moved.join(".env")).unwrap(), before);
        let verify = FileVault::new(
            &vault_dir,
            "dotenv-root-replacement",
            "passphrase".to_string(),
        )
        .unwrap();
        assert!(matches!(
            verify.retrieve("API_KEY"),
            Err(PhantomError::SecretNotFound(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dotenv_init_rejects_a_byte_identical_same_root_file_decoy() {
        let container = tempdir().unwrap();
        let project = container.path().join("project");
        let vault_dir = container.path().join("vault");
        std::fs::create_dir(&project).unwrap();
        let env_path = project.join(".env");
        let moved = project.join(".env.reviewed");
        let before = b"API_KEY=real-provider-value\n";
        std::fs::write(&env_path, before).unwrap();
        let reviewed_project = TrustedAnchor::open(&project).unwrap();
        let reviewed_env = reviewed_project
            .target(".env")
            .unwrap()
            .read_regular()
            .unwrap()
            .unwrap();
        let vault = FileVault::new(
            &vault_dir,
            "dotenv-file-replacement",
            "passphrase".to_string(),
        )
        .unwrap();

        let error = commit_after_vault_provisioning_with(
            &project,
            reviewed_project.identity(),
            Ok(Box::new(vault)),
            vec![InitSecret::replace_if_unchanged(
                "API_KEY",
                None::<String>,
                "real-provider-value",
            )],
            vec![InitFile::replace_if_exact_snapshot(
                &env_path,
                Some(&reviewed_env),
                b"API_KEY=phm_staged\n".to_vec(),
            )
            .commit_last()],
            "dotenv init rejected file replacement",
            || {
                std::fs::rename(&env_path, &moved).unwrap();
                std::fs::write(&env_path, before).unwrap();
            },
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("changed concurrently"));
        assert_eq!(std::fs::read(&env_path).unwrap(), before);
        assert_eq!(std::fs::read(&moved).unwrap(), before);
        let verify = FileVault::new(
            &vault_dir,
            "dotenv-file-replacement",
            "passphrase".to_string(),
        )
        .unwrap();
        assert!(matches!(
            verify.retrieve("API_KEY"),
            Err(PhantomError::SecretNotFound(_))
        ));
    }

    #[test]
    fn config_drift_aborts_before_vault_or_dotenv_mutation() {
        let directory = tempdir().unwrap();
        let config_path = directory.path().join(".phantom.toml");
        let env_path = directory.path().join(".env");
        let config_before = b"[phantom]\nproject_id = \"owner\"\n".to_vec();
        let env_before = b"API_KEY=real-provider-value\n".to_vec();
        std::fs::write(&config_path, &config_before).unwrap();
        std::fs::write(&env_path, &env_before).unwrap();
        let vault = FileVault::new(
            &crate::test_support::canonical_tempdir_path(&directory),
            "init-config-drift",
            "passphrase".to_string(),
        )
        .unwrap();
        let files = vec![
            InitFile::replace_if_unchanged(
                &config_path,
                Some(config_before),
                b"[phantom]\nproject_id = \"phantom\"\n".to_vec(),
            ),
            InitFile::replace_if_unchanged(
                &env_path,
                Some(env_before.clone()),
                b"API_KEY=phm_staged\n".to_vec(),
            )
            .commit_last(),
        ];
        let concurrent = b"[phantom]\nproject_id = \"concurrent\"\n";
        std::fs::write(&config_path, concurrent).unwrap();

        assert!(phantom_vault::commit_init(
            directory.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "API_KEY",
                None::<String>,
                "real-provider-value",
            )],
            files,
        )
        .is_err());
        assert_eq!(std::fs::read(&config_path).unwrap(), concurrent);
        assert_eq!(std::fs::read(&env_path).unwrap(), env_before);
        assert!(matches!(
            vault.retrieve("API_KEY"),
            Err(PhantomError::SecretNotFound(_))
        ));
    }

    #[test]
    fn nth_ambiguous_vault_failure_rolls_back_all_secrets_and_plaintext_env() {
        let directory = tempdir().unwrap();
        let env_path = directory.path().join(".env");
        let env_before = b"A=source-a\nB=source-b\n".to_vec();
        std::fs::write(&env_path, &env_before).unwrap();
        let inner = FileVault::new(
            &crate::test_support::canonical_tempdir_path(&directory),
            "init-nth-failure",
            "passphrase".to_string(),
        )
        .unwrap();
        let vault = FailNthCasVault {
            inner,
            calls: AtomicUsize::new(0),
            fail_at: 1,
        };

        let result = phantom_vault::commit_init(
            directory.path(),
            &vault,
            vec![
                InitSecret::replace_if_unchanged("A", None::<String>, "source-a"),
                InitSecret::replace_if_unchanged("B", None::<String>, "source-b"),
            ],
            vec![InitFile::replace_if_unchanged(
                &env_path,
                Some(env_before.clone()),
                b"A=phm_a\nB=phm_b\n".to_vec(),
            )
            .commit_last()],
        );

        assert!(result.is_err());
        assert_eq!(std::fs::read(&env_path).unwrap(), env_before);
        for name in ["A", "B"] {
            assert!(matches!(
                vault.retrieve(name),
                Err(PhantomError::SecretNotFound(_))
            ));
        }
    }

    /// A real value for a new dotenv entry, built at runtime so no
    /// credential-shaped literal lands in history.
    #[cfg(unix)]
    fn locked_fixture_value() -> String {
        let generated = phantom_core::token::PhantomToken::generate();
        ["fixture", generated.as_str().trim_start_matches("phm_")].join("-")
    }

    /// Rerunning `phantom init` to protect a new dotenv value beside an
    /// encrypted-file vault this process cannot open stored the new secret in
    /// the OS keychain, splitting the project across two vaults. It now
    /// refuses with the unlock step and changes no project file, as
    /// `phantom add` does.
    #[cfg(unix)]
    #[test]
    fn init_beside_a_locked_file_vault_refuses_before_any_change() {
        use crate::util::test_seam::{empty_keychain, keychain_with_one, LockedProject, MakeVault};
        for (make, lead) in [
            (empty_keychain as MakeVault, "Vault locked:"),
            (
                keychain_with_one,
                "Refusing to protect new secrets from a partial inventory",
            ),
        ] {
            let project = LockedProject::new(make);
            let env_path = project.dir.join(".env");
            let body = format!("NEW_SERVICE_API_KEY={}\n", locked_fixture_value());
            std::fs::write(&env_path, &body).unwrap();
            let config_before = std::fs::read(project.dir.join(".phantom.toml")).unwrap();

            let outcome = run(env_path.to_str().unwrap());

            assert!(outcome.is_err(), "init must refuse a locked file vault");
            let message = outcome.err().unwrap().to_string();
            assert!(message.starts_with(lead));
            assert!(message.contains("PHANTOM_VAULT_PASSPHRASE"));
            assert_eq!(std::fs::read_to_string(&env_path).unwrap(), body);
            assert_eq!(
                std::fs::read(project.dir.join(".phantom.toml")).unwrap(),
                config_before
            );
            assert!(!project.dir.join(".env.example").exists());
        }
    }
}
