//! Single-project `phantom init --dry-run`.
//!
//! This plans the same files `run` would hand to the init transaction and
//! prints names only. It does not open a vault, take a project transaction
//! lock, or repair directory permissions. Only read-only planners are used.

use anyhow::{Context, Result};
use phantom_core::dotenv::SecretClassification;
use phantom_core::precommit_hook::{self, HookChange};
use std::path::{Path, PathBuf};

pub fn run(env_path_arg: &str) -> Result<()> {
    print!("{}", plan_in(&std::env::current_dir()?, env_path_arg)?);
    Ok(())
}

/// The `--dry-run` report for a project rooted at `cwd`: the plan, then any
/// commented-out-secret notes. Names and relative paths only.
fn plan_in(cwd: &Path, env_path_arg: &str) -> Result<String> {
    let env_path = super::env::locate_env(cwd, env_path_arg)?;
    let project_dir = env_path
        .parent()
        .unwrap_or(cwd)
        .to_path_buf()
        .canonicalize()
        .context("Failed to resolve the initialization project root")?;
    let env_name = env_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("Dotenv path has no reviewed direct-child name"))?;
    phantom_core::managed_dotenv::validate_dotenv_basename(env_name)
        .with_context(|| format!("Refusing dotenv name {env_name}"))?;

    let dotenv = phantom_core::managed_dotenv::parse_regular_dotenv(&project_dir, env_name)?
        .ok_or_else(|| anyhow::anyhow!("Dotenv disappeared during preflight: it was moved or deleted while init ran. Restore it, then rerun `phantom init --dry-run`"))?;
    dotenv
        .validate_for_mutation()
        .with_context(|| crate::util::malformed_dotenv_message("initialization made no changes"))?;
    if let Some(entry) = dotenv.dotenvx_encrypted_entry() {
        anyhow::bail!(phantom_core::dotenv::dotenvx_ciphertext_refusal(entry));
    }

    let classified = dotenv.classified_entries();
    let keys: Vec<String> = classified
        .iter()
        .filter(|(_, class)| *class == SecretClassification::Secret)
        .map(|(entry, _)| entry.key.clone())
        .collect();
    let skipped_public: Vec<String> = classified
        .iter()
        .filter(|(_, class)| *class == SecretClassification::PublicKey)
        .map(|(entry, _)| entry.key.clone())
        .collect();
    let config_path = project_dir.join(".phantom.toml");
    let config_before = phantom_core::fs::read_regular_file(&config_path)
        .with_context(|| crate::util::inspect_file_fix(&config_path))?;
    if let Some(before) = &config_before {
        phantom_core::config::PhantomConfig::load_from_bytes(&config_path, before)
            .context("Failed to load existing .phantom.toml")?;
    }
    let config_exists = config_before.is_some();
    let existing_protected_setup =
        config_exists || dotenv.entries().iter().any(|entry| entry.is_phantom);
    let env_transaction_path = project_dir.join(env_name);
    let (mut files, may_update) = if keys.is_empty() && !existing_protected_setup {
        (Vec::new(), Vec::new())
    } else {
        planned_files(
            &project_dir,
            &env_transaction_path,
            &config_path,
            !keys.is_empty(),
        )?
    };
    if !keys.is_empty() {
        files.push(planned_vault_path(&project_dir)?);
    }
    let mut report = crate::commands::plan_print::render_plan(
        "add",
        &keys,
        &skipped_public,
        &files,
        &project_dir,
        false,
        &may_update,
        false,
        false,
    );
    for note in super::commented_entry_notes(&dotenv, env_name) {
        report.push_str(&super::commented_entry_note_line(&note));
        report.push('\n');
    }
    Ok(report)
}

pub fn run_empty() -> Result<()> {
    print!("{}", plan_empty_in(&std::env::current_dir()?)?);
    Ok(())
}

/// The `init --empty --dry-run` report for `cwd`.
fn plan_empty_in(cwd: &Path) -> Result<String> {
    let cwd = cwd.canonicalize()?;
    let config_path = cwd.join(".phantom.toml");
    match phantom_core::fs::read_regular_file(&config_path)
        .with_context(|| crate::util::inspect_file_fix(&config_path))?
    {
        Some(_) => Ok(
            ".phantom.toml already exists. Nothing to do.\nDry run only. Nothing was written.\n"
                .to_string(),
        ),
        None => {
            let mut files = vec![config_path];
            if let Some(file) = super::env::prepare_gitignore(&cwd)? {
                files.push(file.path().to_path_buf());
            }
            files.push(planned_vault_path(&cwd)?);
            Ok(crate::commands::plan_print::render_plan(
                "add",
                &[],
                &[],
                &files,
                &cwd,
                true,
                &[],
                false,
                false,
            ))
        }
    }
}

fn planned_files(
    project_dir: &Path,
    env_path: &Path,
    config_path: &Path,
    rewrite_dotenv: bool,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut files = vec![config_path.to_path_buf()];
    if rewrite_dotenv {
        files.push(env_path.to_path_buf());
        let example_path = project_dir.join(".env.example");
        if phantom_core::fs::read_regular_file(&example_path)
            .with_context(|| crate::util::inspect_file_fix(&example_path))?
            .is_none()
        {
            files.push(example_path);
        }
    }
    if let Some(file) = super::env::prepare_gitignore(project_dir)? {
        files.push(file.path().to_path_buf());
    }
    let claude = planned_claude_files(project_dir)?;
    files.extend(claude.create);
    let mut guidance = super::docs::prepare_guidance(project_dir, None)?;
    files.extend(
        guidance
            .take_files()
            .iter()
            .map(|file| file.path().to_path_buf()),
    );
    if let Some(path) = planned_hook(project_dir)? {
        files.push(path);
    }
    Ok((files, claude.may_update))
}

/// Encrypted-file vault location for this checkout. Path math only: the
/// directory is not created and the keychain is not opened.
fn planned_vault_path(project_dir: &Path) -> Result<PathBuf> {
    let project_id = phantom_core::config::PhantomConfig::project_id_from_path(project_dir);
    phantom_vault::encrypted_file_vault_path(&project_id)
        .context("Failed to locate the encrypted-file vault path")
}

struct ClaudePlan {
    create: Vec<PathBuf>,
    may_update: Vec<PathBuf>,
}

/// Claude files a real init would create or merge. Existing settings are not
/// diffed: that planner takes the project transaction lock, which creates
/// directories. A dry run reports `may update` and does not lock.
fn planned_claude_files(project_dir: &Path) -> Result<ClaudePlan> {
    let claude_dir = project_dir.join(".claude");
    match std::fs::symlink_metadata(&claude_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!("Refusing to inspect .claude because it is a symlink, and Phantom will not follow one to write settings. Replace it with a real directory (`rm .claude && mkdir .claude`, after checking where it pointed), then re-run `phantom init --dry-run`.");
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Ok(ClaudePlan {
                create: Vec::new(),
                may_update: Vec::new(),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ClaudePlan {
                create: Vec::new(),
                may_update: Vec::new(),
            });
        }
        Err(error) => return Err(error).context("Failed to inspect .claude"),
    }
    let mut create = Vec::new();
    let mut may_update = Vec::new();
    for path in [
        claude_dir.join("settings.local.json"),
        project_dir.join(".mcp.json"),
    ] {
        match phantom_core::fs::read_regular_file(&path)
            .with_context(|| crate::util::inspect_file_fix(&path))?
        {
            Some(_) => may_update.push(path),
            None => create.push(path),
        }
    }
    Ok(ClaudePlan { create, may_update })
}

fn planned_hook(project_dir: &Path) -> Result<Option<PathBuf>> {
    let plan = precommit_hook::prepare_install_plan(project_dir)
        .map_err(super::hooks::hook_setup_error)?;
    Ok(plan.and_then(|plan| {
        (plan.change() != HookChange::Unchanged).then(|| plan.path().to_path_buf())
    }))
}

#[cfg(test)]
mod tests {
    use super::super::env::locate_env;
    use super::*;
    use tempfile::tempdir;

    /// Every path under `root` with its bytes (directories as `None`), so a
    /// test can prove a dry run left the project exactly as it found it.
    fn snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                if path.is_dir() {
                    out.push((rel, None));
                    stack.push(path);
                } else {
                    out.push((rel, Some(std::fs::read(&path).unwrap())));
                }
            }
        }
        out.sort();
        out
    }

    /// The contract users rely on: `init --dry-run` names the keys it would
    /// protect and the files it would write, never a value, and writes nothing.
    #[test]
    fn dry_run_lists_keys_and_files_by_name_and_leaves_the_project_untouched() {
        colored::control::set_override(false);
        let project = tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".claude")).unwrap();
        std::fs::write(
            root.join(".env"),
            "OPENAI_API_KEY=plain-value-canary-1\n\
             NEXT_PUBLIC_SITE_KEY=public-value-canary-2\n\
             NODE_ENV=production\n\
             # STRIPE_SECRET_KEY=commented-value-canary-3\n",
        )
        .unwrap();
        let before = snapshot(&root);

        let plan = plan_in(&root, ".env").unwrap();

        assert_eq!(snapshot(&root), before, "a dry run wrote to the project");
        assert!(
            !planned_vault_path(&root).unwrap().exists(),
            "a dry run created the vault"
        );
        assert!(plan.starts_with("Dry run. No files"), "{plan}");
        assert!(
            plan.contains("would add 1 key(s):\n  + OPENAI_API_KEY\n"),
            "{plan}"
        );
        assert!(plan.contains("  · NEXT_PUBLIC_SITE_KEY"), "{plan}");
        assert!(
            !plan.contains("NODE_ENV"),
            "non-secret config is not listed"
        );
        for file in [
            ".phantom.toml",
            ".env",
            ".env.example",
            ".gitignore",
            ".claude/settings.local.json",
            ".mcp.json",
        ] {
            assert!(plan.contains(&format!("\n  {file}\n")), "{file}: {plan}");
        }
        assert!(
            plan.contains("Dry run only. Nothing was written."),
            "{plan}"
        );
        // The commented-out secret is named with its line, after the plan.
        assert!(
            plan.contains("warn .env line 4: commented-out STRIPE_SECRET_KEY is still plaintext"),
            "{plan}"
        );
        assert!(!plan.contains("canary"), "a dotenv value reached the plan");
    }

    /// A dotenv with nothing to protect and no prior setup plans no writes:
    /// a dry run must not promise a config the real init would not create.
    #[test]
    fn a_dotenv_with_no_secrets_plans_no_files() {
        colored::control::set_override(false);
        let project = tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();
        std::fs::write(root.join(".env"), "NODE_ENV=production\nPORT=3000\n").unwrap();

        let plan = plan_in(&root, ".env").unwrap();

        assert!(plan.contains("would add 0 key(s):"), "{plan}");
        assert!(plan.contains("Would write 0 file(s):"), "{plan}");
        assert!(!root.join(".phantom.toml").exists());
    }

    /// `--from` names a file relative to the project being planned, not to
    /// the process directory, and the plan writes to that file.
    #[test]
    fn from_is_resolved_against_the_planned_project() {
        colored::control::set_override(false);
        let project = tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();
        std::fs::write(root.join(".env"), "NODE_ENV=production\n").unwrap();
        std::fs::write(root.join(".env.staging"), "OPENAI_API_KEY=plain-value\n").unwrap();

        let plan = plan_in(&root, ".env.staging").unwrap();

        assert!(plan.contains("  + OPENAI_API_KEY"), "{plan}");
        assert!(plan.contains("\n  .env.staging\n"), "{plan}");
        assert!(!plan.contains("\n  .env\n"), "{plan}");
    }

    /// Dry run refuses what the real init refuses, before planning anything.
    #[test]
    fn dry_run_refuses_a_malformed_config_or_dotenv() {
        let project = tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();
        std::fs::write(root.join(".env"), "OPENAI_API_KEY=plain-value\n").unwrap();
        std::fs::write(root.join(".phantom.toml"), "[phantom\nversion = ").unwrap();
        let error = format!("{:#}", plan_in(&root, ".env").unwrap_err());
        assert!(
            error.contains("Failed to load existing .phantom.toml"),
            "{error}"
        );

        std::fs::remove_file(root.join(".phantom.toml")).unwrap();
        std::fs::write(root.join(".env"), "OK=1\nnot-a-pair canary-text\n").unwrap();
        let error = format!("{:#}", plan_in(&root, ".env").unwrap_err());
        assert!(error.contains("initialization made no changes"), "{error}");
        assert!(error.contains("line 2"), "{error}");
        assert!(!error.contains("canary-text"), "{error}");
    }

    #[test]
    fn empty_dry_run_plans_config_and_vault_or_reports_nothing_to_do() {
        colored::control::set_override(false);
        let project = tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();

        let plan = plan_empty_in(&root).unwrap();
        assert!(plan.contains("would add 0 key(s):"), "{plan}");
        assert!(plan.contains("\n  .phantom.toml\n"), "{plan}");
        assert!(plan.contains("\n  .gitignore\n"), "{plan}");
        assert!(plan.contains("Would create an empty vault."), "{plan}");
        assert!(snapshot(&root).is_empty(), "empty dry run wrote a file");

        std::fs::write(root.join(".phantom.toml"), "").unwrap();
        assert_eq!(
            plan_empty_in(&root).unwrap(),
            ".phantom.toml already exists. Nothing to do.\nDry run only. Nothing was written.\n"
        );
    }

    #[test]
    fn an_explicit_dotenv_path_wins_and_a_relative_one_is_anchored_to_the_project() {
        let project = tempdir().unwrap();
        let project_path = project.path().canonicalize().unwrap();
        std::fs::write(project_path.join(".env"), "A=1\n").unwrap();
        std::fs::write(project_path.join(".env.staging"), "A=2\n").unwrap();

        let by_name = locate_env(&project_path, ".env.staging").unwrap();
        assert_eq!(by_name, project_path.join(".env.staging"));

        // An unknown name falls back to the standard search order.
        let fallback = locate_env(&project_path, ".env.missing").unwrap();
        assert_eq!(fallback, project_path.join(".env"));
    }

    #[test]
    fn a_project_without_a_dotenv_gets_a_next_step_not_a_bare_failure() {
        let project = tempdir().unwrap();
        let error = locate_env(project.path(), ".env").unwrap_err().to_string();
        assert!(error.contains("No .env file found"), "{error}");
        assert!(error.contains("phantom init --from"), "{error}");
    }

    #[test]
    fn claude_files_are_planned_only_when_a_claude_directory_exists() {
        let project = tempdir().unwrap();
        let plan = planned_claude_files(project.path()).unwrap();
        assert!(plan.create.is_empty() && plan.may_update.is_empty());

        // A plain file named .claude is not a directory to configure.
        std::fs::write(project.path().join(".claude"), "").unwrap();
        let plan = planned_claude_files(project.path()).unwrap();
        assert!(plan.create.is_empty() && plan.may_update.is_empty());
    }

    #[test]
    fn existing_claude_files_may_update_and_missing_ones_are_created() {
        let project = tempdir().unwrap();
        std::fs::create_dir(project.path().join(".claude")).unwrap();
        std::fs::write(project.path().join(".mcp.json"), "{}").unwrap();

        let plan = planned_claude_files(project.path()).unwrap();
        assert_eq!(plan.may_update, [project.path().join(".mcp.json")]);
        assert_eq!(
            plan.create,
            [project.path().join(".claude").join("settings.local.json")]
        );
        // Planning must not write anything.
        assert!(!project.path().join(".claude/settings.local.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_claude_directory_is_refused_with_the_fix() {
        let project = tempdir().unwrap();
        let elsewhere = tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), project.path().join(".claude")).unwrap();
        let error = planned_claude_files(project.path())
            .err()
            .expect("symlink must be refused")
            .to_string();
        assert!(error.contains("is a symlink"), "{error}");
        assert!(error.contains("phantom init --dry-run"), "{error}");
    }

    #[test]
    fn the_planned_dotenv_rewrite_adds_an_example_file_only_when_none_exists() {
        let project = tempdir().unwrap();
        let env = project.path().join(".env");
        let config = project.path().join(".phantom.toml");

        let (files, may_update) = planned_files(project.path(), &env, &config, true).unwrap();
        assert!(may_update.is_empty());
        assert!(files.contains(&config));
        assert!(files.contains(&env));
        assert!(files.contains(&project.path().join(".env.example")));

        std::fs::write(project.path().join(".env.example"), "A=\n").unwrap();
        let (files, _) = planned_files(project.path(), &env, &config, true).unwrap();
        assert!(!files.contains(&project.path().join(".env.example")));

        // Without a dotenv rewrite neither the dotenv nor the example is touched.
        let (files, _) = planned_files(project.path(), &env, &config, false).unwrap();
        assert!(!files.contains(&env));
        assert!(files.contains(&config));
        // Nothing was created by planning.
        assert!(!env.exists() && !config.exists());
    }
}
