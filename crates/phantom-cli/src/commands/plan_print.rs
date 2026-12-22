use std::path::{Path, PathBuf};

/// Human preview shared by init, add, and remove. Names and relative paths
/// only: callers must not pass secret values or file contents.
#[allow(clippy::too_many_arguments)]
pub(crate) fn print_plan(
    action: &str,
    keys: &[String],
    skipped_public: &[String],
    files: &[PathBuf],
    project: &Path,
    empty_vault: bool,
    may_update: &[PathBuf],
    vault_unchecked: bool,
    not_in_config: bool,
) {
    print!(
        "{}",
        render_plan(
            action,
            keys,
            skipped_public,
            files,
            project,
            empty_vault,
            may_update,
            vault_unchecked,
            not_in_config,
        )
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_plan(
    action: &str,
    keys: &[String],
    skipped_public: &[String],
    files: &[PathBuf],
    project: &Path,
    empty_vault: bool,
    may_update: &[PathBuf],
    vault_unchecked: bool,
    not_in_config: bool,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    macro_rules! emit {
        ($($arg:tt)*) => {{
            let _ = writeln!(out, $($arg)*);
        }};
    }
    emit!("Dry run. No files, config, or vault entries will be written.");
    emit!("would {action} {} key(s):", keys.len());
    let marker = if action == "remove" { "-" } else { "+" };
    for key in keys {
        emit!("  {marker} {key}");
    }
    if vault_unchecked {
        for key in keys {
            emit!("would {action} {key} (vault state not checked in dry run)");
        }
        emit!(
            "dotenv token check uses project config key names only (vault key names not checked in dry run)"
        );
    }
    if not_in_config {
        for key in keys {
            emit!("would remove {key} (not in project config)");
        }
    }
    if !skipped_public.is_empty() {
        emit!(
            "Skipping {} public key(s) (not protected):",
            skipped_public.len()
        );
        for key in skipped_public {
            emit!("  · {key}");
        }
    }
    let mut shown: Vec<String> = files
        .iter()
        .map(|file| display_path(project, file))
        .collect();
    shown.sort();
    shown.dedup();
    emit!("Would write {} file(s):", shown.len());
    for path in &shown {
        emit!("  {path}");
    }
    let mut updates: Vec<String> = may_update
        .iter()
        .map(|file| display_path(project, file))
        .collect();
    updates.sort();
    updates.dedup();
    for path in &updates {
        emit!("may update {path}");
    }
    if empty_vault {
        emit!("Would create an empty vault.");
    }
    emit!("Dry run only. Nothing was written.");
    out
}

fn display_path(project: &Path, file: &Path) -> String {
    let relative = file.strip_prefix(project).unwrap_or(file);
    relative
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_path_preserves_an_external_absolute_root() {
        let external = std::env::temp_dir().join("vaults").join("fixture.vault");
        assert_eq!(
            display_path(Path::new("unrelated-project"), &external),
            external
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/")
        );
    }

    #[test]
    fn display_path_is_relative_to_the_project_and_uses_forward_slashes() {
        let project = Path::new("/tmp/project");
        assert_eq!(display_path(project, &project.join(".env")), ".env");
        assert_eq!(
            display_path(project, &project.join("nested").join("file")),
            "nested/file"
        );
    }

    fn paths(project: &Path, names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(|name| project.join(name)).collect()
    }

    fn names(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| key.to_string()).collect()
    }

    #[test]
    fn an_add_plan_lists_keys_sorted_unique_files_and_ends_with_the_no_write_promise() {
        let project = Path::new("/work/app");
        let files = paths(project, &[".phantom.toml", ".env", ".env", ".gitignore"]);
        let plan = render_plan(
            "add",
            &names(&["OPENAI_API_KEY", "STRIPE_KEY"]),
            &names(&["NEXT_PUBLIC_KEY"]),
            &files,
            project,
            false,
            &paths(project, &[".mcp.json"]),
            false,
            false,
        );
        let lines: Vec<&str> = plan.lines().collect();
        assert_eq!(
            lines,
            [
                "Dry run. No files, config, or vault entries will be written.",
                "would add 2 key(s):",
                "  + OPENAI_API_KEY",
                "  + STRIPE_KEY",
                "Skipping 1 public key(s) (not protected):",
                "  · NEXT_PUBLIC_KEY",
                "Would write 3 file(s):",
                "  .env",
                "  .gitignore",
                "  .phantom.toml",
                "may update .mcp.json",
                "Dry run only. Nothing was written.",
            ]
        );
    }

    #[test]
    fn a_remove_plan_marks_keys_with_a_minus_and_reports_names_missing_from_config() {
        let project = Path::new("/work/app");
        let plan = render_plan(
            "remove",
            &names(&["OLD_KEY"]),
            &[],
            &[],
            project,
            false,
            &[],
            true,
            true,
        );
        assert!(plan.contains("  - OLD_KEY\n"), "{plan}");
        assert!(!plan.contains("  + OLD_KEY"), "{plan}");
        assert!(
            plan.contains("would remove OLD_KEY (vault state not checked in dry run)"),
            "{plan}"
        );
        assert!(
            plan.contains("would remove OLD_KEY (not in project config)"),
            "{plan}"
        );
        assert!(plan.contains("Would write 0 file(s):"), "{plan}");
        assert!(
            plan.ends_with("Dry run only. Nothing was written.\n"),
            "{plan}"
        );
    }

    #[test]
    fn an_empty_init_plan_says_it_would_create_an_empty_vault_and_omits_empty_sections() {
        let project = Path::new("/work/app");
        let plan = render_plan(
            "add",
            &[],
            &[],
            &paths(project, &[".phantom.toml"]),
            project,
            true,
            &[],
            false,
            false,
        );
        assert!(plan.contains("would add 0 key(s):"), "{plan}");
        assert!(plan.contains("Would create an empty vault."), "{plan}");
        assert!(!plan.contains("Skipping"), "{plan}");
        assert!(!plan.contains("may update"), "{plan}");
    }
}
