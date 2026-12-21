use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::package_scripts::{wrap_scripts, WrapOutcome};

/// Rewrite package.json scripts to auto-prefix with the installed local `phantom` binary.
/// Original scripts are saved as `*:raw` variants for escape-hatch usage.
///
/// `quiet` suppresses the per-script and summary lines; warnings and errors
/// still print.
pub fn run(only: &Option<Vec<String>>, skip: &Option<Vec<String>>, quiet: bool) -> Result<()> {
    let project_dir = std::env::current_dir()?;
    run_in(&project_dir, only, skip, quiet, || {})
}

fn run_in(
    project_dir: &std::path::Path,
    only: &Option<Vec<String>>,
    skip: &Option<Vec<String>>,
    quiet: bool,
    after_lock: impl FnOnce(),
) -> Result<()> {
    let pkg_path = project_dir.join("package.json");
    let transaction_lock = phantom_vault::acquire_project_transaction_lock(project_dir)
        .context(crate::util::PROJECT_LOCK_BUSY)?;
    after_lock();
    let target = transaction_lock.target(&pkg_path)?;
    let before = read_package_json(&target, "wrap")?;
    let (content, mut pkg) = parse_package_json(&before, "wrap")?;
    let WrapOutcome { wrapped, unwrapped } = apply_wrap(&mut pkg, only, skip)?;

    // Always shown, `--quiet` included: these scripts still run without
    // Phantom, and the user has to wrap them by hand.
    for (name, reason) in &unwrapped {
        eprintln!(
            "{} Not wrapping '{}': {}. `phantom exec` runs one program without a shell, so a prefix would break it or cover only its first command. Move the command line into a script file and wrap that, or prefix the one command that needs secrets yourself.",
            "warn".yellow(),
            name,
            reason
        );
    }

    if wrapped.is_empty() {
        println!(
            "{} No scripts to wrap (already wrapped or no matching scripts).",
            "!".yellow().bold()
        );
        return Ok(());
    }

    // Only the wrapped scripts change; key order, indentation and the final
    // newline stay as the user wrote them.
    let output = phantom_core::package_scripts::rewrite_scripts_in_place(content, &pkg)
        .map_err(|error| unsupported_layout(error, "wrap"))?;
    replace_package_json(&target, &before, output.as_bytes(), "wrap")?;

    if quiet {
        return Ok(());
    }
    for name in &wrapped {
        println!(
            "   {} {} -> wrapped with phantom exec",
            "+".green().bold(),
            name.bold()
        );
    }

    println!(
        "\n{} Wrapped {} script(s) in package.json",
        "ok".green().bold(),
        wrapped.len()
    );
    println!(
        "{} Original scripts saved as {}",
        "->".blue().bold(),
        "*:raw".cyan()
    );
    println!(
        "{} Run {} to undo.",
        "->".blue().bold(),
        "phantom unwrap".cyan().bold()
    );

    Ok(())
}

/// The project's `package.json` for `phantom <command>` (`wrap` or
/// `unwrap`), read only as a regular, non-symlink file under the lock.
pub(super) fn read_package_json(
    target: &phantom_core::fs::AnchoredTarget,
    command: &str,
) -> Result<phantom_core::fs::AnchoredRead> {
    target
        .read_regular()
        .with_context(|| {
            format!(
                "Could not read package.json; nothing was changed. Check that it is a regular file (not a symlink) you can read, then rerun `phantom {command}`."
            )
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "No package.json found in the current directory, so there are no scripts to change. Run `phantom {command}` from the directory that holds your package.json."
            )
        })
}

/// The text and parsed value of the `package.json` just read. A parse error
/// names its line and column, never file content.
pub(super) fn parse_package_json<'a>(
    before: &'a phantom_core::fs::AnchoredRead,
    command: &str,
) -> Result<(&'a str, serde_json::Value)> {
    let content = std::str::from_utf8(before.bytes()).map_err(|_| {
        anyhow::anyhow!(
            "package.json is not valid UTF-8; nothing was changed. Save it as UTF-8, then rerun `phantom {command}`."
        )
    })?;
    let pkg = serde_json::from_str(content).map_err(|error| {
        anyhow::anyhow!(
            "Failed to parse package.json: invalid JSON at line {} column {}; nothing was changed. Fix the syntax there, then rerun `phantom {command}`.",
            error.line(),
            error.column()
        )
    })?;
    Ok((content, pkg))
}

/// `package.json` parses, but its `scripts` cannot be edited in place.
pub(super) fn unsupported_layout(
    error: phantom_core::package_scripts::PackageJsonEditError,
    command: &str,
) -> anyhow::Error {
    anyhow::anyhow!(
        "{error}; nothing was changed. Fix \"scripts\" in package.json, then rerun `phantom {command}`."
    )
}

/// Replace `package.json` only if it still holds the bytes that were read.
pub(super) fn replace_package_json(
    target: &phantom_core::fs::AnchoredTarget,
    before: &phantom_core::fs::AnchoredRead,
    content: &[u8],
    command: &str,
) -> Result<()> {
    let effect = target
        .replace_if_exact_with_permissions(Some(before), content, before.permissions())
        .with_context(|| {
            format!(
                "package.json was not changed: it was edited after Phantom read it, or could not be written. Rerun `phantom {command}`."
            )
        })?;
    match effect {
        phantom_core::fs::AnchoredEffect::Durable(_) => Ok(()),
        phantom_core::fs::AnchoredEffect::CommittedVerifiedButDurabilityUncertain { .. } => {
            eprintln!(
                "warning: package.json replacement committed and was verified, but directory crash durability is not provable on this platform"
            );
            Ok(())
        }
        phantom_core::fs::AnchoredEffect::CommittedButUncertain { error, .. } => {
            anyhow::bail!(
                "package.json was replaced, but durability could not be verified: {error}. Check the file before rerunning `phantom {command}`; `git diff package.json` shows what changed."
            )
        }
    }
}

/// The shared `phantom wrap` decision (the MCP `phantom_wrap` tool applies
/// the same one). `--only` absent means the default selection.
fn apply_wrap(
    pkg: &mut serde_json::Value,
    only: &Option<Vec<String>>,
    skip: &Option<Vec<String>>,
) -> Result<WrapOutcome> {
    Ok(wrap_scripts(
        pkg,
        only.as_deref().unwrap_or_default(),
        skip.as_deref().unwrap_or_default(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    use phantom_core::package_scripts::{selected_by_default, wrapped_script_command};

    /// `wrap` and `unwrap` report a project lock they could not take with the
    /// shared wording, and keep the real reason as the cause.
    #[test]
    fn unlockable_project_is_reported_with_the_shared_next_step() {
        let container = tempfile::tempdir().unwrap();
        let missing = container.path().join("no-such-project");

        for error in [
            run_in(&missing, &None, &None, true, || {}).unwrap_err(),
            crate::commands::unwrap::run_in(&missing, true, || {}).unwrap_err(),
        ] {
            assert_eq!(error.to_string(), crate::util::PROJECT_LOCK_BUSY);
            assert!(error.chain().nth(1).is_some(), "{error:#}");
        }
    }

    /// `unwrap` shares the `wrap` refusal for a `scripts` layout that cannot
    /// be edited in place, naming its own command.
    #[test]
    fn unsupported_layout_names_the_command_to_rerun() {
        let project = tempfile::tempdir().unwrap();
        let path = project.path().join("package.json");
        let source = r#"{"scripts":{},"scripts":{"dev":"phantom exec -- vite","dev:raw":"vite"}}"#;
        std::fs::write(&path, source).unwrap();

        let error = crate::commands::unwrap::run_in(project.path(), true, || {}).unwrap_err();
        let text = error.to_string();

        assert!(text.contains("nothing was changed"), "{text}");
        assert!(text.contains("rerun `phantom unwrap`"), "{text}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn generated_script_uses_installed_local_binary() {
        let wrapped = wrapped_script_command("next dev");
        assert_eq!(wrapped, "phantom exec -- next dev");
        assert!(!wrapped.contains("npx"));
        assert!(!wrapped.contains("npm"));
    }

    #[test]
    fn test_selected_by_default() {
        assert!(selected_by_default("dev"));
        assert!(selected_by_default("start"));
        assert!(selected_by_default("build"));
        assert!(selected_by_default("deploy"));
        assert!(selected_by_default("serve"));
        // Only the MCP tool's narrower list was kept when the two were
        // merged: `preview` runs only with an explicit `--only preview`.
        assert!(!selected_by_default("preview"));
        assert!(selected_by_default("dev:local"));

        assert!(!selected_by_default("lint"));
        assert!(!selected_by_default("test"));
        assert!(!selected_by_default("format"));
        assert!(!selected_by_default("typecheck"));
        assert!(!selected_by_default("test:unit"));
        assert!(!selected_by_default("lint:fix"));
    }

    /// One package.json, every rule the default selection applies. The MCP
    /// `phantom_wrap` tests hold the same corpus and expectation, so a person
    /// running `phantom wrap` and an agent calling the tool get the same
    /// scripts wrapped.
    fn selection_corpus() -> serde_json::Value {
        serde_json::json!({
            "scripts": {
                "build": "next build",
                "build:types": "tsc -p tsconfig.types.json",
                "clean": "rimraf dist",
                "deploy": "vercel deploy",
                "dev": "next dev",
                "dev:fmt": "dprint fmt --watch",
                "format": "prettier -w .",
                "lint": "eslint .",
                "postinstall": "patch-package",
                "predev": "node scripts/check-env.js",
                "preview": "vite preview",
                "serve": "node server.js",
                "start": "phantom exec -- node server.js",
                "start:prod": "npx phantom-secrets exec -- node server.js",
                "test": "vitest",
                "typecheck": "tsc --noEmit"
            }
        })
    }

    #[test]
    fn default_selection_matches_the_mcp_tool() {
        let mut pkg = selection_corpus();
        let outcome = apply_wrap(&mut pkg, &None, &None).unwrap();
        assert_eq!(
            outcome.wrapped,
            vec!["build", "deploy", "dev", "predev", "serve"]
        );
        assert!(outcome.unwrapped.is_empty());
        let scripts = &pkg["scripts"];
        for name in ["preview", "build:types", "dev:fmt"] {
            assert!(
                scripts.get(format!("{name}:raw")).is_none(),
                "{name} must not be selected by default"
            );
        }
        // Already wrapped scripts are never wrapped a second time.
        assert_eq!(scripts["start"], "phantom exec -- node server.js");
        assert!(scripts.get("start:raw").is_none());
        assert!(scripts.get("start:prod:raw").is_none());
    }

    #[test]
    fn explicit_selection_matches_the_mcp_tool() {
        let mut pkg = selection_corpus();
        let only = Some(vec![
            "preview".to_string(),
            "build:types".to_string(),
            "start".to_string(),
            "dev".to_string(),
        ]);
        let skip = Some(vec!["dev".to_string()]);
        let outcome = apply_wrap(&mut pkg, &only, &skip).unwrap();
        assert_eq!(outcome.wrapped, vec!["build:types", "preview"]);
        assert_eq!(pkg["scripts"]["start"], "phantom exec -- node server.js");
        assert_eq!(pkg["scripts"]["dev"], "next dev");
    }

    #[test]
    fn raw_collision_message_matches_the_mcp_tool() {
        let mut pkg = serde_json::json!({
            "scripts": { "dev": "next dev", "dev:raw": "user-owned" }
        });
        let error = apply_wrap(&mut pkg, &None, &None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Refusing to wrap 'dev': package.json already contains user-owned script 'dev:raw'. Rename or remove that script explicitly before retrying. No scripts were changed."
        );
    }

    #[test]
    fn existing_raw_script_aborts_without_mutating_package() {
        let mut pkg = serde_json::json!({
            "scripts": {
                "dev": "next dev",
                "dev:raw": "user-owned"
            }
        });
        let before = pkg.clone();

        let error = apply_wrap(&mut pkg, &None, &None).unwrap_err();
        assert!(error.to_string().contains("user-owned script 'dev:raw'"));
        assert_eq!(pkg, before);
    }

    #[test]
    fn one_collision_prevents_all_candidate_mutations() {
        let mut pkg = serde_json::json!({
            "scripts": {
                "build": "next build",
                "dev": "next dev",
                "dev:raw": "user-owned"
            }
        });
        let before = pkg.clone();

        apply_wrap(&mut pkg, &None, &None).unwrap_err();
        assert_eq!(pkg, before);
    }

    #[test]
    fn compound_and_env_prefixed_scripts_are_left_unwrapped() {
        // `phantom exec` runs its argv directly, without a shell. Prefixing a
        // shell command line would hand `VAR=value` to exec as the program,
        // or cover only the first command of a `&&`/`|`/`;` chain.
        let mut pkg = serde_json::json!({
            "scripts": {
                "dev": "next dev",
                "start": "NODE_ENV=production node server.js",
                "build": "next build && next export",
                "serve": "node server.js | pino-pretty",
                "deploy:preview": "vite build; vite preview",
                "deploy": "node -e \"console.log('a && b; c | d')\""
            }
        });

        let outcome = apply_wrap(&mut pkg, &None, &None).unwrap();
        assert_eq!(outcome.wrapped, vec!["deploy", "dev"]);
        let unwrapped: Vec<&str> = outcome.unwrapped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(unwrapped, vec!["build", "deploy:preview", "serve", "start"]);

        let scripts = &pkg["scripts"];
        assert_eq!(scripts["dev"], "phantom exec -- next dev");
        assert_eq!(scripts["start"], "NODE_ENV=production node server.js");
        assert_eq!(scripts["build"], "next build && next export");
        assert_eq!(scripts["serve"], "node server.js | pino-pretty");
        assert_eq!(scripts["deploy:preview"], "vite build; vite preview");
        for name in ["start:raw", "build:raw", "serve:raw", "deploy:preview:raw"] {
            assert!(scripts.get(name).is_none(), "{name} must not be created");
        }
        // Operators inside quotes are arguments, not shell syntax.
        assert_eq!(
            scripts["deploy"],
            "phantom exec -- node -e \"console.log('a && b; c | d')\""
        );
    }

    #[test]
    fn explicitly_selected_compound_script_is_not_wrapped() {
        let mut pkg = serde_json::json!({
            "scripts": { "start": "PORT=3000 node server.js" }
        });
        let before = pkg.clone();

        let outcome = apply_wrap(&mut pkg, &Some(vec!["start".to_string()]), &None).unwrap();
        assert!(outcome.wrapped.is_empty());
        assert_eq!(outcome.unwrapped.len(), 1);
        assert_eq!(pkg, before);
    }

    /// A package.json laid out the way a user wrote it: unsorted keys,
    /// four-space indent, no trailing newline.
    const USER_LAYOUT: &str = "{\n    \"name\": \"demo\",\n    \"version\": \"1.0.0\",\n    \"scripts\": {\n        \"dev\": \"next dev\",\n        \"lint\": \"eslint .\",\n        \"build\": \"next build\"\n    },\n    \"dependencies\": {\n        \"next\": \"14.0.0\"\n    }\n}";

    #[test]
    fn wrap_changes_only_the_wrapped_scripts_in_package_json() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), USER_LAYOUT).unwrap();

        run_in(project.path(), &None, &None, true, || {}).unwrap();

        let expected = "{\n    \"name\": \"demo\",\n    \"version\": \"1.0.0\",\n    \"scripts\": {\n        \"dev\": \"phantom exec -- next dev\",\n        \"dev:raw\": \"next dev\",\n        \"lint\": \"eslint .\",\n        \"build\": \"phantom exec -- next build\",\n        \"build:raw\": \"next build\"\n    },\n    \"dependencies\": {\n        \"next\": \"14.0.0\"\n    }\n}";
        assert_eq!(
            std::fs::read_to_string(project.path().join("package.json")).unwrap(),
            expected
        );
    }

    #[cfg(unix)]
    /// `phantom wrap` and `phantom unwrap` on `package.json` bytes that
    /// neither can use: each refusal names its own command, and the file is
    /// left exactly as it was.
    fn refusals(package_json: Option<&[u8]>) -> [String; 2] {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();
        let path = project.join("package.json");
        if let Some(bytes) = package_json {
            std::fs::write(&path, bytes).unwrap();
        }
        let wrap = run_in(&project, &None, &None, true, || {}).unwrap_err();
        let unwrap = crate::commands::unwrap::run_in(&project, true, || {}).unwrap_err();
        assert_eq!(std::fs::read(&path).ok().as_deref(), package_json);
        [format!("{wrap:#}"), format!("{unwrap:#}")]
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_package_json_says_where_to_run_the_command() {
        let [wrap, unwrap] = refusals(None);
        assert_eq!(
            wrap,
            "No package.json found in the current directory, so there are no scripts to change. Run `phantom wrap` from the directory that holds your package.json."
        );
        assert_eq!(
            unwrap,
            "No package.json found in this directory, so there is nothing to unwrap. cd to the project root that has one, then run `phantom unwrap`."
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_json_names_the_position_and_never_the_content() {
        let [wrap, unwrap] = refusals(Some(b"{\"scripts\": {\"dev\": \"next dev\",}\n"));
        assert_eq!(
            wrap,
            "Failed to parse package.json: invalid JSON at line 1 column 32; nothing was changed. Fix the syntax there, then rerun `phantom wrap`."
        );
        assert_eq!(
            unwrap,
            "Failed to parse package.json: invalid JSON at line 1 column 32; nothing was changed. Fix the syntax there, then rerun `phantom unwrap`."
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_package_json_says_to_save_it_as_utf8() {
        let [wrap, unwrap] = refusals(Some(b"{\"scripts\": {\"dev\": \"next \xff dev\"}}\n"));
        assert_eq!(
            wrap,
            "package.json is not valid UTF-8; nothing was changed. Save it as UTF-8, then rerun `phantom wrap`."
        );
        assert_eq!(
            unwrap,
            "package.json is not valid UTF-8; nothing was changed. Save it as UTF-8, then rerun `phantom unwrap`."
        );
    }

    /// Two top-level `scripts` members parse (the last wins), but an
    /// in-place edit would be ambiguous.
    #[test]
    fn scripts_that_cannot_be_edited_in_place_name_the_fix() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();
        let ambiguous =
            "{\"scripts\": {\"dev\": \"next dev\"}, \"scripts\": {\"dev\": \"next dev\"}}\n";
        std::fs::write(project.join("package.json"), ambiguous).unwrap();
        let error = run_in(&project, &None, &None, true, || {}).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.starts_with("package.json could not be edited in place: "),
            "{message}"
        );
        assert!(
            message.ends_with(
                "; nothing was changed. Fix \"scripts\" in package.json, then rerun `phantom wrap`."
            ),
            "{message}"
        );
        assert_eq!(
            std::fs::read_to_string(project.join("package.json")).unwrap(),
            ambiguous
        );
    }

    #[test]
    fn wrap_uses_retained_root_after_rename() {
        let container = tempfile::tempdir().unwrap();
        let project = container.path().join("project");
        let moved = container.path().join("moved");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            br#"{"scripts":{"build":"next build"}}"#,
        )
        .unwrap();

        run_in(&project, &None, &None, false, || {
            #[cfg(unix)]
            {
                std::fs::rename(&project, &moved).unwrap();
                std::fs::create_dir(&project).unwrap();
                std::fs::write(project.join("package.json"), br#"{"decoy":true}"#).unwrap();
            }
            // Windows refuses to rename a directory while the held lock has a
            // handle open in it (os error 32), so the root cannot move at all.
            #[cfg(windows)]
            assert!(std::fs::rename(&project, &moved).is_err());
        })
        .unwrap();

        #[cfg(unix)]
        {
            let wrapped: serde_json::Value =
                serde_json::from_slice(&std::fs::read(moved.join("package.json")).unwrap())
                    .unwrap();
            assert_eq!(wrapped["scripts"]["build"], "phantom exec -- next build");
            assert_eq!(wrapped["scripts"]["build:raw"], "next build");
            assert_eq!(
                std::fs::read(project.join("package.json")).unwrap(),
                br#"{"decoy":true}"#
            );
        }
        #[cfg(windows)]
        {
            let _ = &moved;
            let wrapped: serde_json::Value =
                serde_json::from_slice(&std::fs::read(project.join("package.json")).unwrap())
                    .unwrap();
            assert_eq!(wrapped["scripts"]["build"], "phantom exec -- next build");
            assert_eq!(wrapped["scripts"]["build:raw"], "next build");
        }
    }
}
