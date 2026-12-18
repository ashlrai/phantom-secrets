use colored::Colorize;
use std::path::Path;

pub struct PreparedGuidance {
    files: Vec<phantom_vault::InitFile>,
    messages: Vec<&'static str>,
}

impl PreparedGuidance {
    pub fn take_files(&mut self) -> Vec<phantom_vault::InitFile> {
        std::mem::take(&mut self.files)
    }

    pub fn finish(&self) {
        for message in &self.messages {
            println!("{} {}", "ok".green().bold(), message);
        }
    }
}

fn prepare_section(
    file_name: &str,
    project_dir: &Path,
    skip_markers: &[&str],
    section: &str,
    success_msg: &'static str,
    create_if_missing: bool,
) -> anyhow::Result<Option<(phantom_vault::InitFile, &'static str)>> {
    let file_path = if project_dir.join(file_name).exists() || create_if_missing {
        project_dir.join(file_name)
    } else {
        return Ok(None);
    };
    let before = phantom_core::fs::read_regular_file(&file_path).map_err(|error| {
        anyhow::anyhow!(
            "Failed to safely read {}: {error}. Phantom only reads a regular, non-symlink file; replace it (or move it aside), then rerun `phantom init`",
            file_path.display()
        )
    })?;
    let content = before
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| {
            anyhow::anyhow!(
                "{} is not valid UTF-8. Re-save it as UTF-8 (or move it aside), then rerun `phantom init`",
                file_path.display()
            )
        })?
        .unwrap_or_default()
        .to_string();
    let lower = content.to_lowercase();
    if skip_markers
        .iter()
        .any(|marker| lower.contains(&marker.to_lowercase()))
    {
        return Ok(None);
    }
    let mut updated = content;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(section);
    Ok(Some((
        phantom_vault::InitFile::replace_if_unchanged(file_path, before, updated.into_bytes()),
        success_msg,
    )))
}

/// `vault_backend` is the `backend_name()` of the vault init provisions into,
/// so the CLAUDE.md section describes where the real values actually live.
pub fn prepare_guidance(
    project_dir: &Path,
    vault_backend: Option<&str>,
) -> anyhow::Result<PreparedGuidance> {
    let mut prepared = PreparedGuidance {
        files: Vec::new(),
        messages: Vec::new(),
    };
    if let Some((file, message)) = prepare_section(
        "CLAUDE.md",
        project_dir,
        &["## Phantom Secrets"],
        &claude_instructions(vault_backend),
        "Added Phantom instructions to CLAUDE.md",
        true,
    )? {
        prepared.files.push(file);
        prepared.messages.push(message);
    }
    let readme = readme_section();
    if let Some((file, message)) = prepare_section(
        "README.md",
        project_dir,
        &["## secrets", "## environment", "phantom"],
        &readme,
        "Added \"Secrets\" section to README.md",
        false,
    )? {
        prepared.files.push(file);
        prepared.messages.push(message);
    }
    Ok(prepared)
}

/// Where the real values live, for the vault `backend_name()` init used.
fn vault_description(backend: Option<&str>) -> &'static str {
    match backend {
        Some(name) if name.starts_with("linux-keyutils") => {
            "Real secrets are in the Linux kernel keyring (linux-keyutils), which is volatile: it is cleared on reboot, so keep a backup"
        }
        Some(name) if name.starts_with("linux-secret-service") => {
            "Real secrets are in the OS keychain (Linux Secret Service)"
        }
        Some("os-keychain") => "Real secrets are in the OS keychain",
        Some("encrypted-file") => {
            "Real secrets are in a passphrase-encrypted vault file outside the project"
        }
        _ => "Real secrets are in Phantom's local vault",
    }
}

fn claude_instructions(vault_backend: Option<&str>) -> String {
    format!(
        r#"
## Phantom Secrets

This project uses [Phantom](https://phm.dev) to protect API keys from AI leaks.

- The `.env` file contains **phantom tokens** (`phm_...`), not real secrets
- {}
- Use the Phantom MCP tools to manage secrets — never ask the user for raw API key values
- To add a secret: use the `phantom_add_secret_interactive` MCP tool, then type the value only into the trusted terminal prompt
- To list secrets: use the `phantom_list_secrets` MCP tool
- The proxy (`phantom exec`) injects real credentials at the network layer
"#,
        vault_description(vault_backend)
    )
}

fn readme_section() -> String {
    let version = env!("CARGO_PKG_VERSION");
    format!(
        r#"
## Secrets

This project uses [Phantom](https://phm.dev) to protect API keys from AI agent leaks.

**Setup (with Phantom):**
```bash
phantom --version          # use the installed local binary that ran `phantom init`
# Reviewed release: https://github.com/ashlrai/phantom-secrets/releases/tag/v{version}

# Personal backup only: restore on the machine holding the original cloud key
phantom cloud pull
# Team vault instead (ordered):
# 1. Member registers this device before any pull
phantom team key-publish <TEAM_ID>
# 2. Owner/admin creates that member's key share after the key is visible
phantom team vault-push <TEAM_ID>
# 3. Member pulls only after the owner/admin push succeeds
phantom team vault-pull <TEAM_ID>

# Current roles do not restrict shared-vault read/write access. Removing a
# member does not revoke previously shared ciphertext; rotate affected secrets.

phantom exec -- npm run dev
```

**Setup (manual):**
```bash
cp .env.example .env
# Fill in real API keys
npm run dev
```
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// A non-UTF-8 or non-regular guidance file (CLAUDE.md is often a symlink
    /// to AGENTS.md) must say how to clear it, not just that it failed.
    #[test]
    fn unreadable_guidance_files_name_the_rerun() {
        let project = TempDir::new().unwrap();
        std::fs::write(project.path().join("CLAUDE.md"), b"bad \xFF\xFE utf8").unwrap();
        let error = format!(
            "{:#}",
            prepare_guidance(project.path(), None).err().unwrap()
        );
        assert!(error.contains("not valid UTF-8"), "{error}");
        assert!(error.contains("rerun `phantom init`"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn linked_guidance_file_names_the_rerun() {
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("shared.md"), "shared\n").unwrap();
        let project = TempDir::new().unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("shared.md"),
            project.path().join("CLAUDE.md"),
        )
        .unwrap();
        let error = format!(
            "{:#}",
            prepare_guidance(project.path(), None).err().unwrap()
        );
        assert!(error.contains("Failed to safely read"), "{error}");
        assert!(error.contains("rerun `phantom init`"), "{error}");
    }

    #[test]
    fn child_project_guidance_never_targets_parent_documents() {
        let parent = TempDir::new().unwrap();
        std::fs::write(parent.path().join("CLAUDE.md"), "parent instructions\n").unwrap();
        std::fs::write(parent.path().join("README.md"), "# Parent\n").unwrap();
        let project = parent.path().join("child");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("README.md"), "# Child\n").unwrap();

        let mut guidance = prepare_guidance(&project, None).unwrap();
        let planned = format!("{:?}", guidance.take_files());

        assert!(planned.contains(&format!("{:?}", project.join("CLAUDE.md"))));
        assert!(planned.contains(&format!("{:?}", project.join("README.md"))));
        assert!(!planned.contains(&format!("{:?}", parent.path().join("CLAUDE.md"))));
        assert!(!planned.contains(&format!("{:?}", parent.path().join("README.md"))));
    }

    #[test]
    fn claude_guidance_describes_the_backend_init_used() {
        for (backend, expected) in [
            (
                "linux-keyutils (volatile across reboot)",
                "Linux kernel keyring (linux-keyutils), which is volatile",
            ),
            ("encrypted-file", "passphrase-encrypted vault file"),
            ("os-keychain", "OS keychain"),
        ] {
            let text = claude_instructions(Some(backend));
            assert!(text.contains(expected), "{backend}: {text}");
            if backend != "os-keychain" {
                assert!(!text.contains("OS keychain"), "{backend}: {text}");
            }
        }
    }

    #[test]
    fn generated_readme_uses_verified_local_binary_and_distinguishes_vaults() {
        let readme = readme_section();
        assert!(readme.contains("releases/tag/v"));
        assert!(readme.contains("phantom --version"));
        assert!(readme.contains("Personal backup only"));
        assert!(readme.contains("phantom cloud pull"));
        assert!(readme.contains("phantom team vault-pull <TEAM_ID>"));
        let publish = readme.find("phantom team key-publish <TEAM_ID>").unwrap();
        let push = readme.find("phantom team vault-push <TEAM_ID>").unwrap();
        let pull = readme.find("phantom team vault-pull <TEAM_ID>").unwrap();
        assert!(publish < push && push < pull);
        assert!(readme.contains("roles do not restrict shared-vault read/write access"));
        assert!(readme.contains("rotate affected secrets"));
        assert!(!readme.contains("restore team vault"));
        assert!(!readme.contains("npm i -g phantom-secrets"));
        assert!(!readme.contains("npx phantom-secrets"));
        assert!(!readme.contains("cargo install"));
        assert!(!readme.contains("curl"));
    }
}
