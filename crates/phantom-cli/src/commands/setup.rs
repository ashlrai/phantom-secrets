//! Setup command facade. Client transactions and runtime discovery live in
//! private modules; existing callers keep the same setup API.
mod claude;
mod global;
mod runtime;

use super::start::{detect_shell_syntax, format_export, ShellSyntax};
use anyhow::Result;
use clap::ValueEnum;
use claude::setup_claude_code;
pub(crate) use claude::{prepare_claude_settings, print_claude_changes, ClaudeSettingsPlan};
use colored::Colorize;
use global::{setup_codex, setup_cursor, setup_gemini, setup_windsurf};
pub(crate) use runtime::mcp_command_spec;
use std::path::Path;

/// Audit mode to configure via `phantom setup --audit-mode`.
#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum AuditMode {
    /// Disable audit encryption (default).
    None,
    /// Encrypt context with local file-vault key (AES-256-GCM).
    Local,
    /// Reserved protocol mode. Hosted delivery is not commissioned.
    #[value(name = "cloud-signed")]
    CloudSigned,
}

/// AI client whose MCP config we know how to write.
#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum Client {
    /// Claude Code — registers .mcp.json and hardens project-local settings
    #[value(name = "claude", alias = "claude-code")]
    ClaudeCode,
    /// Cursor — writes ~/.cursor/mcp.json
    Cursor,
    /// Windsurf — writes ~/.codeium/windsurf/mcp_config.json
    Windsurf,
    /// Codex (OpenAI) — patches ~/.codex/config.toml
    Codex,
    /// Gemini CLI — writes `mcpServers` in ~/.gemini/settings.json
    #[value(name = "gemini", alias = "gemini-cli")]
    Gemini,
}

impl Client {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Client::ClaudeCode => "Claude Code",
            Client::Cursor => "Cursor",
            Client::Windsurf => "Windsurf",
            Client::Codex => "Codex",
            Client::Gemini => "Gemini CLI",
        }
    }

    pub(crate) fn global_config_relative_path(self) -> Option<&'static Path> {
        match self {
            Client::Cursor => Some(Path::new(".cursor/mcp.json")),
            Client::Windsurf => Some(Path::new(".codeium/windsurf/mcp_config.json")),
            Client::Gemini => Some(Path::new(".gemini/settings.json")),
            Client::Codex => Some(Path::new(".codex/config.toml")),
            Client::ClaudeCode => None,
        }
    }

    pub(crate) fn global_config_display(self) -> Option<&'static str> {
        match self {
            Client::Cursor => Some("~/.cursor/mcp.json"),
            Client::Windsurf => Some("~/.codeium/windsurf/mcp_config.json"),
            Client::Gemini => Some("~/.gemini/settings.json"),
            Client::Codex => Some("~/.codex/config.toml"),
            Client::ClaudeCode => None,
        }
    }
}

/// The command spec we write into each client's MCP config.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct McpCommand {
    pub(crate) command: String,
    pub(crate) args: Vec<String>,
}

#[cfg(test)]
impl McpCommand {
    pub(crate) fn for_test(command: &str, args: &[&str]) -> Self {
        Self {
            command: command.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
        }
    }
}

impl McpCommand {
    fn toml_entry(&self) -> toml::Value {
        toml::Value::Table(toml::Table::from_iter([
            (
                "command".to_string(),
                toml::Value::String(self.command.clone()),
            ),
            (
                "args".to_string(),
                toml::Value::Array(self.args.iter().cloned().map(toml::Value::String).collect()),
            ),
        ]))
    }

    fn args_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.args
                .iter()
                .map(|a| serde_json::Value::String(a.clone()))
                .collect(),
        )
    }
}

pub fn run(
    client: Option<Client>,
    print: bool,
    audit_mode: Option<AuditMode>,
    replace: bool,
) -> Result<()> {
    // Handle --audit-mode independently of client setup.
    if let Some(mode) = audit_mode {
        return run_audit_mode_setup(mode);
    }

    let client = client.unwrap_or(Client::ClaudeCode);
    if replace && client == Client::ClaudeCode {
        anyhow::bail!(
            "--replace applies to Cursor, Windsurf, Gemini CLI and Codex; the Claude Code setup merges into its files and does not use it. Rerun without it: `phantom setup --client claude`"
        );
    }
    // Resolve the MCP executable before touching any client configuration. A
    // missing local runtime must fail closed instead of leaving a config that
    // downloads and executes whatever version a package registry serves.
    let mcp = mcp_command_spec()?;

    if print {
        return print_snippet(client, &mcp);
    }

    println!(
        "{} Setting up Phantom for {}...",
        "->".blue().bold(),
        client.label().bold()
    );
    if mcp.args.first().map(|a| a == "mcp").unwrap_or(false) {
        println!(
            "   {} using bundled MCP server ({} mcp serve)",
            "note".dimmed(),
            mcp.command.dimmed()
        );
    }

    match client {
        Client::ClaudeCode => setup_claude_code(&mcp),
        Client::Cursor => setup_cursor(&mcp, replace),
        Client::Windsurf => setup_windsurf(&mcp, replace),
        Client::Codex => setup_codex(&mcp, replace),
        Client::Gemini => setup_gemini(&mcp, replace),
    }
}

/// A client config file that is not valid JSON. Value-blind: the serde error
/// is reduced to its class and position and never attached as a source, since
/// client configs can carry `env` blocks with credentials.
pub(crate) fn invalid_json_error(path: &Path, error: &serde_json::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "{} is not valid JSON ({}), so Phantom cannot add its MCP server entry; nothing was changed. Fix the file at that position (an empty config is `{{}}`), or move it aside, then re-run the command.",
        path.display(),
        phantom_core::error::value_blind_json_error(error)
    )
}

/// The context for a client config Phantom could not read safely; the cause
/// under it names the refusal (a symlink, a non-regular file, permissions).
pub(crate) fn unreadable_config_message(path: &Path) -> String {
    let shown = path.display();
    format!(
        "Cannot safely read {shown}; nothing was changed. Phantom reads client config only as a regular file, never through a link: replace a symlink with a regular copy (`cp -L {shown} {shown}.tmp && mv {shown}.tmp {shown}`) or fix its permissions, then re-run the command"
    )
}

/// A client config file that parsed as JSON but is not an object (`[]`,
/// `null`, a string): Phantom cannot merge its entry without discarding it.
pub(crate) fn not_json_object_error(path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{} holds JSON that is not an object, so Phantom cannot add its MCP server entry; nothing was changed. Make the file a JSON object (an empty one is `{{}}`), or merge the entry by hand from `phantom setup --print --client <client>`, then re-run the command.",
        path.display()
    )
}

/// A client config whose `mcpServers` key is not an object: Phantom will not
/// overwrite servers the user registered by hand.
pub(crate) fn mcp_servers_not_object_error(path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "\"mcpServers\" in {} is not a JSON object, so Phantom cannot add its entry without overwriting it; nothing was changed. Make it an object of named servers (`\"mcpServers\": {{}}`), or merge the entry by hand from `phantom setup --print --client <client>`, then re-run the command.",
        path.display()
    )
}

// ──────────────────────────── --print ──────────────────────────

fn print_snippet(client: Client, mcp: &McpCommand) -> Result<()> {
    print!("{}", snippet(client, mcp)?);
    Ok(())
}

/// `phantom setup --print`: a comment naming the file `phantom setup` would
/// write for `client`, then the exact entry it would write there, for a user
/// who merges it by hand.
fn snippet(client: Client, mcp: &McpCommand) -> Result<String> {
    Ok(match client {
        Client::ClaudeCode | Client::Cursor | Client::Windsurf | Client::Gemini => {
            let body = serde_json::json!({
                "mcpServers": {
                    "phantom": {
                        "command": mcp.command,
                        "args": mcp.args_json(),
                    }
                }
            });
            let target = match client {
                Client::ClaudeCode => ".mcp.json (project; approve this server in Claude Code)",
                Client::Gemini => "~/.gemini/settings.json (merge into mcpServers)",
                _ => client
                    .global_config_display()
                    .expect("global MCP config path"),
            };
            format!(
                "# {} — {}\n{}\n",
                client.label(),
                target,
                serde_json::to_string_pretty(&body)?
            )
        }
        Client::Codex => {
            let mut servers = toml::Table::new();
            servers.insert("phantom".to_string(), mcp.toml_entry());
            let mut doc = toml::Table::new();
            doc.insert("mcp_servers".to_string(), toml::Value::Table(servers));
            format!(
                "# Codex — ~/.codex/config.toml\n{}\n",
                toml::to_string_pretty(&doc)?
            )
        }
    })
}

// ──────────────────────────────────────────────────────────────────────────────
// Audit mode setup
// ──────────────────────────────────────────────────────────────────────────────

fn run_audit_mode_setup(mode: AuditMode) -> Result<()> {
    print!("{}", audit_mode_text(mode, detect_shell_syntax())?);
    Ok(())
}

/// What `phantom setup --audit-mode` tells the user to do. It changes no
/// file or environment itself: enabling local encryption is a line the user
/// adds to their own shell profile.
fn audit_mode_text(mode: AuditMode, syntax: ShellSyntax) -> Result<String> {
    Ok(match mode {
        AuditMode::None => format!(
            "{} Audit encryption {} (set PHANTOM_AUDIT_ENCRYPTION=none or unset it).\n   Remove PHANTOM_AUDIT_ENCRYPTION from your shell profile to revert.\n",
            "->".blue().bold(),
            "disabled".yellow()
        ),
        AuditMode::Local => format!(
            "{} Audit encryption set to {} (AES-256-GCM, keyed from local HMAC key).\n   Add to your shell profile: {}\n   Use `phantom audit verify --with-context` to decrypt event metadata.\n",
            "->".blue().bold(),
            "local".cyan().bold(),
            audit_mode_profile_command(syntax).cyan()
        ),
        AuditMode::CloudSigned => anyhow::bail!(
            "cloud-signed audit delivery is not commissioned in this release; no key, file, or network state was changed. Use `phantom setup --audit-mode local` for supported local audit encryption"
        ),
    })
}

fn audit_mode_profile_command(syntax: ShellSyntax) -> String {
    format_export(syntax, "PHANTOM_AUDIT_ENCRYPTION", "local")
        .trim_start()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Invalid client JSON names the position and the fix, and never echoes
    /// file content (client configs can hold credentials in `env`).
    #[test]
    fn invalid_client_json_is_value_blind_and_actionable() {
        let parse = serde_json::from_slice::<serde_json::Value>(
            br#"{"env": {"API_KEY": "synthetic-fixture-value" "#,
        )
        .unwrap_err();
        let error = invalid_json_error(Path::new("/p/.mcp.json"), &parse).to_string();
        assert!(
            error.starts_with("/p/.mcp.json is not valid JSON (JSON "),
            "{error}"
        );
        assert!(error.contains("line 1, column"), "{error}");
        assert!(error.contains("nothing was changed"), "{error}");
        assert!(error.contains("re-run the command"), "{error}");
        assert!(!error.contains("synthetic-fixture-value"), "{error}");

        let unreadable = unreadable_config_message(Path::new("/p/.mcp.json"));
        assert!(
            unreadable.contains(
                "`cp -L /p/.mcp.json /p/.mcp.json.tmp && mv /p/.mcp.json.tmp /p/.mcp.json`"
            ),
            "{unreadable}"
        );
    }

    /// Refused before any client file or MCP runtime is touched.
    #[test]
    fn replace_with_claude_names_the_command_to_rerun() {
        let error = run(Some(Client::ClaudeCode), false, None, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not use it"), "{error}");
        assert!(
            error.contains("Rerun without it: `phantom setup --client claude`"),
            "{error}"
        );
    }

    #[test]
    fn audit_mode_profile_command_uses_native_fish_syntax() {
        assert_eq!(
            audit_mode_profile_command(ShellSyntax::Fish),
            "set -gx PHANTOM_AUDIT_ENCRYPTION 'local'"
        );
        assert_eq!(
            audit_mode_profile_command(ShellSyntax::Bash),
            "export PHANTOM_AUDIT_ENCRYPTION='local'"
        );
    }

    #[test]
    fn audit_mode_local_hands_the_user_one_profile_line_and_the_way_to_read_it() {
        colored::control::set_override(false);
        let text = audit_mode_text(AuditMode::Local, ShellSyntax::Bash).unwrap();
        assert!(
            text.contains("Add to your shell profile: export PHANTOM_AUDIT_ENCRYPTION='local'\n"),
            "{text}"
        );
        assert!(
            text.contains("phantom audit verify --with-context"),
            "{text}"
        );

        let fish = audit_mode_text(AuditMode::Local, ShellSyntax::Fish).unwrap();
        assert!(
            fish.contains("set -gx PHANTOM_AUDIT_ENCRYPTION 'local'"),
            "{fish}"
        );
    }

    #[test]
    fn audit_mode_none_says_how_to_revert() {
        colored::control::set_override(false);
        let text = audit_mode_text(AuditMode::None, ShellSyntax::Bash).unwrap();
        assert!(text.contains("Audit encryption disabled"), "{text}");
        assert!(text.contains("Remove PHANTOM_AUDIT_ENCRYPTION"), "{text}");
    }

    #[test]
    fn audit_mode_cloud_signed_is_refused_with_the_supported_alternative() {
        let error = audit_mode_text(AuditMode::CloudSigned, ShellSyntax::Bash)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not commissioned"), "{error}");
        assert!(error.contains("no key, file, or network state was changed"));
        assert!(
            error.contains("phantom setup --audit-mode local"),
            "{error}"
        );
    }
}
