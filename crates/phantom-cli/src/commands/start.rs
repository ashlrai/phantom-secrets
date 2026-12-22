use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::dotenv::DotenvFile;
use phantom_core::token::PhantomToken;
use phantom_proxy::{Interceptor, ProxyConfig, ProxyServer, ServiceRegistry};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShellSyntax {
    Bash,
    Fish,
    PowerShell,
    #[cfg_attr(not(windows), allow(dead_code))]
    Cmd,
}

pub(super) fn detect_shell_syntax() -> ShellSyntax {
    detect_shell_syntax_with(|name| std::env::var(name).ok())
}

fn detect_shell_syntax_with(var: impl Fn(&str) -> Option<String>) -> ShellSyntax {
    // PHANTOM_SHELL is the explicit override for nested shells. SHELL usually
    // names the login shell and is only a fallback hint.
    for name in ["PHANTOM_SHELL", "SHELL"] {
        if let Some(syntax) = var(name).as_deref().and_then(shell_syntax_from_name) {
            return syntax;
        }
    }
    // $PSModulePath is set by PowerShell on Windows and nowhere else.
    if var("PSModulePath").is_some() {
        return ShellSyntax::PowerShell;
    }
    #[cfg(windows)]
    {
        ShellSyntax::Cmd
    }
    #[cfg(not(windows))]
    {
        ShellSyntax::Bash
    }
}

fn shell_syntax_from_name(shell: &str) -> Option<ShellSyntax> {
    // Judge only the executable name: a directory such as `/Users/fisher/bin/zsh`
    // or `C:\bash-tools\pwsh.exe` must not pick another shell's syntax.
    let lower = shell.to_lowercase();
    let file = lower.rsplit(['/', '\\']).next().unwrap_or_default();
    let stem = file.strip_suffix(".exe").unwrap_or(file);
    if stem.contains("fish") {
        Some(ShellSyntax::Fish)
    } else if stem.contains("powershell") || stem.contains("pwsh") {
        Some(ShellSyntax::PowerShell)
    } else if stem == "cmd" {
        Some(ShellSyntax::Cmd)
    } else if stem.contains("bash") || stem.contains("zsh") || stem == "sh" {
        Some(ShellSyntax::Bash)
    } else {
        None
    }
}

pub(super) fn format_export(syntax: ShellSyntax, var: &str, value: &str) -> String {
    match syntax {
        ShellSyntax::Bash => format!("  export {}='{}'", var, quote_posix_single(value)),
        ShellSyntax::Fish => format!("  set -gx {} '{}'", var, quote_fish_single(value)),
        ShellSyntax::PowerShell => format!("  $env:{} = '{}'", var, value.replace('\'', "''")),
        ShellSyntax::Cmd => format!("  set {}={}", var, value),
    }
}

/// Line that clears `var` in the selected shell.
pub(super) fn format_unset(syntax: ShellSyntax, var: &str) -> String {
    match syntax {
        ShellSyntax::Bash => format!("  unset {var}"),
        ShellSyntax::Fish => format!("  set -e {var}"),
        ShellSyntax::PowerShell => {
            format!("  Remove-Item Env:{var} -ErrorAction SilentlyContinue")
        }
        ShellSyntax::Cmd => format!("  set {var}="),
    }
}

/// Override names a full registry would export that this session does not:
/// the shell must clear them, or a stale value from an earlier session keeps
/// pointing that SDK at a dead (or uncredentialed) proxy route.
fn dropped_override_names(all: &[(String, String)], exported: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = all
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| !exported.iter().any(|(kept, _)| kept == name))
        .collect();
    names.sort();
    names.dedup();
    names
}

fn quote_posix_single(value: &str) -> String {
    value.replace('\'', "'\\''")
}

fn quote_fish_single(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn shell_hint(syntax: ShellSyntax) -> &'static str {
    match syntax {
        ShellSyntax::Bash => "  # Selected bash/zsh syntax from PHANTOM_SHELL or the login-shell hint. For a different nested shell, set PHANTOM_SHELL explicitly.",
        ShellSyntax::Fish => "  # Selected fish syntax from PHANTOM_SHELL or the login-shell hint. For a different nested shell, set PHANTOM_SHELL explicitly.",
        ShellSyntax::PowerShell => "  # Selected PowerShell syntax. For a different nested shell, set PHANTOM_SHELL explicitly.",
        ShellSyntax::Cmd => {
            "  # Selected cmd.exe syntax. For a different nested shell, set PHANTOM_SHELL explicitly."
        }
    }
}

/// `phantom start` found no `phm_` token in the managed dotenv that maps to a
/// stored secret, so the proxy would have nothing to inject.
const NO_TOKENS_TO_PROXY: &str = "No phantom tokens to proxy: the project's .env has no phm_ token backed by a stored secret, so the proxy would inject nothing. Run `phantom init` to protect the secrets in .env, or `phantom list` to see what is stored, then run `phantom start` again.";

pub fn run(daemon: bool) -> Result<()> {
    if daemon {
        anyhow::bail!(
            "Detached proxy mode is disabled: Phantom will not persist a live proxy bearer or external process-control state in the workspace. Use `phantom exec -- <command>` or run `phantom start` in a trusted terminal and keep that terminal open."
        );
    }
    if !crate::util::terminals_attached() {
        anyhow::bail!(
            "Standalone `phantom start` requires stdin, stdout, and stderr to each be attached to a terminal. Headless start is denied before vault access or bearer generation; terminal attachment does not prove who controls a PTY, so use only a trusted terminal. Use `phantom exec -- <command>` for owned automation."
        );
    }
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(run_async())
}

async fn run_async() -> Result<()> {
    let project_dir = std::env::current_dir()?;
    let config = crate::util::load_project_config(&project_dir)?;
    super::exec::validate_routes_for_launch(&config)?;

    let preflight = phantom_core::managed_dotenv::resolve_dotenv(&project_dir, &config, &[])?;
    validate_start_dotenv(&preflight).with_context(|| {
        crate::util::malformed_dotenv_message(
            "proxy start stopped before lifecycle or vault access",
        )
    })?;
    let preflight_protected_keys: std::collections::HashSet<&str> = preflight
        .file
        .iter()
        .flat_map(DotenvFile::entries)
        .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
        .map(|entry| entry.key.as_str())
        .collect();
    // BTreeSet: configs written by older init runs can map one key twice.
    let blocked_connection_strings: std::collections::BTreeSet<&str> = config
        .connection_string_services()
        .into_iter()
        .filter_map(|(_, service)| {
            (preflight_protected_keys.contains(service.secret_key.as_str())
                || std::env::var_os(&service.secret_key).is_some())
            .then_some(service.secret_key.as_str())
        })
        .collect();
    if !blocked_connection_strings.is_empty() {
        anyhow::bail!(
            "Refusing standalone proxy start for configured connection-string credential(s): {}. Ambient values and phantom tokens require a protocol-aware broker.\nHint: connection strings are vaulted but not proxied yet. Run database commands separately from a terminal you trust, and unset any connection-string variable exported in this shell. Docs: https://phm.dev/docs/getting-started",
            blocked_connection_strings.iter().copied().collect::<Vec<_>>().join(", ")
        );
    }

    super::legacy_proxy::refuse_start_with_legacy_state(&project_dir)?;

    // This machine-local stable lock is held from preflight through graceful
    // shutdown and is never unlinked. It stores no PID, port, or bearer.
    let proxy_lock = super::proxy_lifecycle::try_acquire(config.local_project_id())?;
    let Some(_proxy_lock) = proxy_lock else {
        anyhow::bail!(
            "Another foreground Phantom proxy session already owns {}. Press Ctrl-C in the terminal running it, or if you cannot find it, run `phantom status` to see the project's proxy state; external process control is disabled.",
            project_dir.display()
        );
    };

    let vault = phantom_vault::try_create_vault(config.local_project_id())?;
    let vault_names = start_vault_names(vault.as_ref(), config.local_project_id())?;
    let resolved =
        phantom_core::managed_dotenv::resolve_dotenv(&project_dir, &config, &vault_names)?;
    validate_start_dotenv(&resolved).with_context(|| {
        crate::util::malformed_dotenv_message("proxy start stopped before secret resolution")
    })?;
    let StartSecrets {
        active_env,
        token_to_secret,
        secret_name_to_value,
        session_names,
    } = load_start_secrets(
        &project_dir,
        &config,
        vault.as_ref(),
        &vault_names,
        resolved.file.as_ref(),
        phantom_core::clock::now_unix(),
    )?;

    if token_to_secret.is_empty() {
        anyhow::bail!(NO_TOKENS_TO_PROXY);
    }

    let registry = ServiceRegistry::from_config(&config.services);
    // Export base-URL overrides only for routes this session can serve. An
    // SDK pointed at a route without a loaded credential would receive a
    // proxy 503 for every call instead of reaching its provider.
    let mut exported_routes = registry.clone();
    exported_routes.retain_routes(|route| secret_name_to_value.contains_key(&route.secret_key));
    let interceptor = Interceptor::new_scoped(token_to_secret.clone(), secret_name_to_value);
    let proxy_token = ProxyServer::generate_proxy_token();

    let proxy = ProxyServer::start(
        ProxyConfig {
            port: 0,
            proxy_token: proxy_token.clone(),
            allow_query_token_auth: !crate::util::proxy_header_auth_only(),
            ..ProxyConfig::default()
        },
        registry.clone(),
        interceptor,
    )
    .await
    .map_err(crate::util::proxy_start_error)?;

    let port = proxy.port();

    println!(
        "{} Proxy started on {}",
        "ok".green().bold(),
        format!("127.0.0.1:{port}").cyan()
    );
    println!(
        "{} {} secret(s) mapped (env: {})",
        "ok".green().bold(),
        token_to_secret.len(),
        active_env.cyan()
    );

    // Print export commands
    println!(
        "\n{} Set these env vars in your shell:\n",
        "->".blue().bold()
    );
    let syntax = detect_shell_syntax();
    let header_auth_only = crate::util::proxy_header_auth_only();
    let overrides = if header_auth_only {
        exported_routes.base_url_overrides(port)
    } else {
        exported_routes.base_url_overrides_with_token(port, Some(&proxy_token))
    };
    for (env_var, url) in &overrides {
        println!("{}", format_export(syntax, env_var, url));
    }
    for name in dropped_override_names(&registry.base_url_overrides(port), &overrides) {
        println!("{}", format_unset(syntax, &name));
    }
    println!(
        "{}",
        format_export(syntax, "PHANTOM_PROXY_PORT", &port.to_string())
    );
    println!(
        "{}",
        format_export(syntax, "PHANTOM_PROXY_TOKEN", &proxy_token)
    );
    // `phantom check --runtime` excuses these by name only: unlike `phantom
    // exec`, start cannot see which of the shell's variables it will serve, so
    // every dotenv key holding a phantom token is listed, routed or not.
    println!(
        "{}",
        format_export(
            syntax,
            phantom_core::report::SESSION_KEYS_VAR,
            &super::exec::session_variable_list(session_names.iter()),
        )
    );
    if header_auth_only {
        println!("  # Header-only mode: clients must send x-phantom-proxy-token.");
    } else {
        println!(
            "  # SDK-compatible URLs include /_phantom/TOKEN/. Set PHANTOM_PROXY_HEADER_AUTH_ONLY=1 for header-only mode."
        );
    }
    println!("\n{}", shell_hint(syntax));

    println!(
        "\n{} Keep this trusted terminal open. Press Ctrl-C here to stop the proxy; detached mode and external stop are disabled.\n",
        "->".blue().bold()
    );
    tokio::signal::ctrl_c().await?;
    println!();

    proxy.shutdown().await;
    println!("{} Proxy stopped.", "ok".green().bold());

    Ok(())
}

/// What one foreground proxy session serves: the environment it resolved and
/// the real values behind each protected dotenv key.
struct StartSecrets {
    active_env: String,
    token_to_secret: HashMap<String, (String, String)>,
    secret_name_to_value: HashMap<String, String>,
    /// Names for the session-keys export, taken from the dotenv keys before
    /// any vault read so nothing value-bearing feeds the printed line.
    session_names: Vec<String>,
}

/// Gate and read every protected dotenv key for a foreground proxy session,
/// from the environment `phantom exec` would serve in the same directory.
fn load_start_secrets(
    project_dir: &std::path::Path,
    config: &phantom_core::config::PhantomConfig,
    vault: &dyn phantom_vault::VaultBackend,
    vault_names: &[String],
    dotenv: Option<&DotenvFile>,
    now_secs: u64,
) -> Result<StartSecrets> {
    let active_env = super::env_scope::effective_env(project_dir, None)?;
    super::rotation_gate::enforce_rotation_on_access(
        config,
        vault,
        vault_names,
        &active_env,
        dotenv
            .into_iter()
            .flat_map(DotenvFile::entries)
            .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
            .map(|entry| entry.key.as_str()),
        now_secs,
    )?;

    let mut token_to_secret: HashMap<String, (String, String)> = HashMap::new();
    let mut secret_name_to_value: HashMap<String, String> = HashMap::new();
    let mut session_names: Vec<String> = Vec::new();
    for entry in dotenv.into_iter().flat_map(DotenvFile::entries) {
        if PhantomToken::is_phantom_token(&entry.value) {
            session_names.push(entry.key.clone());
            let real_value =
                retrieve_start_secret(vault, config.local_project_id(), &active_env, &entry.key)?;
            token_to_secret.insert(
                entry.value.clone(),
                (entry.key.clone(), String::from(real_value.as_str())),
            );
            secret_name_to_value.insert(entry.key.clone(), String::from(real_value.as_str()));
        }
    }
    Ok(StartSecrets {
        active_env,
        token_to_secret,
        secret_name_to_value,
        session_names,
    })
}

fn validate_start_dotenv(resolved: &phantom_core::managed_dotenv::ResolvedDotenv) -> Result<()> {
    if let Some(dotenv) = resolved.file.as_ref() {
        dotenv.validate_for_mutation()?;
    }
    Ok(())
}

/// The vault's names, which decide whether the project has protected state
/// that a token-free dotenv must not bypass. An empty OS keychain beside an
/// encrypted-file vault this process cannot open is not "no protected
/// state", so it is refused with the unlock step. A keychain-only listing is
/// non-empty, and a protected key it lacks is refused at retrieval with the
/// same step.
fn start_vault_names(
    vault: &dyn phantom_vault::VaultBackend,
    project_id: &str,
) -> Result<Vec<String>> {
    let names = vault.list().map_err(|error| {
        anyhow::anyhow!("Failed to list protected vault entries before proxy start: {error}. The proxy was not started; run `phantom doctor` to check the vault, then retry")
    })?;
    crate::util::inventory_guard(vault, project_id, names.len())?;
    Ok(names)
}

fn retrieve_start_secret(
    vault: &dyn phantom_vault::VaultBackend,
    project_id: &str,
    active_env: &str,
    name: &str,
) -> Result<zeroize::Zeroizing<String>> {
    let namespaced = phantom_core::env_scope::namespaced_key(active_env, name);
    super::exec::resolve_session_secret(
        vault,
        project_id,
        vault.retrieve_for_injection(&namespaced),
        name,
        active_env,
        "refusing to start a partial proxy",
    )
}

#[cfg(test)]
mod shell_tests {
    use super::*;
    use phantom_core::config::PhantomConfig;
    use phantom_core::env_scope::DEFAULT_ENV;
    use phantom_core::error::{PhantomError, Result as PhantomResult};
    use zeroize::Zeroizing;

    struct MissingVault;

    impl phantom_vault::VaultBackend for MissingVault {
        fn store(&self, _name: &str, _value: &str) -> PhantomResult<()> {
            Ok(())
        }

        fn retrieve(&self, name: &str) -> PhantomResult<Zeroizing<String>> {
            Err(PhantomError::SecretNotFound(name.to_string()))
        }

        fn delete(&self, _name: &str) -> PhantomResult<()> {
            Ok(())
        }

        fn list(&self) -> PhantomResult<Vec<String>> {
            Ok(Vec::new())
        }

        fn backend_name(&self) -> &str {
            "missing"
        }
    }

    #[test]
    fn no_tokens_refusal_names_the_commands_that_fix_it() {
        for needle in ["`phantom init`", "`phantom list`", "`phantom start`"] {
            assert!(NO_TOKENS_TO_PROXY.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn fish_exports_use_native_syntax_and_escape_values() {
        assert_eq!(
            format_export(ShellSyntax::Fish, "PHANTOM_PROXY_TOKEN", "a'b\\c"),
            "  set -gx PHANTOM_PROXY_TOKEN 'a\\'b\\\\c'"
        );
        assert!(shell_hint(ShellSyntax::Fish).contains("Selected fish"));
        assert_eq!(
            shell_syntax_from_name("/opt/homebrew/bin/fish"),
            Some(ShellSyntax::Fish)
        );
        assert_eq!(
            shell_syntax_from_name("pwsh"),
            Some(ShellSyntax::PowerShell)
        );
    }

    /// Environment lookup over a fixed table, so precedence is tested without
    /// mutating the shared process environment.
    fn detect(vars: &[(&str, &str)]) -> ShellSyntax {
        detect_shell_syntax_with(|name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn shell_is_judged_by_executable_name_not_its_directory() {
        for (path, expected) in [
            ("/Users/fisher/.local/bin/zsh", ShellSyntax::Bash),
            ("/home/pwsh-fan/bin/bash", ShellSyntax::Bash),
            ("/opt/bash-tools/bin/fish", ShellSyntax::Fish),
            ("/bin/sh", ShellSyntax::Bash),
            ("/usr/local/bin/zsh-5.9", ShellSyntax::Bash),
            (
                r"C:\bash-tools\PowerShell\7\pwsh.exe",
                ShellSyntax::PowerShell,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                ShellSyntax::PowerShell,
            ),
            (r"C:\fish\Windows\System32\CMD.EXE", ShellSyntax::Cmd),
            ("cmd", ShellSyntax::Cmd),
        ] {
            assert_eq!(shell_syntax_from_name(path), Some(expected), "{path}");
        }
        for unknown in ["", "/bin/", "/usr/bin/nu", "/home/fish/bin/xonsh", "cmdx"] {
            assert_eq!(shell_syntax_from_name(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn phantom_shell_overrides_the_login_shell_hint() {
        assert_eq!(
            detect(&[("PHANTOM_SHELL", "fish"), ("SHELL", "/bin/zsh")]),
            ShellSyntax::Fish
        );
        assert_eq!(
            detect(&[("PHANTOM_SHELL", "pwsh"), ("SHELL", "/bin/bash")]),
            ShellSyntax::PowerShell
        );
        // An unrecognised override falls back to the login-shell hint.
        assert_eq!(
            detect(&[("PHANTOM_SHELL", "nu"), ("SHELL", "/usr/bin/fish")]),
            ShellSyntax::Fish
        );
        assert_eq!(detect(&[("SHELL", "/bin/zsh")]), ShellSyntax::Bash);
    }

    #[test]
    fn powershell_module_path_is_the_last_hint_before_the_platform_default() {
        assert_eq!(
            detect(&[("PSModulePath", r"C:\Modules")]),
            ShellSyntax::PowerShell
        );
        // A recognised shell name beats the PowerShell module hint.
        assert_eq!(
            detect(&[("SHELL", "/bin/bash"), ("PSModulePath", r"C:\Modules")]),
            ShellSyntax::Bash
        );
        let default = if cfg!(windows) {
            ShellSyntax::Cmd
        } else {
            ShellSyntax::Bash
        };
        assert_eq!(detect(&[]), default);
        assert_eq!(detect(&[("SHELL", "/usr/bin/nu")]), default);
    }

    #[test]
    fn posix_and_powershell_exports_quote_values() {
        assert_eq!(
            format_export(ShellSyntax::Bash, "X", "a'b"),
            "  export X='a'\\''b'"
        );
        assert_eq!(
            format_export(ShellSyntax::PowerShell, "X", "a'b"),
            "  $env:X = 'a''b'"
        );
    }

    #[test]
    fn uncredentialed_routes_are_unset_in_every_shell() {
        let all = vec![
            ("OPENAI_BASE_URL".to_string(), "u".to_string()),
            ("ANTHROPIC_BASE_URL".to_string(), "u".to_string()),
        ];
        let exported = vec![("OPENAI_BASE_URL".to_string(), "u".to_string())];
        assert_eq!(
            dropped_override_names(&all, &exported),
            vec!["ANTHROPIC_BASE_URL".to_string()]
        );
        assert_eq!(format_unset(ShellSyntax::Bash, "X"), "  unset X");
        assert_eq!(format_unset(ShellSyntax::Fish, "X"), "  set -e X");
        assert_eq!(
            format_unset(ShellSyntax::PowerShell, "X"),
            "  Remove-Item Env:X -ErrorAction SilentlyContinue"
        );
        assert_eq!(format_unset(ShellSyntax::Cmd, "X"), "  set X=");
    }

    #[test]
    fn daemon_mode_fails_closed_before_runtime_creation() {
        let error = run(true).unwrap_err().to_string();
        assert!(error.contains("Detached proxy mode is disabled"));
        assert!(error.contains("will not persist a live proxy bearer"));
    }

    #[test]
    fn malformed_dotenv_fails_value_free_before_start_effects() {
        let dir = tempfile::tempdir().unwrap();
        let source = b"API_KEY=plaintext-must-not-escape\nBROKEN_RECORD\n";
        let env_path = dir.path().join(".env");
        std::fs::write(&env_path, source).unwrap();
        let config = PhantomConfig::new_with_defaults("start-malformed".to_string());
        let resolved =
            phantom_core::managed_dotenv::resolve_dotenv(dir.path(), &config, &[]).unwrap();

        let error = validate_start_dotenv(&resolved).unwrap_err().to_string();

        assert!(error.contains("malformed dotenv"));
        assert!(!error.contains("plaintext-must-not-escape"));
        assert_eq!(std::fs::read(&env_path).unwrap(), source);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn strict_start_preflight_precedes_lifecycle_and_vault_source_contract() {
        let source = include_str!("start.rs");
        let preflight = source.find("validate_start_dotenv(&preflight)").unwrap();
        let legacy = source.find("legacy_proxy::refuse_start").unwrap();
        let lifecycle = source.find("proxy_lifecycle::try_acquire").unwrap();
        let vault = source.find("phantom_vault::try_create_vault").unwrap();
        assert!(preflight < legacy && legacy < lifecycle && lifecycle < vault);
    }

    /// `phantom start` had exec's wording for a key held in a locked
    /// encrypted-file vault; it now names that vault and still refuses.
    #[cfg(unix)]
    #[test]
    fn foreground_start_names_a_locked_file_vault() {
        let project =
            crate::util::test_seam::LockedProject::new(crate::util::test_seam::empty_keychain);
        let error = retrieve_start_secret(
            &MissingVault,
            &project.project_id,
            DEFAULT_ENV,
            "OPENAI_API_KEY",
        )
        .unwrap_err()
        .to_string();
        assert!(error.starts_with("Vault locked:"), "{error}");
        assert!(
            error.contains("refusing to start a partial proxy"),
            "{error}"
        );
        assert!(!error.contains("has no vault entry"), "{error}");
    }

    /// With the secrets in an encrypted-file vault this process cannot open
    /// and an empty OS keychain, start read "no protected vault state", so a
    /// token-free managed dotenv was not refused as an unprotected start.
    #[cfg(unix)]
    #[test]
    fn foreground_start_refuses_an_empty_keychain_beside_a_locked_file_vault() {
        let project =
            crate::util::test_seam::LockedProject::new(crate::util::test_seam::empty_keychain);
        std::fs::write(project.dir.join(".env"), "PUBLIC=yes\n").unwrap();
        let config = PhantomConfig::load(&project.dir.join(".phantom.toml")).unwrap();
        let vault = crate::util::open_vault(&project.project_id).unwrap();
        let outcome = start_vault_names(vault.as_ref(), &project.project_id).and_then(|names| {
            phantom_core::managed_dotenv::resolve_dotenv(&project.dir, &config, &names)
        });
        assert!(
            outcome.is_err(),
            "a locked file vault must not read as no protected state"
        );
        let error = outcome.err().unwrap().to_string();
        assert!(error.starts_with("Vault locked:"));
        assert!(error.contains("PHANTOM_VAULT_PASSPHRASE"));
    }

    #[test]
    fn foreground_start_rejects_a_missing_protected_vault_entry() {
        let error = retrieve_start_secret(
            &MissingVault,
            "start-fixture",
            DEFAULT_ENV,
            "OPENAI_API_KEY",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("has no vault entry"));
        assert!(error.contains("refusing to start a partial proxy"));
        assert!(error.contains("`phantom add OPENAI_API_KEY`"), "{error}");
    }

    /// `phantom start` must serve the same environment `phantom exec` does:
    /// the one `phantom env use` selected, read from `.phantom/env`.
    mod active_environment {
        use super::super::*;
        use crate::commands::rotation_gate::fixtures::{aged_vault, enforced_config, NOW};
        use phantom_core::config::PhantomConfig;
        use phantom_core::env_scope::DEFAULT_ENV;
        use phantom_vault::file::FileVault;
        use phantom_vault::metadata::VaultMode;
        use phantom_vault::{SecretMetadata, VaultBackend};

        const KEY: &str = "OPENAI_API_KEY";

        fn fixture_value(env: &str) -> String {
            [env, "fixture", "value"].join("-")
        }

        fn project(active_env: Option<&str>) -> tempfile::TempDir {
            let dir = tempfile::tempdir().unwrap();
            if let Some(env) = active_env {
                std::fs::create_dir_all(dir.path().join(".phantom")).unwrap();
                std::fs::write(dir.path().join(".phantom/env"), format!("{env}\n")).unwrap();
            }
            dir
        }

        fn vault_with(dir: &tempfile::TempDir, entries: &[&str]) -> FileVault {
            let vault = FileVault::new(
                &crate::test_support::canonical_tempdir_path(dir),
                "start-env-fixture",
                format!("start-env-{}", std::process::id()),
            )
            .unwrap();
            for entry in entries {
                let env = entry.split_once('/').map_or("bare", |(env, _)| env);
                vault.store(entry, &fixture_value(env)).unwrap();
            }
            vault
        }

        fn protected_dotenv() -> DotenvFile {
            DotenvFile::parse_str(&format!("{KEY}={}\n", PhantomToken::generate().as_str()))
        }

        fn load(
            project: &tempfile::TempDir,
            config: &PhantomConfig,
            vault: &dyn VaultBackend,
        ) -> Result<StartSecrets> {
            let names = vault.list().unwrap();
            let dotenv = protected_dotenv();
            load_start_secrets(project.path(), config, vault, &names, Some(&dotenv), NOW)
        }

        fn config() -> PhantomConfig {
            PhantomConfig::new_with_defaults("start-env-fixture".to_string())
        }

        fn served_value_is(secrets: &StartSecrets, env: &str) -> bool {
            secrets.secret_name_to_value.get(KEY).map(String::as_str)
                == Some(fixture_value(env).as_str())
        }

        #[test]
        fn start_serves_the_active_environment_value() {
            let project = project(Some("prod"));
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["default/OPENAI_API_KEY", "prod/OPENAI_API_KEY"]);
            let secrets = load(&project, &config(), &vault).unwrap();
            assert_eq!(secrets.active_env, "prod");
            assert!(served_value_is(&secrets, "prod"));
            assert!(!served_value_is(&secrets, "default"));
        }

        #[test]
        fn start_accepts_a_key_held_only_by_the_active_environment() {
            let project = project(Some("prod"));
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["prod/OPENAI_API_KEY"]);
            let secrets = load(&project, &config(), &vault);
            assert!(secrets.is_ok_and(|secrets| served_value_is(&secrets, "prod")));
        }

        #[test]
        fn start_never_falls_back_to_default_values_for_another_environment() {
            let project = project(Some("prod"));
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["default/OPENAI_API_KEY", "OPENAI_API_KEY"]);
            let error = match load(&project, &config(), &vault) {
                Ok(_) => String::new(),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains("environment 'prod'"));
            assert!(error.contains("refusing to start a partial proxy"));
        }

        #[test]
        fn start_default_environment_keeps_the_legacy_bare_entry() {
            let project = project(None);
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["OPENAI_API_KEY"]);
            let secrets = load(&project, &config(), &vault).unwrap();
            assert_eq!(secrets.active_env, DEFAULT_ENV);
            assert!(served_value_is(&secrets, "bare"));
        }

        #[test]
        fn start_rotation_gate_judges_the_active_environment_entry() {
            let project = project(Some("prod"));
            let store = tempfile::tempdir().unwrap();
            // The default entry is fresh; the prod entry is 45 days into a
            // 30-day enforced window.
            let vault = aged_vault(
                &store,
                &[("default/OPENAI_API_KEY", 1), ("prod/OPENAI_API_KEY", 45)],
            );
            let error = match load(&project, &enforced_config(&[KEY]), &vault) {
                Ok(_) => String::new(),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains(KEY));
            assert!(error.contains("start"));
        }

        #[test]
        fn start_refuses_a_read_only_active_environment_entry() {
            let project = project(Some("prod"));
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["default/OPENAI_API_KEY", "prod/OPENAI_API_KEY"]);
            vault
                .set_metadata(
                    "prod/OPENAI_API_KEY",
                    SecretMetadata {
                        vault_mode: VaultMode::ReadOnly,
                        ..SecretMetadata::default()
                    },
                )
                .unwrap();
            let error = match load(&project, &config(), &vault) {
                Ok(_) => String::new(),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains("read-only under its lifecycle policy"));
        }

        #[test]
        fn start_refuses_an_invalid_active_environment_name() {
            let project = project(None);
            std::fs::create_dir_all(project.path().join(".phantom")).unwrap();
            std::fs::write(project.path().join(".phantom/env"), "../prod\n").unwrap();
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["default/OPENAI_API_KEY"]);
            let error = match load(&project, &config(), &vault) {
                Ok(_) => String::new(),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains("Invalid environment name"));
        }

        #[cfg(unix)]
        #[test]
        fn start_refuses_a_symlinked_active_environment_selector() {
            let project = project(None);
            std::fs::create_dir_all(project.path().join(".phantom")).unwrap();
            let target = project.path().join("elsewhere");
            std::fs::write(&target, "prod\n").unwrap();
            std::os::unix::fs::symlink(&target, project.path().join(".phantom/env")).unwrap();
            let store = tempfile::tempdir().unwrap();
            let vault = vault_with(&store, &["default/OPENAI_API_KEY", "prod/OPENAI_API_KEY"]);
            let error = match load(&project, &config(), &vault) {
                Ok(_) => String::new(),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains("active environment"));
        }
    }
}
