use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::DotenvFile;
use phantom_core::env_scope::DEFAULT_ENV;
use phantom_core::token::PhantomToken;
use phantom_proxy::response_scrubber::{ResponseScrubber, StreamingScrubState};
use phantom_proxy::{Interceptor, ProxyConfig, ProxyServer, ServiceRegistry};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VAULT_PASSPHRASE_ENV: &str = "PHANTOM_VAULT_PASSPHRASE";

/// Phantom could not take over SIGINT/SIGTERM, so it launched nothing rather
/// than risk leaving a child running against a proxy that is gone.
const SIGNAL_SETUP_FAILED: &str = "Could not install the signal handlers that stop the child with `phantom exec`, so the command was not started. The operating system refused them, usually because the process is out of file descriptors: raise the limit (`ulimit -n 4096`), then rerun `phantom exec -- <command>`";

/// The scrubbed copy of the child's output could not be written on. The child
/// has already exited; only Phantom's relay of its output is incomplete.
const OUTPUT_RELAY_FAILED: &str = "Could not relay the command's scrubbed output, so some of it may be missing; the command itself has already finished. The terminal or pipe reading `phantom exec` was probably closed: rerun with the output going somewhere still open (for example `phantom exec -- <command> > out.log 2>&1`)";

mod coverage;

/// Print one of exec's own progress lines.
///
/// Progress goes to stderr so the child's stdout stays byte-for-byte what the
/// child wrote: `phantom exec -- node gen.js > out.json` must produce valid
/// JSON. `--quiet` suppresses these lines entirely; warnings and errors are
/// unaffected.
macro_rules! progress {
    ($quiet:expr, $($arg:tt)*) => {
        if !$quiet {
            eprintln!($($arg)*);
        }
    };
}

pub fn run(
    cmd: &[String],
    env: Option<&str>,
    bind_source: Option<&std::path::Path>,
    quiet: bool,
    scrub_output: bool,
    refs_only: bool,
) -> Result<()> {
    if cmd.is_empty() {
        anyhow::bail!("No command specified. Put the command after `--`, for example `phantom exec -- npm start`.");
    }

    let rt = crate::util::oneshot_runtime()?;
    rt.block_on(run_async(
        cmd,
        env,
        bind_source,
        quiet,
        scrub_output,
        refs_only,
        |config| ServiceRegistry::from_config(&config.services),
    ))
}

/// Actionable, value-free next steps for the connection-string denial.
fn connection_string_hint(
    blocked: &std::collections::BTreeSet<&str>,
    protected: &HashSet<String>,
) -> String {
    let ambient: Vec<&str> = blocked
        .iter()
        .copied()
        .filter(|key| !protected.contains(*key))
        .collect();
    let mut hint = String::from(
        "Hint: connection strings are vaulted but not proxied yet, so `phantom exec` will not start while one is protected in the managed dotenv or set in the environment. Split database work from API-key work: run database commands (migrations, psql, ORMs) from a terminal you trust, outside `phantom exec`.",
    );
    if !ambient.is_empty() {
        hint.push_str(&format!(
            " {} is set in this shell's environment; unset it before running `phantom exec`.",
            ambient.join(", ")
        ));
    }
    hint.push_str(" Docs: https://phm.dev/docs/getting-started");
    hint
}

async fn run_async(
    cmd: &[String],
    env_flag: Option<&str>,
    bind_source: Option<&std::path::Path>,
    quiet: bool,
    scrub_output: bool,
    refs_only: bool,
    registry_from_config: impl FnOnce(&PhantomConfig) -> ServiceRegistry,
) -> Result<()> {
    let working_dir = std::env::current_dir()?;
    // Custody (config namespace, managed dotenv, env scope) comes from the
    // working directory unless the caller explicitly binds a verified linked
    // checkout. The child still runs in the working directory.
    let project_dir = match bind_source {
        None => working_dir.clone(),
        Some(source) => {
            let bound = phantom_core::linked_checkout::verify_linked_checkout(&working_dir, source)
                .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
            progress!(
                quiet,
                "   {} Bound to linked source checkout",
                "->".dimmed()
            );
            bound
        }
    };
    let config = crate::util::load_project_config(&project_dir)?;
    validate_routes_for_launch(&config)?;

    // Launcher-supplied `NAME=secret://NAME` references
    // (docs/design/builtin-vault.md). Parsed from names only, before any
    // vault access, so a malformed reference stops the launch fail-closed.
    let launcher_refs = launcher_secret_refs(std::env::vars_os())?;
    // --refs-only: the session serves exactly the referenced names. Dotenv
    // tokens are still withheld from the child, but their values are never
    // loaded and their routes are not served.
    if refs_only && launcher_refs.is_empty() {
        anyhow::bail!(
            "--refs-only needs at least one NAME=secret://NAME reference in the environment, and none was set; nothing was launched. Set one, for example `OPENAI_API_KEY=secret://OPENAI_API_KEY phantom exec --refs-only -- <command>`, or drop --refs-only to serve the secrets in .env"
        );
    }

    let preflight = phantom_core::managed_dotenv::resolve_dotenv(&project_dir, &config, &[])?;
    if let Some(dotenv) = preflight.file.as_ref() {
        dotenv
            .validate_for_mutation()
            .context("Managed dotenv is malformed; the command was not started. Fix the line it names (KEY=value form), or run `phantom doctor`, then rerun `phantom exec`")?;
    }
    let preflight_protected_keys: HashSet<String> = preflight
        .file
        .iter()
        .flat_map(DotenvFile::entries)
        .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
        .map(|entry| entry.key.clone())
        .chain(launcher_refs.iter().cloned())
        .collect();

    // A route for a provider does not imply that its CLI understands our
    // base URL or authentication protocol. Refuse known incompatible direct
    // invocations before opening the vault, using protected names only.
    coverage::validate_command(cmd, &preflight_protected_keys)?;

    // Connection strings need a protocol-aware broker. Detect them from the
    // protected dotenv/config contract before opening or reading the vault, so
    // a missing entry can never turn this fail-closed decision into a bypass.
    // BTreeSet: configs written by older init runs can map one key twice.
    // The same check `phantom why` reports as exec.blocked_by, plus the
    // ambient environment that only exec itself can see.
    let blocked_connection_strings: std::collections::BTreeSet<&str> = config
        .exec_connection_string_blockers(|key| {
            preflight_protected_keys.contains(key) || std::env::var_os(key).is_some()
        })
        .into_iter()
        .map(|(_, key)| key)
        .collect();
    if !blocked_connection_strings.is_empty() {
        anyhow::bail!(
            "Refusing to expose connection-string secret(s) to the child process: {}. Phantom requires a protocol-aware broker for database credentials; direct environment injection is disabled.\n{}",
            blocked_connection_strings.iter().copied().collect::<Vec<_>>().join(", "),
            connection_string_hint(&blocked_connection_strings, &preflight_protected_keys)
        );
    }

    let vault = phantom_vault::try_create_vault(config.local_project_id())?;
    let vault_names = launch_vault_names(vault.as_ref(), config.local_project_id())?;
    // The preflight resolve already read and judged the managed dotenv.
    // Vault names only ever tighten the protected-state refusals inside
    // resolve_dotenv — a resolved file bearing a phantom token resolves
    // identically with or without them — so the file is re-read and
    // re-parsed only when it is absent or tokenless while the vault holds
    // names, the one case the added names can change into a refusal.
    let resolved = if vault_names.is_empty()
        || preflight.file.as_ref().is_some_and(|file| {
            file.entries()
                .iter()
                .any(|entry| PhantomToken::is_phantom_token(&entry.value))
        }) {
        preflight
    } else {
        phantom_core::managed_dotenv::resolve_dotenv(&project_dir, &config, &vault_names)?
    };
    if let Some(dotenv) = resolved.file.as_ref() {
        dotenv
            .validate_for_mutation()
            .context("Managed dotenv is malformed; the command was not started. Fix the line it names (KEY=value form), or run `phantom doctor`, then rerun `phantom exec`")?;
    }
    let active_env = crate::commands::env_scope::effective_env(&project_dir, env_flag)?;
    let dotenv = resolved.file;
    let protected_env_keys: HashSet<String> = dotenv
        .iter()
        .flat_map(DotenvFile::entries)
        .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
        .map(|entry| entry.key.clone())
        .chain(launcher_refs.iter().cloned())
        .collect();

    coverage::validate_command(cmd, &protected_env_keys)?;

    let (child_scrub_env, never_reintroduce) =
        child_environment_policy(&config, &protected_env_keys);

    if protected_env_keys.is_empty() {
        eprintln!(
            "{} No phantom tokens found to proxy. Running command directly with Phantom internal credentials removed.",
            "warn".yellow()
        );
        return run_command_directly(cmd, &child_scrub_env, scrub_output).await;
    }

    crate::commands::rotation_gate::enforce_rotation_on_access(
        &config,
        vault.as_ref(),
        &vault_names,
        &active_env,
        protected_env_keys
            .iter()
            .map(String::as_str)
            .filter(|key| !refs_only || launcher_refs.contains(*key)),
        phantom_core::clock::now_unix(),
    )?;

    // Session-scoped token rotation:
    // Instead of using the persistent phantom tokens from .env directly,
    // we generate FRESH session tokens for this exec session.
    // If a session token leaks (from logs, AI context, etc.), it becomes
    // worthless as soon as this exec session ends.
    let mut session_token_to_secret: HashMap<String, (String, String)> = HashMap::new();
    let mut secret_name_to_value: HashMap<String, String> = HashMap::new();
    let mut env_key_to_session_token: HashMap<String, String> = HashMap::new();
    // Names the session hands its child, collected from the dotenv keys
    // before any vault read, so nothing value-bearing feeds the exported list.
    let mut session_names: Vec<String> = Vec::new();
    let mut secret_count = 0;

    // Dotenv phantom tokens first, in file order, then launcher references
    // the dotenv does not already protect. Both resolve the same way: the
    // child gets a fresh session token and the proxy holds the value.
    let mut session_keys: Vec<&str> = dotenv
        .iter()
        .flat_map(DotenvFile::entries)
        .filter(|_| !refs_only)
        .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
        .map(|entry| entry.key.as_str())
        .collect();
    let from_dotenv: HashSet<&str> = session_keys.iter().copied().collect();
    session_keys.extend(
        launcher_refs
            .iter()
            .map(String::as_str)
            .filter(|name| !from_dotenv.contains(name)),
    );

    // Per-use, names-only audit before any value read. With
    // PHANTOM_AUDIT=required an unwritable log stops the launch.
    for key in session_keys
        .iter()
        .filter(|key| launcher_refs.contains(**key))
    {
        phantom_core::audit::log_result("exec.secret_ref", Some(key)).context(
            "Failed to write the audit event for a secret:// reference; child launch stopped",
        )?;
    }
    let values = retrieve_exec_secrets(
        vault.as_ref(),
        config.local_project_id(),
        &active_env,
        &session_keys,
    )?;
    for (key, real_value) in session_keys.into_iter().zip(values) {
        if !never_reintroduce.contains(key) {
            session_names.push(key.to_string());
        }

        // Generate a fresh session token for this secret.
        let session_token = PhantomToken::generate();
        session_token_to_secret.insert(
            session_token.as_str().to_string(),
            (key.to_string(), String::from(real_value.as_str())),
        );
        secret_name_to_value.insert(key.to_string(), String::from(real_value.as_str()));
        if !never_reintroduce.contains(key) {
            env_key_to_session_token.insert(key.to_string(), session_token.as_str().to_string());
        }
        secret_count += 1;
    }

    // Build service registry from config
    // Keep destination construction private and after route validation. Tests
    // can supply a loopback registry without adding a runtime override that
    // could redirect credential-bearing requests in the shipped CLI.
    let mut registry = registry_from_config(&config);
    if refs_only {
        // Only routes whose credential this session loaded exist on the
        // proxy; a request to any other route is refused with no injection.
        registry.retain_routes(|route| secret_name_to_value.contains_key(&route.secret_key));
    }
    // Export base-URL overrides only for routes this session can serve. An
    // SDK pointed at a route without a loaded credential would receive a
    // proxy 503 for every call instead of reaching its provider.
    let mut exported_routes = registry.clone();
    exported_routes.retain_routes(|route| secret_name_to_value.contains_key(&route.secret_key));
    let output_scrubber =
        scrub_output.then(|| ResponseScrubber::from_named_map(&secret_name_to_value));
    let interceptor = Interceptor::new_scoped(session_token_to_secret, secret_name_to_value);

    progress!(
        quiet,
        "{} Starting proxy with {} secret(s) (session-scoped tokens, env: {})...",
        "->".blue().bold(),
        secret_count,
        active_env.cyan()
    );

    // Generate proxy session token
    let proxy_token = ProxyServer::generate_proxy_token();
    let header_auth_only = crate::util::proxy_header_auth_only();
    let allow_query_token_auth = !header_auth_only;

    // Start the proxy
    let proxy = ProxyServer::start(
        ProxyConfig {
            port: 0,
            proxy_token: proxy_token.clone(),
            allow_query_token_auth,
            ..ProxyConfig::default()
        },
        registry.clone(),
        interceptor,
    )
    .await
    .map_err(crate::util::proxy_start_error)?;

    let port = proxy.port();
    progress!(
        quiet,
        "{} Proxy running on {}",
        "ok".green().bold(),
        format!("127.0.0.1:{port}").cyan()
    );

    // Print service routes
    let overrides = if header_auth_only {
        exported_routes.base_url_overrides(port)
    } else {
        exported_routes.base_url_overrides_with_token(port, Some(&proxy_token))
    };
    for (env_var, url) in &overrides {
        progress!(
            quiet,
            "   {} {} = {}",
            "->".dimmed(),
            env_var.bold(),
            redact_session_segment(url).cyan()
        );
    }
    if header_auth_only {
        progress!(
            quiet,
            "   {} {} set for child process",
            "->".dimmed(),
            "PHANTOM_PROXY_TOKEN".bold()
        );
    } else {
        progress!(
            quiet,
            "   {} SDK-compatible proxy URLs include a session token; set {} for header-only mode",
            "->".dimmed(),
            "PHANTOM_PROXY_HEADER_AUTH_ONLY=1".bold()
        );
    }

    // --- Framework auto-detection ---
    let mut framework_env_vars: Vec<(String, String)> = Vec::new();
    let package_json_path = working_dir.join("package.json");
    let is_node_project = package_json_path.exists();

    if is_node_project {
        progress!(quiet, "   {} Detected Node.js project", "->".dimmed(),);

        // Detect Next.js: check if the command starts with "next" or package.json
        // lists "next" as a dependency
        let is_nextjs = cmd[0] == "next"
            || (cmd[0] == "npx" && cmd.get(1) == Some(&"next".to_string()))
            || detect_next_dependency(&package_json_path);

        if is_nextjs {
            progress!(quiet, "   {} Detected Next.js framework", "->".dimmed(),);

            // Pass through NEXT_PUBLIC_ prefixed vars from .env unchanged —
            // these are non-secret public vars that the Next.js build expects
            if let Some(dotenv) = dotenv.as_ref() {
                for entry in dotenv.entries() {
                    if entry.key.starts_with("NEXT_PUBLIC_")
                        && !PhantomToken::is_phantom_token(&entry.value)
                        && !never_reintroduce.contains(&entry.key)
                    {
                        framework_env_vars.push((entry.key.clone(), entry.value.clone()));
                    }
                }
            }

            if !framework_env_vars.is_empty() {
                progress!(
                    quiet,
                    "   {} Passing through {} NEXT_PUBLIC_ env var(s)",
                    "->".dimmed(),
                    framework_env_vars.len(),
                );
            }
        }
    }

    // Summary: proxied secrets vs injected env vars. A protected key with
    // no route reaches the child only as a session token that no provider
    // accepts, so it is not counted as proxied and is named in a warning.
    let unrouted = unrouted_session_keys(&registry, env_key_to_session_token.keys());
    // `exported_routes` holds only routes whose credential is loaded.
    let proxied_count = exported_routes
        .services()
        .into_iter()
        .map(|(_, route)| route.secret_key.as_str())
        .collect::<HashSet<_>>()
        .len();
    let injected_count = framework_env_vars.len();
    progress!(
        quiet,
        "\n{} {} secret(s) proxied, {} env var(s) injected directly",
        "->".blue().bold(),
        proxied_count,
        injected_count,
    );
    if !unrouted.is_empty() {
        eprintln!(
            "{} No proxy route for {}: the child gets only a session token for {}, which no provider accepts, so calls that send it will fail. Run `phantom why <KEY>` for details.",
            "warn".yellow(),
            unrouted.join(", ").bold(),
            if unrouted.len() == 1 { "it" } else { "each" },
        );
    }

    // Arguments and executable paths may contain credentials. Keep progress value-free.
    progress!(quiet, "{} Launching: child process\n", "->".blue().bold());

    // Spawn the child process with proxy env vars
    let program = &cmd[0];
    let args = &cmd[1..];

    let mut command = sanitized_child_command(program, args, &child_scrub_env);
    command
        .envs(overrides.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .envs(
            env_key_to_session_token
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str())),
        )
        .envs(
            framework_env_vars
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str())),
        )
        .env("PHANTOM_PROXY_PORT", port.to_string())
        .env("PHANTOM_PROXY_TOKEN", &proxy_token)
        // Names only: lets `phantom check --runtime` excuse exactly the
        // variables this session filled and a route serves, and nothing it
        // inherited. An unrouted key's session token reaches no provider, so
        // it stays a finding (the warning above names it too).
        .env(
            phantom_core::report::SESSION_KEYS_VAR,
            routed_session_variable_list(session_names.iter(), &unrouted),
        )
        // A protected dotenv key may itself have this reserved name. Never
        // reintroduce either the real vault passphrase or a confusing session
        // token under Phantom's internal decryption-key variable.
        .env_remove(VAULT_PASSPHRASE_ENV)
        .stdin(Stdio::inherit());
    configure_output(&mut command, scrub_output);
    // Take over termination signals before the child exists, so a SIGTERM
    // or SIGINT aimed at phantom can no longer kill it and orphan the child
    // (which would keep running against a proxy that is gone). The handlers
    // reset to default in the child on exec.
    let forwarder = SignalForwarder::install().context(SIGNAL_SETUP_FAILED)?;
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            // Stop the proxy first: its session tokens must not outlive a
            // launch that never happened.
            proxy.shutdown().await;
            let (code, message) = spawn_failure(&error);
            eprintln!("{} {message}", "error".red().bold());
            std::process::exit(code);
        }
    };

    // Wait for the child to exit, forwarding termination signals to it.
    let result = wait_with_output(forwarder, &mut child, output_scrubber.as_ref()).await;

    // Shut down the proxy — session tokens are now invalid
    progress!(quiet, "\n{} Shutting down proxy...", "->".blue().bold());
    proxy.shutdown().await;
    let status = result?;

    if !status.success() {
        let (code, signal_note) = child_exit_code(&status);
        match signal_note {
            Some(note) => eprintln!("{} {note}", "!".yellow().bold()),
            None => progress!(
                quiet,
                "{} Command exited with code {}",
                "!".yellow().bold(),
                code
            ),
        }
        std::process::exit(code);
    }

    progress!(quiet, "{} Done.", "ok".green().bold());
    Ok(())
}

/// Protected keys the child receives as session tokens that no proxy route
/// injects, sorted. Value-free: compares names only.
fn unrouted_session_keys<'a>(
    registry: &ServiceRegistry,
    session_keys: impl IntoIterator<Item = &'a String>,
) -> Vec<String> {
    let routed: HashSet<&str> = registry
        .services()
        .into_iter()
        .map(|(_, route)| route.secret_key.as_str())
        .collect();
    let mut unrouted: Vec<String> = session_keys
        .into_iter()
        .filter(|key| !routed.contains(key.as_str()))
        .cloned()
        .collect();
    unrouted.sort();
    unrouted
}

/// The vault's names, which decide whether the project has protected state
/// that a token-free dotenv must not bypass. An empty OS keychain beside an
/// encrypted-file vault this process cannot open is not "no protected
/// state", so it is refused with the unlock step. A keychain-only listing is
/// non-empty, and a protected key it lacks is refused at retrieval with the
/// same step.
fn launch_vault_names(
    vault: &dyn phantom_vault::VaultBackend,
    project_id: &str,
) -> Result<Vec<String>> {
    let names = vault
        .list()
        .context("Failed to list protected vault entries before child launch; nothing was launched. Run `phantom doctor` for a value-free diagnosis, then retry")?;
    crate::util::inventory_guard(vault, project_id, names.len())?;
    Ok(names)
}

/// Inherited `NAME=secret://NAME` assignments, as a sorted, deduplicated
/// list of names. Value-free: errors name the variable only. A value that
/// uses the scheme but is malformed, names a different secret, or targets a
/// reserved `PHANTOM_` variable stops the launch instead of reaching the
/// child as a literal.
fn launcher_secret_refs(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Result<std::collections::BTreeSet<String>> {
    use phantom_core::secret_ref::{SecretRef, SCHEME};
    let mut names = std::collections::BTreeSet::new();
    for (key, value) in vars {
        if !value.as_encoded_bytes().starts_with(SCHEME.as_bytes()) {
            continue;
        }
        let Some(key) = key.to_str() else {
            anyhow::bail!(
                "An environment variable with a non-UTF-8 name holds a secret:// reference; child launch stopped. Rename or unset it (`env | grep secret://` lists the offenders), then retry"
            );
        };
        let Some(text) = value.to_str() else {
            anyhow::bail!(
                "Environment variable {key} holds a non-UTF-8 secret:// reference; child launch stopped. Reset it to the plain form `{key}=secret://{key}`, then retry"
            );
        };
        let reference = match SecretRef::parse(text) {
            Some(Ok(reference)) => reference,
            Some(Err(error)) => anyhow::bail!(
                "Environment variable {key} holds a malformed secret:// reference ({error}); child launch stopped. Reset it to the form `{key}=secret://{key}`, then retry"
            ),
            None => continue,
        };
        if reference.name() != key {
            anyhow::bail!(
                "Environment variable {key} references a different secret name; child launch stopped. Launcher references must have the form NAME=secret://NAME, so set `{key}=secret://{key}`, then retry"
            );
        }
        if key.to_ascii_uppercase().starts_with("PHANTOM_") {
            anyhow::bail!(
                "Environment variable {key} is reserved for Phantom and cannot hold a secret:// reference; child launch stopped. Unset it (`unset {key}`) or use another name, then retry"
            );
        }
        names.insert(key.to_string());
    }
    Ok(names)
}

/// Keep the batch in request order, including failures. Only a missing
/// default-environment entry can trigger a lookup under its legacy name.
fn retrieve_exec_secrets(
    vault: &dyn phantom_vault::VaultBackend,
    project_id: &str,
    active_env: &str,
    keys: &[&str],
) -> Result<Vec<zeroize::Zeroizing<String>>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let namespaced: Vec<_> = keys
        .iter()
        .map(|key| phantom_core::env_scope::namespaced_key(active_env, key))
        .collect();
    let names: Vec<_> = namespaced.iter().map(String::as_str).collect();
    let results = vault
        .retrieve_many_for_injection(&names)
        .context("Failed to read session secrets from the vault; refusing to launch the child. Run `phantom doctor` for a value-free diagnosis, then retry")?;
    anyhow::ensure!(
        results.len() == keys.len(),
        "Incomplete vault response; refusing to launch the child"
    );
    keys.iter()
        .zip(results)
        .map(|(key, result)| {
            resolve_session_secret(
                vault,
                project_id,
                result,
                key,
                active_env,
                "refusing to launch the child",
            )
        })
        .collect()
}

/// Resolve one namespaced read for a proxy session (`phantom exec` or `phantom
/// start`) from `active_env`: the namespaced entry, and the legacy bare entry
/// only for the default environment. Another environment never falls back to
/// default values. `refusal` completes the missing-entry message.
pub(super) fn resolve_session_secret(
    vault: &dyn phantom_vault::VaultBackend,
    project_id: &str,
    result: phantom_core::error::Result<zeroize::Zeroizing<String>>,
    bare: &str,
    active_env: &str,
    refusal: &str,
) -> Result<zeroize::Zeroizing<String>> {
    let missing = || {
        crate::util::missing_protected_entry(
            vault,
            project_id,
            bare,
            format!(
                "Protected dotenv key '{bare}' has no vault entry for environment '{active_env}'"
            ),
            refusal,
            active_env == DEFAULT_ENV,
        )
    };
    match result {
        Ok(value) => Ok(value),
        Err(phantom_core::error::PhantomError::SecretNotFound(_)) if active_env == DEFAULT_ENV => {
            vault
                .retrieve_for_injection(bare)
                .map_err(|error| match error {
                    phantom_core::error::PhantomError::SecretNotFound(_) => missing(),
                    other => anyhow::anyhow!(
                        "Failed to read legacy session secret '{bare}' from the vault: {other}. Run `phantom doctor` for a value-free diagnosis, then retry"
                    ),
                })
        }
        Err(phantom_core::error::PhantomError::SecretNotFound(_)) => Err(missing()),
        Err(error) => Err(anyhow::anyhow!(
            "Failed to read namespaced session secret '{active_env}/{bare}' from the vault: {error}. Run `phantom doctor` for a value-free diagnosis, then retry"
        )),
    }
}

fn sanitized_child_command(
    program: &str,
    args: &[String],
    scrub_env_keys: &HashSet<String>,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    for key in scrub_env_keys {
        command.env_remove(key);
    }
    command
}

/// The comma-separated, sorted variable names a session fills with its own
/// phantom tokens, for [`phantom_core::report::SESSION_KEYS_VAR`].
pub(crate) fn session_variable_list<'a>(names: impl Iterator<Item = &'a String>) -> String {
    let mut names: Vec<&str> = names.map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    names.join(",")
}

/// [`session_variable_list`] without the keys no route serves.
fn routed_session_variable_list<'a>(
    names: impl Iterator<Item = &'a String>,
    unrouted: &[String],
) -> String {
    session_variable_list(names.filter(|name| !unrouted.contains(name)))
}

fn child_environment_policy(
    config: &PhantomConfig,
    protected_env_keys: &HashSet<String>,
) -> (HashSet<String>, HashSet<String>) {
    let mut scrub = protected_env_keys.clone();
    scrub.extend([
        VAULT_PASSPHRASE_ENV.to_string(),
        "PHANTOM_PROXY_TOKEN".to_string(),
        "PHANTOM_PROXY_PORT".to_string(),
        phantom_core::report::SESSION_KEYS_VAR.to_string(),
    ]);
    scrub.extend(
        ServiceRegistry::known_override_env_names()
            .iter()
            .map(|name| (*name).to_string()),
    );

    let registry = ServiceRegistry::from_config(&config.services);
    scrub.extend(
        registry
            .base_url_overrides(0)
            .into_iter()
            .map(|(name, _)| name),
    );
    scrub.extend(
        config
            .services
            .values()
            .map(|service| service.secret_key.clone()),
    );

    // Shared with `phantom why`, which reports these keys as `withheld`.
    let never_reintroduce: HashSet<String> = config
        .exec_withheld_keys()
        .into_iter()
        .map(str::to_string)
        .collect();
    scrub.extend(never_reintroduce.iter().cloned());
    (scrub, never_reintroduce)
}

/// Check if `package.json` lists `next` as a dependency or devDependency.
/// Uses a lightweight string search to avoid pulling in a JSON parser.
fn detect_next_dependency(package_json: &Path) -> bool {
    let Ok(contents) = std::fs::read_to_string(package_json) else {
        return false;
    };
    // Look for "next" as a key in dependencies or devDependencies.
    // A proper JSON parse would be more robust, but this is intentionally
    // lightweight — we only need a heuristic for framework detection.
    contents.contains("\"next\"")
}

async fn run_command_directly(
    cmd: &[String],
    scrub_env_keys: &HashSet<String>,
    scrub_output: bool,
) -> Result<()> {
    let program = &cmd[0];
    let mut command = sanitized_child_command(program, &cmd[1..], scrub_env_keys);
    command.stdin(Stdio::inherit());
    configure_output(&mut command, scrub_output);
    let forwarder = SignalForwarder::install()?;
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let (code, message) = spawn_failure(&error);
            eprintln!("{} {message}", "error".red().bold());
            std::process::exit(code);
        }
    };
    let scrubber = scrub_output.then(|| ResponseScrubber::from_named_map(&HashMap::new()));
    let status = wait_with_output(forwarder, &mut child, scrubber.as_ref()).await?;

    if !status.success() {
        let (code, signal_note) = child_exit_code(&status);
        if let Some(note) = signal_note {
            eprintln!("{} {note}", "!".yellow().bold());
        }
        std::process::exit(code);
    }

    Ok(())
}

fn configure_output(command: &mut tokio::process::Command, scrub: bool) {
    command.stdout(if scrub {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    command.stderr(if scrub {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
}

async fn scrub_output_stream(
    mut source: impl AsyncRead + Unpin,
    mut destination: impl AsyncWrite + Unpin,
    scrubber: &ResponseScrubber,
) -> std::io::Result<()> {
    let mut state = StreamingScrubState::new();
    let mut buffer = zeroize::Zeroizing::new([0u8; 8192]);
    let mut write_error = None;
    loop {
        let count = source.read(&mut buffer[..]).await?;
        let output = if count == 0 {
            scrubber.finish_stream(None, std::mem::take(&mut state)).0
        } else {
            scrubber
                .scrub_stream_chunk(None, &mut state, &buffer[..count])
                .0
        };
        // Keep draining after a closed destination so the child cannot deadlock
        // on a full pipe while we wait for its exit.
        if write_error.is_none() {
            if let Err(error) = async {
                destination.write_all(&output).await?;
                destination.flush().await
            }
            .await
            {
                write_error = Some(error);
            }
        }
        if count == 0 {
            return write_error.map_or(Ok(()), Err);
        }
    }
}

async fn wait_with_output(
    forwarder: SignalForwarder,
    child: &mut tokio::process::Child,
    scrubber: Option<&ResponseScrubber>,
) -> Result<std::process::ExitStatus> {
    let Some(scrubber) = scrubber else {
        return Ok(forwarder.wait_for(child).await?);
    };
    let stdout = child.stdout.take().context(OUTPUT_RELAY_FAILED)?;
    let stderr = child.stderr.take().context(OUTPUT_RELAY_FAILED)?;
    let (status, stdout, stderr) = tokio::join!(
        forwarder.wait_for(child),
        scrub_output_stream(stdout, tokio::io::stdout(), scrubber),
        scrub_output_stream(stderr, tokio::io::stderr(), scrubber),
    );
    let status = status?;
    stdout.context(OUTPUT_RELAY_FAILED)?;
    stderr.context(OUTPUT_RELAY_FAILED)?;
    Ok(status)
}

/// Hide the per-session proxy token in printed `*_BASE_URL` lines. The child
/// still receives the full URL; only terminal output is redacted.
fn redact_session_segment(url: &str) -> String {
    const MARKER: &str = "/_phantom/";
    let Some(start) = url.find(MARKER).map(|i| i + MARKER.len()) else {
        return url.to_string();
    };
    let end = url[start..]
        .find('/')
        .map(|i| start + i)
        .unwrap_or(url.len());
    format!("{}<redacted>{}", &url[..start], &url[end..])
}

/// Refuse repository-controlled proxy routing before launch, naming the
/// command that shows which route differs and what Phantom expects.
pub(super) fn validate_routes_for_launch(config: &PhantomConfig) -> Result<()> {
    config.validate_agentic_proxy_routes().context(
        "Refusing unapproved repository-controlled proxy routing. Run `phantom doctor` to see which service in .phantom.toml blocks launch and what to restore; proxied launches run only with Phantom's built-in routes",
    )?;
    Ok(())
}

/// Exit code and message for a child that could not be started, following
/// the shell convention agents already branch on: 127 when the program is not
/// found, 126 when it exists but cannot be executed. argv[0] is never echoed:
/// executable paths can carry credentials, so the fix is described, not the
/// input.
fn spawn_failure(error: &std::io::Error) -> (i32, String) {
    match error.kind() {
        std::io::ErrorKind::NotFound => (
            127,
            "Command not found; the child process never started. Check the spelling of the command after `--`, that it is installed and on PATH (`command -v <name>` checks this), or pass its full path after `--`.".to_string(),
        ),
        std::io::ErrorKind::PermissionDenied => (
            126,
            "The command exists but is not executable; the child process never started. Check its permissions (`ls -l <file>` or `chmod +x <file>`), or run it through its interpreter (for example `phantom exec -- sh <script>`).".to_string(),
        ),
        _ => (
            1,
            format!(
                "Failed to start the command; the child process never started: {}",
                error.kind()
            ),
        ),
    }
}

/// Exit code to propagate for a failed child, plus a note when a signal ended
/// it. A signal death has no exit code; reporting it as 1 hid OOM kills and
/// timeouts, so use the shell convention 128 + signal number instead.
fn child_exit_code(status: &std::process::ExitStatus) -> (i32, Option<String>) {
    if let Some(code) = status.code() {
        return (code, None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            let code = 128 + signal;
            return (
                code,
                Some(format!(
                    "Command was terminated by signal {signal}{}; exiting with {code}",
                    signal_name(signal)
                        .map(|name| format!(" ({name})"))
                        .unwrap_or_default()
                )),
            );
        }
    }
    (1, None)
}

#[cfg(unix)]
fn signal_name(signal: i32) -> Option<&'static str> {
    Some(match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => return None,
    })
}

/// Termination signals phantom catches while the child runs, so phantom
/// outlives the child, forwards the signal to it, and then shuts the proxy
/// down and exits with the child's status.
#[cfg(unix)]
struct SignalForwarder {
    // `None` when phantom inherited the signal as ignored (nohup, a
    // non-interactive `&` job): installing a handler would reset it to the
    // default in the child on exec and let the signal kill it.
    interrupt: Option<tokio::signal::unix::Signal>,
    terminate: Option<tokio::signal::unix::Signal>,
    hangup: Option<tokio::signal::unix::Signal>,
}

#[cfg(unix)]
fn inherited_as_ignored(signal: libc::c_int) -> bool {
    // SAFETY: a null `act` only queries the current disposition.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

#[cfg(unix)]
async fn next_signal(signal: &mut Option<tokio::signal::unix::Signal>) -> Option<()> {
    match signal {
        Some(signal) => signal.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
impl SignalForwarder {
    fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        let catch = |number: libc::c_int, kind: SignalKind| -> std::io::Result<_> {
            if inherited_as_ignored(number) {
                Ok(None)
            } else {
                signal(kind).map(Some)
            }
        };
        Ok(Self {
            interrupt: catch(libc::SIGINT, SignalKind::interrupt())?,
            terminate: catch(libc::SIGTERM, SignalKind::terminate())?,
            hangup: catch(libc::SIGHUP, SignalKind::hangup())?,
        })
    }

    async fn wait_for(
        mut self,
        child: &mut tokio::process::Child,
    ) -> std::io::Result<std::process::ExitStatus> {
        loop {
            let signal = tokio::select! {
                status = child.wait() => return status,
                Some(()) = next_signal(&mut self.interrupt) => libc::SIGINT,
                Some(()) = next_signal(&mut self.terminate) => libc::SIGTERM,
                Some(()) = next_signal(&mut self.hangup) => libc::SIGHUP,
            };
            if signal == libc::SIGINT && foreground_of_terminal() {
                // Ctrl-C at a terminal already reached the child: the tty
                // signals the whole foreground process group. Sending it again
                // would read as a second Ctrl-C to tools that force-quit on one.
                // Limitation: a SIGINT sent by another process (`kill -INT`)
                // while phantom is the terminal's foreground group is not
                // forwarded either; it cannot be told apart from a terminal
                // Ctrl-C here. Phantom then keeps waiting for the child.
                continue;
            }
            // exec does not give the child its own process group, so signal
            // the child itself; tokio has not reaped it while we are here.
            if let Some(pid) = child.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) {
                // SAFETY: kill(2) with a live child pid and a valid signal number.
                unsafe {
                    libc::kill(pid, signal);
                }
            }
        }
    }
}

/// Whether phantom's process group is the foreground group of its
/// controlling terminal, i.e. a terminal-generated SIGINT reached the child
/// too. Checks stdin, stdout and stderr so `cmd | phantom exec ...` at a
/// terminal still counts.
#[cfg(unix)]
fn foreground_of_terminal() -> bool {
    // SAFETY: tcgetpgrp and getpgrp only read process state.
    unsafe {
        [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
            .into_iter()
            .map(|fd| libc::tcgetpgrp(fd))
            .find(|&group| group != -1)
            .is_some_and(|group| group == libc::getpgrp())
    }
}

/// On Windows, Ctrl-C reaches every process attached to the console, the
/// child included. Catch it so phantom does not exit first; keep waiting.
#[cfg(windows)]
struct SignalForwarder {
    ctrl_c: tokio::signal::windows::CtrlC,
}

#[cfg(windows)]
impl SignalForwarder {
    fn install() -> std::io::Result<Self> {
        Ok(Self {
            ctrl_c: tokio::signal::windows::ctrl_c()?,
        })
    }

    async fn wait_for(
        mut self,
        child: &mut tokio::process::Child,
    ) -> std::io::Result<std::process::ExitStatus> {
        loop {
            tokio::select! {
                status = child.wait() => return status,
                Some(()) = self.ctrl_c.recv() => continue,
            }
        }
    }
}

#[cfg(all(test, unix))]
#[path = "exec_github_tests.rs"]
mod github_tests;
#[cfg(all(test, unix))]
#[path = "exec_refs_only_tests.rs"]
mod refs_only_tests;

#[cfg(test)]
#[path = "exec_perf.rs"]
mod perf_tests;

#[cfg(test)]
mod tests {
    fn vars(pairs: &[(&str, &str)]) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    #[test]
    fn launch_plumbing_failures_say_what_ran_and_how_to_retry() {
        let signals = super::SIGNAL_SETUP_FAILED;
        assert!(signals.contains("the command was not started"), "{signals}");
        assert!(signals.contains("`ulimit -n 4096`"), "{signals}");
        assert!(signals.contains("`phantom exec -- <command>`"), "{signals}");
        let relay = super::OUTPUT_RELAY_FAILED;
        assert!(relay.contains("has already finished"), "{relay}");
        assert!(
            relay.contains("`phantom exec -- <command> > out.log 2>&1`"),
            "{relay}"
        );
    }

    #[test]
    fn empty_exec_command_shows_a_runnable_example() {
        let error = super::run(&[], None, None, true, false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("`phantom exec -- npm start`"), "{error}");
    }

    #[test]
    fn launcher_refs_collect_names_and_ignore_ordinary_values() {
        let names = super::launcher_secret_refs(vars(&[
            ("B_KEY", "secret://B_KEY"),
            ("A_KEY", "secret://A_KEY"),
            ("PLAIN", "value"),
            ("URL", "https://example.invalid"),
        ]))
        .unwrap();
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["A_KEY", "B_KEY"]);
    }

    #[test]
    fn launcher_refs_fail_closed_without_echoing_values() {
        for (key, value) in [
            ("K", "secret://"),
            ("K", "secret://not valid"),
            ("K", "secret://OTHER"),
            ("PHANTOM_PROXY_TOKEN", "secret://PHANTOM_PROXY_TOKEN"),
            ("phantom_lower", "secret://phantom_lower"),
        ] {
            let error = super::launcher_secret_refs(vars(&[(key, value)]))
                .unwrap_err()
                .to_string();
            assert!(error.contains(key), "refusal does not name the variable");
            let tail = value.trim_start_matches("secret://");
            if !tail.is_empty() && tail != key {
                assert!(!error.contains(tail), "refusal echoed the reference");
            }
        }
    }

    #[test]
    fn launcher_ref_refusals_say_what_to_set_instead() {
        for (key, value, needle) in [
            ("K", "secret://not valid", "`K=secret://K`"),
            ("K", "secret://OTHER", "`K=secret://K`"),
            (
                "PHANTOM_PROXY_TOKEN",
                "secret://PHANTOM_PROXY_TOKEN",
                "`unset PHANTOM_PROXY_TOKEN`",
            ),
        ] {
            let error = super::launcher_secret_refs(vars(&[(key, value)]))
                .unwrap_err()
                .to_string();
            assert!(error.contains(needle), "{error}");
            assert!(error.contains("child launch stopped"), "{error}");
        }
    }

    #[tokio::test]
    async fn output_relay_scrubs_bytewise_and_flushes_incomplete_prefix_at_eof() {
        let fake = format!("FAKE-{}-value", "managed".repeat(5));
        let scrubber = ResponseScrubber::from_named_map(&HashMap::from([(
            "FAKE_KEY".to_string(),
            fake.clone(),
        )]));
        let input = [b"before:".as_slice(), fake.as_bytes(), b":after\xffsk-"].concat();
        let (mut sender, reader) = tokio::io::duplex(1);
        let mut output = Vec::new();
        let (sent, relayed) = tokio::join!(
            async {
                for byte in input {
                    sender.write_all(&[byte]).await?;
                }
                sender.shutdown().await
            },
            scrub_output_stream(reader, &mut output, &scrubber),
        );
        assert!(sent.is_ok());
        assert!(relayed.is_ok());
        assert!(!output
            .windows(fake.len())
            .any(|bytes| bytes == fake.as_bytes()));
        assert!(output.starts_with(b"before:[REDACTED:"));
        assert!(output.ends_with(b":after\xffsk-"));
    }

    #[tokio::test]
    async fn output_relay_drains_child_after_destination_closes() {
        let scrubber = ResponseScrubber::from_named_map(&HashMap::new());
        let (mut sender, reader) = tokio::io::duplex(64);
        let (writer, closed) = tokio::io::duplex(1);
        drop(closed);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                async {
                    sender.write_all(&vec![b'.'; 32 * 1024]).await?;
                    sender.shutdown().await
                },
                scrub_output_stream(reader, writer, &scrubber),
            )
        })
        .await
        .expect("relay must keep draining the child");
        assert!(result.0.is_ok());
        assert!(result.1.is_err());
    }

    /// A SIGTERM delivered to phantom while the child runs used to kill
    /// phantom by default and orphan the child. The forwarder now catches it,
    /// passes it to the child, and returns the child's own exit status.
    #[cfg(unix)]
    #[test]
    fn sigterm_to_phantom_reaches_the_child_and_its_status_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let marker = dir.path().join("child-saw-term");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let forwarder = super::SignalForwarder::install().unwrap();
            let mut child = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(r#"trap 'echo term > "$MARKER"; exit 42' TERM; : > "$READY"; while :; do sleep 0.05; done"#)
                .env("READY", &ready)
                .env("MARKER", &marker)
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !ready.exists() {
                assert!(std::time::Instant::now() < deadline, "child never started");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            // SAFETY: signal this test process, which the forwarder handles.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGTERM);
            }
            let status = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                forwarder.wait_for(&mut child),
            )
            .await
            .expect("phantom waited for the child")
            .unwrap();
            assert_eq!(status.code(), Some(42));
            assert!(marker.exists(), "the child did not receive SIGTERM");
        });
    }

    #[cfg(unix)]
    #[test]
    fn child_exit_code_reports_code_or_128_plus_signal() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            super::child_exit_code(&std::process::ExitStatus::from_raw(3 << 8)).0,
            3
        );
        assert_eq!(
            super::child_exit_code(&std::process::ExitStatus::from_raw(libc::SIGTERM)).0,
            143
        );
        assert_eq!(
            super::child_exit_code(&std::process::ExitStatus::from_raw(libc::SIGKILL)).0,
            137
        );
    }

    #[test]
    fn session_variable_list_is_sorted_and_unique() {
        let names = ["OPENAI_API_KEY", "DATABASE_URL", "OPENAI_API_KEY"].map(String::from);
        assert_eq!(
            session_variable_list(names.iter()),
            "DATABASE_URL,OPENAI_API_KEY"
        );
        assert_eq!(session_variable_list(std::iter::empty()), "");
    }

    #[test]
    fn session_variable_list_leaves_out_unrouted_names() {
        let mut registry = ServiceRegistry::new();
        registry.add_route(phantom_proxy::ServiceRoute {
            name: "openai".to_string(),
            target_base: "https://api.openai.com".to_string(),
            secret_key: "OPENAI_API_KEY".to_string(),
            header: "Authorization".to_string(),
            header_format: "Bearer {secret}".to_string(),
            credential_profile: phantom_proxy::CredentialProfile::Standard,
            sdk_base_path: None,
        });
        let keys = ["OPENAI_API_KEY", "LEGACY_SERVICE_KEY"].map(String::from);
        let unrouted = unrouted_session_keys(&registry, keys.iter());
        assert_eq!(unrouted, ["LEGACY_SERVICE_KEY"]);
        assert_eq!(
            routed_session_variable_list(keys.iter(), &unrouted),
            "OPENAI_API_KEY"
        );
    }

    #[test]
    fn altered_route_refusal_points_at_doctor() {
        let mut config = PhantomConfig::new_with_defaults("route-test".to_string());
        let service = config
            .services
            .get_mut("openai")
            .expect("built-in openai route");
        service.pattern = Some("api.openai.com.example".to_string());

        let error = format!(
            "{:#}",
            super::validate_routes_for_launch(&config).unwrap_err()
        );

        assert!(error.contains("phantom doctor"), "{error}");
        assert!(error.contains("`openai`"), "{error}");
    }

    /// Pins the exec/start split for custom routes (docs/litellm.md): the
    /// `.phantom.toml` route from the LiteLLM upstream example is refused by
    /// exec's launch check, while the registry `phantom start` builds from the
    /// same config still serves it.
    #[test]
    fn custom_litellm_route_is_refused_by_exec_but_built_for_start() {
        let mut config = PhantomConfig::new_with_defaults("route-test".to_string());
        config.services.insert(
            "litellm".to_string(),
            phantom_core::config::ServiceConfig {
                secret_key: "LITELLM_API_KEY".to_string(),
                pattern: Some("litellm.example.internal".to_string()),
                header: Some("x-litellm-api-key".to_string()),
                header_format: Some("Bearer {secret}".to_string()),
                secret_type: "api_key".to_string(),
            },
        );

        let error = format!(
            "{:#}",
            super::validate_routes_for_launch(&config)
                .expect_err("exec must refuse a custom route")
        );
        assert!(error.contains("`litellm`"), "{error}");
        assert!(error.contains("built-in routes"), "{error}");

        let registry = phantom_proxy::ServiceRegistry::from_config(&config.services);
        let (route, _) = registry
            .match_route("/litellm")
            .expect("phantom start builds the custom route");
        assert_eq!(route.header, "x-litellm-api-key");
    }

    #[test]
    fn spawn_failure_uses_shell_exit_codes_and_names_the_fix() {
        let (code, message) =
            super::spawn_failure(&std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(code, 127);
        assert!(message.contains("Command not found"), "{message}");
        assert!(message.contains("command -v <name>"), "{message}");
        assert!(message.contains("PATH"), "{message}");

        let (code, message) =
            super::spawn_failure(&std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(code, 126);
        assert!(message.contains("not executable"), "{message}");
        assert!(message.contains("chmod +x"), "{message}");
    }

    #[test]
    fn spawn_failure_does_not_echo_custom_error_details() {
        let detail = "synthetic-private-error-detail";
        let (code, message) = super::spawn_failure(&std::io::Error::other(detail));
        assert_eq!(code, 1);
        assert!(
            !message.contains(detail),
            "spawn error disclosed private details"
        );
        assert!(message.contains("Failed to start"));
    }

    #[cfg(unix)]
    #[test]
    fn child_killed_by_signal_exits_128_plus_signal_with_a_note() {
        use std::os::unix::process::ExitStatusExt;

        let killed = std::process::ExitStatus::from_raw(9);
        let (code, note) = super::child_exit_code(&killed);
        assert_eq!(code, 137);
        let note = note.expect("signal death must be reported");
        assert!(note.contains("signal 9 (SIGKILL)"), "{note}");

        let exited = std::process::ExitStatus::from_raw(3 << 8);
        assert_eq!(super::child_exit_code(&exited), (3, None));
    }

    #[test]
    fn printed_base_url_hides_session_token() {
        let token = "ab".repeat(32);
        let url = format!("http://127.0.0.1:43179/openai/_phantom/{token}/");
        let shown = redact_session_segment(&url);
        assert_eq!(shown, "http://127.0.0.1:43179/openai/_phantom/<redacted>/");
        assert!(!shown.contains(&token));
        assert_eq!(
            redact_session_segment("http://127.0.0.1:1/openai"),
            "http://127.0.0.1:1/openai"
        );
    }

    use super::*;
    use phantom_core::error::{PhantomError, Result as PhantomResult};
    use zeroize::Zeroizing;

    enum BatchVault {
        Batch,
        Entry,
        Incomplete,
        LegacyEntry,
    }
    struct MissingVault;

    impl phantom_vault::VaultBackend for BatchVault {
        fn store(&self, _name: &str, _value: &str) -> PhantomResult<()> {
            Ok(())
        }

        fn retrieve(&self, name: &str) -> PhantomResult<Zeroizing<String>> {
            assert!(
                matches!(self, Self::LegacyEntry),
                "unexpected individual read"
            );
            assert_eq!(name, "FIRST");
            Ok(Zeroizing::new("legacy fixture".into()))
        }

        fn retrieve_many_for_injection(
            &self,
            names: &[&str],
        ) -> PhantomResult<Vec<PhantomResult<Zeroizing<String>>>> {
            assert_eq!(names, ["default/FIRST", "default/SECOND"]);
            let failure =
                PhantomError::VaultError("injected session credential read failure".into());
            match self {
                Self::Batch => Err(failure),
                Self::Entry => Ok(vec![Ok(Zeroizing::default()), Err(failure)]),
                Self::Incomplete => Ok(vec![Ok(Zeroizing::default())]),
                Self::LegacyEntry => Ok(vec![
                    Err(PhantomError::SecretNotFound(names[0].into())),
                    Ok(Zeroizing::new("namespaced fixture".into())),
                ]),
            }
        }

        fn delete(&self, _name: &str) -> PhantomResult<()> {
            Ok(())
        }

        fn list(&self) -> PhantomResult<Vec<String>> {
            Ok(Vec::new())
        }

        fn backend_name(&self) -> &str {
            "batch-fixture"
        }
    }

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
    fn exec_propagates_vault_read_errors_before_starting_a_session() {
        for (vault, expected) in [
            (BatchVault::Batch, "Failed to read session secrets"),
            (
                BatchVault::Entry,
                "Failed to read namespaced session secret 'default/SECOND'",
            ),
            (BatchVault::Incomplete, "Incomplete vault response"),
        ] {
            let Err(error) =
                retrieve_exec_secrets(&vault, "exec-fixture", DEFAULT_ENV, &["FIRST", "SECOND"])
            else {
                panic!("an incomplete or failed batch must stop child launch");
            };
            assert!(error.to_string().contains(expected));
            if !matches!(vault, BatchVault::Incomplete) {
                assert!(format!("{error:#}").contains("injected session credential read failure"));
            }
        }
    }

    #[test]
    fn exec_keeps_batch_order_when_only_one_key_needs_legacy_lookup() {
        let values = retrieve_exec_secrets(
            &BatchVault::LegacyEntry,
            "exec-fixture",
            DEFAULT_ENV,
            &["FIRST", "SECOND"],
        )
        .unwrap();
        assert_eq!(values.len(), 2);
        assert!(values[0].as_str() == "legacy fixture");
        assert!(values[1].as_str() == "namespaced fixture");
    }

    #[test]
    fn exec_names_protected_keys_that_no_route_delivers() {
        use phantom_core::config::ExecDelivery;
        let mut config = PhantomConfig::new_with_defaults("a".repeat(64));
        config.phantom.secrets.insert(
            "STRIPE_SECRET_KEY".to_string(),
            toml::from_str(
                "[rotation_provider]\nprovider = \"stripe\"\napi_key_env = \"STRIPE_ROTATION_API_KEY\"\n",
            )
            .unwrap(),
        );
        // A rotation credential that also has a built-in route: exec still
        // never hands it to the child, so `phantom why` must not say proxied.
        config.phantom.secrets.insert(
            "CLAUDE_KEY".to_string(),
            toml::from_str(
                "[rotation_provider]\nprovider = \"anthropic\"\napi_key_env = \"ANTHROPIC_API_KEY\"\n",
            )
            .unwrap(),
        );
        config.sync.push(
            toml::from_str(
                "platform = \"vercel\"\ntoken_env = \"VERCEL_TOKEN\"\nproject_id = \"p\"\n",
            )
            .unwrap(),
        );
        let registry = ServiceRegistry::from_config(&config.services);
        let protected: HashSet<String> = [
            "OPENAI_API_KEY",
            "NEXTAUTH_SECRET",
            "GROQ_API_KEY",
            "ANTHROPIC_API_KEY",
            "STRIPE_ROTATION_API_KEY",
            "VERCEL_TOKEN",
            "DATABASE_URL",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let (_, never_reintroduce) = child_environment_policy(&config, &protected);
        // Exec hands the child a session token for every other protected key.
        // Plain `assert!`s: nothing here formats key names into output.
        let handed: Vec<&String> = protected
            .iter()
            .filter(|name| !never_reintroduce.contains(*name))
            .collect();
        assert!(
            unrouted_session_keys(&registry, handed.iter().copied())
                == ["GROQ_API_KEY", "NEXTAUTH_SECRET"]
        );
        for name in &protected {
            let delivery = config.exec_delivery_for_key(name);
            // Exec warns about exactly the keys `phantom why` calls no_route.
            let warned = !never_reintroduce.contains(name)
                && unrouted_session_keys(&registry, [name]).len() == 1;
            assert!(warned == (delivery == ExecDelivery::NoRoute));
            // Exec never hands the child exactly the keys `phantom why`
            // reports as withheld or as connection strings it refuses.
            assert!(
                never_reintroduce.contains(name)
                    == matches!(
                        delivery,
                        ExecDelivery::Withheld | ExecDelivery::ConnectionStringRefused { .. }
                    )
            );
        }
    }

    #[test]
    fn exec_rejects_a_missing_protected_vault_entry() {
        let error = retrieve_exec_secrets(&MissingVault, "exec-fixture", DEFAULT_ENV, &["API_KEY"])
            .unwrap_err()
            .to_string();

        assert!(error.contains("has no vault entry"));
        assert!(error.contains("refusing to launch the child"));
        assert!(error.contains("`phantom add API_KEY`"), "{error}");
    }

    /// `phantom add` stores the default environment only, so another
    /// environment's refusal must not send the user there.
    #[test]
    fn exec_missing_entry_outside_the_default_env_has_no_add_hint() {
        let error = retrieve_exec_secrets(&MissingVault, "exec-fixture", "staging", &["API_KEY"])
            .unwrap_err()
            .to_string();

        assert!(error.contains("for environment 'staging'"), "{error}");
        assert!(!error.contains("phantom add"), "{error}");
    }

    /// With the secrets in an encrypted-file vault this process cannot open,
    /// exec said the protected key "has no vault entry". It still refuses,
    /// and now names the locked vault and the unlock step.
    #[cfg(unix)]
    #[test]
    fn exec_names_a_locked_file_vault_instead_of_a_missing_entry() {
        let project =
            crate::util::test_seam::LockedProject::new(crate::util::test_seam::empty_keychain);
        let error = retrieve_exec_secrets(
            &MissingVault,
            &project.project_id,
            DEFAULT_ENV,
            &["API_KEY"],
        )
        .unwrap_err()
        .to_string();

        assert!(error.starts_with("Vault locked:"), "{error}");
        assert!(error.contains("refusing to launch the child"), "{error}");
        assert!(error.contains("PHANTOM_VAULT_PASSPHRASE"), "{error}");
        assert!(!error.contains("has no vault entry"), "{error}");
    }

    /// With the secrets in an encrypted-file vault this process cannot open
    /// and an empty OS keychain, exec read "no protected vault state", so a
    /// token-free managed dotenv launched the child directly instead of being
    /// refused as an unprotected direct launch.
    #[cfg(unix)]
    #[test]
    fn exec_refuses_a_direct_launch_beside_a_locked_file_vault() {
        let project =
            crate::util::test_seam::LockedProject::new(crate::util::test_seam::empty_keychain);
        std::fs::write(project.dir.join(".env"), "PUBLIC=yes\n").unwrap();
        let config = PhantomConfig::load(&project.dir.join(".phantom.toml")).unwrap();
        let vault = crate::util::open_vault(&project.project_id).unwrap();
        let outcome = launch_vault_names(vault.as_ref(), &project.project_id).and_then(|names| {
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
    fn child_command_removes_vault_passphrase_and_protected_ambient_values() {
        let protected = HashSet::from(["API_KEY".to_string(), "DATABASE_URL".to_string()]);
        let mut config = PhantomConfig::new_with_defaults("a".repeat(64));
        let override_config = phantom_core::config::SecretOverride {
            rotation_provider: Some(phantom_core::rotation_provider::RotationProviderConfig {
                provider: "stripe".to_string(),
                api_key_env: Some("ROTATION_ADMIN_TOKEN".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        config
            .phantom
            .secrets
            .insert("API_KEY".to_string(), override_config);
        config.sync.push(phantom_core::sync::SyncTarget {
            platform: phantom_core::sync::Platform::Vercel,
            token_env: "DEPLOY_TOKEN".to_string(),
            project_id: "project".to_string(),
            targets: vec![],
            service_id: None,
            environment_id: None,
            only: vec![],
        });
        let (scrub, never) = child_environment_policy(&config, &protected);
        let command = sanitized_child_command("phantom-child", &[], &scrub);
        let explicit: HashMap<String, Option<String>> = command
            .as_std()
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();

        assert_eq!(explicit.get(VAULT_PASSPHRASE_ENV), Some(&None));
        assert_eq!(explicit.get("API_KEY"), Some(&None));
        assert_eq!(explicit.get("DATABASE_URL"), Some(&None));
        for name in [
            "PHANTOM_PROXY_TOKEN",
            "PHANTOM_PROXY_PORT",
            "PHANTOM_SESSION_KEYS",
            "OPENAI_BASE_URL",
            "OPENAI_API_KEY",
            "ROTATION_ADMIN_TOKEN",
            "DEPLOY_TOKEN",
        ] {
            assert_eq!(explicit.get(name), Some(&None), "{name} was not scrubbed");
        }
        assert!(never.contains("DATABASE_URL"));
        assert!(never.contains("ROTATION_ADMIN_TOKEN"));
        assert!(never.contains("DEPLOY_TOKEN"));
    }
}
