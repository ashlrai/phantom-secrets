use super::*;
use phantom_core::clock::now_unix;

#[derive(Debug, serde::Serialize)]
struct CliProviderStages {
    provider_issued: bool,
    vault_committed: &'static str,
    token_remapped: bool,
    metadata_committed: bool,
    old_cleanup_attempted: bool,
    old_cleanup_succeeded: bool,
    cleanup_semantics: phantom_core::rotation_provider::CleanupSemantics,
    cleanup_outcome: Option<phantom_core::rotation_provider::CleanupOutcome>,
}

impl Default for CliProviderStages {
    fn default() -> Self {
        Self {
            provider_issued: false,
            vault_committed: "false",
            token_remapped: false,
            metadata_committed: false,
            old_cleanup_attempted: false,
            old_cleanup_succeeded: false,
            cleanup_semantics: phantom_core::rotation_provider::CleanupSemantics::NotApplicable,
            cleanup_outcome: None,
        }
    }
}

fn cli_provider_partial_error(
    name: &str,
    stage: &str,
    _error: impl std::fmt::Display,
    stages: &CliProviderStages,
) -> anyhow::Error {
    let receipt = serde_json::to_string(stages).unwrap_or_else(|_| "receipt_unavailable".into());
    anyhow::anyhow!(
        "Provider rotation for '{name}' partially succeeded: {stage} failed. stage_receipt: {receipt}. Local and provider state may now differ. Do not retry automatically; reconcile provider, vault, token, metadata, and cleanup state first. Backend diagnostic withheld because it may contain credential material."
    )
}

fn persist_cli_provider_value(
    vault: &dyn VaultBackend,
    name: &str,
    before: Option<&zeroize::Zeroizing<String>>,
    issued: &str,
    stages: &mut CliProviderStages,
) -> Result<()> {
    match vault.compare_and_swap(name, before.map(|value| value.as_str()), Some(issued)) {
        Ok(true) => {}
        Ok(false) => {
            return Err(cli_provider_partial_error(
                name,
                "vault exact-before persistence",
                "destination changed concurrently",
                stages,
            ))
        }
        Err(error) => {
            stages.vault_committed = "unknown";
            return Err(cli_provider_partial_error(
                name,
                "vault persistence",
                error,
                stages,
            ));
        }
    }
    verify_cli_provider_value(
        vault,
        name,
        issued,
        "vault persistence verification",
        stages,
    )?;
    stages.vault_committed = "true";
    Ok(())
}

fn verify_cli_provider_value(
    vault: &dyn VaultBackend,
    name: &str,
    issued: &str,
    stage: &str,
    stages: &mut CliProviderStages,
) -> Result<()> {
    match vault.retrieve(name) {
        Ok(value) if value.as_str() == issued => Ok(()),
        Ok(_) => {
            stages.vault_committed = "false";
            Err(cli_provider_partial_error(
                name,
                stage,
                "vault no longer contains the provider-issued credential",
                stages,
            ))
        }
        Err(error) => {
            stages.vault_committed = "unknown";
            Err(cli_provider_partial_error(name, stage, error, stages))
        }
    }
}

pub(super) fn read_expiry_metadata(vault: &dyn VaultBackend, name: &str) -> Result<Option<u64>> {
    Ok(vault
        .get_metadata(name)
        .with_context(|| format!("Failed to read rotation metadata for '{name}'"))?
        .and_then(|metadata| metadata.expires_at))
}

pub(super) fn persist_provider_rotation_metadata(
    vault: &dyn VaultBackend,
    name: &str,
    expires_override: Option<u64>,
) -> Result<Option<u64>> {
    vault
        .record_provider_rotation(name, expires_override)
        .with_context(|| {
            format!(
                "Provider issued and Phantom stored a new credential for '{name}', but rotation metadata could not be persisted; provider cleanup and deployment sync were not attempted"
            )
        })
}

/// Format a Unix timestamp as an ISO-8601 UTC string for display.
fn chrono_iso(secs: u64) -> String {
    phantom_core::analytics::unix_to_iso8601(secs)
}

/// Reject the legacy shadow-candidate path.
///
/// It generated only a local `phm_cand_` placeholder, not a provider-issued
/// credential, so neither staging nor later promotion was a real rotation.
pub fn run_shadow(_name: &str) -> Result<String> {
    anyhow::bail!(
        "--shadow is deprecated and disabled: Phantom's legacy implementation generated a local phm_cand_ placeholder, not a provider credential. No candidate was created or stored. Automated live provider issuance is also disabled; rotate at the provider and store the replacement from a trusted terminal."
    )
}

/// Reject legacy candidate validation and promotion without reading or writing
/// the vault. `promote` is retained only for call-site compatibility.
pub fn run_validate_promote(_name: &str, _promote: bool) -> Result<()> {
    anyhow::bail!(
        "--promote is deprecated and disabled: legacy shadow candidates were local phm_cand_ placeholders, not provider-issued credentials. No credential or metadata was changed. Automated live provider issuance is also disabled; rotate at the provider and store the replacement from a trusted terminal."
    )
}

/// Rotate a single named secret using a vendor-specific rotation provider.
///
/// Called by `phantom rotate --name <KEY> [--provider <PROVIDER>]`. Shipped
/// builds hard-deny every automated live issuance mode before bootstrap access
/// or provider I/O. Exact unit-test mocks exercise the local transaction only.
///
/// When `provider` is `None` the provider is resolved from the secret's
/// `[phantom.secrets.<KEY>.rotation_provider]` block in `.phantom.toml`.
/// The bootstrap credential named by `api_key_env` is sourced from the
/// process environment first, then from the vault under the same name -
/// it is never echoed.
///
/// The locked CAS/remap/metadata/cleanup transaction remains as tested
/// scaffolding for future provider-specific recovery contracts; it is not a
/// claim of current production issuance capability.
pub fn run_with_provider(
    provider: Option<&str>,
    name: &str,
    sync_after: bool,
    json_output: bool,
) -> Result<()> {
    use phantom_core::rotation_provider::{
        auto_sync_rotation_with_bootstrap, default_rotation_providers,
    };

    let reviewed_project_root = crate::util::project_dir()?
        .canonicalize()
        .context("Failed to resolve canonical project root for provider rotation")?;
    let reviewed_project = TrustedAnchor::open(&reviewed_project_root)
        .context("Failed to retain project root before provider rotation")?;
    let reviewed_local_project_id = PhantomConfig::project_id_from_path(&reviewed_project_root);
    let config_path = reviewed_project_root.join(".phantom.toml");
    let reviewed_config_target = reviewed_project
        .target(".phantom.toml")
        .context("Failed to retain .phantom.toml for provider rotation")?;
    let reviewed_config = reviewed_config_target.read_regular()?.ok_or_else(|| {
        anyhow::anyhow!(
            "No .phantom.toml found. Run {} first.",
            "phantom init".cyan().bold()
        )
    })?;
    let config = PhantomConfig::load_from_bytes(&config_path, reviewed_config.bytes())
        .context("Failed to load .phantom.toml")?;
    if config.local_project_id() != reviewed_local_project_id {
        anyhow::bail!(
            "Reviewed config did not bind to the canonical local project identity; no provider or project payload was used."
        );
    }
    crate::commands::add::validate_managed_dotenv_preflight(&reviewed_project_root, &config)
        .context(
            "Managed dotenv is malformed; provider rotation stopped before vault access, credential access, or network I/O",
        )?;
    // Vault construction may take PROCESS_ENV_LOCK, so it must complete before
    // the project transaction lock is acquired.
    let vault = crate::util::open_vault(&reviewed_local_project_id)
        .context("Failed to initialize vault")?;
    let transaction_lock = acquire_reviewed_project_lock(
        &reviewed_project_root,
        &reviewed_project,
        || {},
        "provider rotation",
    )?;
    let config_target = transaction_lock
        .target(&config_path)
        .context("Failed to retain .phantom.toml for provider rotation")?;
    let retained_config = config_target.read_regular()?.ok_or_else(|| {
        anyhow::anyhow!(
            "No .phantom.toml found. Run {} first.",
            "phantom init".cyan().bold()
        )
    })?;
    if retained_config.identity() != reviewed_config.identity()
        || retained_config.bytes() != reviewed_config.bytes()
        || retained_config.permissions() != reviewed_config.permissions()
    {
        anyhow::bail!(
            "Project config changed while opening the provider-rotation vault; no provider or project payload was used."
        );
    }
    let vault_names = vault.list().context("Failed to list secrets")?;
    let env_path = resolve_managed_dotenv_path(
        &transaction_lock,
        &reviewed_project_root,
        &config,
        &vault_names,
    )?;
    validate_managed_dotenv_for_mutation(&transaction_lock, &env_path).context(
        "Managed dotenv is malformed; provider rotation stopped before credential access or network I/O",
    )?;

    // Resolve provider config from .phantom.toml.
    let provider_config = config
        .phantom
        .secrets
        .get(name)
        .and_then(|ov| ov.rotation_provider.as_ref());

    // GitHub App installation tokens are minted fresh from the App PEM, so a
    // github-provider target that does not exist yet is legal - the mint
    // creates it. Every other provider still requires an existing value to
    // rotate.
    let is_github_grant = provider_config
        .map(|cfg| cfg.provider.eq_ignore_ascii_case("github"))
        .unwrap_or(false);
    if !vault
        .exists(name)
        .with_context(|| format!("Failed to check if '{name}' exists in vault"))?
    {
        // Beside a locked encrypted-file vault the name is most likely in
        // that file: name the unlock step instead of "not found", and do not
        // let a GitHub grant mint a successor into the OS keychain beside it.
        let locked =
            crate::util::locked_vault_notice(vault.as_ref(), &reviewed_local_project_id).is_some();
        if !is_github_grant || locked {
            return Err(crate::util::missing_secret_error(
                vault.as_ref(),
                &reviewed_local_project_id,
                name,
                format!("Secret '{name}' not found in vault."),
            ));
        }
    }

    // Determine the effective provider: explicit --provider flag, else the
    // provider named in the secret's rotation_provider config block.
    let effective_provider: String = match (provider, provider_config) {
        (Some(requested), Some(cfg)) => {
            if cfg.provider != requested {
                anyhow::bail!(
                    "Secret '{}' is configured for provider '{}' but '{}' was requested.\n\
                     Update [phantom.secrets.{}.rotation_provider] in .phantom.toml.",
                    name,
                    cfg.provider,
                    requested,
                    name
                );
            }
            requested.to_string()
        }
        (requested, None) => {
            // No config in .phantom.toml - inform the user how to add it.
            anyhow::bail!(
                "No rotation_provider configured for secret '{}'.\n\
                 Add the following to .phantom.toml:\n\n\
                 [phantom.secrets.{}.rotation_provider]\n\
                 provider = \"{}\"\n\
                 api_key_env = \"<ENV_VAR_OR_VAULT_NAME_HOLDING_ROTATION_CREDENTIAL>\"",
                name,
                name,
                requested.unwrap_or("stripe")
            );
        }
        (None, Some(cfg)) => {
            if !json_output {
                println!(
                    "{} Using provider {} from .phantom.toml",
                    "->".blue().bold(),
                    cfg.provider.cyan().bold()
                );
            }
            cfg.provider.clone()
        }
    };

    if effective_provider.eq_ignore_ascii_case("stripe")
        && provider_config
            .and_then(|cfg| cfg.api_key_env.as_deref())
            .map(|name| name.to_ascii_uppercase().ends_with("REFRESH_TOKEN"))
            .unwrap_or(false)
    {
        anyhow::bail!(
            "Stripe OAuth refresh rotation is disabled before credential access or provider issuance: Stripe invalidates the current refresh token during exchange, before Phantom can durably verify the successor. A durable verified recovery escrow channel is required. Do not retry automatically."
        );
    }
    if effective_provider.eq_ignore_ascii_case("supabase-management")
        && provider_config.is_some_and(|cfg| cfg.account_id.is_none())
    {
        anyhow::bail!(
            "Supabase management refresh-token rotation is disabled before credential access or provider issuance: the refresh exchange invalidates the current token before Phantom can durably verify its successor. A durable verified recovery escrow channel is required. Keep the vaulted enrollment material and obtain fresh operator consent when it expires. Do not retry automatically."
        );
    }
    if !phantom_core::rotation_provider::unit_test_mock_issuance_enabled() {
        anyhow::bail!(
            "Automated live provider issuance for '{}' is disabled before credential access or network I/O. Phantom requires a durable value-free provider recovery handle and verified abort path before it can safely persist a successor locally. Rotate at the provider, then store the replacement interactively. Unit-test mock providers are not production capability evidence. Do not retry automatically.",
            effective_provider
        );
    }

    // Source the bootstrap credential: environment variable first, then the
    // vault under the same name. The value is zeroized after the call and is
    // never printed.
    let mut bootstrap = if let Some(env_name) = provider_config
        .and_then(|cfg| cfg.api_key_env.as_deref())
        .filter(|env_name| std::env::var(env_name).is_err())
    {
        Some(vault.retrieve(env_name).with_context(|| {
            format!("Failed to retrieve rotation bootstrap credential '{env_name}'")
        })?)
    } else {
        None
    };

    // GitHub App grants vault the PEM (never a ready JWT) under api_key_env.
    // Mint the short-lived RS256 App JWT in-process from that PEM immediately
    // before rotation: it is never an env var, never on disk, and is zeroized
    // on drop; the PEM's only destination is GitHub. A non-PEM value (a mock
    // prefix, or a pre-minted JWT) passes through untouched.
    if effective_provider.eq_ignore_ascii_case("github") {
        if let Some(pem) = bootstrap.as_ref() {
            if pem.as_str().trim_start().starts_with("-----BEGIN") {
                let client_id = vault
                    .retrieve(phantom_core::issuance::github_app::GITHUB_APP_CLIENT_ID_NAME)
                    .context("Failed to retrieve GitHub App client ID")?;
                bootstrap = Some(
                    phantom_core::issuance::mint_app_jwt(pem, &client_id)
                        .context("Failed to mint GitHub App bootstrap JWT")?,
                );
            }
        }
    }

    let providers = default_rotation_providers();

    // Capture the outgoing value BEFORE overwriting it: providers that revoke
    // the old credential at the vendor (Vercel) do so only after the new value
    // is durably stored, authenticating with the old value itself. This read
    // deliberately skips the lifecycle gates: rotating is the remedy their
    // refusals name, and the value only reaches the exact-before vault write
    // and the provider that issued it.
    let old_value = match vault.retrieve(name) {
        Ok(value) => Some(value),
        Err(phantom_core::error::PhantomError::SecretNotFound(_)) if is_github_grant => None,
        Err(error) => {
            return Err(error).with_context(|| {
                format!("Failed to snapshot the outgoing credential for '{name}'")
            });
        }
    };

    let config_at_provider_edge = config_target.read_regular()?;
    if config_at_provider_edge.as_ref().is_none_or(|current| {
        current.identity() != reviewed_config.identity()
            || current.bytes() != reviewed_config.bytes()
            || current.permissions() != reviewed_config.permissions()
    }) {
        anyhow::bail!(
            ".phantom.toml changed after provider rotation was planned; no provider call was made"
        );
    }
    validate_managed_dotenv_for_mutation(&transaction_lock, &env_path)
        .context("Managed dotenv became malformed; no provider call was made")?;

    let new_value = auto_sync_rotation_with_bootstrap(name, provider_config, &providers, bootstrap)
        .map_err(|e| {
        anyhow::anyhow!(
            "Provider rotation failed for '{name}': {e}. Fix that cause, then run `phantom rotate {name}` again."
        )
    })?;

    match new_value {
        Some(secret) => {
            let mut stages = CliProviderStages {
                provider_issued: true,
                ..CliProviderStages::default()
            };
            persist_cli_provider_value(
                vault.as_ref(),
                name,
                old_value.as_ref(),
                secret.as_str(),
                &mut stages,
            )?;

            phantom_core::audit::log("vault.rotation.provider.stored", Some(name));

            // Refresh the phm_ token for this secret in .env so the old
            // token cannot resolve to the new credential.
            remap_phantom_tokens_locked(&transaction_lock, &env_path, &[name.to_string()])
                .map_err(|error| {
                    cli_provider_partial_error(name, "Phantom token remap", error, &stages)
                })?;
            let env_token_refreshed = true;
            stages.token_remapped = true;

            // Persist rotation metadata (rotated_at + recomputed expires_at).
            // GitHub App installation tokens expire after 1 hour, so stamp the
            // real short TTL instead of leaving a dead token looking fresh.
            let expires_override = if effective_provider.eq_ignore_ascii_case("github") {
                Some(
                    now_unix()
                        + phantom_core::rotation_provider::GITHUB_INSTALLATION_TOKEN_TTL_SECS,
                )
            } else {
                None
            };
            verify_cli_provider_value(
                vault.as_ref(),
                name,
                secret.as_str(),
                "pre-metadata vault verification",
                &mut stages,
            )?;
            let expires_at =
                persist_provider_rotation_metadata(vault.as_ref(), name, expires_override)
                    .map_err(|error| {
                        cli_provider_partial_error(name, "rotation metadata commit", error, &stages)
                    })?;
            stages.metadata_committed = true;

            // Only providers that declare a real cleanup effect are invoked.
            // Default no-op providers report not_applicable and are never
            // represented as an attempted or successful revocation.
            if let (Some(provider), Some(cfg)) = (
                providers
                    .iter()
                    .find(|p| p.name().eq_ignore_ascii_case(&effective_provider)),
                provider_config,
            ) {
                let semantics = provider.cleanup_semantics(cfg);
                stages.cleanup_semantics = semantics;
                if semantics
                    == phantom_core::rotation_provider::CleanupSemantics::RevokePriorCredential
                {
                    verify_cli_provider_value(
                        vault.as_ref(),
                        name,
                        secret.as_str(),
                        "pre-cleanup vault verification",
                        &mut stages,
                    )?;
                    stages.old_cleanup_attempted = true;
                    let outcome = provider
                        .post_store_cleanup(name, cfg, old_value.as_ref())
                        .map_err(|error| {
                            cli_provider_partial_error(
                                name,
                                "prior-credential cleanup",
                                error,
                                &stages,
                            )
                        })?;
                    stages.cleanup_outcome = Some(outcome);
                    stages.old_cleanup_succeeded =
                        outcome == phantom_core::rotation_provider::CleanupOutcome::Succeeded;
                    verify_cli_provider_value(
                        vault.as_ref(),
                        name,
                        secret.as_str(),
                        "post-cleanup vault verification",
                        &mut stages,
                    )?;
                } else {
                    stages.cleanup_outcome =
                        Some(phantom_core::rotation_provider::CleanupOutcome::NotApplicable);
                }
            }

            if json_output {
                let obj = serde_json::json!({
                    "secret": name,
                    "provider": effective_provider,
                    "status": "rotated",
                    "vendor_rotated": true,
                    "stored_in_vault": true,
                    "env_token_refreshed": env_token_refreshed,
                    "expires_at": expires_at,
                    "value_printed": false,
                    "stage_receipt": stages,
                });
                println!("{}", serde_json::to_string_pretty(&obj)?);
            } else {
                println!(
                    "{} Provider rotation succeeded for {} via {}.",
                    "ok".green().bold(),
                    name.bold(),
                    effective_provider.cyan()
                );
                println!("   The new credential has been stored in the vault.");
                if env_token_refreshed {
                    println!("   The phm_ token for {name} in .env was refreshed.");
                }
                if let Some(ts) = expires_at {
                    println!("   Expires at: {}", chrono_iso(ts));
                }
                match stages.cleanup_outcome {
                    Some(phantom_core::rotation_provider::CleanupOutcome::Succeeded) => {
                        println!("   The prior provider credential was revoked.");
                    }
                    Some(
                        phantom_core::rotation_provider::CleanupOutcome::SkippedNoPriorCredential,
                    ) => {
                        println!("   Prior-credential cleanup was skipped: no prior local value was available.");
                    }
                    Some(
                        phantom_core::rotation_provider::CleanupOutcome::SkippedMockCredential,
                    ) => {
                        println!(
                            "   Prior-credential cleanup was skipped for the unit-test mock value."
                        );
                    }
                    Some(
                        phantom_core::rotation_provider::CleanupOutcome::SkippedPriorCredentialNotFound,
                    ) => {
                        println!(
                            "   Prior-credential cleanup found no matching provider credential; revocation was not confirmed."
                        );
                    }
                    Some(phantom_core::rotation_provider::CleanupOutcome::NotApplicable) | None => {
                        println!(
                            "   This provider does not declare a prior-credential cleanup effect."
                        );
                    }
                }
                println!("   The secret value was not printed for security.");
            }
        }
        None => {
            // auto_sync returns Ok(None) only for provider = "manual" now;
            // disabled configs and unknown provider names are hard errors
            // surfaced above with their own messages.
            anyhow::bail!(
                "Secret '{}' is configured with provider = \"manual\" - there is no vendor \
                 API to call.\nRotate the credential manually, then store it with `phantom add {}`.",
                name,
                name
            );
        }
    }

    drop(transaction_lock);

    if sync_after {
        if !json_output {
            println!("\n{} Syncing to deployment platforms…", "->".blue().bold());
        }
        crate::commands::sync::run(None, None, vec![], false, false)?;
    }

    Ok(())
}

/// Execute expiry-driven batch rotation across all vault secrets whose TTL
/// falls within `rotation_window_days`.
///
/// Vendor batch issuance is disabled before any provider call. Issuing several
/// successors before each one is independently persisted and verified creates
/// unrecoverable ambiguity. Manual items remain report-only; provider
/// credentials must be rotated at the provider and stored from a trusted
/// terminal.
///
/// Emits a composite audit event with a shared `batch_id` covering the
/// discovery/manual-report outcomes.
/// Prints a summary table: secret name | old expiry | new expiry | provider.
pub fn run_batch(
    rotation_window_days: u64,
    sync_after: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    use phantom_core::rotation_provider::{
        batch_discover_due, default_rotation_providers, execute_batch_rotation,
    };

    if sync_after {
        anyhow::bail!(
            "--sync is not valid for report-only batch rotation: no provider credential is issued or changed. Rotate and sync each configured secret individually."
        );
    }

    let project_dir = crate::util::project_dir()?;
    let config = crate::util::load_project_config(&project_dir)?;
    let vault =
        crate::util::open_vault(config.local_project_id()).context("Failed to initialize vault")?;

    // Gather all secrets with their expiry metadata and provider config.
    let names = vault.list().context("Failed to list secrets")?;
    // A locked file vault would otherwise read as "No secrets in vault" or
    // "No secrets are due for rotation".
    let note =
        crate::util::inventory_guard(vault.as_ref(), config.local_project_id(), names.len())?;
    crate::util::warn_inventory_note(note.as_deref());
    if names.is_empty() {
        println!(
            "{}",
            empty_batch_stdout(
                json_output,
                format!("{} No secrets in vault.", "!".yellow().bold())
            )
        );
        return Ok(());
    }

    let now = now_unix();

    // Build the scan input: (name, expires_at, provider_config)
    let mut scan_input: Vec<(
        String,
        Option<u64>,
        Option<phantom_core::rotation_provider::RotationProviderConfig>,
    )> = Vec::new();
    for name in &names {
        let expires_at = read_expiry_metadata(vault.as_ref(), name)?;
        let provider_config = config
            .phantom
            .secrets
            .get(name)
            .and_then(|ov| ov.rotation_provider.clone());
        scan_input.push((name.clone(), expires_at, provider_config));
    }

    let rotation_window_secs = rotation_window_days * 86_400;
    let providers = default_rotation_providers();

    let due_items = batch_discover_due(&scan_input, rotation_window_secs, now, &providers);

    if due_items.is_empty() {
        println!(
            "{}",
            empty_batch_stdout(
                json_output,
                format!(
                    "{} No secrets are due for rotation within the next {} day(s).",
                    "ok".green().bold(),
                    rotation_window_days
                )
            )
        );
        return Ok(());
    }

    if due_items.iter().any(|item| item.provider_label != "manual") {
        anyhow::bail!(
            "Batch vendor rotation is disabled before issuance: Phantom cannot durably persist and verify each successor before issuing the next. Rotate each credential through the provider's trusted interface, then store each replacement from a trusted terminal. No provider call was made; do not retry this batch automatically."
        );
    }

    let found = format!(
        "{} Found {} secret(s) due for rotation within {} day(s).",
        "->".blue().bold(),
        due_items.len(),
        rotation_window_days
    );
    if json_output {
        // stdout carries only the JSON array.
        eprintln!("{found}");
    } else {
        println!("{found}");
        println!();
    }

    // Execute the batch.
    let (batch_id, outcomes) = execute_batch_rotation(&due_items, &providers, now);

    // Print summary table.
    if json_output {
        // Emit JSON array for scripting.
        let rows: Vec<serde_json::Value> = outcomes
            .iter()
            .map(|o| {
                serde_json::json!({
                    "secret": o.secret_name,
                    "old_expires_at": o.old_expires_at,
                    "new_expires_at": o.new_expires_at,
                    "provider": o.provider_label,
                    "vendor_rotated": o.vendor_rotated,
                    "ok": o.is_ok(),
                    "error": o.error,
                    "batch_id": batch_id,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        println!("{}", "Batch Rotation Summary".bold());
        println!("{}", "-".repeat(80));
        println!(
            "{:<32} {:<20} {:<20} {:<12} {}",
            "Secret".bold(),
            "Old Expiry".bold(),
            "New Expiry".bold(),
            "Provider".bold(),
            "Status".bold()
        );
        println!("{}", "-".repeat(80));

        for outcome in &outcomes {
            let old_exp = outcome
                .old_expires_at
                .map(chrono_iso)
                .unwrap_or_else(|| "none".to_string());
            let new_exp = outcome
                .new_expires_at
                .map(chrono_iso)
                .unwrap_or_else(|| "none".to_string());
            let status = if let Some(ref err) = outcome.error {
                format!(
                    "{} {}",
                    "FAIL".red().bold(),
                    err.chars().take(30).collect::<String>()
                )
            } else if outcome.vendor_rotated {
                format!("{} via {}", "ok".green().bold(), outcome.provider_label)
            } else if outcome.new_value.is_none() && outcome.error.is_none() {
                format!("{} (manual rotation needed)", "!".yellow().bold())
            } else {
                "ok".green().bold().to_string()
            };

            println!(
                "{:<32} {:<20} {:<20} {:<12} {}",
                outcome.secret_name.chars().take(31).collect::<String>(),
                old_exp,
                new_exp,
                outcome.provider_label.chars().take(11).collect::<String>(),
                status
            );
        }

        println!("{}", "-".repeat(80));
        let succeeded = outcomes
            .iter()
            .filter(|o| o.is_ok() && o.vendor_rotated)
            .count();
        let manual = outcomes
            .iter()
            .filter(|o| o.is_ok() && !o.vendor_rotated)
            .count();
        let failed = outcomes.iter().filter(|o| !o.is_ok()).count();
        println!(
            "\n{} Batch {}: {} vendor-rotated, {} manual, {} failed",
            "ok".green().bold(),
            batch_id.cyan(),
            succeeded,
            manual,
            failed
        );
        println!(
            "   Audit events tagged with {}",
            format!("batch_id={batch_id}").cyan()
        );
    }

    Ok(())
}

fn empty_batch_stdout(json_output: bool, notice: String) -> String {
    if json_output {
        "[]".to_string()
    } else {
        notice
    }
}

#[cfg(test)]
mod consolidation_tests {
    use super::*;
    #[test]
    fn expiry_columns_print_the_real_calendar_date() {
        assert_eq!(chrono_iso(1_793_016_000), "2026-10-26T12:00:00Z");
        assert_eq!(chrono_iso(1_798_718_400), "2026-12-31T12:00:00Z");
        assert_eq!(chrono_iso(1_835_481_599), "2028-02-29T23:59:59Z");
    }
    #[test]
    fn empty_batch_json_stdout_is_an_empty_array() {
        let json: serde_json::Value =
            serde_json::from_str(&empty_batch_stdout(true, "ok nothing due".to_string()))
                .expect("--json stdout parses");
        assert_eq!(json, serde_json::json!([]));
        assert_eq!(
            empty_batch_stdout(false, "ok nothing due".to_string()),
            "ok nothing due"
        );
    }
    #[test]
    fn partial_rotation_does_not_format_backend_payload() {
        use rand::RngCore;
        let mut bytes = [0; 24];
        rand::thread_rng().fill_bytes(&mut bytes);
        let canary = hex::encode(bytes);
        let error = cli_provider_partial_error(
            "KEY",
            "vault commit",
            anyhow::anyhow!(canary.clone()),
            &CliProviderStages::default(),
        );
        for rendered in [
            format!("{error}"),
            format!("{error:#}"),
            format!("{error:?}"),
        ] {
            assert!(!rendered.contains(&canary), "backend payload was disclosed");
            assert!(rendered.contains("Do not retry automatically"));
        }
    }
}

#[cfg(test)]
mod provider_stage_tests {
    //! Behavior contract of the provider-rotation stage helpers. Each helper
    //! is the only writer of one stage field; a stage that silently recorded
    //! the wrong outcome would make a partially-failed rotation look like a
    //! clean one to the operator reconciling it afterwards.
    use super::*;
    use phantom_vault::{MetadataCas, SecretMetadata};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    /// Vault with real compare-and-swap plus knobs to fail each edge.
    #[derive(Default)]
    struct CasVault {
        values: Mutex<BTreeMap<String, String>>,
        metadata: Mutex<BTreeMap<String, SecretMetadata>>,
        /// Force `compare_and_swap` to return `Ok(false)` (lost race).
        lose_value_race: bool,
        /// Force `compare_and_swap` to return an error.
        fail_cas: bool,
        /// Force `retrieve` to fail (used to simulate a vault that accepts the
        /// CAS but cannot be re-read).
        fail_retrieve: AtomicBool,
        /// Force the metadata CAS to report a concurrent modification.
        lose_metadata_race: bool,
    }

    impl VaultBackend for CasVault {
        fn store(&self, name: &str, value: &str) -> phantom_core::error::Result<()> {
            self.values
                .lock()
                .unwrap()
                .insert(name.to_string(), value.to_string());
            Ok(())
        }
        fn retrieve(&self, name: &str) -> phantom_core::error::Result<Zeroizing<String>> {
            if self.fail_retrieve.load(Ordering::SeqCst) {
                return Err(phantom_core::error::PhantomError::VaultError(
                    "backend read failure".to_string(),
                ));
            }
            self.values
                .lock()
                .unwrap()
                .get(name)
                .map(|v| Zeroizing::new(v.clone()))
                .ok_or_else(|| phantom_core::error::PhantomError::SecretNotFound(name.to_string()))
        }
        fn delete(&self, name: &str) -> phantom_core::error::Result<()> {
            self.values.lock().unwrap().remove(name);
            Ok(())
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            Ok(self.values.lock().unwrap().keys().cloned().collect())
        }
        fn backend_name(&self) -> &str {
            "cas-vault"
        }
        fn compare_and_swap(
            &self,
            name: &str,
            expected: Option<&str>,
            replacement: Option<&str>,
        ) -> phantom_core::error::Result<bool> {
            if self.fail_cas {
                return Err(phantom_core::error::PhantomError::VaultError(
                    "backend CAS failure".to_string(),
                ));
            }
            if self.lose_value_race {
                return Ok(false);
            }
            let mut values = self.values.lock().unwrap();
            if values.get(name).map(String::as_str) != expected {
                return Ok(false);
            }
            match replacement {
                Some(v) => {
                    values.insert(name.to_string(), v.to_string());
                }
                None => {
                    values.remove(name);
                }
            }
            Ok(true)
        }
        fn get_metadata(&self, name: &str) -> phantom_core::error::Result<Option<SecretMetadata>> {
            Ok(self.metadata.lock().unwrap().get(name).cloned())
        }
        fn compare_and_swap_metadata_batch(
            &self,
            changes: &[MetadataCas],
        ) -> phantom_core::error::Result<bool> {
            if self.lose_metadata_race {
                return Ok(false);
            }
            let mut metadata = self.metadata.lock().unwrap();
            for change in changes {
                if metadata.get(&change.name).cloned().as_ref() != change.expected.as_ref() {
                    return Ok(false);
                }
            }
            for change in changes {
                match &change.replacement {
                    Some(m) => {
                        metadata.insert(change.name.clone(), m.clone());
                    }
                    None => {
                        metadata.remove(&change.name);
                    }
                }
            }
            Ok(true)
        }
    }

    #[test]
    fn stage_receipt_serializes_vault_committed_as_a_string() {
        let stages = CliProviderStages {
            provider_issued: true,
            ..Default::default()
        };
        let json = serde_json::to_value(&stages).unwrap();
        // `vault_committed` is a tri-state string, not a bool: "false" while
        // uncommitted, "true" after a verified commit, "unknown" when the
        // backend could not tell. Operators diffing receipts need the field.
        assert_eq!(json["vault_committed"], serde_json::json!("false"));
        assert_eq!(json["provider_issued"], serde_json::json!(true));
        assert_eq!(json["token_remapped"], serde_json::json!(false));
        assert_eq!(json["metadata_committed"], serde_json::json!(false));
        assert_eq!(json["old_cleanup_attempted"], serde_json::json!(false));
        assert_eq!(json["old_cleanup_succeeded"], serde_json::json!(false));
        assert_eq!(json["cleanup_outcome"], serde_json::Value::Null);
    }

    #[test]
    fn persist_marks_vault_committed_true_only_after_verify() {
        let vault = CasVault::default();
        vault.store("K", "before").unwrap();
        let mut stages = CliProviderStages::default();
        let before = vault.retrieve("K").unwrap();
        persist_cli_provider_value(&vault, "K", Some(&before), "issued", &mut stages).unwrap();
        assert_eq!(stages.vault_committed, "true");
        assert_eq!(vault.retrieve("K").unwrap().as_str(), "issued");
    }

    #[test]
    fn persist_refuses_when_before_image_changed() {
        let vault = CasVault {
            lose_value_race: true,
            ..CasVault::default()
        };
        let mut stages = CliProviderStages::default();
        let error =
            persist_cli_provider_value(&vault, "K", None, "issued", &mut stages).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("vault exact-before persistence"), "{text}");
        assert!(text.contains("partially succeeded"), "{text}");
        assert!(text.contains("stage_receipt"), "{text}");
        // The CAS reported a lost race, so nothing was persisted: the receipt
        // must not claim a commit.
        assert_eq!(stages.vault_committed, "false");
    }

    #[test]
    fn persist_marks_vault_committed_unknown_on_backend_error() {
        let vault = CasVault {
            fail_cas: true,
            ..CasVault::default()
        };
        let mut stages = CliProviderStages::default();
        let error =
            persist_cli_provider_value(&vault, "K", None, "issued", &mut stages).unwrap_err();
        assert!(error.to_string().contains("vault persistence"));
        // A backend failure leaves the commit state genuinely unknown — the
        // value may or may not have landed; the receipt must not say "false".
        assert_eq!(stages.vault_committed, "unknown");
    }

    #[test]
    fn verify_marks_vault_committed_false_when_value_differs() {
        let vault = CasVault::default();
        vault.store("K", "stale").unwrap();
        let mut stages = CliProviderStages {
            vault_committed: "true",
            ..CliProviderStages::default()
        };
        let error =
            verify_cli_provider_value(&vault, "K", "issued", "post-write verify", &mut stages)
                .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("post-write verify"), "{text}");
        // The vault deterministically does not hold the issued value.
        assert_eq!(stages.vault_committed, "false");
    }

    #[test]
    fn verify_marks_vault_committed_unknown_when_read_fails() {
        let vault = CasVault {
            fail_retrieve: AtomicBool::new(true),
            ..CasVault::default()
        };
        let mut stages = CliProviderStages::default();
        let error =
            verify_cli_provider_value(&vault, "K", "issued", "post-write verify", &mut stages)
                .unwrap_err();
        assert!(error.to_string().contains("post-write verify"));
        // A read failure cannot disprove the commit; only "unknown" is honest.
        assert_eq!(stages.vault_committed, "unknown");
    }

    #[test]
    fn read_expiry_metadata_returns_stored_expiry() {
        let vault = CasVault::default();
        assert_eq!(read_expiry_metadata(&vault, "K").unwrap(), None);
        vault
            .metadata
            .lock()
            .unwrap()
            .insert("K".to_string(), SecretMetadata::with_expiry(30));
        let expiry = read_expiry_metadata(&vault, "K").unwrap();
        assert!(expiry.is_some());
    }

    #[test]
    fn persist_metadata_honours_the_github_expires_override() {
        let vault = CasVault::default();
        let override_ts = phantom_core::clock::now_unix() + 3_600;
        let expires = persist_provider_rotation_metadata(&vault, "K", Some(override_ts)).unwrap();
        assert_eq!(expires, Some(override_ts));
        let stored = vault.get_metadata("K").unwrap().unwrap();
        assert_eq!(stored.expires_at, Some(override_ts));
        assert!(stored.rotated_at.is_some());
    }

    #[test]
    fn persist_metadata_refuses_a_lost_metadata_race() {
        let vault = CasVault {
            lose_metadata_race: true,
            ..CasVault::default()
        };
        let error = persist_provider_rotation_metadata(&vault, "K", None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("rotation metadata could not be persisted"),
            "{error}"
        );
        assert!(error.contains("were not attempted"), "{error}");
    }
}
