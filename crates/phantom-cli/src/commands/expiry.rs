//! `phantom secrets-expiring-soon` and `phantom expiry` — TTL-based expiry enforcement.
//!
//! `phantom secrets-expiring-soon` returns a table/JSON of secrets near expiry (default 7d).
//! `phantom expiry set <KEY> <DAYS>` — store lifecycle policy in vault metadata.
//! `phantom expiry enforce [--fail-closed]` — exit 1 if any secret is expired.
//! `phantom expiry rotate <KEY>` — deprecated compatibility token remap.

use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use serde::Serialize;
use std::io::Write;

/// One entry in the expiry report.
#[derive(Debug, Serialize)]
pub struct ExpiryEntry {
    /// Secret name (never includes the value).
    pub name: String,
    /// Whole days remaining until expiry, floored: negative means already
    /// expired (a secret that expired under 24 h ago reports `-1`).
    pub days_remaining: i64,
    /// Unix timestamp of the expiry instant.
    pub expires_at: u64,
    /// Human-readable status string (e.g. "3 days remaining", "EXPIRED").
    pub status: String,
    /// `true` when the expiry instant has passed (`days_remaining < 0`).
    pub expired: bool,
}

/// Run `phantom secrets-expiring-soon [--days N] [--auto-rotate] [--sync]`.
///
/// * `warn_days`    — warn about secrets expiring within this many days
///   (default 7; 0 means only report already-expired secrets)
/// * `auto_rotate`  — legacy name; if `true`, remap the local phantom tokens
///   for each expiring/expired secret without changing credentials or TTLs
/// * `sync_after`   — legacy option; rejected because no credential changes
/// * `json`         — emit machine-readable JSON instead of coloured table
pub fn run(warn_days: u64, auto_rotate: bool, sync_after: bool, json: bool) -> Result<()> {
    if auto_rotate && sync_after {
        anyhow::bail!(
            "--sync is not valid with the deprecated --auto-rotate token remap: provider credentials are unchanged. Rotate at the provider, store the replacement from a trusted terminal, then run an explicitly reviewed sync; automated live provider issuance is disabled."
        );
    }

    let project_dir = crate::util::project_dir()?;
    let config = crate::util::load_project_config(&project_dir)?;
    if auto_rotate {
        crate::commands::add::validate_managed_dotenv_preflight(&project_dir, &config)
            .with_context(|| {
                crate::util::malformed_dotenv_message(
                    "auto-rotate stopped before vault, metadata, or output effects",
                )
            })?;
    }
    let vault = crate::util::open_vault(config.local_project_id())?;

    let entries = vault
        .list_with_metadata()
        .context(crate::util::VAULT_METADATA_FIX)?;
    // A locked file vault would otherwise read as "nothing expiring".
    let note =
        crate::util::inventory_guard(vault.as_ref(), config.local_project_id(), entries.len())?;
    crate::util::warn_inventory_note(note.as_deref());

    let expiring = collect_expiring(&entries, warn_days);

    if json {
        println!("{}", serde_json::to_string_pretty(&expiring)?);
    } else {
        write_expiring_text(&mut std::io::stdout().lock(), &expiring, warn_days)?;
    }

    if auto_rotate && !expiring.is_empty() {
        run_token_remap(&expiring, &config, json)?;
    }

    Ok(())
}

/// Secrets that are expired or expire within `warn_days`, most urgent first.
/// Never reads secret values; only names and lifecycle metadata.
fn collect_expiring(
    entries: &[(String, Option<phantom_vault::SecretMetadata>)],
    warn_days: u64,
) -> Vec<ExpiryEntry> {
    let mut expiring: Vec<ExpiryEntry> = entries
        .iter()
        .filter_map(|(entry_name, meta)| {
            let m = meta.as_ref()?;
            let expires_at = m.expires_at?;
            let days_remaining = m.days_remaining()?;
            if phantom_vault::metadata::in_expiry_report(days_remaining, warn_days) {
                Some(ExpiryEntry {
                    name: entry_name.clone(),
                    days_remaining,
                    expires_at,
                    status: m.ttl_status(),
                    expired: days_remaining < 0,
                })
            } else {
                None
            }
        })
        .collect();

    // Sort: most-urgent first (lowest / most-negative days_remaining).
    expiring.sort_by_key(|e| e.days_remaining);
    expiring
}

/// Write the human-readable expiry table: an all-clear line when nothing is
/// in the window, otherwise one row per secret, most urgent first.
fn write_expiring_text(
    out: &mut dyn Write,
    expiring: &[ExpiryEntry],
    warn_days: u64,
) -> Result<()> {
    if expiring.is_empty() {
        writeln!(
            out,
            "{} No secrets expiring within {} day(s).",
            "ok".green().bold(),
            warn_days
        )?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} secret(s) expiring within {} day(s):\n",
        "!".yellow().bold(),
        expiring.len(),
        warn_days
    )?;
    writeln!(out, "  {:<30} {:>15}  STATUS", "NAME", "DAYS LEFT")?;
    writeln!(out, "  {}", "-".repeat(60))?;

    for entry in expiring {
        // Pad before colouring: escape codes inside a padded string count
        // toward its width and pushed the column out of line with the header.
        let days = format!("{:>15}", entry.days_remaining);
        let days = if entry.days_remaining < 0 {
            days.red().bold()
        } else if entry.days_remaining <= 3 {
            days.red()
        } else {
            days.yellow()
        };
        let status = if entry.status == "EXPIRED" {
            entry.status.red().bold()
        } else {
            entry.status.yellow()
        };
        writeln!(out, "  {:<30} {}  {}", entry.name.bold(), days, status)?;
    }

    writeln!(out)?;
    writeln!(
        out,
        "  {} Run a configured provider rotation to replace an expiring credential. The legacy {} flag only remaps local phm_ placeholders.",
        "Tip:".dimmed(),
        "phantom secrets-expiring-soon --auto-rotate".cyan()
    )?;
    Ok(())
}

/// Remap local placeholders for expiring secrets without changing the
/// underlying provider credentials or their lifecycle metadata.
fn run_token_remap(expiring: &[ExpiryEntry], config: &PhantomConfig, json: bool) -> Result<()> {
    let vault = phantom_vault::try_create_vault(config.local_project_id())?;
    let project_dir = std::env::current_dir()?;
    let names = expiring
        .iter()
        .map(|entry| entry.name.clone())
        .collect::<Vec<_>>();
    let vault_names = vault.list().context(crate::util::LIST_VAULT_FIX)?;
    let env_path =
        phantom_core::managed_dotenv::resolve_dotenv(&project_dir, config, &vault_names)?.path;

    // Read metadata before and after the file transaction to make the invariant
    // explicit and regression-testable: a token remap cannot renew TTL state.
    let metadata_before = names
        .iter()
        .map(|name| {
            vault
                .get_metadata(name)
                .context(crate::util::METADATA_READ_FIX)
        })
        .collect::<Result<Vec<_>>>()?;

    crate::commands::rotate::remap_phantom_tokens(&env_path, &names)?;

    let metadata_after = names
        .iter()
        .map(|name| {
            vault
                .get_metadata(name)
                .context(crate::util::METADATA_READ_FIX)
        })
        .collect::<Result<Vec<_>>>()?;
    if metadata_before != metadata_after {
        anyhow::bail!("Token remap changed credential lifecycle metadata, which it must never do. Nothing further was written; run `phantom doctor`, then retry `phantom expiry rotate <KEY>`");
    }
    for name in &names {
        phantom_core::audit::log("secret.token_remapped", Some(name));
    }

    if json {
        let result = serde_json::json!({
            "tokens_remapped": names,
            "provider_credentials_rotated": 0,
            "expiry_metadata_changed": false,
        });
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "\n{} Remapped {} local Phantom token(s). Provider credentials and expiry metadata are unchanged:",
            "ok".green().bold(),
            names.len()
        );
        for name in &names {
            println!("   {} {}", "+".green(), name.bold());
        }
    }

    Ok(())
}

// ── phantom expiry set <KEY> <DAYS> ──────────────────────────────────────────

/// `phantom expiry set <KEY> <DAYS>` — mark a secret as expiring in N days from now.
///
/// Stores `expires_at` and the rotation policy atomically with the secret's
/// existing lifecycle metadata.
pub fn run_set(key: &str, days: u64) -> Result<()> {
    let project_dir = crate::util::project_dir()?.canonicalize()?;
    let (config, config_before) = crate::util::load_project_config_exact(&project_dir)?;
    let vault = crate::util::open_vault(config.local_project_id())?;
    crate::util::require_listed_secret(vault.as_ref(), config.local_project_id(), key, || {
        format!("Secret '{key}' not found in vault; no policy was written. Run `phantom list` for the exact stored names, or store it first with `phantom add {key}`")
    })?;
    let before = vault
        .get_metadata(key)
        .context(crate::util::METADATA_READ_FIX)?;
    require_trusted_terminal_expiry_set(
        &project_dir,
        config.local_project_id(),
        &config_before,
        key,
        days,
        before.as_ref(),
    )?;
    let mut after = before.clone().unwrap_or_default();
    after.rotation_policy = Some(phantom_vault::RotationPolicy {
        days_ttl: days,
        auto_rotate: false,
    });
    let expires_at = phantom_core::clock::now_unix().saturating_add(days.saturating_mul(86_400));
    after.expires_at = Some(expires_at);
    if !vault
        .compare_and_swap_metadata(key, before.as_ref(), Some(after))
        .context("Failed to save the expiry policy; nothing was changed. Check the vault backend with `phantom doctor`, then rerun `phantom expiry set`")?
    {
        anyhow::bail!(
            "Expiry metadata changed concurrently; no policy was written. Re-run `phantom expiry set {key} {days}` and type the fresh challenge"
        );
    }

    println!(
        "{} Set expiry for '{}': expires in {} day(s) (at Unix timestamp {}).",
        "ok".green().bold(),
        key.bold(),
        days,
        expires_at
    );
    println!("  Run {} to check status.", "phantom expiry enforce".cyan());

    Ok(())
}

fn require_trusted_terminal_expiry_set(
    project_dir: &std::path::Path,
    project_id: &str,
    config_before: &[u8],
    key: &str,
    days: u64,
    metadata_before: Option<&phantom_vault::SecretMetadata>,
) -> Result<()> {
    if !crate::util::terminals_attached() {
        anyhow::bail!("`phantom expiry set` requires attached stdin, stdout, and stderr terminals; no expiry policy was written. Run it from an interactive terminal outside the requesting agent's authority");
    }
    let metadata_bytes = serde_json::to_vec(&metadata_before)?;
    let digest = phantom_core::digest::sha256_hex_parts(&[
        b"phantom-expiry-set-v1\0",
        config_before,
        &metadata_bytes,
    ]);
    let challenge = format!(
        "SET EXPIRY {} DAYS {} IN {} ID {} DIGEST {}",
        key,
        days,
        project_dir.display(),
        project_id,
        digest
    );
    eprintln!("This changes persistent local credential lifecycle policy.\nType this exact challenge to continue:\n{challenge}");
    let response = crate::challenge::read_challenge_response(
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
        "> ",
    )?;
    if response.trim_end_matches(['\r', '\n']) != challenge {
        anyhow::bail!(
            "Expiry confirmation did not match exactly; no policy was written. {}",
            crate::util::challenge_retry("phantom expiry set <KEY> <DAYS>")
        );
    }
    Ok(())
}

// ── phantom expiry enforce [--fail-closed] ───────────────────────────────────

/// `phantom expiry enforce [--fail-closed]`
///
/// Scans vault lifecycle metadata and exits with status 1
/// if ANY secret has passed its expiry timestamp. Intended for pre-commit hooks
/// and CI pipelines to block deployments.
///
/// * `fail_closed` — if `true`, also exit 1 when any secret has no expiry
///   set (i.e. treat "no TTL policy" as a hard failure).
/// * `json`        — emit machine-readable JSON instead of human-readable output.
///
/// The JSON is [`phantom_vault::metadata::ExpiryEnforceReport`], the same
/// value the `phantom_expiry_enforce` MCP tool returns.
pub fn run_enforce(fail_closed: bool, json: bool) -> Result<()> {
    let report = enforce_report(fail_closed)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        write_enforce_text(
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
            &report,
        )?;
    }

    // Exit 1 if expired, or if fail_closed with no-TTL secrets.
    if !report.pass {
        std::process::exit(1);
    }
    Ok(())
}

/// The human answer of `phantom expiry enforce`, built from the same report
/// as `--json`: a pass goes to `out`, every violation to `err`, and each
/// failing secret is named, the no-policy ones under `--fail-closed` too.
fn write_enforce_text(
    out: &mut dyn Write,
    err: &mut dyn Write,
    report: &phantom_vault::metadata::ExpiryEnforceReport,
) -> Result<()> {
    if report.pass {
        writeln!(
            out,
            "{} All {} secret(s) with expiry are within TTL ({} with no expiry).",
            "ok".green().bold(),
            report.ok_count,
            report.no_expiry_count
        )?;
        return Ok(());
    }
    if !report.expired.is_empty() {
        writeln!(
            err,
            "{} {} expired secret(s) detected:",
            "EXPIRED".red().bold(),
            report.expired.len()
        )?;
        for entry in &report.expired {
            writeln!(
                err,
                "   {} {}: {} ({})",
                "x".red(),
                entry.name.bold(),
                entry.status,
                overdue_text(entry.secs_overdue)
            )?;
        }
        writeln!(
            err,
            "\nRun a configured provider rotation to replace expired credentials. {} only remaps the local phm_ placeholder and does not reset expiry.",
            "phantom expiry rotate <KEY>".cyan()
        )?;
    }
    if !report.no_expiry_policy.is_empty() {
        if !report.expired.is_empty() {
            writeln!(err)?;
        }
        writeln!(
            err,
            "{} --fail-closed: {} secret(s) have no expiry policy set:",
            "FAIL".red().bold(),
            report.no_expiry_policy.len()
        )?;
        for entry in &report.no_expiry_policy {
            writeln!(err, "   {} {}", "x".red(), entry.name.bold())?;
        }
        writeln!(
            err,
            "\nSet one with {}.",
            "phantom expiry set <KEY> <DAYS>".cyan()
        )?;
    }
    Ok(())
}

/// How long ago an expiry passed, in whole days once it is a day or more.
/// Under a day it said "0 day(s) overdue", which reads as not overdue.
fn overdue_text(secs_overdue: u64) -> String {
    match secs_overdue / 86_400 {
        0 => "expired less than a day ago".to_string(),
        days => format!("{days} day(s) overdue"),
    }
}

fn enforce_report(fail_closed: bool) -> Result<phantom_vault::metadata::ExpiryEnforceReport> {
    let project_dir = crate::util::project_dir()?;
    let config = crate::util::load_project_config(&project_dir)?;
    let vault = crate::util::open_vault(config.local_project_id())?;
    let now = phantom_core::clock::now_unix();

    let entries = vault
        .list_with_metadata()
        .context(crate::util::VAULT_METADATA_FIX)?;
    // A gate: it must not pass over secrets in a vault it cannot open.
    crate::util::require_complete_inventory(
        vault.as_ref(),
        config.local_project_id(),
        entries.len(),
        "enforce expiry",
    )?;
    Ok(phantom_vault::metadata::expiry_enforce_report(
        &entries,
        fail_closed,
        now,
    ))
}

// ── phantom expiry rotate <KEY> (deprecated token remap) ─────────────────────

/// `phantom expiry rotate <KEY>`
///
/// Deprecated compatibility command. Remaps the local Phantom token only; the
/// provider credential and all expiry/rotation metadata remain unchanged.
pub fn run_rotate(key: &str) -> Result<()> {
    let project_dir = crate::util::project_dir()?;
    let config = crate::util::load_project_config(&project_dir)?;
    crate::commands::add::validate_managed_dotenv_preflight(&project_dir, &config).with_context(
        || {
            crate::util::malformed_dotenv_message(
                "expiry token remap stopped before vault, metadata, or output effects",
            )
        },
    )?;
    let vault = crate::util::open_vault(config.local_project_id())?;

    // Ensure the secret exists (beside a locked file vault, refuse with the
    // unlock step rather than report it as not found).
    crate::util::require_listed_secret(vault.as_ref(), config.local_project_id(), key, || {
        format!("Secret '{key}' not found in vault. Run `phantom list` for the exact stored names, or store it first with `phantom add {key}`")
    })?;

    let metadata_before = vault
        .get_metadata(key)
        .context(crate::util::VAULT_METADATA_FIX)?;
    let vault_names = vault.list().context(crate::util::LIST_VAULT_FIX)?;
    let env_path =
        phantom_core::managed_dotenv::resolve_dotenv(&project_dir, &config, &vault_names)?.path;
    crate::commands::rotate::remap_phantom_tokens(&env_path, &[key.to_string()])?;
    let metadata_after = vault
        .get_metadata(key)
        .context(crate::util::METADATA_READ_FIX)?;
    if metadata_before != metadata_after {
        anyhow::bail!("Token remap changed credential lifecycle metadata, which it must never do. Nothing further was written; run `phantom doctor`, then retry `phantom expiry rotate <KEY>`");
    }
    phantom_core::audit::log("secret.token_remapped", Some(key));

    println!(
        "{} Remapped the local Phantom token for '{}'. Provider credential and expiry metadata are unchanged; this command is deprecated for credential rotation.",
        "ok".green().bold(),
        key.bold()
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Beside an encrypted-file vault this process cannot open, the vault is
    /// an empty OS keychain: `expiry set` and `expiry rotate` reported the
    /// secret as not found.
    #[cfg(unix)]
    #[test]
    fn expiry_set_and_rotate_beside_a_locked_file_vault_name_the_lock() {
        let _project =
            crate::util::test_seam::LockedProject::new(crate::util::test_seam::empty_keychain);

        for outcome in [run_set("OPENAI_API_KEY", 30), run_rotate("OPENAI_API_KEY")] {
            assert!(outcome.is_err(), "a locked vault must refuse the change");
            let chain = format!("{:#}", outcome.err().unwrap());
            assert!(chain.contains("Vault locked:"));
            assert!(chain.contains("PHANTOM_VAULT_PASSPHRASE"));
            assert!(!chain.contains("not found"));
        }
    }

    #[test]
    fn headless_expiry_consent_denies_without_write_authority() {
        if !crate::util::terminals_attached() {
            let error = require_trusted_terminal_expiry_set(
                std::path::Path::new("/tmp/project"),
                "local-id",
                b"config",
                "API_KEY",
                30,
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("no expiry policy was written"));
        }
    }

    /// A concurrent-write refusal names the exact command to re-run, and a
    /// headless refusal names the terminal it needs.
    #[test]
    fn expiry_set_failures_name_the_retry_and_terminal() {
        let source = include_str!("expiry.rs");
        assert!(source
            .contains("Re-run `phantom expiry set {key} {days}` and type the fresh challenge"));
        assert!(source.contains("interactive terminal outside the requesting agent's authority"));
    }

    #[test]
    fn challenge_mismatch_names_the_retry_command() {
        let source = include_str!("expiry.rs");
        assert!(
            source.contains("Expiry confirmation did not match exactly; no policy was written. {}")
        );
        assert!(source.contains("challenge_retry(\"phantom expiry set <KEY> <DAYS>\")"));
    }

    #[test]
    fn recently_expired_secret_reports_negative_days_and_expired() {
        let now = phantom_core::clock::now_unix();
        let meta = |expires_at| {
            Some(phantom_vault::SecretMetadata {
                expires_at: Some(expires_at),
                ..Default::default()
            })
        };
        let entries = vec![
            ("SOON".to_string(), meta(now + 3 * 86_400 + 600)),
            ("JUST_EXPIRED".to_string(), meta(now - 3_600)),
            ("FAR".to_string(), meta(now + 90 * 86_400)),
            ("NO_EXPIRY".to_string(), None),
        ];
        let report = collect_expiring(&entries, 7);
        let names: Vec<&str> = report.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["JUST_EXPIRED", "SOON"]);
        assert_eq!(report[0].days_remaining, -1);
        assert!(report[0].expired);
        assert_eq!(report[0].status, "EXPIRED");
        assert_eq!(report[1].days_remaining, 3);
        assert!(!report[1].expired);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json[0]["expired"], true);
        assert_eq!(json[1]["expired"], false);
    }

    /// `--days 0` is documented as already-expired only. A secret that
    /// expires later today has 0 whole days left and was listed with them.
    #[test]
    fn zero_day_window_lists_only_expired_secrets() {
        let now = phantom_core::clock::now_unix();
        let meta = |expires_at| {
            Some(phantom_vault::SecretMetadata {
                expires_at: Some(expires_at),
                ..Default::default()
            })
        };
        let entries = vec![
            ("LATER_TODAY".to_string(), meta(now + 3_600)),
            ("JUST_EXPIRED".to_string(), meta(now - 3_600)),
        ];
        let names = |days| -> Vec<String> {
            collect_expiring(&entries, days)
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        assert_eq!(names(0), ["JUST_EXPIRED"]);
        assert_eq!(names(1), ["JUST_EXPIRED", "LATER_TODAY"]);
    }

    fn render_expiring(expiring: &[ExpiryEntry], warn_days: u64) -> String {
        colored::control::set_override(false);
        let mut out = Vec::new();
        write_expiring_text(&mut out, expiring, warn_days).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// `phantom secrets-expiring-soon` with nothing in the window is a single
    /// all-clear line naming the window, with no table and no tip.
    #[test]
    fn expiring_soon_text_with_nothing_due_is_one_all_clear_line() {
        assert_eq!(
            render_expiring(&[], 14),
            "ok No secrets expiring within 14 day(s).\n"
        );
    }

    /// The table lists every due secret by name, most urgent first, with its
    /// whole days left and status in columns aligned under the header.
    #[test]
    fn expiring_soon_text_lists_due_secrets_most_urgent_first_in_aligned_columns() {
        let now = phantom_core::clock::now_unix();
        let meta = |expires_at| {
            Some(phantom_vault::SecretMetadata {
                expires_at: Some(expires_at),
                ..Default::default()
            })
        };
        let entries = vec![
            ("STRIPE_KEY".to_string(), meta(now + 5 * 86_400 + 600)),
            ("OPENAI_API_KEY".to_string(), meta(now - 2 * 86_400 - 600)),
            ("GITHUB_TOKEN".to_string(), meta(now + 86_400 + 600)),
            ("UNTRACKED".to_string(), None),
        ];
        let text = render_expiring(&collect_expiring(&entries, 7), 7);
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(lines[0], "! 3 secret(s) expiring within 7 day(s):");
        let header = lines[2];
        assert!(header.starts_with("  NAME"), "{text}");
        let rows: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| l.contains("_KEY") || l.contains("_TOKEN"))
            .collect();
        assert_eq!(rows.len(), 3, "{text}");
        assert!(rows[0].starts_with("  OPENAI_API_KEY "), "{text}");
        assert!(rows[0].ends_with("  EXPIRED"), "{text}");
        assert!(rows[1].starts_with("  GITHUB_TOKEN "), "{text}");
        assert!(rows[1].ends_with("  1 day remaining"), "{text}");
        assert!(rows[2].starts_with("  STRIPE_KEY "), "{text}");
        assert!(rows[2].ends_with("  5 days remaining"), "{text}");
        assert!(!text.contains("UNTRACKED"), "{text}");

        // Days are right-aligned to the end of the DAYS LEFT header column.
        let days_end = header.find("DAYS LEFT").unwrap() + "DAYS LEFT".len();
        for (row, days) in rows.iter().zip(["-3", "1", "5"]) {
            assert_eq!(&row[days_end - days.len()..days_end], days, "{text}");
            assert_eq!(&row[days_end..days_end + 2], "  ", "{text}");
        }

        // The tip is honest that the legacy flag changes no credential.
        assert!(
            text.contains("only remaps local phm_ placeholders"),
            "{text}"
        );
    }

    /// The JSON report carries names and lifecycle fields only.
    #[test]
    fn expiring_soon_json_has_the_documented_fields() {
        let now = phantom_core::clock::now_unix();
        let entries = vec![(
            "OPENAI_API_KEY".to_string(),
            Some(phantom_vault::SecretMetadata {
                expires_at: Some(now + 2 * 86_400 + 600),
                ..Default::default()
            }),
        )];
        let json = serde_json::to_value(collect_expiring(&entries, 7)).unwrap();
        let entry = json[0].as_object().unwrap();
        let mut keys: Vec<&str> = entry.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["days_remaining", "expired", "expires_at", "name", "status"]
        );
        assert_eq!(entry["expires_at"], now + 2 * 86_400 + 600);
        assert_eq!(entry["status"], "2 days remaining");
    }
}

#[cfg(test)]
mod enforce_report_tests {
    use crate::util::test_seam::TestProject;
    use phantom_vault::{SecretMetadata, VaultBackend};

    /// A readable vault: one expired secret, one fresh, one with no expiry.
    struct MixedExpiry;

    impl VaultBackend for MixedExpiry {
        fn store(&self, _: &str, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("enforce never stores")
        }
        fn retrieve(&self, _: &str) -> phantom_core::error::Result<zeroize::Zeroizing<String>> {
            panic!("enforce never reads a value")
        }
        fn delete(&self, _: &str) -> phantom_core::error::Result<()> {
            unreachable!("enforce never deletes")
        }
        fn list(&self) -> phantom_core::error::Result<Vec<String>> {
            Ok(["EXPIRED_ONE", "FRESH_ONE", "NO_POLICY"]
                .map(String::from)
                .to_vec())
        }
        fn backend_name(&self) -> &str {
            "encrypted-file"
        }
        fn get_metadata(&self, name: &str) -> phantom_core::error::Result<Option<SecretMetadata>> {
            let now = phantom_core::clock::now_unix();
            let expires_at = match name {
                "EXPIRED_ONE" => now - 90_000,
                "FRESH_ONE" => now + 90_000,
                _ => return Ok(None),
            };
            Ok(Some(SecretMetadata {
                expires_at: Some(expires_at),
                ..Default::default()
            }))
        }
    }

    /// `--fail-closed --json` names the no-policy secrets in their own
    /// field and keeps `expired` to truly expired secrets, the same answer
    /// the `phantom_expiry_enforce` MCP tool gives.
    #[test]
    fn enforce_json_separates_expired_from_no_policy() {
        let project = tempfile::tempdir().unwrap();
        let dir = project.path().canonicalize().unwrap();
        phantom_core::config::PhantomConfig::new_with_defaults(
            phantom_core::config::PhantomConfig::project_id_from_path(&dir),
        )
        .save(&dir.join(".phantom.toml"))
        .unwrap();
        let _seam = TestProject::install(dir, || Box::new(MixedExpiry));

        let names = |json: &serde_json::Value, field: &str| -> Vec<String> {
            json[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["name"].as_str().unwrap().to_string())
                .collect()
        };
        let strict = serde_json::to_value(super::enforce_report(true).unwrap()).unwrap();
        assert_eq!(names(&strict, "expired"), ["EXPIRED_ONE"], "{strict}");
        assert_eq!(
            names(&strict, "no_expiry_policy"),
            ["NO_POLICY"],
            "{strict}"
        );
        assert_eq!(strict["ok_count"], 1);
        assert_eq!(strict["no_expiry_count"], 1);
        assert_eq!(strict["pass"], false);

        let open = serde_json::to_value(super::enforce_report(false).unwrap()).unwrap();
        assert_eq!(names(&open, "expired"), ["EXPIRED_ONE"], "{open}");
        assert_eq!(open["no_expiry_policy"], serde_json::json!([]));
        assert_eq!(open["pass"], false);
    }

    /// The text answer named the expired secrets but not the no-policy ones
    /// `--fail-closed` failed on, dropped that failure entirely when both
    /// were present, and called an expiry from an hour ago "0 day(s) overdue".
    #[test]
    fn enforce_text_names_every_failing_entry() {
        use phantom_vault::SecretMetadata;
        let now = 1_900_000_000;
        let with_expiry = |expires_at| {
            Some(SecretMetadata {
                expires_at: Some(expires_at),
                ..Default::default()
            })
        };
        let entries = vec![
            ("HOUR_PAST".to_string(), with_expiry(now - 3_600)),
            ("WEEK_PAST".to_string(), with_expiry(now - 7 * 86_400)),
            ("UNSET_ONE".to_string(), None),
            ("FUTURE_ONE".to_string(), with_expiry(now + 86_400)),
        ];
        let render = |fail_closed| {
            let report = phantom_vault::metadata::expiry_enforce_report(&entries, fail_closed, now);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            super::write_enforce_text(&mut out, &mut err, &report).unwrap();
            (
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };

        let (out, err) = render(true);
        assert_eq!(out, "");
        assert!(err.contains("2 expired secret(s)"), "{err}");
        assert!(err.contains("HOUR_PAST"), "{err}");
        assert!(err.contains("expired less than a day ago"), "{err}");
        assert!(!err.contains("0 day(s) overdue"), "{err}");
        assert!(err.contains("7 day(s) overdue"), "{err}");
        assert!(
            err.contains("1 secret(s) have no expiry policy set"),
            "{err}"
        );
        assert!(err.contains("UNSET_ONE"), "{err}");
        assert!(!err.contains("FUTURE_ONE"), "{err}");

        let (out, err) = render(false);
        assert_eq!(out, "");
        assert!(!err.contains("UNSET_ONE"), "{err}");
        assert!(!err.contains("no expiry policy"), "{err}");

        let passing = &entries[2..];
        let report = phantom_vault::metadata::expiry_enforce_report(passing, false, now);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        super::write_enforce_text(&mut out, &mut err, &report).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains("All 1 secret(s) with expiry are within TTL (1 with no expiry)."),
            "{out}"
        );
        assert!(err.is_empty());
    }
}

#[cfg(all(test, unix))]
mod locked_vault_tests {
    use crate::util::test_seam::{empty_keychain, keychain_with_one, LockedProject};

    /// `phantom expiry enforce` is a CI gate. It passed (exit 0, "All 0
    /// secret(s) ... within TTL"), even with --fail-closed, when the secrets
    /// were in a vault it could not open.
    #[test]
    fn enforce_fails_on_a_locked_file_vault() {
        let _project = LockedProject::new(empty_keychain);
        for (fail_closed, json) in [(false, false), (true, false), (false, true)] {
            let error = super::run_enforce(fail_closed, json).unwrap_err();
            assert!(error.to_string().starts_with("Vault locked:"), "{error:#}");
        }
    }

    #[test]
    fn enforce_fails_on_a_keychain_only_view() {
        let _project = LockedProject::new(keychain_with_one);
        let error = super::run_enforce(false, true).unwrap_err().to_string();
        assert!(
            error.starts_with("Refusing to enforce expiry from a partial inventory"),
            "{error}"
        );
    }

    /// `phantom secrets-expiring-soon` answered "No secrets expiring".
    #[test]
    fn expiring_soon_refuses_a_locked_file_vault() {
        let _project = LockedProject::new(empty_keychain);
        let error = super::run(7, false, false, true).unwrap_err();
        assert!(error.to_string().starts_with("Vault locked:"), "{error:#}");
    }
}
