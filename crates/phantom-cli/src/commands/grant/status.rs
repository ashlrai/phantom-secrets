//! `phantom grant status [<provider>]` — chain health, metadata only.
//!
//! `state ∈ active | expiring | broken | manual`. Names and metadata only, never
//! values. There is no MCP grant tool; agents read this through the CLI.

use anyhow::Result;
use colored::Colorize;
use phantom_core::rotation_provider::RotationProviderConfig;
use serde::Serialize;

/// One row of grant status — names and state only.
#[derive(Debug, Serialize)]
pub struct GrantRow {
    /// The secret the rotation chain feeds.
    pub secret: String,
    /// Provider identity (`github`, `supabase`, …).
    pub provider: String,
    /// `active | expiring | broken | manual`.
    pub state: String,
    /// Next-renewal unix timestamp, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// Providers with no token-minting API — their grants are scheduling-only.
const MANUAL_PROVIDERS: &[&str] = &["manual", "stripe", "sentry", "supabase-pat"];

/// Derive a grant's lifecycle state from its config + stored expiry.
pub fn grant_state(rp: &RotationProviderConfig, expires_at: Option<u64>) -> String {
    if !rp.enabled {
        return "broken".to_string();
    }
    if MANUAL_PROVIDERS.contains(&rp.provider.as_str()) {
        return "manual".to_string();
    }
    match expires_at {
        Some(ts) => {
            let now = now_unix();
            if ts <= now {
                "broken".to_string()
            } else if ts.saturating_sub(now) <= 7 * 86_400 {
                "expiring".to_string()
            } else {
                "active".to_string()
            }
        }
        None => "active".to_string(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Grant rows for every secret with a rotation chain, optionally limited to
/// one provider (`github-app` matches `github`). Metadata only.
pub fn grant_rows(
    config: &phantom_core::config::PhantomConfig,
    provider: Option<&str>,
) -> Vec<GrantRow> {
    let want = provider.map(normalize_provider);
    config
        .phantom
        .secrets
        .iter()
        .filter_map(|(name, ov)| {
            let rp = ov.rotation_provider.as_ref()?;
            if let Some(want) = &want {
                if &normalize_provider(&rp.provider) != want {
                    return None;
                }
            }
            Some(GrantRow {
                secret: name.clone(),
                provider: rp.provider.clone(),
                state: grant_state(rp, ov.expires_at),
                expires_at: ov.expires_at,
            })
        })
        .collect()
}

pub fn run_status(provider: Option<&str>, json_output: bool) -> Result<()> {
    let project_dir = crate::util::project_dir()?;
    let config = crate::util::load_project_config(&project_dir)?;

    let rows = grant_rows(&config, provider);

    if json_output {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if rows.is_empty() {
        match provider {
            Some(p) => println!("{} No grant for provider '{}'.", "!".yellow().bold(), p),
            None => println!("{} No grants configured.", "!".yellow().bold()),
        }
        return Ok(());
    }

    for row in rows {
        println!(
            "{} {} provider={} state={}",
            "grant".blue().bold(),
            row.secret.bold(),
            row.provider.cyan(),
            row.state
        );
        if let Some(ts) = row.expires_at {
            println!("   next renewal by unix ts {ts}");
        }
    }
    Ok(())
}

/// Fold `github-app` → `github` so status/revoke match the identity the
/// rotation block stores.
pub fn normalize_provider(p: &str) -> String {
    match p {
        "github-app" => "github".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_core::config::PhantomConfig;

    fn now() -> u64 {
        now_unix()
    }

    fn rp(provider: &str, enabled: bool) -> RotationProviderConfig {
        RotationProviderConfig {
            provider: provider.to_string(),
            enabled,
            ..RotationProviderConfig::default()
        }
    }

    fn config(grants: &[(&str, &str, bool, Option<u64>)]) -> PhantomConfig {
        let mut config = PhantomConfig::new_with_defaults("t".to_string());
        for (name, provider, enabled, expires_at) in grants {
            let entry = config.phantom.secrets.entry(name.to_string()).or_default();
            entry.rotation_provider = Some(rp(provider, *enabled));
            entry.expires_at = *expires_at;
        }
        config
    }

    #[test]
    fn state_follows_enabled_flag_provider_kind_and_expiry() {
        let t = now();
        let day = 86_400;
        let gh = rp("github", true);
        assert_eq!(grant_state(&gh, None), "active");
        assert_eq!(grant_state(&gh, Some(t + 30 * day)), "active");
        assert_eq!(grant_state(&gh, Some(t + day)), "expiring");
        assert_eq!(grant_state(&gh, Some(t.saturating_sub(5))), "broken");
        // Disabled wins over everything, including manual providers.
        assert_eq!(
            grant_state(&rp("github", false), Some(t + 30 * day)),
            "broken"
        );
        assert_eq!(grant_state(&rp("stripe", false), None), "broken");
        // Providers with no minting API are scheduling-only, whatever the expiry.
        for manual in ["manual", "stripe", "sentry", "supabase-pat"] {
            assert_eq!(grant_state(&rp(manual, true), Some(t + day)), "manual");
        }
    }

    #[test]
    fn expiring_window_is_seven_days_inclusive() {
        let t = now();
        let gh = rp("github", true);
        assert_eq!(grant_state(&gh, Some(t + 7 * 86_400)), "expiring");
        assert_eq!(grant_state(&gh, Some(t + 8 * 86_400)), "active");
    }

    #[test]
    fn rows_skip_secrets_without_a_rotation_chain() {
        let mut c = config(&[("GH", "github", true, None)]);
        c.phantom.secrets.entry("PLAIN".into()).or_default();
        let rows = grant_rows(&c, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].secret, "GH");
        assert!(grant_rows(&PhantomConfig::new_with_defaults("t".to_string()), None).is_empty());
    }

    #[test]
    fn provider_filter_folds_github_app_into_github() {
        let c = config(&[("GH", "github", true, None), ("ST", "stripe", true, None)]);
        for want in ["github", "github-app"] {
            let rows = grant_rows(&c, Some(want));
            assert_eq!(rows.len(), 1, "filter {want}");
            assert_eq!(rows[0].secret, "GH");
        }
        assert!(grant_rows(&c, Some("sentry")).is_empty());
        assert_eq!(normalize_provider("github-app"), "github");
        assert_eq!(normalize_provider("aws"), "aws");
    }

    #[test]
    fn json_row_has_names_and_state_only_and_omits_unknown_expiry() {
        let c = config(&[
            ("GH", "github", true, None),
            ("OLD", "github", true, Some(1)),
        ]);
        let rows = serde_json::to_value(grant_rows(&c, None)).unwrap();
        let known = &rows[0]; // BTreeMap order: GH, OLD
        assert_eq!(known["secret"], "GH");
        let mut keys: Vec<_> = known.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["provider", "secret", "state"]);
        assert_eq!(rows[1]["expires_at"], 1);
        assert_eq!(rows[1]["state"], "broken");
    }
}
