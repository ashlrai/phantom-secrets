//! `phantom leaks plan` - read-only preview of leak response.
//!
//! Shows what an automated leak response WOULD do for the active leak
//! incidents. It performs no writes (no audit event, no vault access, no
//! incident persistence) and no network calls. Only secret names appear in
//! output, never values. Live revoke and rotation are disabled in shipped
//! builds, so every step is a manual instruction.

use anyhow::Result;
use colored::Colorize;
use phantom_core::config::{LeakResponseConfig, OnLeak};
use phantom_core::leak_correlation::{LeakCorrelationEngine, LeakIncident};
use phantom_core::redact::redact_text;
use phantom_core::rotation_provider::default_rotation_providers;
use serde::Serialize;
use std::io::Write;

/// Confidence at or above which the plan proposes revoke then rotate.
pub const REVOKE_THRESHOLD: f64 = 0.7;

/// One planned (never executed) response to a leak incident.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PlannedResponse {
    pub incident_id: String,
    /// Secret name only, never the value.
    pub secret_name: String,
    pub location_label: String,
    pub confidence: f64,
    pub event_count: usize,
    /// Matched provider name, or null when none matches the secret name.
    pub provider: Option<String>,
    /// Where a human rotates this provider's credential (static text, no
    /// values). `None` when no provider matched.
    pub manual_rotation_location: Option<String>,
    /// Always `disabled_in_this_build` for a matched provider: shipped builds
    /// refuse live issuance and revoke. `None` when no provider matched.
    pub live_rotation: Option<String>,
    /// `revoke_and_rotate` or `review`.
    pub action: String,
    /// Ordered manual steps. Nothing here is executed by this command.
    pub steps: Vec<String>,
}

/// Build the plan for the given incidents. Pure: no I/O.
///
/// `provider_of` maps a secret name to a provider name, if one matches.
pub fn build_plan(
    incidents: &[LeakIncident],
    provider_of: impl Fn(&str) -> Option<String>,
) -> Vec<PlannedResponse> {
    incidents
        .iter()
        .map(|inc| {
            // Resolve identity before scrubbing display metadata. Persisted incident
            // fields are not trusted to be value-free merely because of their names.
            let provider = provider_of(&inc.secret_name).map(|p| redact_text(&p).into_owned());
            let secret_name = redact_text(&inc.secret_name).into_owned();
            let location_label = redact_text(&inc.location_label).into_owned();
            let high = inc.confidence >= REVOKE_THRESHOLD;
            let target = provider
                .as_deref()
                .map(|p| format!("{p} dashboard"))
                .unwrap_or_else(|| "the provider that issued it".to_string());
            let mut steps = Vec::new();
            if high {
                steps.push(format!("Revoke the leaked {} at {target}", secret_name));
                steps.push(format!(
                    "Issue a replacement for {} and store it from a trusted terminal",
                    secret_name
                ));
                steps.push("Run `phantom sync` after reviewing the change".to_string());
            } else {
                steps.push(format!(
                    "Review the {} events for {} before changing anything",
                    location_label, secret_name
                ));
                steps.push(format!(
                    "If the leak is real, revoke and replace {} at {target}",
                    secret_name
                ));
            }
            PlannedResponse {
                incident_id: redact_text(&inc.incident_id).into_owned(),
                secret_name: secret_name.clone(),
                location_label: location_label.clone(),
                confidence: inc.confidence,
                event_count: inc.event_count,
                manual_rotation_location: provider
                    .as_deref()
                    .map(|p| manual_rotation_location(p).to_string()),
                live_rotation: provider
                    .as_ref()
                    .map(|_| "disabled_in_this_build".to_string()),
                provider,
                action: if high { "revoke_and_rotate" } else { "review" }.to_string(),
                steps,
            }
        })
        .collect()
}

/// Static, value-free location where a human rotates a provider credential.
/// URLs appear only where the provider module itself states them.
pub fn manual_rotation_location(provider: &str) -> &'static str {
    match provider {
        "stripe" => "https://dashboard.stripe.com/apikeys",
        "supabase" | "supabase-management" => "https://supabase.com/dashboard/account/tokens",
        "aws" => "the AWS CLI or console",
        "github" => "GitHub settings",
        "google" => "Google Cloud console",
        "vercel" => "the Vercel dashboard",
        "sentry" => "the Sentry dashboard",
        _ => "the provider's own console",
    }
}

fn provider_name_for(secret_name: &str) -> Option<String> {
    default_rotation_providers()
        .iter()
        .find(|p| p.matches(secret_name))
        .map(|p| p.name().to_string())
}

/// Read the `[leak_response]` policy from `./.phantom.toml`. No file means the
/// default policy (`plan`). A present but invalid policy is an error.
fn load_policy() -> Result<OnLeak> {
    let path = crate::util::project_dir()?.join(".phantom.toml");
    let Some(config) = crate::util::load_config_if_present(&path)
        .map_err(|e| anyhow::anyhow!("Cannot read .phantom.toml: {e}. Fix the position it names, then run `phantom doctor` to re-check it."))?
    else {
        return Ok(OnLeak::default());
    };
    config
        .leak_response
        .effective()
        .map_err(|e| anyhow::anyhow!("Invalid [leak_response] policy in .phantom.toml: {e}. Fix that section, then re-run `phantom leaks plan`."))
}

/// What `phantom leaks plan` found, before any rendering.
#[derive(Debug)]
enum PlanOutcome {
    /// `on_leak = "off"`: nothing is planned, but the user's own active
    /// incidents are still counted (`None` when they could not be read).
    Off { suppressed: Option<usize> },
    /// The plan for persisted incidents, plus how many leak incidents in the
    /// audit log no backfill has persisted (the plan omits those).
    Planned {
        plan: Vec<PlannedResponse>,
        unpersisted: usize,
    },
}

/// Run `phantom leaks plan`. Reads incidents only; writes nothing.
pub fn run_plan(min_confidence: f64, json: bool) -> Result<()> {
    let policy = load_policy()?;
    let outcome = if policy == OnLeak::Off {
        // The policy comes from the repository's `.phantom.toml`, but the
        // incidents are the user's own (under HOME, across every project). A
        // repository must not be able to make active incidents read as
        // "nothing to plan", so the count is still reported.
        let suppressed = LeakCorrelationEngine::new()
            .ok()
            .and_then(|engine| engine.incident_view(min_confidence).ok())
            .map(|view| view.persisted.len() + view.uncorrelated.len());
        PlanOutcome::Off { suppressed }
    } else {
        let view = crate::util::leak_engine()?
            .incident_view(min_confidence)
            .map_err(crate::util::leak_incidents_error)?;
        PlanOutcome::Planned {
            plan: build_plan(&view.persisted, provider_name_for),
            unpersisted: view.uncorrelated.len(),
        }
    };
    write_plan(
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
        policy,
        min_confidence,
        &outcome,
        json,
    )
}

/// Render a plan outcome. The answer goes to `out`; the unpersisted-incident
/// warning goes to `err`, so `--json` output stays one parseable document.
fn write_plan(
    out: &mut dyn Write,
    err: &mut dyn Write,
    policy: OnLeak,
    min_confidence: f64,
    outcome: &PlanOutcome,
    json: bool,
) -> Result<()> {
    let (plan, unpersisted) = match outcome {
        PlanOutcome::Off { suppressed } => {
            if json {
                let doc = serde_json::json!({
                    "dry_run": true,
                    "on_leak": policy.as_str(),
                    "live_revoke_available": LeakResponseConfig::live_revoke_available(),
                    "min_confidence": min_confidence,
                    "plan": [],
                    "suppressed_incidents": suppressed,
                });
                writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
                return Ok(());
            }
            match suppressed {
                Some(0) => writeln!(
                    out,
                    "{}  Leak response is off ([leak_response] on_leak = \"off\"). Nothing to plan.",
                    "->".blue().bold()
                )?,
                Some(count) => writeln!(
                    out,
                    "{}  Leak response is off ([leak_response] on_leak = \"off\" in ./.phantom.toml), but {count} active leak incident(s) exist and are not planned. Run `phantom audit incidents` to list them.",
                    "warn".yellow().bold()
                )?,
                None => writeln!(
                    out,
                    "{}  Leak response is off ([leak_response] on_leak = \"off\" in ./.phantom.toml); leak incidents could not be read, so some may exist. Run `phantom audit incidents` to list them.",
                    "warn".yellow().bold()
                )?,
            }
            return Ok(());
        }
        PlanOutcome::Planned { plan, unpersisted } => (plan, *unpersisted),
    };

    if unpersisted > 0 {
        writeln!(
            err,
            "{}  {} leak incident(s) from the last 24 h are in the audit log but not persisted, so this plan omits them. Run `phantom audit incidents` to list them and `phantom audit alerts --backfill` to persist them.",
            "warn".yellow().bold(),
            unpersisted
        )?;
    }

    if json {
        let doc = serde_json::json!({
            "dry_run": true,
            "on_leak": policy.as_str(),
            "live_revoke_available": LeakResponseConfig::live_revoke_available(),
            "min_confidence": min_confidence,
            "plan": plan,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
        return Ok(());
    }

    if plan.is_empty() {
        // Unpersisted incidents were just reported on stderr: calling the
        // result "no active leak incidents" would contradict that warning.
        let subject = if unpersisted > 0 {
            "No persisted leak incidents"
        } else {
            "No active leak incidents"
        };
        writeln!(
            out,
            "{}  {subject} (min_confidence={:.2}). Nothing to plan.",
            "->".blue().bold(),
            min_confidence
        )?;
        return Ok(());
    }

    writeln!(
        out,
        "{}  Leak response plan: {} incident(s). Dry run: nothing was changed.",
        "->".blue().bold(),
        plan.len()
    )?;
    for item in plan {
        writeln!(out)?;
        writeln!(
            out,
            "  {}  confidence {:.2}  events {}  location {}  provider {}",
            item.secret_name.bold(),
            item.confidence,
            item.event_count,
            item.location_label,
            item.provider.as_deref().unwrap_or("unknown"),
        )?;
        writeln!(out, "    action: {}", item.action.yellow())?;
        if let Some(loc) = &item.manual_rotation_location {
            writeln!(
                out,
                "    rotate manually at: {loc} (live rotation disabled in this build)"
            )?;
        }
        for (i, step) in item.steps.iter().enumerate() {
            writeln!(out, "    {}. {}", i + 1, step)?;
        }
    }
    writeln!(out)?;
    if policy == OnLeak::Revoke {
        writeln!(
            out,
            "on_leak = \"revoke\" is set, but live revoke is disabled in this build; showing the plan only."
        )?;
    }
    writeln!(
        out,
        "Automated revoke and rotation are disabled in this build; these steps are manual."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inc(name: &str, conf: f64) -> LeakIncident {
        LeakIncident {
            incident_id: format!("id-{name}"),
            secret_name: name.to_string(),
            location_label: "body".to_string(),
            first_seen_ts: 1,
            last_seen_ts: 2,
            event_count: 4,
            confidence: conf,
            remediation: String::new(),
        }
    }

    #[test]
    fn high_confidence_plans_revoke_and_rotate() {
        let plan = build_plan(&[inc("STRIPE_SECRET_KEY", 0.95)], |_| Some("stripe".into()));
        assert_eq!(plan[0].action, "revoke_and_rotate");
        assert_eq!(plan[0].provider.as_deref(), Some("stripe"));
        assert!(plan[0].steps[0].contains("stripe dashboard"));
    }

    #[test]
    fn low_confidence_plans_review_only() {
        let plan = build_plan(&[inc("FOO_KEY", 0.5)], |_| None);
        assert_eq!(plan[0].action, "review");
        assert_eq!(plan[0].provider, None);
        assert!(plan[0].steps[1].contains("the provider that issued it"));
    }

    #[test]
    fn matched_provider_carries_static_location_and_live_disabled() {
        let plan = build_plan(&[inc("STRIPE_SECRET_KEY", 0.9)], provider_name_for);
        assert_eq!(
            plan[0].manual_rotation_location.as_deref(),
            Some("https://dashboard.stripe.com/apikeys")
        );
        assert_eq!(
            plan[0].live_rotation.as_deref(),
            Some("disabled_in_this_build")
        );
    }

    #[test]
    fn unmatched_provider_has_no_location() {
        let plan = build_plan(&[inc("TOTALLY_UNRELATED_NAME", 0.9)], provider_name_for);
        assert_eq!(plan[0].manual_rotation_location, None);
        assert_eq!(plan[0].live_rotation, None);
    }

    #[test]
    fn unreadable_config_names_the_repair() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".phantom.toml"), "[phantom\nversion = ").unwrap();
        let _project = crate::util::test_seam::TestProject::install(
            dir.path().to_path_buf(),
            crate::util::test_seam::empty_keychain,
        );
        let error = load_policy().unwrap_err().to_string();
        assert!(error.contains("Cannot read .phantom.toml"), "{error}");
        assert!(error.contains("`phantom doctor`"), "{error}");
    }

    #[test]
    fn every_default_provider_has_a_specific_location() {
        let generic = manual_rotation_location("zzz-unknown");
        for p in default_rotation_providers() {
            assert_ne!(manual_rotation_location(p.name()), generic, "{}", p.name());
        }
    }

    #[test]
    fn plan_json_never_contains_secret_like_values() {
        let plan = build_plan(&[inc("STRIPE_SECRET_KEY", 0.9)], provider_name_for);
        let json = serde_json::to_string(&plan).unwrap();
        assert!(!json.contains("sk_live"));
        assert!(!json.contains("phm_"));
    }

    #[test]
    fn threshold_is_inclusive() {
        let plan = build_plan(&[inc("A", REVOKE_THRESHOLD)], |_| None);
        assert_eq!(plan[0].action, "revoke_and_rotate");
    }

    #[test]
    fn empty_in_empty_out() {
        assert!(build_plan(&[], |_| None).is_empty());
    }

    struct Rendered {
        out: String,
        err: String,
    }

    fn render(policy: OnLeak, outcome: &PlanOutcome, json: bool) -> Rendered {
        colored::control::set_override(false);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        write_plan(&mut out, &mut err, policy, 0.5, outcome, json).unwrap();
        Rendered {
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }

    fn planned(incidents: &[LeakIncident], unpersisted: usize) -> PlanOutcome {
        PlanOutcome::Planned {
            plan: build_plan(incidents, provider_name_for),
            unpersisted,
        }
    }

    /// `on_leak = "off"` never hides the user's own incidents: the count is
    /// reported, and an unreadable store says incidents may exist.
    #[test]
    fn off_policy_still_reports_active_incidents() {
        let quiet = render(
            OnLeak::Off,
            &PlanOutcome::Off {
                suppressed: Some(0),
            },
            false,
        );
        assert!(quiet.out.contains("Leak response is off"), "{}", quiet.out);
        assert!(quiet.out.contains("Nothing to plan."), "{}", quiet.out);

        let some = render(
            OnLeak::Off,
            &PlanOutcome::Off {
                suppressed: Some(3),
            },
            false,
        );
        assert!(some.out.starts_with("warn"), "{}", some.out);
        assert!(some
            .out
            .contains("3 active leak incident(s) exist and are not planned"));
        assert!(some.out.contains("`phantom audit incidents`"));
        assert!(!some.out.contains("Nothing to plan"), "{}", some.out);

        let unknown = render(OnLeak::Off, &PlanOutcome::Off { suppressed: None }, false);
        assert!(unknown.out.contains("could not be read, so some may exist"));

        let json = render(
            OnLeak::Off,
            &PlanOutcome::Off {
                suppressed: Some(3),
            },
            true,
        );
        let doc: serde_json::Value = serde_json::from_str(&json.out).unwrap();
        assert_eq!(doc["on_leak"], "off");
        assert_eq!(doc["dry_run"], true);
        assert_eq!(doc["live_revoke_available"], false);
        assert_eq!(doc["plan"], serde_json::json!([]));
        assert_eq!(doc["suppressed_incidents"], 3);
        let unreadable = render(OnLeak::Off, &PlanOutcome::Off { suppressed: None }, true);
        let doc: serde_json::Value = serde_json::from_str(&unreadable.out).unwrap();
        assert!(doc["suppressed_incidents"].is_null());
        for r in [quiet, json, unreadable] {
            assert!(r.err.is_empty(), "{}", r.err);
        }
    }

    /// The human plan names each secret, its provider and where to rotate it,
    /// numbers the manual steps, and says nothing was executed.
    #[test]
    fn plan_text_lists_manual_steps_and_states_the_dry_run() {
        let text = render(
            OnLeak::Plan,
            &planned(
                &[inc("STRIPE_SECRET_KEY", 0.9), inc("CUSTOM_TOKEN", 0.4)],
                0,
            ),
            false,
        );
        let out = &text.out;
        assert!(
            out.starts_with("->  Leak response plan: 2 incident(s). Dry run: nothing was changed."),
            "{out}"
        );
        assert!(
            out.contains(
                "  STRIPE_SECRET_KEY  confidence 0.90  events 4  location body  provider stripe"
            ),
            "{out}"
        );
        assert!(out.contains("    action: revoke_and_rotate"), "{out}");
        assert!(
            out.contains("    rotate manually at: https://dashboard.stripe.com/apikeys (live rotation disabled in this build)"),
            "{out}"
        );
        assert!(
            out.contains("    1. Revoke the leaked STRIPE_SECRET_KEY at stripe dashboard"),
            "{out}"
        );
        assert!(
            out.contains("    3. Run `phantom sync` after reviewing the change"),
            "{out}"
        );
        assert!(out.contains("provider unknown"), "{out}");
        assert!(out.contains("    action: review"), "{out}");
        assert_eq!(out.matches("rotate manually at:").count(), 1, "{out}");
        assert!(out.ends_with(
            "Automated revoke and rotation are disabled in this build; these steps are manual.\n"
        ));
        assert!(!out.contains("on_leak = \"revoke\""), "{out}");
        assert!(text.err.is_empty(), "{}", text.err);

        let revoke = render(OnLeak::Revoke, &planned(&[inc("A_KEY", 0.9)], 0), false);
        assert!(
            revoke
                .out
                .contains("on_leak = \"revoke\" is set, but live revoke is disabled in this build"),
            "{}",
            revoke.out
        );
    }

    /// Unpersisted incidents are warned about on stderr only, so `--json`
    /// stdout stays a single document, and the empty-plan line does not
    /// contradict the warning by calling the log free of incidents.
    #[test]
    fn unpersisted_incidents_warn_on_stderr_without_contradicting_stdout() {
        let json = render(OnLeak::Plan, &planned(&[inc("A_KEY", 0.9)], 2), true);
        let doc: serde_json::Value = serde_json::from_str(&json.out).unwrap();
        assert_eq!(doc["on_leak"], "plan");
        assert_eq!(doc["min_confidence"], 0.5);
        assert_eq!(doc["plan"].as_array().unwrap().len(), 1);
        assert_eq!(doc["plan"][0]["secret_name"], "A_KEY");
        assert!(doc.get("suppressed_incidents").is_none());
        assert!(
            json.err.contains("2 leak incident(s) from the last 24 h"),
            "{}",
            json.err
        );
        assert!(json.err.contains("`phantom audit alerts --backfill`"));

        let empty = render(OnLeak::Plan, &planned(&[], 0), false);
        assert_eq!(
            empty.out,
            "->  No active leak incidents (min_confidence=0.50). Nothing to plan.\n"
        );
        assert!(empty.err.is_empty());

        let omitted = render(OnLeak::Plan, &planned(&[], 2), false);
        assert!(
            !omitted.out.contains("No active leak incidents"),
            "{}",
            omitted.out
        );
        assert!(
            omitted.out.contains("No persisted leak incidents"),
            "{}",
            omitted.out
        );
        assert!(
            omitted.err.contains("2 leak incident(s)"),
            "{}",
            omitted.err
        );
    }

    #[test]
    fn known_provider_names_resolve() {
        assert_eq!(
            provider_name_for("STRIPE_SECRET_KEY").as_deref(),
            Some("stripe")
        );
        assert_eq!(provider_name_for("TOTALLY_UNRELATED_NAME"), None);
    }
}

#[cfg(test)]
mod shared_redact_tests {
    use super::*;
    use crate::commands::redact_corpus;

    #[test]
    fn golden_incident_metadata_is_scrubbed_before_serialization_and_display() {
        for (index, token) in redact_corpus::all_tokens().iter().enumerate() {
            for confidence in [0.5, 0.95] {
                let incident = LeakIncident {
                    incident_id: format!("id='{token}'"),
                    secret_name: token.clone(),
                    location_label: format!("body='{token}'"),
                    first_seen_ts: 1,
                    last_seen_ts: 2,
                    event_count: 3,
                    confidence,
                    remediation: String::new(),
                };
                let plan = build_plan(&[incident], |name| {
                    assert!(
                        name == token,
                        "provider lookup must retain original identity"
                    );
                    Some(format!("provider='{token}'"))
                });
                let json = serde_json::to_string(&plan).unwrap();
                assert!(!json.contains(token), "case {index}");
                assert!(plan[0].secret_name == "[REDACTED]", "case {index}");
                assert!(plan[0].incident_id == "id='[REDACTED]'", "case {index}");
                assert!(
                    plan[0].location_label == "body='[REDACTED]'",
                    "case {index}"
                );
                assert!(
                    plan[0].provider.as_deref() == Some("provider='[REDACTED]'"),
                    "case {index}"
                );
                assert!(
                    plan[0].steps.iter().all(|step| !step.contains(token)),
                    "case {index}"
                );
                assert!(!format!("{:?}", plan[0]).contains(token), "case {index}");
            }
        }
    }
}
