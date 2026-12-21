use super::*;

fn audit_log_read_error(error: impl std::fmt::Display) -> anyhow::Error {
    audit_log_error("verify audit log", error, "phantom audit verify")
}

pub fn run_verify(with_context: bool, json: bool) -> Result<()> {
    let clean = write_verify(
        with_context,
        json,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )?;
    if !clean {
        std::process::exit(1);
    }
    Ok(())
}

/// `phantom audit verify` into `out` and `err`. Returns whether the chain is
/// clean; the caller turns `false` into exit status 1 after the report is
/// written. Both the plain and `--with-context` reports carry the same
/// per-line and head diagnostics on `err`.
pub(super) fn write_verify(
    with_context: bool,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<bool> {
    let path = resolve_path()?;
    // Nothing is followed: a dangling symlink at the log is not "no log",
    // and a symlinked `~/.phantom` is refused.
    let log_present = phantom_core::audit::log_present(&path).map_err(audit_log_read_error)?;
    // A retained head checkpoint proves a signed era existed, so a missing log
    // beside it is a deletion: verify it (the walk reports a head mismatch)
    // instead of reporting a log that never started.
    let head_present = match phantom_core::audit::head_checkpoint_path() {
        Ok(head) => phantom_core::audit::log_present(&head).map_err(audit_log_read_error)?,
        Err(_) => false,
    };
    if !log_present && !head_present {
        if json {
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "log_present": false,
                    "clean": true,
                    "verified": 0,
                    "note": "No audit log found. Set PHANTOM_AUDIT=1 to start logging.",
                    "next_step": null,
                }))?
            )?;
        } else {
            writeln!(
                out,
                "{}  No audit log found - set {} to start logging.",
                "->".blue().bold(),
                "PHANTOM_AUDIT=1".cyan()
            )?;
        }
        return Ok(true);
    }

    if with_context && json {
        anyhow::bail!(
            "`phantom audit verify --with-context` has no JSON form; run `phantom audit verify --json` for the machine-readable result"
        );
    }

    if json {
        let report = phantom_core::audit::verify_log().map_err(audit_log_read_error)?;
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&verify_report_json(&report, log_present))?
        )?;
        return Ok(report.is_clean());
    }

    if !log_present {
        writeln!(
            err,
            "{}  {} is missing but its signed head checkpoint remains; the log was deleted or moved.",
            "!".red().bold(),
            path.display()
        )?;
    }

    let report = if with_context {
        let (report, events) =
            phantom_core::audit::verify_log_with_context().map_err(audit_log_read_error)?;
        writeln!(out, "{}", summary_line(&report))?;
        write_event_contexts(&events, out)?;
        report
    } else {
        let report = phantom_core::audit::verify_log().map_err(audit_log_read_error)?;
        writeln!(out, "{}", summary_line(&report))?;
        report
    };

    for (label, lines) in [
        ("Tampered", &report.tampered_lines),
        ("Malformed JSON", &report.malformed_lines),
        ("Sequence error", &report.sequence_error_lines),
    ] {
        if lines.is_empty() {
            continue;
        }
        let list: Vec<String> = lines.iter().map(|n| n.to_string()).collect();
        writeln!(
            err,
            "{}  {label} at line{}: {}",
            "!".red().bold(),
            if lines.len() == 1 { "" } else { "s" },
            list.join(", ").red()
        )?;
    }
    if report.head_missing {
        writeln!(
            err,
            "{}  Audit head checkpoint is missing; tail truncation cannot be ruled out.",
            "!".red().bold()
        )?;
    }
    if report.head_mismatch {
        writeln!(
            err,
            "{}  Audit head checkpoint does not match the log tail.",
            "!".red().bold()
        )?;
    }
    for step in verify_failure_steps(&report) {
        writeln!(out, "  {} {}", "->".blue().bold(), step)?;
    }
    Ok(report.is_clean())
}

/// The one-line verdict shared by the plain and `--with-context` reports.
fn summary_line(report: &phantom_core::audit::VerifyReport) -> String {
    let status = if report.is_clean() {
        "ok".green().bold().to_string()
    } else {
        "FAILED".red().bold().to_string()
    };
    let count = |n: usize| {
        if n > 0 {
            n.to_string().red().bold().to_string()
        } else {
            n.to_string()
        }
    };
    let head = if report.head_missing {
        "missing".red().bold().to_string()
    } else if report.head_mismatch {
        "mismatch".red().bold().to_string()
    } else {
        "ok".to_string()
    };
    format!(
        "{}  verified: {} · tampered: {} · malformed: {} · sequence: {} · head: {} · legacy: {}",
        status,
        report.verified.to_string().cyan(),
        count(report.tampered),
        count(report.malformed),
        count(report.sequence_errors),
        head,
        report.legacy.to_string().dimmed(),
    )
}

/// Guidance for a failed chain verification, shared by the human report and
/// `verify --json`'s `next_step`. Fixed vocabulary only: public commands and
/// the troubleshooting guide — never paths, event contents, or values.
fn verify_failure_steps(report: &phantom_core::audit::VerifyReport) -> Vec<&'static str> {
    if report.is_clean() {
        return Vec::new();
    }
    let mut steps = Vec::new();
    if report.tampered > 0 || report.malformed > 0 || report.sequence_errors > 0 {
        steps.push(
            "Treat the audit log as unreliable for the flagged period and compare it with a backup copy before relying on it.",
        );
    }
    if report.head_missing || report.head_mismatch {
        steps.push(
            "The signed head checkpoint is missing or does not match the log tail, so truncation cannot be ruled out; restore the log and checkpoint from a trusted backup if one exists.",
        );
    }
    steps.push(
        "If tampering is suspected, treat it as a security incident: check `phantom audit incidents` and `phantom leaks plan`, then revoke and replace affected credentials at their providers (see the audit log section of the troubleshooting guide).",
    );
    steps
}

/// The `phantom audit verify --json` object. Counts, line numbers, and a
/// `next_step` sentence when verification failed: it never carries event
/// names, values, or HMACs.
fn verify_report_json(report: &phantom_core::audit::VerifyReport, log_present: bool) -> Value {
    let head = if report.head_missing {
        "missing"
    } else if report.head_mismatch {
        "mismatch"
    } else {
        "ok"
    };
    let steps = verify_failure_steps(report);
    serde_json::json!({
        "log_present": log_present,
        "clean": report.is_clean(),
        "verified": report.verified,
        "tampered": report.tampered,
        "malformed": report.malformed,
        "sequence_errors": report.sequence_errors,
        "legacy": report.legacy,
        "head": head,
        "tampered_lines": report.tampered_lines,
        "malformed_lines": report.malformed_lines,
        "sequence_error_lines": report.sequence_error_lines,
        "next_step": (!steps.is_empty()).then(|| steps.join(" ")),
    })
}

/// `phantom audit verify --with-context`: the decrypted `encrypted_context`
/// for every event in the log, a forensics view of audit metadata.
fn write_event_contexts(
    events: &[phantom_core::audit::VerifiedEventWithContext],
    out: &mut dyn Write,
) -> Result<()> {
    writeln!(out)?;
    writeln!(out, "{}  Decrypted context per event:", "->".blue().bold())?;
    writeln!(out)?;

    for ev in events {
        let v: serde_json::Value = match serde_json::from_str(&ev.raw) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let ts = v["ts"].as_u64().map(format_unix_ts).unwrap_or_default();
        let op = v["op"].as_str().unwrap_or("?");
        let seq = v["seq"].as_u64().map(|s| s.to_string()).unwrap_or_default();

        write!(out, "  {} [{}] {}", ts.dimmed(), seq.cyan(), op.bold())?;
        if let Some(name) = v["name"].as_str() {
            write!(out, "  {}", name.bold())?;
        }
        writeln!(out)?;

        match (&ev.context, &ev.context_error) {
            (Some(ctx), _) => {
                writeln!(
                    out,
                    "    {} process={} hostname={} ppid={} cwd={}",
                    "context:".green(),
                    ctx.process_name.cyan(),
                    ctx.hostname.cyan(),
                    ctx.ppid.to_string().cyan(),
                    ctx.cwd.dimmed(),
                )?;
            }
            (None, Some(err)) => {
                writeln!(out, "    {} {}", "context error:".yellow(), err.dimmed())?;
            }
            (None, None) => {
                writeln!(out, "    {}", "no encrypted context".dimmed())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_core::audit::VerifyReport;

    fn report(
        tampered: usize,
        malformed: usize,
        sequence_errors: usize,
        head_missing: bool,
        head_mismatch: bool,
    ) -> VerifyReport {
        VerifyReport {
            verified: 3,
            tampered,
            legacy: 0,
            malformed,
            sequence_errors,
            head_missing,
            head_mismatch,
            tampered_lines: vec![],
            malformed_lines: vec![],
            sequence_error_lines: vec![],
        }
    }

    #[test]
    fn audit_log_read_error_says_what_failed_and_what_to_do() {
        let message = audit_log_read_error("Permission denied").to_string();
        assert!(
            message.starts_with("Failed to verify audit log: Permission denied."),
            "{message}"
        );
        assert!(message.contains("not a symlink"), "{message}");
        assert!(
            message.contains("`phantom audit verify` again"),
            "{message}"
        );
    }

    #[test]
    fn clean_report_has_no_failure_steps() {
        let clean = report(0, 0, 0, false, false);
        assert!(verify_failure_steps(&clean).is_empty());
    }

    #[test]
    fn content_failures_point_at_the_flagged_period() {
        for failed in [
            report(1, 0, 0, false, false),
            report(0, 1, 0, false, false),
            report(0, 0, 1, false, false),
        ] {
            let steps = verify_failure_steps(&failed);
            assert_eq!(steps.len(), 2, "{steps:?}");
            assert!(steps[0].contains("unreliable for the flagged period"));
            assert!(steps[1].contains("security incident"));
        }
    }

    #[test]
    fn head_failures_point_at_truncation() {
        for failed in [report(0, 0, 0, true, false), report(0, 0, 0, false, true)] {
            let steps = verify_failure_steps(&failed);
            assert_eq!(steps.len(), 2, "{steps:?}");
            assert!(steps[0].contains("truncation cannot be ruled out"));
            assert!(steps[1].contains("security incident"));
        }
    }

    #[test]
    fn every_failure_ends_with_the_incident_step() {
        let steps = verify_failure_steps(&report(1, 1, 1, true, true));
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert!(steps[2].contains("`phantom audit incidents`"));
        assert!(steps[2].contains("`phantom leaks plan`"));
    }

    #[test]
    fn failure_steps_stay_value_free() {
        let steps = verify_failure_steps(&report(2, 1, 1, true, true));
        for step in steps {
            assert!(!step.contains('/'), "{step}");
            assert!(!step.contains(".phantom"), "{step}");
        }
    }

    #[test]
    fn json_next_step_is_null_when_clean_and_text_when_not() {
        let clean = verify_report_json(&report(0, 0, 0, false, false), true);
        assert!(clean["next_step"].is_null());

        let failed = verify_report_json(&report(1, 0, 0, false, false), true);
        let step = failed["next_step"].as_str().unwrap();
        assert!(step.contains("unreliable for the flagged period"), "{step}");
        assert!(step.contains("`phantom audit incidents`"), "{step}");
        assert!(failed["clean"].as_bool() == Some(false));
    }

    // ── `phantom audit verify` against a real signed log ──────────────

    use crate::test_support::with_audit_home;

    /// What one `write_verify` call produced.
    struct Verified {
        clean: Result<bool>,
        out: String,
        err: String,
    }

    impl Verified {
        fn json(&self) -> Value {
            assert!(self.clean.is_ok(), "{:?}", self.clean);
            serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}", self.out))
        }
    }

    fn verify(with_context: bool, json: bool) -> Verified {
        colored::control::set_override(false);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let clean = write_verify(with_context, json, &mut out, &mut err);
        Verified {
            clean,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }

    /// Rewrite the one event naming `from` so it names `to`, returning its
    /// 1-based line number in the log.
    fn edit_event(log: &std::path::Path, from: &str, to: &str) -> usize {
        let original = std::fs::read_to_string(log).unwrap();
        let line = original
            .lines()
            .position(|l| l.contains(from))
            .expect("event in log")
            + 1;
        std::fs::write(log, original.replace(from, to)).unwrap();
        line
    }

    /// A temporary HOME whose signed audit log holds three events.
    fn with_signed_log<T>(test: impl FnOnce(&std::path::Path) -> T) -> T {
        with_audit_home(|_| {
            for name in ["VERIFY_ALPHA", "VERIFY_BETA", "VERIFY_GAMMA"] {
                phantom_core::audit::log_result("vault.store", Some(name)).unwrap();
            }
            test(&phantom_core::audit::log_path().unwrap())
        })
    }

    #[test]
    fn a_home_without_a_log_is_clean_and_says_how_to_start() {
        with_audit_home(|_| {
            let json = verify(false, true).json();
            assert_eq!(json["log_present"], false);
            assert_eq!(json["clean"], true);
            assert!(json["next_step"].is_null());

            let text = verify(false, false);
            assert!(matches!(text.clean, Ok(true)));
            assert!(text.out.contains("No audit log found"), "{}", text.out);
            assert!(text.out.contains("PHANTOM_AUDIT=1"), "{}", text.out);
        });
    }

    #[test]
    fn an_intact_chain_verifies_clean_in_both_forms() {
        with_signed_log(|_| {
            let json = verify(false, true).json();
            assert_eq!(json["clean"], true);
            assert_eq!(json["verified"], 3);
            assert_eq!(json["head"], "ok");
            assert!(json["next_step"].is_null());

            let text = verify(false, false);
            assert!(matches!(text.clean, Ok(true)));
            assert!(text.out.starts_with("ok  verified: 3 "), "{}", text.out);
            assert!(text.out.contains("head: ok"), "{}", text.out);
            assert!(text.err.is_empty(), "{}", text.err);
        });
    }

    #[test]
    fn an_edited_event_fails_verification_and_names_its_line() {
        with_signed_log(|log| {
            let line = edit_event(log, "VERIFY_BETA", "VERIFY_OTHER");

            let json = verify(false, true).json();
            assert_eq!(json["clean"], false);
            assert_eq!(json["tampered"], 1, "{json}");
            assert_eq!(json["tampered_lines"], serde_json::json!([line]));
            let next = json["next_step"].as_str().unwrap();
            assert!(next.contains("unreliable for the flagged period"), "{next}");
            assert!(!json.to_string().contains("VERIFY_"), "names stay out");

            let text = verify(false, false);
            assert!(matches!(text.clean, Ok(false)));
            assert!(text.out.starts_with("FAILED  "), "{}", text.out);
            assert!(text.out.contains("security incident"), "{}", text.out);
            let named = format!("Tampered at line: {line}\n");
            assert!(text.err.contains(&named), "{}", text.err);
        });
    }

    #[test]
    fn a_dropped_tail_event_is_caught_by_the_head_checkpoint() {
        with_signed_log(|log| {
            let original = std::fs::read_to_string(log).unwrap();
            let kept: Vec<&str> = original.lines().take(2).collect();
            std::fs::write(log, format!("{}\n", kept.join("\n"))).unwrap();

            let json = verify(false, true).json();
            assert_eq!(json["clean"], false);
            assert_eq!(json["head"], "mismatch", "{json}");
            assert!(json["next_step"]
                .as_str()
                .unwrap()
                .contains("truncation cannot be ruled out"));

            let text = verify(false, false);
            assert!(matches!(text.clean, Ok(false)));
            assert!(
                text.err.contains("does not match the log tail"),
                "{}",
                text.err
            );
        });
    }

    #[test]
    fn a_deleted_log_beside_its_checkpoint_is_reported_not_treated_as_new() {
        with_signed_log(|log| {
            std::fs::remove_file(log).unwrap();

            let json = verify(false, true).json();
            assert_eq!(json["log_present"], false);
            assert_eq!(json["clean"], false, "{json}");

            let text = verify(false, false);
            assert!(matches!(text.clean, Ok(false)));
            assert!(!text.out.contains("No audit log found"), "{}", text.out);
            assert!(text.err.contains("was deleted or moved"), "{}", text.err);
        });
    }

    #[test]
    fn with_context_has_no_json_form_and_writes_nothing() {
        with_signed_log(|_| {
            let refused = verify(true, true);
            let message = format!("{:#}", refused.clean.unwrap_err());
            assert!(message.contains("no JSON form"), "{message}");
            assert!(message.contains("phantom audit verify --json"), "{message}");
            assert!(refused.out.is_empty() && refused.err.is_empty());
        });
    }

    #[test]
    fn with_context_lists_every_event_and_the_same_diagnostics() {
        with_signed_log(|log| {
            let clean = verify(true, false);
            assert!(matches!(clean.clean, Ok(true)));
            assert!(clean.out.starts_with("ok  verified: 3 "), "{}", clean.out);
            assert!(clean.out.contains("Decrypted context per event"));
            for name in ["VERIFY_ALPHA", "VERIFY_BETA", "VERIFY_GAMMA"] {
                assert!(clean.out.contains(name), "{name}: {}", clean.out);
            }
            assert_eq!(clean.out.matches("vault.store").count(), 3);

            // The forensic view of a tampered log names the line too, the
            // same as the plain report.
            let line = edit_event(log, "VERIFY_BETA", "VERIFY_OTHER");
            let tampered = verify(true, false);
            assert!(matches!(tampered.clean, Ok(false)));
            assert!(tampered.out.starts_with("FAILED  "), "{}", tampered.out);
            let named = format!("Tampered at line: {line}\n");
            assert!(tampered.err.contains(&named), "{}", tampered.err);
            assert!(tampered.out.contains("security incident"));
        });
    }
}
