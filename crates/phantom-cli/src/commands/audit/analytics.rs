use super::*;

pub fn run_stats(
    json: bool,
    top: usize,
    analytics: bool,
    min_anomaly_score: Option<f64>,
) -> Result<()> {
    write_stats(
        json,
        top,
        analytics,
        min_anomaly_score,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// `phantom audit stats`, writing stdout to `out` and stderr to `err`. With
/// `--json`, `out` is always one JSON object and any hint goes to `err`.
pub(super) fn write_stats(
    json: bool,
    top: usize,
    analytics: bool,
    min_anomaly_score: Option<f64>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    // When --analytics is requested (or --min-anomaly-score is provided),
    // delegate to the analytics engine which returns richer per-secret data.
    if analytics || min_anomaly_score.is_some() {
        let report =
            phantom_core::analytics::compute_analytics(phantom_core::analytics::Period::All)
                .map_err(|e| anyhow::anyhow!("Failed to compute analytics: {e}. The audit log may be unreadable or corrupt; run `phantom audit verify` to check it"))?;
        return render_stats_analytics(&report, json, top, min_anomaly_score, out, err);
    }

    let stats = phantom_core::audit::audit_stats()
        .map_err(|e| audit_log_error("read audit log", e, "phantom audit stats"))?;

    let secrets = if top > 0 && top < stats.secrets.len() {
        &stats.secrets[..top]
    } else {
        &stats.secrets[..]
    };

    if stats.total_events == 0 && !json {
        writeln!(
            out,
            "{}  No audit events yet - set {} to start logging.",
            "->".blue().bold(),
            "PHANTOM_AUDIT=1".cyan()
        )?;
        return Ok(());
    }

    if json {
        if stats.total_events == 0 {
            writeln!(
                err,
                "{}  No audit events yet - set {} to start logging.",
                "->".blue().bold(),
                "PHANTOM_AUDIT=1".cyan()
            )?;
        }
        // Emit a JSON object with the full stats, limited secrets slice.
        let envelope = serde_json::json!({
            "total_events": stats.total_events,
            "secret_events": stats.secret_events,
            "first_event_ts": stats.first_event_ts,
            "last_event_ts": stats.last_event_ts,
            "secrets": secrets,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&envelope)?)?;
        return Ok(());
    }

    // Header
    writeln!(
        out,
        "{}  {} total events · {} name a secret · log covers {}",
        "->".blue().bold(),
        stats.total_events.to_string().cyan(),
        stats.secret_events.to_string().cyan(),
        match (stats.first_event_ts, stats.last_event_ts) {
            (Some(f), Some(l)) => format!(
                "{} → {}",
                format_unix_ts(f).dimmed(),
                format_unix_ts(l).dimmed()
            ),
            _ => "unknown range".dimmed().to_string(),
        }
    )?;

    if secrets.is_empty() {
        writeln!(
            out,
            "{}  No per-secret events recorded.",
            "->".blue().bold()
        )?;
        return Ok(());
    }

    writeln!(out)?;

    // Column widths
    let name_w = secrets
        .iter()
        .map(|s| s.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    writeln!(
        out,
        "  {:<name_w$}  {:>6}  {:>6}  {:>7}  {:>7}  {}",
        "SECRET".bold(),
        "TOTAL".bold(),
        "STORES".bold(),
        "FETCHES".bold(),
        "DELETES".bold(),
        "LAST SEEN".bold(),
        name_w = name_w,
    )?;
    writeln!(out, "  {}", "-".repeat(name_w + 38))?;

    let now = phantom_core::clock::now_unix();

    for s in secrets {
        let age = if s.last_seen_ts > 0 {
            crate::util::human_age(now.saturating_sub(s.last_seen_ts))
        } else {
            "unknown".to_string()
        };

        // Colour-code: yellow if not seen in >7 days, red if >30 days.
        let age_str = if s.last_seen_ts > 0 {
            let secs_ago = now.saturating_sub(s.last_seen_ts);
            if secs_ago > 30 * 86400 {
                age.red().to_string()
            } else if secs_ago > 7 * 86400 {
                age.yellow().to_string()
            } else {
                age.dimmed().to_string()
            }
        } else {
            age.dimmed().to_string()
        };

        writeln!(
            out,
            "  {:<name_w$}  {:>6}  {:>6}  {:>7}  {:>7}  {}",
            s.name.bold(),
            s.total,
            s.stores,
            s.retrieves,
            s.deletes,
            age_str,
            name_w = name_w,
        )?;
    }

    Ok(())
}

/// Rows shown by `phantom audit stats --analytics`, after the anomaly-score
/// floor and `--top` limit.
fn select_analytics_rows(
    report: &phantom_core::analytics::AnalyticsReport,
    top: usize,
    min_anomaly_score: Option<f64>,
) -> Vec<&phantom_core::analytics::SecretAnalytics> {
    let mut rows: Vec<&phantom_core::analytics::SecretAnalytics> = report
        .secrets
        .iter()
        .filter(|s| min_anomaly_score.is_none_or(|min| s.anomaly_score >= min))
        .collect();
    if top > 0 && top < rows.len() {
        rows.truncate(top);
    }
    rows
}

/// The `phantom audit stats --analytics --json` envelope. Same shape whether
/// or not any events exist.
fn stats_analytics_json(
    report: &phantom_core::analytics::AnalyticsReport,
    rows: &[&phantom_core::analytics::SecretAnalytics],
) -> Value {
    serde_json::json!({
        "generated_at": report.generated_at,
        "secrets": rows,
    })
}

/// Render `phantom audit stats --analytics`. With `--json`, `out` always
/// carries the `{generated_at, secrets}` envelope (an empty `secrets` list
/// when nothing is logged) and the human hint goes to `err`.
pub(super) fn render_stats_analytics(
    report: &phantom_core::analytics::AnalyticsReport,
    json: bool,
    top: usize,
    min_anomaly_score: Option<f64>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    if report.secrets.is_empty() {
        let hint = format!(
            "{}  No audit events yet - set {} to start logging.",
            "->".blue().bold(),
            "PHANTOM_AUDIT=1".cyan()
        );
        if !json {
            writeln!(out, "{hint}")?;
            return Ok(());
        }
        // Keep stdout machine-readable: the hint goes to stderr and the
        // normal envelope is emitted with an empty `secrets` list below.
        writeln!(err, "{hint}")?;
    }

    let secrets = select_analytics_rows(report, top, min_anomaly_score);

    if json {
        let envelope = stats_analytics_json(report, &secrets);
        writeln!(out, "{}", serde_json::to_string_pretty(&envelope)?)?;
        return Ok(());
    }

    // Human-readable table
    writeln!(
        out,
        "{}  Analytics for {} secret(s){}",
        "->".blue().bold(),
        secrets.len(),
        min_anomaly_score
            .map(|s| format!(" (anomaly_score ≥ {s:.2})"))
            .unwrap_or_default()
            .dimmed()
    )?;
    writeln!(out)?;

    let name_w = secrets
        .iter()
        .map(|s| s.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    writeln!(
        out,
        "  {:<name_w$}  {:>7}  {:>8}  {:>8}  {:>8}  {:>7}",
        "SECRET".bold(),
        "ACCESSES".bold(),
        "AVG/DAY".bold(),
        "MAX/DAY".bold(),
        "MIN/DAY".bold(),
        "ANOMALY".bold(),
        name_w = name_w,
    )?;
    writeln!(out, "  {}", "-".repeat(name_w + 46))?;

    for s in &secrets {
        let score_str = if s.anomaly_score >= 0.6 {
            format!("{:.2}", s.anomaly_score).red().bold().to_string()
        } else if s.anomaly_score >= 0.4 {
            format!("{:.2}", s.anomaly_score).yellow().to_string()
        } else {
            format!("{:.2}", s.anomaly_score).dimmed().to_string()
        };

        writeln!(
            out,
            "  {:<name_w$}  {:>7}  {:>8.2}  {:>8}  {:>8}  {:>7}",
            s.name.bold(),
            s.access_count,
            s.daily_avg,
            s.max_daily,
            s.min_daily,
            score_str,
            name_w = name_w,
        )?;
    }

    Ok(())
}

pub fn run_export(format: &str, period: &str, min_anomaly_score: Option<f64>) -> Result<()> {
    write_export(
        format,
        period,
        min_anomaly_score,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// `phantom audit export`, writing stdout to `out` and stderr to `err`.
pub(super) fn write_export(
    format: &str,
    period: &str,
    min_anomaly_score: Option<f64>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    let period = phantom_core::analytics::Period::parse(period).ok_or_else(|| {
        anyhow::anyhow!(
            "Invalid period '{period}'. Use: 7d, 30d, or all (for example `--period 30d`)"
        )
    })?;

    if !matches!(format, "csv" | "json") {
        return Err(anyhow::anyhow!(
            "Invalid format '{format}'. Use: csv or json (for example `--format json`)"
        ));
    }

    let records = phantom_core::analytics::export_records(period, min_anomaly_score)
        .map_err(|e| anyhow::anyhow!("Failed to export records: {e}. The audit log may be unreadable or corrupt; run `phantom audit verify` to check it"))?;

    if records.is_empty() {
        writeln!(
            err,
            "{}  No access records found for the requested period/filter.",
            "->".blue().bold()
        )?;
    }
    // Stdout stays machine-readable when nothing matches: an empty JSON array
    // for json, nothing at all for csv.
    if format == "json" {
        writeln!(out, "{}", serde_json::to_string_pretty(&records)?)?;
    } else if !records.is_empty() {
        write!(out, "{}", phantom_core::analytics::records_to_csv(&records))?;
    }

    Ok(())
}

/// `phantom audit analytics` - full analytics export for external dashboards.
/// With `--auto-alert-on-anomaly`, exits 1 after the report is written when
/// any secret meets the threshold.
pub fn run_analytics(
    window: u32,
    min_anomaly_score: Option<f64>,
    format: &str,
    export: Option<&str>,
    auto_alert_on_anomaly: bool,
) -> Result<()> {
    let project_dir = match export {
        Some(_) => Some(std::env::current_dir().context(crate::util::PROJECT_DIR_FIX)?),
        None => None,
    };
    let clean = write_analytics(
        window,
        min_anomaly_score,
        format,
        project_dir.as_deref().zip(export),
        auto_alert_on_anomaly,
        phantom_core::clock::now_unix(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )?;
    if !clean {
        std::process::exit(1);
    }
    Ok(())
}

/// `phantom audit analytics` into `out` and `err`, evaluated at `now`.
///
/// 1. Read the audit log for the last `window` days (0 = all history).
/// 2. Compute per-secret analytics and daily access buckets.
/// 3. Write JSON or CSV to `out`, or to a new project file when `export` is
///    `Some((project_dir, filename))`.
///
/// Returns whether the CI gate passed: `false` only when
/// `auto_alert_on_anomaly` is set and some secret's anomaly score meets the
/// threshold (`min_anomaly_score`, default 0.5). The caller turns that into
/// exit status 1 after the report is written.
#[allow(clippy::too_many_arguments)]
pub(super) fn write_analytics(
    window: u32,
    min_anomaly_score: Option<f64>,
    format: &str,
    export: Option<(&std::path::Path, &str)>,
    auto_alert_on_anomaly: bool,
    now: u64,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<bool> {
    use phantom_core::analytics::{export_analytics, records_to_csv, Period};

    if !matches!(format, "json" | "csv") {
        return Err(anyhow::anyhow!(
            "Invalid format '{}'. Use: json or csv (for example `--format json`)",
            format
        ));
    }

    // Bind an absent, project-local destination before reading the audit log.
    // A path that appears while analytics are computed is then rejected by the
    // exact-before publication below instead of being overwritten.
    let export_plan = export
        .map(|(project_dir, filename)| prepare_analytics_export_in(project_dir, filename))
        .transpose()?;

    let period = Period::from_window_days(window);

    // One read of the log against one clock reading, so the summary and the
    // records describe the same events.
    let phantom_core::analytics::AnalyticsExport { report, records } =
        export_analytics(period, min_anomaly_score, now)
            .map_err(|e| anyhow::anyhow!("Failed to compute analytics: {e}. The audit log may be unreadable or corrupt; run `phantom audit verify` to check it"))?;

    let analytics: Vec<&phantom_core::analytics::SecretAnalytics> = report
        .secrets
        .iter()
        .filter(|s| min_anomaly_score.is_none_or(|min| s.anomaly_score >= min))
        .collect();

    // Build the output string.
    let mut output = if format == "csv" {
        records_to_csv(&records)
    } else {
        // Build daily bucket time-series for BI tools.
        let mut daily_buckets: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, u64>,
        > = std::collections::BTreeMap::new();
        for rec in &records {
            let iso = phantom_core::calendar::unix_to_iso8601(rec.ts / 86400 * 86400);
            let day_key = iso[..10].to_string(); // YYYY-MM-DD
            *daily_buckets
                .entry(rec.name.clone())
                .or_default()
                .entry(day_key)
                .or_insert(0) += 1;
        }
        let time_series: Vec<serde_json::Value> = daily_buckets
            .iter()
            .map(|(name, days)| {
                let buckets: Vec<serde_json::Value> = days
                    .iter()
                    .map(|(day, count)| serde_json::json!({"date": day, "count": count}))
                    .collect();
                serde_json::json!({"name": name, "daily_buckets": buckets})
            })
            .collect();

        let out = serde_json::json!({
            "generated_at": report.generated_at,
            "window_days": window,
            "analytics": analytics,
            "records": records,
            "time_series": time_series,
        });
        serde_json::to_string_pretty(&out)?
    };
    // Stdout and an exported file get the same bytes, ending in a newline.
    if !output.ends_with('\n') {
        output.push('\n');
    }

    const MAX_ANALYTICS_EXPORT_BYTES: usize = 64 * 1024 * 1024;
    if output.len() > MAX_ANALYTICS_EXPORT_BYTES {
        anyhow::bail!(
            "Analytics export is {} bytes; refusing output larger than {} bytes",
            output.len(),
            MAX_ANALYTICS_EXPORT_BYTES
        );
    }

    // Write output.
    if let Some(plan) = export_plan {
        plan.commit(output.as_bytes())?;
        writeln!(
            err,
            "{}  Analytics exported to {}",
            "->".blue().bold(),
            plan.path.display().to_string().cyan()
        )?;
    } else {
        write!(out, "{output}")?;
    }

    // CI gate: report every secret at or above the anomaly threshold.
    if auto_alert_on_anomaly {
        let threshold = min_anomaly_score.unwrap_or(0.5);
        let flagged: Vec<&str> = analytics
            .iter()
            .filter(|s| s.anomaly_score >= threshold)
            .map(|s| s.name.as_str())
            .collect();
        if !flagged.is_empty() {
            writeln!(
                err,
                "{}  {} secret(s) exceed anomaly threshold {:.2}: {}",
                "ALERT".red().bold(),
                flagged.len(),
                threshold,
                flagged.join(", ").red()
            )?;
            return Ok(false);
        }
    }

    Ok(true)
}

#[derive(Debug)]
pub(super) struct AnalyticsExportPlan {
    pub(super) path: std::path::PathBuf,
}

impl AnalyticsExportPlan {
    pub(super) fn commit(&self, output: &[u8]) -> Result<()> {
        phantom_core::fs::atomic_write_if_unchanged(&self.path, None, output).with_context(|| {
            format!(
                "Refusing to overwrite analytics export destination {}",
                self.path.display()
            )
        })
    }
}

pub(super) fn prepare_analytics_export_in(
    project_dir: &std::path::Path,
    filename: &str,
) -> Result<AnalyticsExportPlan> {
    phantom_core::fs::validate_project_filename(filename).context("Invalid --export filename; use a plain file name in this project (no directories or ..), for example `--export analytics.json`")?;
    let path = project_dir.join(filename);
    if phantom_core::fs::read_regular_file(&path)
        .with_context(|| format!("Refusing unsafe analytics export target {}", path.display()))?
        .is_some()
    {
        anyhow::bail!(
            "Analytics export destination already exists; refusing to overwrite {}. Choose a new --export filename, or move the old file away first.",
            path.display()
        );
    }
    Ok(AnalyticsExportPlan { path })
}

#[cfg(test)]
mod errmsg_tests {
    use super::*;

    #[test]
    fn invalid_period_and_format_show_a_working_flag() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let error = write_export("json", "yearly", None, &mut out, &mut err)
            .unwrap_err()
            .to_string();
        assert!(error.contains("`--period 30d`"), "{error}");
        let error = write_export("xml", "30d", None, &mut out, &mut err)
            .unwrap_err()
            .to_string();
        assert!(error.contains("`--format json`"), "{error}");
        let error = write_analytics(30, None, "xml", None, false, 0, &mut out, &mut err)
            .unwrap_err()
            .to_string();
        assert!(error.contains("`--format json`"), "{error}");
    }

    #[test]
    fn a_bad_export_filename_shows_a_working_example() {
        let dir = tempfile::tempdir().unwrap();
        let error = prepare_analytics_export_in(dir.path(), "../escape.json").unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("`--export analytics.json`"), "{message}");
    }
}
