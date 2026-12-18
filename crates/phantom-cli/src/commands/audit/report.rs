use super::*;

/// `phantom audit export-range` - export audit rows with date-range + field filters.
///
/// Writes CSV or JSON to stdout. Rows include: timestamp, datetime, operation,
/// secret_name, pid, hostname (decrypted from encrypted_context if available), severity.
pub fn run_export_range(
    format: &str,
    from: &str,
    to: &str,
    name: Option<&str>,
    op: Option<&str>,
    pid: Option<u64>,
) -> Result<()> {
    write_export_range(
        format,
        from,
        to,
        ExportRangeFields { name, op, pid },
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// The `--name`, `--op` and `--pid` filters of `phantom audit export-range`.
pub(super) struct ExportRangeFields<'a> {
    pub(super) name: Option<&'a str>,
    pub(super) op: Option<&'a str>,
    pub(super) pid: Option<u64>,
}

/// `phantom audit export-range`, writing stdout to `out` and stderr to `err`.
pub(super) fn write_export_range(
    format: &str,
    from: &str,
    to: &str,
    fields: ExportRangeFields<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    use phantom_core::audit_export::{parse_date_range, AuditExporter, ExportFilter};
    let ExportRangeFields { name, op, pid } = fields;

    if !matches!(format, "csv" | "json") {
        return Err(anyhow::anyhow!(
            "Invalid format '{format}'. Supported formats are csv and json: re-run with `--format csv` or `--format json`"
        ));
    }
    let (from_ts, to_ts) = parse_date_range(from, to).map_err(anyhow::Error::msg)?;

    let exporter = AuditExporter::new().map_err(|e| {
        audit_log_error(
            "initialise the audit exporter",
            e,
            "phantom audit export-range",
        )
    })?;

    let filter = ExportFilter {
        from_ts,
        to_ts,
        secret_name: name.map(|s| s.to_string()),
        operation: op.map(|s| s.to_string()),
        pid,
    };

    let rows = exporter
        .export_rows(&filter)
        .map_err(|e| audit_log_error("export audit rows", e, "phantom audit export-range"))?;

    if rows.is_empty() {
        writeln!(
            err,
            "{}  No audit rows match the requested filters.",
            "->".blue().bold()
        )?;
    }
    write!(out, "{}", render_export_range(format, &rows)?)?;

    Ok(())
}

/// The exact stdout of `phantom audit export-range`. An empty match stays
/// machine-readable, like `phantom audit export`: JSON is an empty array, so
/// `| jq` sees valid input instead of nothing. CSV keeps the empty-stdout
/// behavior `phantom audit export` has for no records.
pub(super) fn render_export_range(
    format: &str,
    rows: &[phantom_core::audit_export::AuditExportRow],
) -> Result<String> {
    use phantom_core::audit_export::AuditExporter;
    match format {
        "csv" if rows.is_empty() => Ok(String::new()),
        "csv" => Ok(AuditExporter::rows_to_csv(rows)),
        "json" => {
            let json = AuditExporter::rows_to_json(rows).map_err(serialize_error)?;
            Ok(format!("{json}\n"))
        }
        other => Err(anyhow::anyhow!(
            "Invalid format '{other}'. Supported formats are csv and json: re-run with `--format csv` or `--format json`"
        )),
    }
}

/// `phantom audit report --type compliance` - generate and optionally save a
/// structured compliance report.
///
/// Prints the JSON report to stdout. With `--save`, also persists it to
/// `~/.phantom/reports/report-<ts>.json`.
pub fn run_report(
    report_type: &str,
    from: &str,
    to: &str,
    save: bool,
    compact: bool,
) -> Result<()> {
    write_report(
        report_type,
        from,
        to,
        save,
        compact,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// `phantom audit report`, writing stdout to `out` and stderr to `err`.
pub(super) fn write_report(
    report_type: &str,
    from: &str,
    to: &str,
    save: bool,
    compact: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    use phantom_core::audit_export::{parse_date_range, AuditExporter};

    if report_type != "compliance" {
        return Err(anyhow::anyhow!(
            "Unknown report type '{report_type}'; no report was built. The only supported type is compliance: run `phantom audit report` (or `phantom audit report --type compliance`)."
        ));
    }

    let (from_ts, to_ts) = parse_date_range(from, to).map_err(anyhow::Error::msg)?;

    let exporter = AuditExporter::new()
        .map_err(|e| audit_log_error("initialise the audit exporter", e, "phantom audit report"))?;

    let report = exporter
        .generate_compliance_report(from_ts, to_ts)
        .map_err(|e| audit_log_error("generate compliance report", e, "phantom audit report"))?;

    // Serialise.
    let json = if compact {
        serde_json::to_string(&report).map_err(serialize_error)?
    } else {
        serde_json::to_string_pretty(&report).map_err(serialize_error)?
    };

    writeln!(out, "{json}")?;

    if save {
        let home = phantom_core::home::home_dir().map_err(|_| home_dir_error(None))?;
        let plan = serde_json::json!({
            "action": "audit-report-save",
            "report_type": report_type,
            "from": from,
            "to": to,
            "compact_stdout": compact,
            "reports_directory": home.join(".phantom").join("reports"),
            "effect": "create one new local compliance report; never overwrite and never perform network I/O",
        });
        require_trusted_terminal_audit_effect(&plan)?;
        let path = exporter
            .save_report(&report)
            .map_err(|e| {
                anyhow::anyhow!(
                    "Failed to save report: {e}. Nothing was overwritten; check that ~/.phantom/reports is a writable directory (`phantom doctor` shows vault and config state), then run the report again."
                )
            })?;
        writeln!(
            err,
            "{}  Report saved to {}",
            "->".blue().bold(),
            path.display().to_string().cyan()
        )?;
    }

    Ok(())
}
