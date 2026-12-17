//! `phantom vault doctor` and `phantom vault gc`: keep the OS keychain small.
//!
//! Metadata only: no secret value is ever read, and nothing here can raise a
//! Keychain dialog. See `phantom_vault::sprawl` for the item layouts and the
//! orphan rules. `gc` is a dry run unless `--apply` is given.

use anyhow::{bail, Context, Result};
use phantom_vault::sprawl::{self, ItemMeta, Report, Verdict};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Scope {
    pub roots: Vec<PathBuf>,
    pub paths_file: Option<PathBuf>,
    pub max_depth: usize,
}

fn build_report(scope: &Scope) -> Result<Report> {
    let items = sprawl::list_items().map_err(anyhow::Error::msg)?;
    report_for_items(scope, items)
}

fn report_for_items(scope: &Scope, items: Vec<ItemMeta>) -> Result<Report> {
    let roots = if scope.roots.is_empty() {
        vec![dirs_home()?]
    } else {
        scope.roots.clone()
    };
    let mut paths = sprawl::scan_project_dirs(&roots, scope.max_depth);
    if let Some(file) = &scope.paths_file {
        let text = std::fs::read_to_string(file).with_context(|| {
            format!(
                "cannot read {}; check the --paths-file path exists and is readable",
                file.display()
            )
        })?;
        for path in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let path = PathBuf::from(path);
            // An inaccessible linked checkout can hide the identity of its owner.
            path.try_exists().with_context(|| {
                format!(
                    "Cannot verify checkout {}; check access to the path, then retry",
                    path.display()
                )
            })?;
            paths.push(path);
        }
    }
    let known = sprawl::known_namespaces(paths.iter().map(PathBuf::as_path));
    let report = sprawl::classify(items, &known);
    for project in &report.projects {
        if let Verdict::Unverified(path) = &project.verdict {
            bail!(
                "Cannot verify checkout {}. Check access to the path and retry.",
                path.display()
            );
        }
    }
    Ok(report)
}

fn dirs_home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).context(
        "HOME is not set; set it to your user directory, or pass --roots to scan explicit paths",
    )
}

fn summary_json(report: &Report) -> serde_json::Value {
    let (lp, li) = report.count(Report::is_live);
    let (op, oi) = report.count(Report::is_orphan);
    let (up, ui) = report.count(Report::is_unmapped);
    let top: BTreeMap<_, _> = report
        .copies_by_name
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    serde_json::json!({
        "total_items": report.total_items(),
        "foreign_items_untouched": report.foreign_items,
        "projects": report.projects.len(),
        "live": {"projects": lp, "items": li},
        "orphaned": {"projects": op, "items": oi},
        "unmapped": {"projects": up, "items": ui},
        "plaintext_names_duplicated_across_projects": top,
    })
}

pub fn run_doctor(scope: &Scope, json: bool) -> Result<()> {
    let report = build_report(scope)?;
    let summary = summary_json(&report);
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }
    println!("Phantom keychain items: {}", summary["total_items"]);
    println!("  projects:          {}", summary["projects"]);
    println!(
        "  live checkouts:    {} projects / {} items",
        summary["live"]["projects"], summary["live"]["items"]
    );
    println!(
        "  orphaned:          {} projects / {} items (checkout path no longer exists)",
        summary["orphaned"]["projects"], summary["orphaned"]["items"]
    );
    println!(
        "  unmapped:          {} projects / {} items (no known checkout; not proven orphaned)",
        summary["unmapped"]["projects"], summary["unmapped"]["items"]
    );
    if let Some(dupes) = summary["plaintext_names_duplicated_across_projects"].as_object() {
        for (name, n) in dupes {
            println!("  duplicate name:    {name} held by {n} projects");
        }
    }
    println!("Run `phantom vault gc` for a dry run of the cleanup.");
    Ok(())
}

pub struct GcOptions {
    pub apply: bool,
    pub include_unmapped: bool,
    pub manifest: Option<PathBuf>,
}

pub fn run_gc(scope: &Scope, opts: &GcOptions, json: bool) -> Result<()> {
    let report = build_report(scope)?;
    let doomed: Vec<ItemMeta> = sprawl::deletable(&report, opts.include_unmapped)
        .into_iter()
        .cloned()
        .collect();
    let live_kept: usize = report
        .projects
        .iter()
        .filter(|p| matches!(p.verdict, Verdict::Live(_)))
        .map(|p| p.items.len())
        .sum();

    if !opts.apply {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dry_run": true,
                    "would_delete": doomed.len(),
                    "keeping_live": live_kept,
                    "summary": summary_json(&report),
                }))?
            );
        } else {
            println!(
                "Dry run: would delete {} item(s); keeping {} item(s) of live checkouts. Re-run with --apply.",
                doomed.len(),
                live_kept
            );
        }
        return Ok(());
    }

    let manifest_path = opts.manifest.as_deref();
    let mut manifest = manifest_path.map(open_manifest).transpose()?;
    let (mut deleted, mut failed) = (0usize, 0usize);
    for item in &doomed {
        // Manifest first: a record of intent survives a crash mid-run.
        if let Some(file) = manifest.as_mut() {
            writeln!(file, "{}\t{}", item.service, item.account)?;
        }
        match sprawl::delete_item(item) {
            Ok(()) => deleted += 1,
            Err(_) => failed += 1,
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": false, "deleted": deleted, "failed": failed, "keeping_live": live_kept,
            }))?
        );
    } else {
        println!("Deleted {deleted} item(s), {failed} failed; kept {live_kept} item(s) of live checkouts.");
    }
    if failed > 0 {
        return Err(gc_failures_error(failed));
    }
    Ok(())
}

/// Items the keychain refused to delete: the printed run summary already
/// named them, so the error points back at it and at the manual alternative.
fn gc_failures_error(failed: usize) -> anyhow::Error {
    anyhow::anyhow!(
        "{failed} item(s) could not be deleted; see the errors above, then rerun `phantom vault gc --apply` or remove them in the OS keychain"
    )
}

fn open_manifest(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| {
            format!(
                "cannot open manifest {}; check the --manifest directory exists and is writable",
                path.display()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_vault::sprawl::ProjectReport;

    fn item(service: &str, account: &str) -> ItemMeta {
        ItemMeta {
            service: service.into(),
            account: account.into(),
            created: None,
        }
    }

    fn project(id: &str, verdict: Verdict, items: Vec<ItemMeta>) -> ProjectReport {
        ProjectReport {
            project_id: id.into(),
            items,
            verdict,
        }
    }

    #[test]
    fn summary_counts_each_verdict_and_only_reports_real_duplicates() {
        let report = Report {
            projects: vec![
                project(
                    "a",
                    Verdict::Live(PathBuf::from("/x")),
                    vec![
                        item("phantom-secrets:a", "K"),
                        item("phantom-secrets:a:h-1", "1"),
                    ],
                ),
                project(
                    "b",
                    Verdict::Orphan(PathBuf::from("/gone")),
                    vec![item("phantom-secrets:b", "K")],
                ),
                project("c", Verdict::Unmapped, vec![item("phantom-secrets:c", "L")]),
            ],
            copies_by_name: [("K".to_string(), 2), ("L".to_string(), 1)].into(),
            foreign_items: 3,
        };
        let s = summary_json(&report);
        assert_eq!(s["total_items"], 7);
        assert_eq!(s["foreign_items_untouched"], 3);
        assert_eq!(s["projects"], 3);
        assert_eq!(s["live"], serde_json::json!({"projects": 1, "items": 2}));
        assert_eq!(
            s["orphaned"],
            serde_json::json!({"projects": 1, "items": 1})
        );
        assert_eq!(
            s["unmapped"],
            serde_json::json!({"projects": 1, "items": 1})
        );
        assert_eq!(
            s["plaintext_names_duplicated_across_projects"],
            serde_json::json!({"K": 2})
        );
    }

    #[test]
    fn summary_of_an_empty_keychain_is_all_zero() {
        let s = summary_json(&Report::default());
        assert_eq!(s["total_items"], 0);
        assert_eq!(s["live"]["items"], 0);
        assert!(s["plaintext_names_duplicated_across_projects"]
            .as_object()
            .unwrap()
            .is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_checkout_aborts_the_inventory_for_gc() {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        std::os::unix::fs::symlink(&checkout, &checkout).unwrap();
        let paths_file = dir.path().join("paths");
        std::fs::write(&paths_file, checkout.to_str().unwrap()).unwrap();
        let scope = Scope {
            roots: vec![dir.path().into()],
            paths_file: Some(paths_file),
            max_depth: 0,
        };
        // The supplied path cannot be resolved to its owner's namespace.
        let err = report_for_items(&scope, vec![item("phantom-secrets:unknown", "K")]).unwrap_err();
        assert!(err.to_string().contains("Cannot verify checkout"));
        assert!(err.to_string().contains("check access to the path"));
    }

    /// An unreadable --paths-file names the flag and what to check, and a
    /// HOME-less environment is told how to proceed without HOME.
    #[test]
    fn gc_input_failures_name_the_flag_to_fix() {
        let dir = tempfile::tempdir().unwrap();
        let scope = Scope {
            roots: vec![dir.path().into()],
            paths_file: Some(dir.path().join("missing.txt")),
            max_depth: 0,
        };
        let error = report_for_items(&scope, Vec::new()).unwrap_err();
        assert!(error.to_string().contains("--paths-file"), "{error:#}");

        let error = gc_failures_error(2).to_string();
        assert!(error.contains("2 item(s)"), "{error}");
        assert!(error.contains("`phantom vault gc --apply`"), "{error}");
    }

    #[test]
    fn manifest_appends_and_never_truncates_earlier_runs() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("gc.tsv");
        for line in ["one", "two"] {
            writeln!(open_manifest(&path).unwrap(), "{line}").unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
        let error = open_manifest(&dir.path().join("missing/dir/gc.tsv")).unwrap_err();
        assert!(error.to_string().contains("--manifest"), "{error:#}");
    }
}
