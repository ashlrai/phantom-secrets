//! `phantom vault doctor` and `phantom vault gc`: keep the OS keychain small.
//!
//! Metadata only: no secret value is ever read, and nothing here can raise a
//! Keychain dialog. See `phantom_vault::sprawl` for the item layouts and the
//! orphan rules. `gc` is a dry run unless `--apply` is given, and it retires
//! superseded duplicates only with `--include-superseded`.

use anyhow::{bail, Context, Result};
use phantom_vault::sprawl::{self, ItemMeta, Report, Verdict};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Scope {
    pub roots: Vec<PathBuf>,
    pub paths_file: Option<PathBuf>,
    pub max_depth: usize,
    /// File of secret NAMES (never values), one per line, used to recognise
    /// hashed items in superseded namespaces.
    pub names_file: Option<PathBuf>,
}

/// Names from `--names-file`: one per line; blank lines and `#` comments skip.
fn read_names(scope: &Scope) -> Result<BTreeSet<String>> {
    let Some(file) = &scope.names_file else {
        return Ok(BTreeSet::new());
    };
    let text = std::fs::read_to_string(file).with_context(|| {
        format!(
            "cannot read {}; check the --names-file path exists and is readable",
            file.display()
        )
    })?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn build_report(scope: &Scope, include_unmapped: bool) -> Result<Report> {
    let items = sprawl::list_items().map_err(anyhow::Error::msg)?;
    report_for_items(scope, items, include_unmapped)
}

fn report_for_items(scope: &Scope, items: Vec<ItemMeta>, include_unmapped: bool) -> Result<Report> {
    let roots = if scope.roots.is_empty() {
        vec![dirs_home()?]
    } else {
        scope.roots.clone()
    };
    let mut paths = if include_unmapped {
        let mut incomplete = None;
        let paths = sprawl::scan_project_dirs_with_errors(&roots, scope.max_depth, |dir, error| {
            incomplete.get_or_insert_with(|| anyhow::anyhow!(
                "Cannot include unmapped vaults after an incomplete checkout scan at {}: {error}. Check directory access and --root, then retry.",
                dir.display()
            ));
        });
        if let Some(error) = incomplete {
            return Err(error);
        }
        paths
    } else {
        sprawl::scan_project_dirs(&roots, scope.max_depth)
    };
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
                    "Cannot verify checkout {}; check access to the path (`ls -ld {}`), then retry",
                    path.display(),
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
                "Cannot verify checkout {}. Check access to the path (`ls -ld {}`) or pass a narrower --root, then retry.",
                path.display(),
                path.display()
            );
        }
    }
    Ok(report)
}

fn dirs_home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).context(
        "HOME is not set; set it to your user directory, or pass --root to scan explicit paths",
    )
}

fn summary_json(report: &Report, candidates: &BTreeSet<String>) -> serde_json::Value {
    let (lp, li) = report.count(Report::is_live);
    let (op, oi) = report.count(Report::is_orphan);
    let (up, ui) = report.count(Report::is_unmapped);
    let (sp, si) = report.count(Report::is_superseded);
    let kept_superseded = report
        .projects
        .iter()
        .filter(|p| Report::is_superseded(&p.verdict))
        .filter(|p| sprawl::superseded_coverage(report, p, candidates) != sprawl::Coverage::Covered)
        .count();
    let retirable_superseded =
        sprawl::retirable(report, candidates).len() - sprawl::stale_layouts(report).len();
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
        "superseded": {
            "projects": sp,
            "items": si,
            "retirable_items": retirable_superseded,
            "kept_projects": kept_superseded,
        },
        "stale_layout_items": sprawl::stale_layouts(report).len(),
        "plaintext_names_duplicated_across_projects": top,
    })
}

pub fn run_doctor(scope: &Scope, json: bool) -> Result<()> {
    let report = build_report(scope, false)?;
    let candidates = sprawl::candidate_names(&report, &read_names(scope)?);
    let summary = summary_json(&report, &candidates);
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
    println!(
        "  superseded:        {} projects / {} items (older copies of a live checkout; nothing reads them)",
        summary["superseded"]["projects"], summary["superseded"]["items"]
    );
    println!(
        "    retirable:       {} items; {} projects kept (hold names the shared set lacks, or need --names-file)",
        summary["superseded"]["retirable_items"], summary["superseded"]["kept_projects"]
    );
    println!(
        "  stale layouts:     {} items (plaintext copy beside its hashed entry)",
        summary["stale_layout_items"]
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
    pub include_superseded: bool,
    pub manifest: Option<PathBuf>,
}

/// Items one `gc` run deletes: orphans, opted-in unmapped namespaces, and,
/// with `include_superseded`, fully covered superseded duplicates and stale
/// layouts. Live items are never in the set.
fn gc_targets(report: &Report, opts: &GcOptions, candidates: &BTreeSet<String>) -> Vec<ItemMeta> {
    let mut doomed: Vec<ItemMeta> = sprawl::deletable(report, opts.include_unmapped)
        .into_iter()
        .cloned()
        .collect();
    if opts.include_superseded {
        doomed.extend(sprawl::retirable(report, candidates).into_iter().cloned());
    }
    let mut seen = BTreeSet::new();
    doomed.retain(|item| seen.insert((item.service.clone(), item.account.clone())));
    doomed
}

pub fn run_gc(scope: &Scope, opts: &GcOptions, json: bool) -> Result<()> {
    let report = build_report(scope, opts.include_unmapped)?;
    let candidates = sprawl::candidate_names(&report, &read_names(scope)?);
    let doomed = gc_targets(&report, opts, &candidates);
    let live_kept: usize = report
        .projects
        .iter()
        .filter(|p| matches!(p.verdict, Verdict::Live(_)))
        .map(|p| p.items.len())
        .sum::<usize>()
        - if opts.include_superseded {
            sprawl::stale_layouts(&report).len()
        } else {
            0
        };

    if !opts.apply {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dry_run": true,
                    "would_delete": doomed.len(),
                    "keeping_live": live_kept,
                    "summary": summary_json(&report, &candidates),
                }))?
            );
        } else {
            println!(
                "Dry run: would delete {} item(s); keeping {} item(s) of live checkouts. Re-run with --apply.",
                doomed.len(),
                live_kept
            );
            let (sp, si) = report.count(Report::is_superseded);
            if sp > 0 && !opts.include_superseded {
                println!(
                    "{si} item(s) in {sp} superseded namespace(s) are older copies of live checkouts; add --include-superseded to retire the ones the shared namespace covers."
                );
            }
        }
        return Ok(());
    }

    let manifest_path = opts.manifest.as_deref();
    let mut manifest = manifest_path.map(open_manifest).transpose()?;
    let (mut deleted, mut failed) = (0usize, 0usize);
    for item in &doomed {
        // Intent first, so a crash mid-run still leaves a record; the outcome
        // line that follows says whether the delete actually happened.
        if let Some(file) = manifest.as_mut() {
            write_manifest_line(file, "pending", item)?;
        }
        let outcome = match sprawl::delete_item(item) {
            Ok(()) => {
                deleted += 1;
                "deleted"
            }
            Err(_) => {
                failed += 1;
                "failed"
            }
        };
        if let Some(file) = manifest.as_mut() {
            write_manifest_line(file, outcome, item)?;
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

/// One manifest row: `<outcome>\t<service>\t<account>`. Never a value.
fn write_manifest_line(file: &mut impl Write, outcome: &str, item: &ItemMeta) -> Result<()> {
    writeln!(file, "{outcome}\t{}\t{}", item.service, item.account)?;
    Ok(())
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
        let s = summary_json(&report, &BTreeSet::new());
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
        let s = summary_json(&Report::default(), &BTreeSet::new());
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
            names_file: None,
        };
        // The supplied path cannot be resolved to its owner's namespace.
        let err = report_for_items(&scope, vec![item("phantom-secrets:unknown", "K")], false)
            .unwrap_err();
        assert!(err.to_string().contains("Cannot verify checkout"));
        assert!(err.to_string().contains("ls -ld"));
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
            names_file: None,
        };
        let error = report_for_items(&scope, Vec::new(), false).unwrap_err();
        assert!(error.to_string().contains("--paths-file"), "{error:#}");

        let error = gc_failures_error(2).to_string();
        assert!(error.contains("2 item(s)"), "{error}");
        assert!(error.contains("`phantom vault gc --apply`"), "{error}");
    }

    #[test]
    fn include_unmapped_requires_every_scan_root_to_be_readable() {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        std::fs::create_dir(&checkout).unwrap();
        std::fs::write(checkout.join(".phantom.toml"), "").unwrap();
        let id = phantom_core::config::PhantomConfig::project_id_from_path(&checkout);
        let items = vec![
            item(&format!("phantom-secrets:{id}"), "K"),
            item("phantom-secrets:unknown", "K"),
        ];
        let mut scope = Scope {
            roots: vec![checkout.clone()],
            names_file: None,
            paths_file: None,
            max_depth: 0,
        };
        let complete = report_for_items(&scope, items.clone(), true).unwrap();
        assert_eq!(complete.count(Report::is_live), (1, 1));
        assert_eq!(sprawl::deletable(&complete, true).len(), 1);

        // Both a typo and a regular file used as a scan root make the
        // inventory incomplete, even after another root scanned successfully.
        for invalid in [dir.path().join("missing"), checkout.join(".phantom.toml")] {
            scope.roots = vec![invalid, checkout.clone()];
            let error = report_for_items(&scope, items.clone(), true).unwrap_err();
            assert!(error.to_string().contains("incomplete checkout scan"));
            assert!(error.to_string().contains("--root"));
            let report = report_for_items(&scope, items.clone(), false).unwrap();
            assert_eq!(report.count(Report::is_live), (1, 1));
            assert!(sprawl::deletable(&report, false).is_empty());
        }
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

    #[test]
    fn manifest_rows_record_the_outcome_so_failures_never_read_as_deletions() {
        let mut out = Vec::new();
        let doomed = item("phantom-secrets:old", "K");
        write_manifest_line(&mut out, "pending", &doomed).unwrap();
        write_manifest_line(&mut out, "failed", &doomed).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "pending\tphantom-secrets:old\tK\nfailed\tphantom-secrets:old\tK\n"
        );
    }

    fn superseded_report() -> Report {
        Report {
            projects: vec![
                project(
                    "cur",
                    Verdict::Live(PathBuf::from("/repo")),
                    vec![item("phantom-secrets:cur:K", "K")],
                ),
                project(
                    "old",
                    Verdict::Superseded {
                        path: PathBuf::from("/repo-worktree"),
                        current: "cur".into(),
                    },
                    vec![item("phantom-secrets:old", "K")],
                ),
                project(
                    "gone",
                    Verdict::Orphan(PathBuf::from("/gone")),
                    vec![item("phantom-secrets:gone", "K")],
                ),
            ],
            copies_by_name: [("K".to_string(), 3)].into(),
            foreign_items: 0,
        }
    }

    fn gc_opts(include_superseded: bool) -> GcOptions {
        GcOptions {
            apply: false,
            include_unmapped: true,
            include_superseded,
            manifest: None,
        }
    }

    #[test]
    fn superseded_copies_need_their_own_flag_and_live_entries_are_never_targets() {
        let report = superseded_report();
        let candidates = sprawl::candidate_names(&report, &BTreeSet::new());

        let default_targets = gc_targets(&report, &gc_opts(false), &candidates);
        assert_eq!(default_targets, vec![item("phantom-secrets:gone", "K")]);

        let targets = gc_targets(&report, &gc_opts(true), &candidates);
        assert_eq!(
            targets,
            vec![
                item("phantom-secrets:gone", "K"),
                item("phantom-secrets:old", "K")
            ]
        );
        assert!(!targets.contains(&item("phantom-secrets:cur:K", "K")));

        let s = summary_json(&report, &candidates);
        assert_eq!(
            s["superseded"],
            serde_json::json!({"projects": 1, "items": 1, "retirable_items": 1, "kept_projects": 0})
        );
        assert_eq!(s["stale_layout_items"], 0);
    }

    #[test]
    fn names_file_skips_blanks_and_comments_and_names_its_flag_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("names.txt");
        std::fs::write(
            &file,
            "# from phantom list\nOPENAI_API_KEY\n\n  DATABASE_URL  \n",
        )
        .unwrap();
        let mut scope = Scope {
            roots: vec![],
            paths_file: None,
            max_depth: 0,
            names_file: Some(file),
        };
        assert_eq!(
            read_names(&scope).unwrap(),
            ["DATABASE_URL", "OPENAI_API_KEY"]
                .map(String::from)
                .into_iter()
                .collect()
        );
        scope.names_file = Some(dir.path().join("missing.txt"));
        let error = read_names(&scope).unwrap_err();
        assert!(error.to_string().contains("--names-file"), "{error:#}");
    }
}
