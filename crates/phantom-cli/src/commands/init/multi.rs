use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Filenames we treat as "this repo has a .env worth protecting."
const ENV_FILENAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.production",
    ".env.production.local",
    ".env.staging",
];

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
];

const DEFAULT_DEPTH: usize = 5;
pub const DEFAULT_JOBS: usize = 4;

/// Read the job count from the environment variable `PHANTOM_INIT_JOBS`.
/// Returns `None` if the variable is absent or non-positive.
pub fn jobs_from_env() -> Option<usize> {
    std::env::var("PHANTOM_INIT_JOBS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
}

pub fn run(root: PathBuf, dry_run: bool, jobs: usize) -> Result<()> {
    let root = root.canonicalize().with_context(|| {
        format!(
            "Could not resolve {}; check the --all directory exists and is readable",
            root.display()
        )
    })?;

    println!(
        "{} Scanning {} for repos with .env files...",
        "->".blue().bold(),
        root.display()
    );

    let candidates = find_candidates(&root, DEFAULT_DEPTH);

    if candidates.is_empty() {
        println!("{} No candidate repos found.", "!".yellow().bold());
        return Ok(());
    }

    println!(
        "{} Found {} repo(s):\n",
        "->".blue().bold(),
        candidates.len()
    );

    // ── dry-run: no concurrency needed, just print ────────────────────────
    if dry_run {
        let mut skipped = 0usize;
        let mut refused = 0usize;
        for repo in &candidates {
            let display = repo_display(repo, &root);
            match repo_state(repo) {
                RepoState::AlreadyProtected => {
                    println!("  {} {} (already protected)", "·".dimmed(), display);
                    skipped += 1;
                }
                RepoState::Refused => {
                    println!(
                        "  {} {}: {}",
                        "!".yellow().bold(),
                        display,
                        crate::util::CONFIG_NOT_REGULAR
                    );
                    refused += 1;
                }
                RepoState::NeedsInit => {
                    println!("  {} {} (would protect)", "+".cyan().bold(), display);
                }
            }
        }
        println!(
            "\n{} {} repo(s) would be protected · {} already protected · {} refused",
            "done".green().bold(),
            candidates.len() - skipped - refused,
            skipped,
            refused
        );
        return Ok(());
    }

    // ── live run: parallel with a bounded thread pool ─────────────────────
    let total = candidates.len();
    // At least one worker, and never more than there are repos. `--jobs 0`
    // used to start no workers at all: every repo was silently skipped and
    // the run reported success with "protected: 0 · errors: 0".
    let jobs = jobs.clamp(1, total);

    let protected = Arc::new(AtomicUsize::new(0));
    let skipped = Arc::new(AtomicUsize::new(0));
    let errored = Arc::new(AtomicUsize::new(0));

    let mp = Arc::new(MultiProgress::new());

    let bar_style = ProgressStyle::with_template("{spinner:.cyan} [{pos}/{len}] protected: {msg}")
        .unwrap()
        .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", ""]);

    let bar = mp.add(ProgressBar::new(total as u64));
    bar.set_style(bar_style);
    bar.set_message("0 · skipped: 0 · errors: 0".to_string());
    bar.enable_steady_tick(std::time::Duration::from_millis(80));

    // Channel: main thread sends repo paths; workers receive them.
    let (tx, rx) = std::sync::mpsc::sync_channel::<PathBuf>(total);
    let rx = Arc::new(std::sync::Mutex::new(rx));

    for repo in candidates {
        tx.send(repo).unwrap();
    }
    drop(tx); // close so workers know when to stop

    let mut handles = Vec::with_capacity(jobs);

    for _ in 0..jobs {
        let rx = Arc::clone(&rx);
        let mp = Arc::clone(&mp);
        let bar = bar.clone();
        let root = root.clone();
        let protected = Arc::clone(&protected);
        let skipped = Arc::clone(&skipped);
        let errored = Arc::clone(&errored);

        let handle = std::thread::spawn(move || loop {
            let repo = {
                let guard = rx.lock().unwrap();
                guard.recv().ok()
            };
            let repo = match repo {
                Some(r) => r,
                None => break,
            };

            let display = repo_display(&repo, &root);

            let line = match repo_state(&repo) {
                RepoState::AlreadyProtected => {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    format!("  {} {} (already protected)", "·".dimmed(), display)
                }
                RepoState::Refused => {
                    errored.fetch_add(1, Ordering::Relaxed);
                    format!(
                        "  {} {}: {}",
                        "FAIL".red().bold(),
                        display,
                        crate::util::CONFIG_NOT_REGULAR
                    )
                }
                RepoState::NeedsInit => match run_init_for(&repo) {
                    Ok(count) => {
                        protected.fetch_add(1, Ordering::Relaxed);
                        format!(
                            "  {} {} ({} secret{} protected)",
                            "ok".green().bold(),
                            display,
                            count,
                            if count == 1 { "" } else { "s" }
                        )
                    }
                    Err(e) => {
                        errored.fetch_add(1, Ordering::Relaxed);
                        format!("  {} {}: {}", "FAIL".red().bold(), display, e)
                    }
                },
            };

            mp.println(&line).ok();

            bar.inc(1);
            let p = protected.load(Ordering::Relaxed);
            let s = skipped.load(Ordering::Relaxed);
            let e = errored.load(Ordering::Relaxed);
            bar.set_message(format!("{p} · skipped: {s} · errors: {e}"));
        });

        handles.push(handle);
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    bar.finish_and_clear();

    let p = protected.load(Ordering::Relaxed);
    let s = skipped.load(Ordering::Relaxed);
    let e = errored.load(Ordering::Relaxed);

    println!(
        "\n{} protected: {p} · skipped: {s} · errors: {e}",
        "done".green().bold()
    );

    if e > 0 {
        return Err(failed_repos_error(e));
    }
    Ok(())
}

/// Return a short display string for `repo` relative to `root`.
/// Some repos failed to initialize. Their per-repo errors are printed above;
/// the summary says how many failed and that re-running retries them.
fn failed_repos_error(failed: usize) -> anyhow::Error {
    anyhow::anyhow!(
        "{failed} repo(s) failed to initialize. Fix the errors printed above, then run this command again."
    )
}

fn repo_display(repo: &Path, root: &Path) -> String {
    let rel = repo.strip_prefix(root).unwrap_or(repo);
    if rel.as_os_str().is_empty() {
        "(this repo)".to_string()
    } else {
        rel.display().to_string()
    }
}

/// Walk `root` up to `max_depth` levels. Yield directories that contain both
/// `.git/` AND at least one of `ENV_FILENAMES`. Stop descending once a match
/// is found (don't recurse into a protected repo's subdirs).
fn find_candidates(root: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk(root, max_depth, &mut out);
    out.sort();
    out.dedup();
    out
}

fn walk(dir: &Path, depth_remaining: usize, out: &mut Vec<PathBuf>) {
    if depth_remaining == 0 {
        return;
    }

    let has_git = dir.join(".git").exists();
    let has_env = ENV_FILENAMES.iter().any(|n| dir.join(n).exists());

    if has_git && has_env {
        out.push(dir.to_path_buf());
        return; // Don't descend into an already-discovered repo.
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Skip dot-dirs entirely (.git, .cache, .vscode, etc.)
        if name_str.starts_with('.') {
            continue;
        }
        // Skip well-known noise dirs.
        if SKIP_DIRS.iter().any(|s| **s == *name_str) {
            continue;
        }

        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                walk(&path, depth_remaining - 1, out);
            }
        }
    }
}

/// What `--multi` does with a candidate repo, judged by its `.phantom.toml`
/// with the regular-file semantics of [`crate::util::load_project_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepoState {
    /// No `.phantom.toml`: run `phantom init`.
    NeedsInit,
    /// A regular `.phantom.toml`: skip.
    AlreadyProtected,
    /// A symlink, directory or other non-regular `.phantom.toml`: neither
    /// protected nor safe to initialize over; reported as a failure.
    Refused,
}

fn repo_state(repo: &Path) -> RepoState {
    match crate::util::config_presence(&repo.join(".phantom.toml")) {
        crate::util::ConfigPresence::Absent => RepoState::NeedsInit,
        crate::util::ConfigPresence::Regular => RepoState::AlreadyProtected,
        crate::util::ConfigPresence::NotRegular => RepoState::Refused,
    }
}

/// `run_init_for` failures get this fix: the executable itself is what ran
/// the outer `phantom init --all`, so it is the thing to check.
const EXE_RESOLVE_FIX: &str = "Could not resolve the phantom executable; check the installation (`which phantom`), then retry";
const SPAWN_INIT_FIX: &str =
    "Failed to spawn `phantom init`; check the executable runs (`phantom --version`), then retry";

/// Spawn a child `phantom init` in `repo`. Captures output and returns the
/// number of secrets protected (parsed from stdout) on success.
fn run_init_for(repo: &Path) -> Result<usize> {
    let exe = std::env::current_exe().context(EXE_RESOLVE_FIX)?;
    let output = Command::new(&exe)
        .arg("init")
        .current_dir(repo)
        .output()
        .context(SPAWN_INIT_FIX)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = if stderr.trim().is_empty() {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        anyhow::bail!("{}", first_line(&combined));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_secret_count(&stdout))
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or(s).to_string()
}

/// Parse "Found N secret(s) to protect:" from `phantom init` stdout.
/// Returns 0 if not found (still treated as success).
fn parse_secret_count(stdout: &str) -> usize {
    for line in stdout.lines() {
        if let Some(rest) = line.split_once("Found ").map(|(_, r)| r) {
            if let Some((num, _)) = rest.split_once(' ') {
                if let Ok(n) = num.parse::<usize>() {
                    return n;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_repos_error_counts_failures_and_names_the_next_step() {
        assert_eq!(
            failed_repos_error(2).to_string(),
            "2 repo(s) failed to initialize. Fix the errors printed above, then run this command again."
        );
    }

    /// Every `init --all` failure names what to check: the `--all` directory
    /// when it cannot be resolved, and the phantom executable for a spawn
    /// failure.
    #[test]
    fn init_all_failures_name_what_to_check() {
        let error = super::run(
            PathBuf::from("/nonexistent-phantom-init-all-fixture"),
            true,
            1,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("--all"), "{error}");
        assert!(error.contains("exists and is readable"), "{error}");

        assert!(super::EXE_RESOLVE_FIX.contains("`which phantom`"));
        assert!(super::SPAWN_INIT_FIX.contains("`phantom --version`"));
    }
    use tempfile::tempdir;

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "").unwrap();
    }

    #[test]
    fn find_candidates_picks_up_repos_with_env_and_git() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // repo-a: has .git + .env  → should match
        touch(&root.join("repo-a/.git/HEAD"));
        touch(&root.join("repo-a/.env"));

        // repo-b: has .git + .env.local → should match
        touch(&root.join("repo-b/.git/HEAD"));
        touch(&root.join("repo-b/.env.local"));

        // repo-c: has .env but no .git → should NOT match
        touch(&root.join("repo-c/.env"));

        // repo-d: has .git but no .env → should NOT match
        touch(&root.join("repo-d/.git/HEAD"));

        let found = find_candidates(root, 5);
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|p| p.ends_with("repo-a")));
        assert!(found.iter().any(|p| p.ends_with("repo-b")));
    }

    #[test]
    fn find_candidates_skips_node_modules() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        touch(&root.join("node_modules/some-pkg/.git/HEAD"));
        touch(&root.join("node_modules/some-pkg/.env"));

        let found = find_candidates(root, 5);
        assert_eq!(found.len(), 0);
    }

    #[test]
    fn find_candidates_does_not_descend_into_found_repo() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // outer repo
        touch(&root.join("repo/.git/HEAD"));
        touch(&root.join("repo/.env"));
        // inner "repo" should be ignored
        touch(&root.join("repo/inner/.git/HEAD"));
        touch(&root.join("repo/inner/.env"));

        let found = find_candidates(root, 5);
        assert_eq!(found.len(), 1);
        assert!(found[0].ends_with("repo"));
    }

    #[test]
    fn parse_secret_count_extracts_n() {
        let stdout = "-> Reading .env...\n-> Found 5 secret(s) to protect:\n   + OPENAI_API_KEY\n";
        assert_eq!(parse_secret_count(stdout), 5);
    }

    #[test]
    fn parse_secret_count_returns_zero_when_absent() {
        assert_eq!(parse_secret_count("hello world"), 0);
    }

    /// `PHANTOM_INIT_JOBS` supplies the default only when it is a positive
    /// integer; anything else falls back to the built-in default.
    #[test]
    fn jobs_from_env_accepts_only_a_positive_count() {
        let _guard = crate::test_support::env_lock();
        let previous = std::env::var_os("PHANTOM_INIT_JOBS");
        let mut seen = Vec::new();
        for value in [
            Some("8"),
            Some("1"),
            Some("0"),
            Some("-3"),
            Some("abc"),
            None,
        ] {
            match value {
                Some(v) => std::env::set_var("PHANTOM_INIT_JOBS", v),
                None => std::env::remove_var("PHANTOM_INIT_JOBS"),
            }
            seen.push(jobs_from_env());
        }
        match previous {
            Some(v) => std::env::set_var("PHANTOM_INIT_JOBS", v),
            None => std::env::remove_var("PHANTOM_INIT_JOBS"),
        }
        assert_eq!(seen, [Some(8), Some(1), None, None, None, None]);
    }

    /// The live `init --all` run visits every candidate whatever the worker
    /// count, and fails when any repo failed. Already-protected repos are
    /// skipped and a refused (non-regular) `.phantom.toml` counts as a
    /// failure, so no child `phantom init` is spawned. `--jobs 0` used to
    /// start no workers: nothing was visited and the run reported success.
    #[cfg(unix)]
    #[test]
    fn live_run_visits_every_repo_for_any_job_count() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        for name in ["alpha", "beta"] {
            touch(&root.join(format!("{name}/.git/HEAD")));
            touch(&root.join(format!("{name}/.env")));
            touch(&root.join(format!("{name}/.phantom.toml")));
        }
        touch(&root.join("refused/.git/HEAD"));
        touch(&root.join("refused/.env"));
        std::fs::create_dir_all(root.join("refused/.phantom.toml")).unwrap();

        for jobs in [0, 1, 2, 64] {
            let error = super::run(root.to_path_buf(), false, jobs)
                .expect_err("the refused repo must fail the run")
                .to_string();
            assert_eq!(error, failed_repos_error(1).to_string(), "jobs={jobs}");
        }

        // With every repo protected, any job count succeeds.
        std::fs::remove_dir(root.join("refused/.phantom.toml")).unwrap();
        touch(&root.join("refused/.phantom.toml"));
        for jobs in [0, 1, 64] {
            super::run(root.to_path_buf(), false, jobs).unwrap();
        }
    }

    /// `--dry-run` reports a refused repo but neither fails nor writes.
    #[cfg(unix)]
    #[test]
    fn dry_run_reports_without_failing_or_writing() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        touch(&root.join("fresh/.git/HEAD"));
        touch(&root.join("fresh/.env"));
        touch(&root.join("refused/.git/HEAD"));
        touch(&root.join("refused/.env"));
        std::fs::create_dir_all(root.join("refused/.phantom.toml")).unwrap();

        super::run(root.to_path_buf(), true, 0).unwrap();

        assert!(!root.join("fresh/.phantom.toml").exists());
        assert!(root.join("refused/.phantom.toml").is_dir());
    }

    /// The walk reaches repos four levels below the root but not five, and
    /// does not descend into hidden or symlinked directories. The scan root
    /// itself counts when it is a repo, shown as "(this repo)".
    #[cfg(unix)]
    #[test]
    fn find_candidates_scope() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        touch(&root.join("a/b/c/near/.git/HEAD"));
        touch(&root.join("a/b/c/near/.env.production"));
        touch(&root.join("a/b/c/d/far/.git/HEAD"));
        touch(&root.join("a/b/c/d/far/.env"));
        touch(&root.join(".hidden/repo/.git/HEAD"));
        touch(&root.join(".hidden/repo/.env"));
        let outside = tempdir().unwrap();
        touch(&outside.path().join("linked/.git/HEAD"));
        touch(&outside.path().join("linked/.env"));
        std::os::unix::fs::symlink(outside.path().join("linked"), root.join("linked")).unwrap();

        assert_eq!(
            find_candidates(root, DEFAULT_DEPTH),
            [root.join("a/b/c/near")]
        );
        assert_eq!(repo_display(&root.join("a/b/c/near"), root), "a/b/c/near");

        touch(&root.join(".git/HEAD"));
        touch(&root.join(".env"));
        assert_eq!(find_candidates(root, DEFAULT_DEPTH), [root.to_path_buf()]);
        assert_eq!(repo_display(root, root), "(this repo)");
    }

    /// A directory or symlink named `.phantom.toml` is not "already
    /// protected": `load_project_config` refuses it, so `--multi` must report
    /// it instead of skipping the repo as done. Fails on main, where
    /// `exists()` counted both as protected.
    #[cfg(unix)]
    #[test]
    fn non_regular_config_is_not_already_protected() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("phantom.toml");
        std::fs::write(&target, "[phantom]\n").unwrap();

        let dir_repo = tmp.path().join("dir");
        std::fs::create_dir_all(dir_repo.join(".phantom.toml")).unwrap();
        let link_repo = tmp.path().join("link");
        std::fs::create_dir_all(&link_repo).unwrap();
        std::os::unix::fs::symlink(&target, link_repo.join(".phantom.toml")).unwrap();
        let regular_repo = tmp.path().join("regular");
        touch(&regular_repo.join(".phantom.toml"));
        let fresh_repo = tmp.path().join("fresh");
        std::fs::create_dir_all(&fresh_repo).unwrap();

        assert_eq!(repo_state(&dir_repo), RepoState::Refused);
        assert_eq!(repo_state(&link_repo), RepoState::Refused);
        assert_eq!(repo_state(&regular_repo), RepoState::AlreadyProtected);
        assert_eq!(repo_state(&fresh_repo), RepoState::NeedsInit);
    }
}
