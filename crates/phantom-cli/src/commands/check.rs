use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::{
    is_example_placeholder, is_example_template_file, line_holds_credential_comment, DotenvFile,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use phantom_core::redact::{staged_code_credential_matches, staged_code_patterns};
use phantom_core::report::{
    CheckConfigWarning as ConfigWarning, CheckFinding as Finding, CheckReport as Report,
};

/// Check for unprotected secrets in .env files and staged git files.
/// Returns exit code 1 if found. Designed to be used as a pre-commit hook.
///
/// When `staged_only` is true, checks staged content from the git index,
/// including staged .env files, so pre-commit hooks block newly staged secrets.
///
/// When `runtime` is true, scans every variable of the current environment for
/// phantom tokens left without a proxy. A variable is excused only when a live
/// `phantom exec` / `phantom start` proxy answers for the session variables
/// and the session names that variable as its own (`PHANTOM_SESSION_KEYS`).
///
/// With `json`, prints one machine-readable report on stdout and keeps the
/// same exit status: 0 when clean, 1 when findings exist. An indeterminate
/// scan is still an error with no report.
pub fn run(
    staged_only: bool,
    runtime: bool,
    log: Option<&std::path::Path>,
    json: bool,
) -> Result<()> {
    let mut scan = None;
    let (mode, findings, warnings) = if let Some(log) = log {
        (
            "log",
            phantom_core::report::agent_log_findings(log).with_context(|| {
                format!(
                    "Could not scan agent log {}; check that the --log file exists and is a \
                     readable regular file, then re-run `phantom check --log <PATH>`",
                    log.display()
                )
            })?,
            Vec::new(),
        )
    } else if runtime {
        let mut result = phantom_core::report::scan_runtime_env(
            std::env::vars_os(),
            phantom_core::report::proxy_answers,
        );
        let findings = std::mem::take(&mut result.findings);
        scan = Some(result);
        ("runtime", findings, Vec::new())
    } else if staged_only {
        let (findings, warnings) = staged_findings(&std::env::current_dir()?)?;
        ("staged", findings, warnings)
    } else {
        (
            "worktree",
            worktree_findings(&std::env::current_dir()?)?,
            Vec::new(),
        )
    };

    if json {
        let report = Report {
            mode,
            clean: findings.is_empty(),
            findings: &findings,
            warnings: &warnings,
            indeterminate: &[],
            proxy_session: scan.as_ref().is_some_and(|scan| scan.proxy_session),
            excused: scan.as_ref().map_or(&[], |scan| scan.excused.as_slice()),
            session_warning: scan.as_ref().and_then(|scan| scan.session_warning()),
        };
        let pretty = serde_json::to_string_pretty(&report)?;
        println!(
            "{}",
            crate::commands::report_json::with_schema_pretty(
                pretty,
                crate::commands::report_json::CHECK_SCHEMA
            )?
        );
    } else {
        print_warnings(&warnings);
        if let Some(scan) = &scan {
            print_runtime(&findings, scan);
        } else {
            print_findings(&findings);
        }
    }

    if !findings.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

fn worktree_findings(project_dir: &Path) -> Result<Vec<Finding>> {
    findings_in_listed(project_dir, dotenv_scan_paths(project_dir)?)
}

/// Read the files a listing returned. Split from the listing so a test can
/// hand it a path that became a symlink after it was listed.
fn findings_in_listed(project_dir: &Path, listed: Vec<PathBuf>) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for path in listed {
        // The listing's symlink check and this read are separate lookups, so
        // the read re-checks on the opened handle rather than following a
        // file swapped for a symlink in between.
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("The dotenv path has no file name to scan; point `dotenv_path` in .phantom.toml at a file such as .env, then run `phantom doctor`")?;
        let Some(dotenv) = phantom_core::managed_dotenv::parse_regular_dotenv(project_dir, name)?
        else {
            continue;
        };
        dotenv.validate_for_mutation()?;
        let shown = path.display().to_string();
        let mut reported = BTreeSet::new();
        for entry in dotenv.real_secret_entries() {
            reported.insert(entry.key.clone());
            findings.push(Finding {
                kind: "dotenv",
                path: Some(shown.clone()),
                name: Some(entry.key.clone()),
                label: None,
                pattern: None,
            });
        }
        // A comment is not an entry, so a credential left in one is
        // plaintext the entry scan never sees.
        push_comment_credential_findings(&dotenv, "dotenv", &shown, &mut reported, &mut findings);
    }
    Ok(findings)
}

/// `--staged` is the pre-commit surface. Ordinary worktree checks remain
/// usable without a Git repository or Git binary. `cwd` is where git runs:
/// the work tree root under a hook, any directory of it by hand.
fn staged_findings(cwd: &Path) -> Result<(Vec<Finding>, Vec<ConfigWarning>)> {
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    // One `git diff` covers the staged listing and every path's added lines,
    // so the per-file scans below read their own slices without further
    // `git diff` spawns.
    let (entries, added) = staged_index_and_additions(cwd)?;
    let blobs = StagedBlobs::prefetch(cwd, &entries);
    for (StagedEntry { path: file, mode }, added_lines) in entries.into_iter().zip(added) {
        match mode {
            // A gitlink records a submodule commit: no blob to read or scan.
            StagedMode::Gitlink => continue,
            // A symlink's blob is its target path, never the dotenv or
            // config text its name suggests, so it is not parsed as either
            // (that failed the hook on commits holding no secret). Its
            // staged diff is still scanned for credential shapes like code.
            StagedMode::Symlink => {
                findings.extend(code_pattern_findings(&file, &added_lines));
                continue;
            }
            StagedMode::Regular => {}
        }

        if file.ends_with(".phantom.toml") {
            let content = blobs.text(cwd, &file)?;
            warnings.extend(config_risks(&file, &content));
            // The config is committed like code: a key pasted into a comment
            // or a header value is still a committed credential.
            findings.extend(code_pattern_findings(&file, &added_lines));
            continue;
        }

        if is_env_file(&file) {
            // Dotenv is a strict text format. Non-UTF-8 content makes its
            // protection status indeterminate and therefore fails closed.
            let content = blobs.text(cwd, &file)?;
            let dotenv = DotenvFile::parse_str(&content);
            dotenv.validate_for_mutation()?;
            let mut real_secrets = dotenv.real_secret_entries();
            // Committable templates (.env.example etc.) may name secrets
            // as long as each value is an empty or `phantom init`-style
            // placeholder. Any other value is still reported.
            if is_example_template_file(&file) {
                real_secrets.retain(|entry| !is_example_placeholder(&entry.value));
            }
            if real_secrets.is_empty() {
                // The parser never sees comments, so an old key commented
                // out (`# OPENAI_API_KEY=sk-...`) or a note after a
                // placeholder passed as clean. A file already reported by
                // name is blocked anyway, and a line whose credential sits
                // in a comment is reported by name or line below; scanning
                // it again would report the same value twice.
                let reported_lines = reported_comment_line_texts(&dotenv, &content);
                let uncommented = skip_reported_comment_lines(&added_lines, &reported_lines);
                findings.extend(code_pattern_findings(&file, &uncommented));
            }
            let mut reported = BTreeSet::new();
            for entry in real_secrets {
                reported.insert(entry.key.clone());
                findings.push(Finding {
                    kind: "staged_dotenv",
                    path: Some(file.clone()),
                    name: Some(entry.key.clone()),
                    label: None,
                    pattern: None,
                });
            }
            // A comment is not an entry, so a credential left in one — an
            // old key commented out, a note after a placeholder — stays
            // committed plaintext whatever the entries hold.
            push_comment_credential_findings(
                &dotenv,
                "staged_dotenv",
                &file,
                &mut reported,
                &mut findings,
            );
            continue;
        }

        if is_direnv_file(&file) {
            findings.extend(staged_direnv_findings(&blobs, cwd, &file, &added_lines)?);
            continue;
        }

        // Any staged blob is valid to commit, PNG and PDF assets included,
        // so its added bytes are scanned for the ASCII credential shapes
        // whatever git thinks of the file (see `staged_added_lines`).
        findings.extend(code_pattern_findings(&file, &added_lines));
    }
    Ok((findings, warnings))
}

/// A direnv `.envrc` (or the `.envrc.local` it conventionally sources) holds
/// the same `export KEY=value` assignments as a dotenv file, so each
/// assignment the dotenv parser reads is classified exactly as a staged
/// `.env` entry is. It is shell, not dotenv: stdlib calls (`use nix`,
/// `PATH_add bin`), conditionals and repeated names are not parse errors, and
/// a value expanded when direnv loads (`$(op read ...)`, `${VAR}`, backticks)
/// or left empty commits no credential. Lines the parser skips are still
/// covered by the code scan of the staged additions.
///
/// The parser stops at an unterminated quote, and an unclosed quote can pair
/// with the next line's opening quote and swallow that assignment, so every
/// physical line is also parsed on its own and the names are united: a shell
/// typo never hides a later assignment. Multi-line quoted values are still
/// read by the whole-file parse. Each name is reported once.
fn staged_direnv_findings(
    blobs: &StagedBlobs,
    cwd: &Path,
    file: &str,
    added: &str,
) -> Result<Vec<Finding>> {
    let content = blobs.bytes(cwd, file)?;
    let text = String::from_utf8_lossy(&content);
    let parsed = DotenvFile::parse_str(&text);
    // A line whose credential sits in a comment is reported by name or
    // line below; scanning it here would report the same value twice.
    let reported_lines = reported_comment_line_texts(&parsed, &text);
    let uncommented = skip_reported_comment_lines(added, &reported_lines);
    let mut findings = code_pattern_findings(file, &uncommented);
    let mut names = BTreeSet::new();
    collect_direnv_literal_names(&text, &mut names);
    for line in text.split(['\n', '\r']) {
        collect_direnv_literal_names(line, &mut names);
    }
    let mut reported: BTreeSet<String> = names.iter().cloned().collect();
    findings.extend(names.into_iter().map(|name| Finding {
        kind: "staged_dotenv",
        path: Some(file.to_string()),
        name: Some(name),
        label: None,
        pattern: None,
    }));
    push_comment_credential_findings(&parsed, "staged_dotenv", file, &mut reported, &mut findings);
    Ok(findings)
}

/// Add the name of each assignment in `source` whose value classifies as a
/// real secret and is literal text: not empty, and not a shell expansion
/// unless single quotes made it literal (`'$2b$...'`, `'$(not run)'`).
fn collect_direnv_literal_names(source: &str, names: &mut BTreeSet<String>) {
    let dotenv = DotenvFile::parse_str(source);
    let real = dotenv.real_secret_entries();
    for (entry, quote) in dotenv.entries_with_quote() {
        if !real.iter().any(|candidate| std::ptr::eq(*candidate, entry)) {
            continue;
        }
        let expanded = quote != Some('\'') && is_shell_expansion(&entry.value);
        if entry.value.is_empty() || expanded {
            continue;
        }
        names.insert(entry.key.clone());
    }
}

fn is_direnv_file(file: &str) -> bool {
    file.rsplit('/')
        .next()
        .is_some_and(|name| matches!(name, ".envrc" | ".envrc.local"))
}

/// A value the shell computes when direnv loads it rather than a literal:
/// command substitution, a variable reference or a backtick command. Only
/// meaningful for an unquoted or double-quoted value; single quotes keep it
/// literal.
fn is_shell_expansion(value: &str) -> bool {
    value.starts_with('`')
        || value.strip_prefix('$').is_some_and(|rest| {
            rest.starts_with(['(', '{'])
                || rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        })
}

/// Label for a LiteLLM-shaped key. Shape only: LiteLLM generates virtual keys
/// as `sk-` plus `secrets.token_urlsafe(16)`, which is exactly 22 URL-safe
/// characters (checked in litellm 1.103.5, `key_management_endpoints.py`
/// and `constants.py`; the length is configurable through
/// `LENGTH_OF_LITELLM_GENERATED_KEY`). Legacy OpenAI keys carry a 48-character
/// tail and `sk-proj-` keys are longer, so a 22-character tail is the
/// LiteLLM-shaped case. This is a hint for the report, not proof of origin.
const LITELLM_KEY_LABEL: &str = "LiteLLM-style virtual key (sk- plus 22 characters)";
const LITELLM_TAIL_LEN: usize = 22;

fn code_pattern_findings(file: &str, added: &str) -> Vec<Finding> {
    let matches = staged_code_credential_matches(added.as_bytes());
    staged_code_patterns()
        .iter()
        .filter_map(|pattern| {
            let matching: Vec<_> = matches
                .iter()
                .filter(|found| found.pattern.prefix == pattern.prefix)
                .collect();
            if matching.is_empty() {
                return None;
            }
            let label = if pattern.prefix == "sk-"
                && matching
                    .iter()
                    .all(|found| found.span.len() - pattern.prefix.len() == LITELLM_TAIL_LEN)
            {
                LITELLM_KEY_LABEL
            } else {
                pattern.label
            };
            Some(Finding {
                kind: "staged_code",
                path: Some(file.to_string()),
                name: None,
                label: Some(label),
                pattern: Some(pattern.prefix),
            })
        })
        .collect()
}

/// Text of the physical lines the whole-file comment report covers:
/// commented-out secret assignments and other credential-holding comments
/// (see [`push_comment_credential_findings`]). Line breaks follow the
/// dotenv parser: `\r\n`, `\n` or a lone `\r`.
fn reported_comment_line_texts(dotenv: &DotenvFile, content: &str) -> BTreeSet<String> {
    let numbers: BTreeSet<usize> = dotenv
        .commented_secret_assignments()
        .into_iter()
        .map(|(_, line)| line)
        .chain(dotenv.credential_comment_lines())
        .collect();
    let normalized = content.replace("\r\n", "\n");
    normalized
        .split(['\n', '\r'])
        .enumerate()
        .filter(|(index, _)| numbers.contains(&(index + 1)))
        .map(|(_, line)| line.to_string())
        .collect()
}

/// Staged added lines minus those whose credential comment the whole-file
/// report already names. A line is skipped only when its exact text is a
/// reported comment line: a `#` line inside a multi-line quoted value
/// looks like a comment on its own, but the whole-file parse reads it as
/// value text and never reports it, so it must keep the code scan.
fn skip_reported_comment_lines(added: &str, reported: &BTreeSet<String>) -> String {
    added
        .lines()
        .filter(|line| !(line_holds_credential_comment(line) && reported.contains(*line)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Findings for credentials that sit in comments, which the dotenv
/// parser never reaches as entries: each commented-out secret assignment
/// by name and line, and each other credential-holding comment by line.
/// `reported` holds the names already found (live entries, literal
/// assignments); a name is reported once. A commented name carries its
/// line, so it never collides with a live entry of the same key and each
/// repeated line is reported.
fn push_comment_credential_findings(
    dotenv: &DotenvFile,
    kind: &'static str,
    file: &str,
    reported: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    for (key, line) in dotenv.commented_secret_assignments() {
        let shown = phantom_core::report::commented_assignment_name(&key, line);
        if reported.insert(shown.clone()) {
            findings.push(Finding {
                kind,
                path: Some(file.to_string()),
                name: Some(shown),
                label: None,
                pattern: None,
            });
        }
    }
    for line in dotenv.credential_comment_lines() {
        findings.push(Finding {
            kind,
            path: Some(file.to_string()),
            name: Some(phantom_core::report::comment_credential_name(line)),
            label: None,
            pattern: None,
        });
    }
}

fn print_findings(findings: &[Finding]) {
    let Some(first) = findings.first() else {
        println!("{} No unprotected secrets found.", "ok".green().bold());
        return;
    };
    if first.kind == "staged_code" {
        eprintln!("\n{} Potential secrets in code!\n", "BLOCKED".red().bold());
    } else if first.kind == "log" {
        eprintln!(
            "\n{} Credential shapes in an agent log\n",
            "BLOCKED".red().bold()
        );
    } else {
        eprintln!(
            "\n{} Unprotected secrets detected!\n",
            "BLOCKED".red().bold()
        );
    }

    let mut last_header: Option<(&str, Option<&str>)> = None;
    for finding in findings {
        let path = finding.path.as_deref().unwrap_or_default();
        match finding.kind {
            "log" => eprintln!(
                "  {} {} {} {} ({})",
                "!".red().bold(),
                path,
                finding.name.as_deref().unwrap_or("line"),
                finding.label.unwrap_or("credential shape"),
                finding.pattern.unwrap_or("shape")
            ),
            "staged_code" => eprintln!(
                "  {} {} may contain {} ({})",
                "!".red().bold(),
                path,
                finding.label.unwrap_or_default(),
                finding.pattern.unwrap_or_default()
            ),
            kind => {
                let header = (kind, finding.path.as_deref());
                if last_header != Some(header) {
                    let staged = if kind == "staged_dotenv" {
                        "staged "
                    } else {
                        ""
                    };
                    eprintln!(
                        "  {} {}{} has unprotected secret name(s):",
                        "!".red().bold(),
                        staged,
                        path
                    );
                    last_header = Some(header);
                }
                eprintln!(
                    "    {} {}",
                    "-".dimmed(),
                    finding.name.as_deref().unwrap_or_default().bold()
                );
            }
        }
    }

    eprintln!(
        "\n{} Run {} to protect your secrets.",
        "fix".yellow().bold(),
        "phantom init".cyan().bold()
    );
    eprintln!(
        "{} Or use {} to bypass (not recommended).\n",
        "   ".yellow(),
        "git commit --no-verify".dimmed()
    );
}

/// The same scan list as the MCP compliance `env_clean` check
/// ([`phantom_core::managed_dotenv::SCANNED_DOTENV_NAMES`] plus the configured
/// `dotenv_path`), so the two cannot disagree about which files exist.
///
/// `.phantom.toml` is read only as a regular, non-symlink file. A symlink
/// (dangling or not) is never "no config": the `dotenv_path` it would name is
/// unknown, and following it reads a file that may lie outside the project. A
/// FIFO or device is refused before it is opened, so it cannot hang the check.
fn dotenv_scan_paths(project_dir: &Path) -> Result<Vec<PathBuf>> {
    let config_path = project_dir.join(".phantom.toml");
    let bytes = phantom_core::fs::read_regular_file(&config_path).map_err(|_| {
        anyhow::anyhow!(
            "Refusing .phantom.toml that is not a readable regular, non-symlink file; clean status is indeterminate. Run `phantom doctor` to see what is wrong with it, or restore it from version control (`git checkout -- .phantom.toml`)."
        )
    })?;
    let configured = match bytes {
        Some(bytes) => {
            PhantomConfig::load_from_bytes(&config_path, &bytes)?
                .phantom
                .dotenv_path
        }
        None => None,
    };
    phantom_core::managed_dotenv::scanned_dotenv_paths(project_dir, configured.as_deref())
}

fn config_risks(file: &str, content: &str) -> Vec<ConfigWarning> {
    let Ok(config) = toml::from_str::<PhantomConfig>(content) else {
        return Vec::new();
    };
    config
        .service_risks()
        .into_iter()
        .map(|risk| ConfigWarning {
            path: file.to_string(),
            service: risk.service.to_string(),
            message: risk.message.to_string(),
        })
        .collect()
}

fn print_warnings(warnings: &[ConfigWarning]) {
    let mut last_path: Option<&str> = None;
    for warning in warnings {
        if last_path != Some(warning.path.as_str()) {
            if last_path.is_some() {
                print_config_note();
            }
            eprintln!(
                "\n{} Risky Phantom service route(s) in {}:\n",
                "warn".yellow().bold(),
                warning.path
            );
            last_path = Some(warning.path.as_str());
        }
        eprintln!(
            "  {} {}: {}",
            "!".yellow().bold(),
            warning.service.bold(),
            warning.message
        );
    }
    if last_path.is_some() {
        print_config_note();
    }
}

fn print_config_note() {
    eprintln!(
        "\n{} Review .phantom.toml service mappings before running untrusted code.\n",
        "note".yellow().bold()
    );
}

fn is_env_file(file: &str) -> bool {
    file.rsplit('/')
        .next()
        .is_some_and(|name| name == ".env" || name.starts_with(".env.") || name.ends_with(".env"))
}

fn print_runtime(findings: &[Finding], scan: &phantom_core::report::RuntimeEnvScan) {
    if let Some(warning) = scan.session_warning() {
        eprintln!("{} {}", "warn".yellow().bold(), warning);
    }
    if !scan.excused.is_empty() {
        println!(
            "{} Live Phantom proxy session owns: {}",
            "ok".green().bold(),
            scan.excused
                .iter()
                .map(|name| phantom_core::report::printable_name(name))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if findings.is_empty() {
        println!(
            "{} No phantom token outside a live proxy session in any environment variable.",
            "ok".green().bold()
        );
        return;
    }
    eprintln!(
        "\n{} Phantom tokens in environment with no live proxy session that owns them!\n",
        "warn".yellow().bold()
    );
    for finding in findings {
        eprintln!(
            "  {} {} contains a phantom token",
            "!".yellow().bold(),
            phantom_core::report::printable_name(finding.name.as_deref().unwrap_or_default())
                .bold()
        );
    }
    eprintln!(
        "\n{} Start the proxy with: {}",
        "fix".yellow().bold(),
        "phantom exec -- <your-command>".cyan().bold()
    );
}

/// The staged mode of an index entry, which decides how it is scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StagedMode {
    /// `100644` or `100755`: a file whose blob is its content.
    Regular,
    /// `120000`: the blob is the link's target path.
    Symlink,
    /// `160000`: a submodule commit, with no blob in this repository.
    Gitlink,
}

#[derive(Debug)]
struct StagedEntry {
    path: String,
    mode: StagedMode,
}

/// The staged listing and each entry's added lines from one `git diff`
/// spawn. `--raw -z` prints the NUL-separated index listing first, `-p`
/// appends the patch for the same diff queue, and a `\0\0` separator falls
/// between the listing's last path and the first `diff --git` header — a
/// path never contains a NUL and is never empty, so the separator cannot be
/// forged by a staged name. Patch sections still pair with entries
/// positionally, and a spawn whose combined shape is unexpected, or a patch
/// whose section count does not line up, falls back to the separate calls
/// below so coverage never depends on the pairing holding.
fn staged_index_and_additions(cwd: &Path) -> Result<(Vec<StagedEntry>, Vec<String>)> {
    let output = std::process::Command::new("git")
        .current_dir(cwd)
        .args([
            "diff",
            "--cached",
            "--raw",
            "-z",
            "-p",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--text",
            "--unified=0",
            "--diff-filter=ACMRT",
        ])
        .output()
        .map_err(|_| {
            anyhow::anyhow!(
                "Failed to inspect staged paths: could not run git (is it on PATH?); clean status is indeterminate. Install git or add it to PATH, then run `phantom check --staged` again."
            )
        })?;
    if !output.status.success() {
        if !inside_git_work_tree(cwd) {
            anyhow::bail!(
                "`phantom check --staged` must run inside a git work tree; clean status is indeterminate. Use `phantom check` to scan .env files here."
            );
        }
        anyhow::bail!(
            "Failed to inspect staged paths: git could not list the index; clean status is indeterminate. Run `git status` to see git's error, fix it, then run `phantom check --staged` again."
        );
    }
    let Some((raw, patch)) = split_staged_diff(&output.stdout) else {
        // A git that does not emit the combined shape gets the original
        // two-spawn path, which re-verifies the listing and the patch.
        let entries = get_staged_entries(cwd)?;
        let added = staged_added_lines_all(cwd, &entries)?;
        return Ok((entries, added));
    };
    let raw = String::from_utf8(raw.to_vec()).map_err(|_| {
        anyhow::anyhow!("Staged path list is not valid UTF-8; clean status is indeterminate. Rename the staged file(s) with non-UTF-8 names (`git status` lists them), then run `phantom check --staged` again.")
    })?;
    let entries = parse_raw_entries(&raw)?;
    let diff = String::from_utf8_lossy(patch);
    let sections = split_diff_sections(&diff);
    let added = if sections.len() == entries.len() {
        sections
            .iter()
            .map(|section| added_lines_of(section))
            .collect()
    } else {
        rescan_added_lines_per_file(cwd, &entries)?
    };
    Ok((entries, added))
}

/// Split combined `git diff --cached --raw -z -p` output into the raw listing
/// and the patch text. `None` when the shape is unexpected: the `\0\0`
/// separator is absent, or the patch that follows it does not begin with a
/// `diff --git` header while entries are listed. An empty output is a valid
/// empty staging area and splits into two empty parts.
fn split_staged_diff(output: &[u8]) -> Option<(&[u8], &[u8])> {
    if output.is_empty() {
        return Some((&[], &[]));
    }
    let sep = output.windows(2).position(|window| window == b"\0\0")?;
    let (raw, patch) = output.split_at(sep + 1);
    let patch = &patch[1..];
    // Every listed entry emits a `diff --git` header, even one without
    // hunks, so the patch always opens with a file header here. Accepting
    // anything else could pair garbage — or nothing — with a real staged
    // path, which is worse than the extra spawn of the fallback.
    patch.starts_with(b"diff --git ").then_some((raw, patch))
}

/// Every added, copied, modified, renamed or type-changed staged path with
/// its staged mode. `T` is listed: a symlink replaced by a regular file
/// holding a credential was otherwise never scanned.
fn get_staged_entries(cwd: &Path) -> Result<Vec<StagedEntry>> {
    // `--no-relative`: names are always root-relative, as `:<path>` and the
    // `:(top)` pathspec below read them, whatever `diff.relative` says.
    let output = std::process::Command::new("git")
        .current_dir(cwd)
        .args([
            "diff",
            "--cached",
            "--raw",
            "--no-relative",
            "--diff-filter=ACMRT",
            "-z",
        ])
        .output()
        .map_err(|_| {
            anyhow::anyhow!(
                "Failed to inspect staged paths: could not run git (is it on PATH?); clean status is indeterminate. Install git or add it to PATH, then run `phantom check --staged` again."
            )
        })?;
    if !output.status.success() {
        if !inside_git_work_tree(cwd) {
            anyhow::bail!(
                "`phantom check --staged` must run inside a git work tree; clean status is indeterminate. Use `phantom check` to scan .env files here."
            );
        }
        anyhow::bail!(
            "Failed to inspect staged paths: git could not list the index; clean status is indeterminate. Run `git status` to see git's error, fix it, then run `phantom check --staged` again."
        );
    }
    let raw = String::from_utf8(output.stdout).map_err(|_| {
        anyhow::anyhow!("Staged path list is not valid UTF-8; clean status is indeterminate. Rename the staged file(s) with non-UTF-8 names (`git status` lists them), then run `phantom check --staged` again.")
    })?;
    parse_raw_entries(&raw)
}

/// Parse `git diff --raw -z`: `:<src mode> <dst mode> <src> <dst> <status>`
/// then one path, or two (source, destination) for a rename or copy.
/// Anything unexpected fails closed.
fn parse_raw_entries(raw: &str) -> Result<Vec<StagedEntry>> {
    let malformed = || {
        anyhow::anyhow!("Unexpected staged path listing from git; clean status is indeterminate. Run `git diff --cached --raw` to see what git reports, fix it, then run `phantom check --staged` again.")
    };
    let mut fields = raw.split('\0');
    let mut entries = Vec::new();
    while let Some(header) = fields.next() {
        if header.is_empty() {
            // Only the trailing terminator may be empty.
            if fields.next().is_some() {
                return Err(malformed());
            }
            break;
        }
        let parts: Vec<&str> = header
            .strip_prefix(':')
            .ok_or_else(malformed)?
            .split(' ')
            .collect();
        let [_, dst_mode, _, _, status] = parts[..] else {
            return Err(malformed());
        };
        let mut path = fields
            .next()
            .filter(|p| !p.is_empty())
            .ok_or_else(malformed)?;
        if status.starts_with('R') || status.starts_with('C') {
            path = fields
                .next()
                .filter(|p| !p.is_empty())
                .ok_or_else(malformed)?;
        }
        let mode = match dst_mode {
            "100644" | "100755" => StagedMode::Regular,
            "120000" => StagedMode::Symlink,
            "160000" => StagedMode::Gitlink,
            _ => return Err(malformed()),
        };
        entries.push(StagedEntry {
            path: path.to_string(),
            mode,
        });
    }
    Ok(entries)
}

fn inside_git_work_tree(cwd: &Path) -> bool {
    std::process::Command::new("git")
        .current_dir(cwd)
        .args(["rev-parse", "--is-inside-work-tree"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.starts_with(b"true"))
}

fn not_utf8(file: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "Staged file {} is not valid UTF-8, so Phantom cannot tell whether it holds a secret; clean status is indeterminate. Re-save it as UTF-8, `git add` it again, then run `phantom check --staged` again.",
        phantom_core::report::printable_name(file)
    )
}

/// Staged dotenv, direnv and config blobs, read with one `git cat-file
/// --batch` spawn instead of one `git show` each (about 14 ms apiece).
/// Prefetch is best effort: any name or reply it cannot account for is left
/// out, and [`StagedBlobs::bytes`] then reads that file on its own, so a
/// refusal still names the file and the git repair.
struct StagedBlobs(std::collections::BTreeMap<String, Vec<u8>>);

impl StagedBlobs {
    fn wanted(file: &str) -> bool {
        file.ends_with(".phantom.toml") || is_env_file(file) || is_direnv_file(file)
    }

    fn prefetch(cwd: &Path, entries: &[StagedEntry]) -> Self {
        // A line-oriented request cannot carry a newline in a path.
        let files: Vec<&str> = entries
            .iter()
            .filter(|entry| matches!(entry.mode, StagedMode::Regular))
            .map(|entry| entry.path.as_str())
            .filter(|file| Self::wanted(file) && !file.contains(['\n', '\r']))
            .collect();
        // One file costs the same spawn either way.
        if files.len() < 2 {
            return Self(Default::default());
        }
        Self(Self::batch(cwd, &files).unwrap_or_default())
    }

    fn batch(cwd: &Path, files: &[&str]) -> Option<std::collections::BTreeMap<String, Vec<u8>>> {
        use std::io::Write;
        let mut child = std::process::Command::new("git")
            .current_dir(cwd)
            .args(["cat-file", "--batch"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take()?;
        let request: String = files.iter().map(|file| format!(":{file}\n")).collect();
        // Written from a thread so a large reply cannot stall on a full pipe.
        let writer = std::thread::spawn(move || stdin.write_all(request.as_bytes()));
        let output = child.wait_with_output().ok()?;
        writer.join().ok()?.ok()?;
        if !output.status.success() {
            return None;
        }
        let mut rest = output.stdout.as_slice();
        let mut blobs = std::collections::BTreeMap::new();
        for file in files {
            let newline = rest.iter().position(|byte| *byte == b'\n')?;
            let header = std::str::from_utf8(&rest[..newline]).ok()?;
            let mut fields = header.split(' ');
            let (_oid, kind, size) = (fields.next()?, fields.next()?, fields.next()?);
            if kind != "blob" || fields.next().is_some() {
                return None;
            }
            let size: usize = size.parse().ok()?;
            let body = rest.get(newline + 1..newline + 1 + size)?;
            blobs.insert((*file).to_string(), body.to_vec());
            // Each object is followed by one newline.
            rest = rest.get(newline + 1 + size + 1..)?;
        }
        rest.is_empty().then_some(blobs)
    }

    #[cfg(test)]
    fn cached(&self) -> usize {
        self.0.len()
    }

    fn bytes(&self, cwd: &Path, file: &str) -> Result<Vec<u8>> {
        match self.0.get(file) {
            Some(content) => Ok(content.clone()),
            None => read_staged_bytes(cwd, file),
        }
    }

    fn text(&self, cwd: &Path, file: &str) -> Result<String> {
        String::from_utf8(self.bytes(cwd, file)?).map_err(|_| not_utf8(file))
    }
}

fn read_staged_bytes(cwd: &Path, file: &str) -> Result<Vec<u8>> {
    let output = std::process::Command::new("git")
        .current_dir(cwd)
        .args(["show", &format!(":{file}")])
        .output()
        .map_err(|_| {
            anyhow::anyhow!(
                "Failed to read staged file {}: could not run git (is it on PATH?); clean status is indeterminate. Install git or add it to PATH, then run `phantom check --staged` again.",
                phantom_core::report::printable_name(file)
            )
        })?;
    if !output.status.success() {
        anyhow::bail!(
            "Failed to read staged file {} from the git index; clean status is indeterminate. Run `git status` to see git's error, fix it, then run `phantom check --staged` again.",
            phantom_core::report::printable_name(file)
        );
    }
    Ok(output.stdout)
}

/// The staged added lines of every entry, from a single `git diff` spawn
/// instead of one spawn per staged path. Fallback for
/// [`staged_index_and_additions`], which already holds the same patch.
/// The patch walks the same diff
/// queue the `--raw` listing used, emitting one `diff --git` section per
/// entry in the same order (rename/mode/gitlink pairs still emit a header
/// with no hunks), so sections pair with `entries` positionally. A count
/// that does not line up means the pairing cannot be trusted, so each file
/// is rescanned on its own: coverage never depends on the pairing holding,
/// and a misattributed path is worse than extra spawns.
fn staged_added_lines_all(cwd: &Path, entries: &[StagedEntry]) -> Result<Vec<String>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let output = std::process::Command::new("git")
        .current_dir(cwd)
        .args([
            "diff",
            "--cached",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--text",
            "--unified=0",
            "--diff-filter=ACMRT",
        ])
        .output()
        .map_err(|_| {
            anyhow::anyhow!("Failed to inspect staged additions; clean status is indeterminate. Run `git diff --cached` to see git's error, fix it, then run `phantom check --staged` again.")
        })?;
    if !output.status.success() {
        anyhow::bail!("Failed to inspect staged additions; clean status is indeterminate. Run `git diff --cached` to see git's error, fix it, then run `phantom check --staged` again.");
    }
    let diff = String::from_utf8_lossy(&output.stdout);
    if !diff.starts_with("diff --git ") {
        return rescan_added_lines_per_file(cwd, entries);
    }
    let sections = split_diff_sections(&diff);
    if sections.len() != entries.len() {
        return rescan_added_lines_per_file(cwd, entries);
    }
    Ok(sections
        .iter()
        .map(|section| added_lines_of(section))
        .collect())
}

/// Per-file fallback when the single patch's section count does not match
/// the staged listing.
fn rescan_added_lines_per_file(cwd: &Path, entries: &[StagedEntry]) -> Result<Vec<String>> {
    entries
        .iter()
        .map(|entry| staged_added_lines(cwd, &entry.path))
        .collect()
}

/// Split a `git diff` patch into one section per `diff --git` header. Diff
/// payload lines always carry a `+`, `-`, ` ` or `\` prefix, so a line
/// starting `diff --git ` at column 0 is a header, never file content (a
/// newline inside a file name stays C-quoted on the header line itself).
fn split_diff_sections(diff: &str) -> Vec<&str> {
    let mut sections = Vec::new();
    let mut start = 0;
    for (idx, _) in diff.match_indices("\ndiff --git ") {
        sections.push(&diff[start..idx]);
        start = idx + 1;
    }
    sections.push(&diff[start..]);
    sections
}

/// Only a hunk contains file content. A path (including a type change) can
/// have multiple patch sections, each with its own file headers.
fn added_lines_of(diff: &str) -> String {
    let mut in_hunk = false;
    let mut added = Vec::new();
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            in_hunk = false;
        } else if line.starts_with("@@ ") {
            in_hunk = true;
        } else if in_hunk {
            if let Some(content) = line.strip_prefix('+') {
                added.push(content);
            }
        }
    }
    added.join("\n")
}

/// The staged added lines of `file`, read as plain unified diff whatever the
/// user's git config says: `color.ui=always` would prefix each `+` line with
/// an escape code, a `diff.external` tool (difftastic) or a textconv driver
/// would replace the diff with its own output, and a cwd-relative pathspec
/// or `diff.relative` would match nothing from a subdirectory. Each of those
/// left no `+` lines, so staged credentials in code were reported clean.
///
/// `--text` keeps a file git calls binary (a `-diff` or `binary` attribute,
/// or a NUL byte in its content) from collapsing to "Binary files differ"
/// with no `+` lines, which also reported its credentials clean. Every shape
/// in [`CODE_PATTERNS`] is ASCII, so the diff is decoded lossily: a Latin-1
/// or binary line still yields its ASCII runs, and a non-UTF-8 byte is not
/// an indeterminate scan.
fn staged_added_lines(cwd: &Path, file: &str) -> Result<String> {
    let pathspec = format!(":(top,literal){file}");
    let output = std::process::Command::new("git")
        .current_dir(cwd)
        .args([
            "diff",
            "--cached",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--text",
            "--unified=0",
            "--",
            &pathspec,
        ])
        .output()
        .map_err(|_| {
            anyhow::anyhow!("Failed to inspect staged additions; clean status is indeterminate. Run `git diff --cached` to see git's error, fix it, then run `phantom check --staged` again.")
        })?;
    if !output.status.success() {
        anyhow::bail!("Failed to inspect staged additions; clean status is indeterminate. Run `git diff --cached` to see git's error, fix it, then run `phantom check --staged` again.");
    }
    let diff = String::from_utf8_lossy(&output.stdout);
    Ok(added_lines_of(&diff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_config_error_names_doctor_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".phantom.toml")).unwrap();
        let error = dotenv_scan_paths(dir.path()).unwrap_err().to_string();
        assert!(error.contains("`phantom doctor`"), "{error}");
        assert!(error.contains("git checkout -- .phantom.toml"), "{error}");
    }
    use phantom_core::token::PhantomToken;

    #[test]
    fn staged_listing_failures_name_the_git_command_to_run() {
        let error = parse_raw_entries("garbage\0").unwrap_err().to_string();
        assert!(error.contains("clean status is indeterminate"), "{error}");
        assert!(error.contains("`git diff --cached --raw`"), "{error}");
        assert!(error.contains("`phantom check --staged`"), "{error}");
    }

    /// The liveness probe `--runtime` relies on, against the real proxy rather
    /// than a stand-in: 200 for the session's header, nothing for another
    /// header, and nothing once the proxy has stopped.
    #[test]
    fn runtime_probe_matches_the_real_proxy_health_endpoint() {
        use phantom_core::report::proxy_answers;
        use phantom_proxy::{Interceptor, ProxyConfig, ProxyServer, ServiceRegistry};

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let session_header = ProxyServer::generate_proxy_token();
        let proxy = runtime
            .block_on(ProxyServer::start(
                ProxyConfig {
                    port: 0,
                    proxy_token: session_header.clone(),
                    ..ProxyConfig::default()
                },
                ServiceRegistry::new(),
                Interceptor::new(std::collections::HashMap::new()),
            ))
            .unwrap();
        let port = proxy.port();

        assert!(proxy_answers(port, &session_header));
        assert!(!proxy_answers(port, "another-session"));

        runtime.block_on(proxy.shutdown());
        assert!(!proxy_answers(port, &session_header));
    }

    /// A file listed as regular and then swapped for a symlink is refused at
    /// read time, not followed by any read that would chase the link and
    /// report the target's key.
    #[cfg(unix)]
    #[test]
    fn read_refuses_a_listed_file_swapped_for_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let value = format!("outside-{}", std::process::id());
        std::fs::write(
            outside.path().join("target.env"),
            format!("GITHUB_TOKEN={value}\n"),
        )
        .unwrap();
        std::fs::write(dir.path().join(".env"), "PORT=3000\n").unwrap();
        let listed = dotenv_scan_paths(dir.path()).unwrap();
        assert_eq!(listed, vec![dir.path().join(".env")]);

        std::fs::remove_file(dir.path().join(".env")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("target.env"), dir.path().join(".env"))
            .unwrap();

        let error = findings_in_listed(dir.path(), listed).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("non-symlink file: .env"), "{message}");
        assert!(!message.contains(&value), "{message}");
    }

    #[test]
    fn worktree_findings_report_names_without_values() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "OPENAI_API_KEY=sk-live-value-that-must-not-leak-123456\nPORT=3000\n",
        )
        .unwrap();

        let findings = worktree_findings(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, "dotenv");
        assert_eq!(findings[0].name.as_deref(), Some("OPENAI_API_KEY"));

        let report = Report {
            mode: "worktree",
            clean: false,
            findings: &findings,
            warnings: &[],
            indeterminate: &[],
            proxy_session: false,
            excused: &[],
            session_warning: None,
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"name\":\"OPENAI_API_KEY\""));
        assert!(!json.contains("must-not-leak"), "{json}");
        assert!(!json.contains("PORT"), "{json}");
    }

    #[test]
    fn protected_worktree_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            format!("OPENAI_API_KEY={}\n", PhantomToken::generate().as_str()),
        )
        .unwrap();
        assert!(worktree_findings(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn code_patterns_report_label_and_prefix_only() {
        let line = format!(
            "const key = \"{}{}\";",
            "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"
        );
        let findings = code_pattern_findings("src/app.ts", &line);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].label, Some("GitHub personal token"));
        assert_eq!(findings[0].pattern, Some("ghp_"));
        let json = serde_json::to_string(&findings).unwrap();
        assert!(!json.contains("Q7rT2mVx9K"), "{json}");
    }

    #[test]
    fn code_patterns_ignore_prefixes_inside_words_and_short_tails() {
        // `task-`, `risk-` and `desk-` contain `sk-`; none of these is a key.
        for text in [
            "const brief = buildTaskBrief(task-context);",
            "see docs/task-to-pr and risk-register, desk-layout",
            "import { x } from './teams/task-brief-helpers-module.js';",
            "placeholder sk-... or sk-your-key-here",
            "AKIAEXAMPLE is too short; ghp_short",
            "mask_test_value_with_long_suffix_here",
            "fn sk-third-party-rollback-race() and github_pat_grammar_reject_hyphens_identically",
        ] {
            assert!(code_pattern_findings("src/a.ts", text).is_empty(), "{text}");
        }
    }

    #[test]
    fn code_patterns_still_catch_documented_placeholders() {
        // The examples' FAKE_KEY and AWS's documented key must keep failing the
        // gate: a placeholder with digits or capitals is treated like a key.
        for text in [
            format!("{}{}{}", "sk-proj-", "EXAMPLEONLY", "0".repeat(40)),
            format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
        ] {
            assert_eq!(code_pattern_findings("src/a.ts", &text).len(), 1, "{text}");
        }
    }

    #[test]
    fn code_patterns_still_catch_real_key_shapes() {
        // Random-looking tails, built at runtime so no literal key sits in source.
        let cases = [
            (
                format!("OPENAI={}{}", "sk-", "proj-Hq8vN2cW7rT4kLx9ZpM3sJ6d"),
                "sk-",
            ),
            (
                format!("key: '{}{}'", "sk_live_", "51HxYzQ7rT2mVx9KpL4w"),
                "sk_live_",
            ),
            (
                format!("\"{}{}\"", "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"),
                "ghp_",
            ),
            (
                format!("token={}{}", "xoxb-", "7391046285-5810362947-Hq8vN2cW"),
                "xoxb-",
            ),
            (
                format!("aws_access_key_id = {}{}", "AKIA", "Q7RT2MVX9KPL4WZS"),
                "AKIA",
            ),
        ];
        for (text, prefix) in cases {
            let findings = code_pattern_findings("src/a.ts", &text);
            assert_eq!(findings.len(), 1, "{text}");
            assert_eq!(findings[0].pattern, Some(prefix));
        }
    }

    #[test]
    fn litellm_shaped_virtual_key_gets_its_own_label() {
        // 22 URL-safe characters after `sk-`, built at runtime.
        let tail = "Hq8vN2cW7rT4kLx9ZpM3sJ";
        assert_eq!(tail.len(), 22);
        let text = format!("LITELLM_KEY={}{}", "sk-", tail);
        let findings = code_pattern_findings("src/app.ts", &text);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].label, Some(LITELLM_KEY_LABEL));
        assert_eq!(findings[0].pattern, Some("sk-"));
        let json = serde_json::to_string(&findings).unwrap();
        assert!(!json.contains(tail), "{json}");
        // urlsafe alphabet includes `-` and `_`.
        let dashed = format!("{}{}", "sk-", "Hq8vN2cW-rT4kLx9_pM3sJ");
        let findings = code_pattern_findings("src/a.ts", &dashed);
        assert_eq!(findings[0].label, Some(LITELLM_KEY_LABEL));
    }

    #[test]
    fn longer_sk_keys_keep_the_openai_label() {
        for text in [
            format!(
                "{}{}",
                "sk-", "Hq8vN2cW7rT4kLx9ZpM3sJ6dQ1fY5bVn0gXaE8uRt2wK4zP"
            ),
            format!("{}{}", "sk-proj-", "Hq8vN2cW7rT4kLx9ZpM3sJ6dQ1fY"),
            format!("{}{}", "sk-", "Hq8vN2cW7rT4kLx9ZpM3sJa"),
        ] {
            let findings = code_pattern_findings("src/a.ts", &text);
            assert_eq!(findings.len(), 1, "{text}");
            assert_eq!(findings[0].label, Some("OpenAI API key"), "{text}");
        }
        // A file with one LiteLLM-shaped and one longer key keeps the OpenAI label.
        let mixed = format!(
            "a={}{}\nb={}{}",
            "sk-", "Hq8vN2cW7rT4kLx9ZpM3sJ", "sk-", "Hq8vN2cW7rT4kLx9ZpM3sJ6dQ1fY5bVn0gXaE8u"
        );
        let findings = code_pattern_findings("src/a.ts", &mixed);
        assert_eq!(findings[0].label, Some("OpenAI API key"));
    }

    #[test]
    fn litellm_documented_short_example_keys_are_not_flagged() {
        // LiteLLM's docs use short example master keys; a short tail is not a key.
        for text in [
            "master_key: sk-1234",
            "Authorization: Bearer sk-1234",
            "sk-12345678",
        ] {
            assert!(
                code_pattern_findings("config.yaml", text).is_empty(),
                "{text}"
            );
        }
    }

    #[test]
    fn configured_custom_dotenv_is_scanned_for_real_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let custom = dir.path().join("custom.env");
        std::fs::write(&custom, "OPENAI_API_KEY=example-secret-value\n").unwrap();
        let mut config = PhantomConfig::new_with_defaults("check-custom".to_string());
        config.phantom.dotenv_path = Some("custom.env".to_string());
        config.save(&dir.path().join(".phantom.toml")).unwrap();

        let paths = dotenv_scan_paths(dir.path()).unwrap();
        assert_eq!(paths, vec![custom.clone()]);
        let dotenv = DotenvFile::parse_str(&std::fs::read_to_string(&custom).unwrap());
        let names: Vec<_> = dotenv
            .real_secret_entries()
            .into_iter()
            .map(|entry| entry.key.as_str())
            .collect();
        assert_eq!(names, vec!["OPENAI_API_KEY"]);
    }

    #[test]
    fn scans_production_and_test_dotenvs() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            ".env.production.local",
            ".env.test",
            ".env.development.local",
        ] {
            std::fs::write(dir.path().join(name), "PORT=3000\n").unwrap();
        }
        let names: Vec<_> = dotenv_scan_paths(dir.path())
            .unwrap()
            .into_iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                ".env.development.local",
                ".env.production.local",
                ".env.test"
            ]
        );
    }

    #[test]
    fn configured_dotenv_traversal_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = PhantomConfig::new_with_defaults("check-traversal".to_string());
        config.phantom.dotenv_path = Some("../outside.env".to_string());
        config.save(&dir.path().join(".phantom.toml")).unwrap();
        assert!(dotenv_scan_paths(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn configured_dotenv_symlink_is_rejected() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.env");
        std::fs::write(&target, "OPENAI_API_KEY=example-secret-value\n").unwrap();
        symlink(&target, dir.path().join("custom.env")).unwrap();
        let mut config = PhantomConfig::new_with_defaults("check-symlink".to_string());
        config.phantom.dotenv_path = Some("custom.env".to_string());
        config.save(&dir.path().join(".phantom.toml")).unwrap();
        assert!(dotenv_scan_paths(dir.path()).is_err());
    }

    /// A `.phantom.toml` symlink, even a dangling one, is not "no config":
    /// the configured `dotenv_path` it may name is unknown, so a credential in
    /// that regular file would be missed by a clean report.
    #[cfg(unix)]
    #[test]
    fn dangling_config_symlink_is_refused_not_treated_as_absent() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("prod.env"),
            "OPENAI_API_KEY=example-value\n",
        )
        .unwrap();
        symlink("missing.toml", dir.path().join(".phantom.toml")).unwrap();
        let message = format!("{:#}", dotenv_scan_paths(dir.path()).unwrap_err());
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
        assert!(message.contains("non-symlink"), "unexpected refusal text");
    }

    /// A `.phantom.toml` symlink to another project's config must not be read:
    /// that file lies outside this project and would choose the scan list.
    #[cfg(unix)]
    #[test]
    fn config_symlink_outside_the_project_is_not_read() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let mut config = PhantomConfig::new_with_defaults("check-outside".to_string());
        config.phantom.dotenv_path = Some("prod.env".to_string());
        config.save(&outside.path().join(".phantom.toml")).unwrap();

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("prod.env"), "PORT=3000\n").unwrap();
        symlink(
            outside.path().join(".phantom.toml"),
            dir.path().join(".phantom.toml"),
        )
        .unwrap();
        let message = format!("{:#}", dotenv_scan_paths(dir.path()).unwrap_err());
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
        assert!(
            !message.contains(&outside.path().display().to_string()),
            "refusal names the outside path"
        );
    }

    /// A FIFO named `.phantom.toml` is refused at once; opening it for a
    /// plain read would block until a writer appeared, hanging the check.
    #[cfg(unix)]
    #[test]
    fn config_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(".phantom.toml");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");

        let (send, receive) = std::sync::mpsc::channel();
        let project = dir.path().to_path_buf();
        std::thread::spawn(move || {
            let outcome = dotenv_scan_paths(&project).map_err(|error| format!("{error:#}"));
            let _ = send.send(outcome);
        });
        let outcome = receive.recv_timeout(std::time::Duration::from_secs(5));
        if outcome.is_err() {
            // Release the blocked reader so the test process can finish.
            drop(std::fs::OpenOptions::new().write(true).open(&fifo));
            panic!("dotenv_scan_paths blocked on a FIFO .phantom.toml");
        }
        let message = outcome.unwrap().unwrap_err();
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
    }

    #[cfg(unix)]
    #[test]
    fn config_directory_is_refused_with_its_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".phantom.toml")).unwrap();
        let message = format!("{:#}", dotenv_scan_paths(dir.path()).unwrap_err());
        assert!(message.contains(".phantom.toml"), "unexpected refusal text");
    }

    fn git_in(dir: &Path, args: &[&str]) {
        // Isolate test repositories from contributor global gitignore
        // (`core.excludesfile`), commit signing, and system git config.
        let status = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "")
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    /// A repository with `config` set locally and one staged code file at
    /// `path` holding a GitHub-shaped credential (built at runtime).
    fn repo_with_staged_credential(config: &[(&str, &str)], path: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        for (name, value) in config {
            git_in(dir.path(), &["config", name, value]);
        }
        let file = dir.path().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let line = format!(
            "const key = \"{}{}\";\n",
            "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"
        );
        std::fs::write(&file, line).unwrap();
        git_in(dir.path(), &["add", "--", path]);
        dir
    }

    fn staged_code_labels(cwd: &Path) -> Vec<&'static str> {
        let (findings, _) = staged_findings(cwd).unwrap();
        findings
            .iter()
            .filter(|finding| finding.kind == "staged_code")
            .filter_map(|finding| finding.label)
            .collect()
    }

    #[test]
    fn staged_additions_failure_names_the_git_repair() {
        let dir = tempfile::tempdir().unwrap();
        let error = staged_added_lines(dir.path(), "a.ts")
            .unwrap_err()
            .to_string();
        assert!(error.contains("indeterminate"), "{error}");
        assert!(error.contains("`git diff --cached`"), "{error}");
    }

    #[test]
    fn staged_code_scan_reads_plain_diff_under_color_ui_always() {
        let dir = repo_with_staged_credential(&[("color.ui", "always")], "src/app.ts");
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    #[test]
    fn staged_code_scan_ignores_an_external_diff_tool() {
        // difftastic's documented setup is `diff.external = difft`; any tool
        // that prints its own format left no `+` lines to scan.
        let dir = repo_with_staged_credential(&[("diff.external", "true")], "src/app.ts");
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    #[test]
    fn staged_code_scan_ignores_a_textconv_driver() {
        let dir = repo_with_staged_credential(&[("diff.hide.textconv", "true")], "src/app.ts");
        std::fs::write(dir.path().join(".gitattributes"), "*.ts diff=hide\n").unwrap();
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    /// A `-diff` or `binary` attribute (common for lockfiles, generated
    /// code and `*.pbxproj`) made git print "Binary files differ" with no
    /// `+` lines, so a credential staged in such a file was reported clean.
    #[test]
    fn staged_code_scan_ignores_binary_and_no_diff_attributes() {
        for attributes in ["*.ts -diff\n", "*.ts binary\n", "*.ts -text -diff\n"] {
            let dir = repo_with_staged_credential(&[], "src/app.ts");
            std::fs::write(dir.path().join(".gitattributes"), attributes).unwrap();
            assert_eq!(
                staged_code_labels(dir.path()),
                ["GitHub personal token"],
                "attributes {attributes:?}"
            );
        }
    }

    /// Stage `bytes` at `path` in a fresh repository.
    fn repo_with_staged_bytes(path: &str, bytes: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        std::fs::write(dir.path().join(path), bytes).unwrap();
        git_in(dir.path(), &["add", "--", path]);
        dir
    }

    fn credential_line() -> Vec<u8> {
        format!("key={}{}\n", "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW").into_bytes()
    }

    /// A NUL byte makes git treat a file as binary by content, which hid a
    /// credential beside it from the scan.
    #[test]
    fn staged_code_scan_reads_a_file_git_detects_as_binary() {
        let mut bytes = b"header\0\n".to_vec();
        bytes.extend(credential_line());
        let dir = repo_with_staged_bytes("dump.dat", &bytes);
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    /// A Latin-1 text file is valid to commit. Its diff is not UTF-8, which
    /// failed the whole hook as indeterminate even though every credential
    /// shape scanned for is ASCII.
    #[test]
    fn staged_code_scan_reads_non_utf8_text() {
        let dir = repo_with_staged_bytes("notes.txt", b"caf\xe9 au lait\n");
        assert!(staged_code_labels(dir.path()).is_empty());
        let mut bytes = b"caf\xe9 au lait\n".to_vec();
        bytes.extend(credential_line());
        let dir = repo_with_staged_bytes("notes.txt", &bytes);
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    #[test]
    fn staged_code_scan_from_a_subdirectory_sees_the_whole_index() {
        // Run from `docs/` with `diff.relative` on: the listing must still
        // name `src/app.ts`, and its diff must be read root-relative.
        let dir = repo_with_staged_credential(&[("diff.relative", "true")], "src/app.ts");
        let subdir = dir.path().join("docs");
        std::fs::create_dir(&subdir).unwrap();
        assert_eq!(staged_code_labels(&subdir), ["GitHub personal token"]);
        let plain = repo_with_staged_credential(&[], "src/app.ts");
        assert_eq!(
            staged_code_labels(&plain.path().join("src")),
            ["GitHub personal token"]
        );
    }

    /// The whole-index scan reads one patch for every staged path and pairs
    /// each `diff --git` section with its listed entry. A credential added in
    /// one file of a multi-file commit is reported under that file's path —
    /// including when the pair is a rename, whose raw entry names the
    /// destination and whose patch section sits between unrelated files.
    #[test]
    fn staged_added_lines_stay_with_their_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        stage_entry(dir.path(), "100644", "let a = 1;\n", "aa.ts");
        stage_entry(
            dir.path(),
            "100644",
            "let b = 2;\nlet c = 3;\nlet d = 4;\nlet e = 5;\n",
            "old.ts",
        );
        commit_all(dir.path());
        let line = format!(
            "const key = \"{}{}\";\n",
            "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"
        );
        stage_entry(dir.path(), "100644", "let a = 1;\nlet a2 = 2;\n", "aa.ts");
        stage_entry(dir.path(), "120000", "aa.ts", "link.ts");
        // Four shared lines out of five keeps the pair above the rename
        // threshold, so the listing emits `R` and its patch a rename section.
        stage_entry(
            dir.path(),
            "100644",
            &format!("let b = 2;\nlet c = 3;\nlet d = 4;\nlet e = 5;\n{line}"),
            "renamed.ts",
        );
        git_in(dir.path(), &["rm", "-q", "--cached", "old.ts"]);
        stage_entry(dir.path(), "100644", "let z = 26;\n", "zz.ts");

        let entries = get_staged_entries(dir.path()).unwrap();
        assert_eq!(
            entries.len(),
            4,
            "fixture should cover modify, symlink, rename and add: {entries:?}"
        );
        let (findings, _) = staged_findings(dir.path()).unwrap();
        let code: Vec<_> = findings
            .iter()
            .filter(|finding| finding.kind == "staged_code")
            .collect();
        assert_eq!(code.len(), 1, "{findings:?}");
        assert_eq!(code[0].path.as_deref(), Some("renamed.ts"));
        assert_eq!(code[0].label, Some("GitHub personal token"));
    }

    /// When the single patch's sections cannot line up with the listing,
    /// each file is rescanned on its own so coverage never depends on the
    /// positional pairing.
    #[test]
    fn split_diff_sections_counts_every_diff_git_header() {
        let diff = "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n+one\n\
                    diff --git a/y b/y\nindex 1..2 100644\n--- a/y\n+++ b/y\n@@ -1 +1 @@\n+two\n";
        let sections = split_diff_sections(diff);
        assert_eq!(sections.len(), 2);
        assert_eq!(added_lines_of(sections[0]), "one");
        assert_eq!(added_lines_of(sections[1]), "two");
        // Payload lines carry their `+`/`-`/` ` prefix, so a file that adds
        // a line literally starting "diff --git " cannot fake a section.
        let sneaky = "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+diff --git a/fake b/fake\n";
        assert_eq!(split_diff_sections(sneaky).len(), 1);
    }

    #[test]
    fn staged_additions_preserve_header_like_content_only_inside_hunks() {
        let patch = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+++ heading\n\
                     diff --git a/b b/b\n--- a/b\n+++ b/b\n@@ -1 +1 @@\n-old\n+new\n";
        assert_eq!(added_lines_of(patch), "++ heading\nnew");
    }

    /// The combined `--raw -z -p` output splits on the first `\0\0`: the raw
    /// listing keeps its trailing NUL, the patch keeps its first header.
    /// Anything without that separator, or whose patch does not open with a
    /// `diff --git` header, is rejected so the caller falls back instead of
    /// pairing guessed lines with a real staged path.
    #[test]
    fn split_staged_diff_fails_closed_on_unexpected_shapes() {
        let combined =
            b":100644 000000 0000000 aaaaaaa A\0x.ts\0\0diff --git a/x.ts b/x.ts\n+line\n";
        let (raw, patch) = split_staged_diff(combined).unwrap();
        assert_eq!(raw, b":100644 000000 0000000 aaaaaaa A\0x.ts\0");
        assert_eq!(patch, b"diff --git a/x.ts b/x.ts\n+line\n");
        assert_eq!(split_staged_diff(b""), Some((&b""[..], &b""[..])));

        for bad in [
            &b"diff --git a/x b/x\n+line\n"[..],         // no listing at all
            b":100644 000000 0000000 aaaaaaa A\0x.ts\0", // listing, no patch
            b":100644 000000 0000000 aaaaaaa A\0x.ts\0\0unexpected\n",
        ] {
            assert_eq!(split_staged_diff(bad), None, "{bad:?}");
        }
    }

    /// The combined spawn's split feeds the same pairing rule as before:
    /// section count must equal entry count, otherwise each file rescans.
    #[test]
    fn combined_diff_pairs_sections_with_their_entries() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        let line = format!(
            "const key = \"{}{}\";\n",
            "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"
        );
        stage_entry(dir.path(), "100644", "let a = 1;\n", "aa.ts");
        stage_entry(dir.path(), "100644", &line, "zz.ts");

        let (entries, added) = staged_index_and_additions(dir.path()).unwrap();
        assert_eq!(entries.len(), 2, "{entries:?}");
        let by_path: std::collections::HashMap<_, _> = entries
            .iter()
            .map(|entry| entry.path.as_str())
            .zip(added.iter().map(String::as_str))
            .collect();
        assert!(by_path["zz.ts"].contains("ghp_"), "{by_path:?}");
        assert!(!by_path["aa.ts"].contains("ghp_"), "{by_path:?}");
    }

    fn git_out(dir: &Path, args: &[&str], stdin: &str) -> String {
        use std::io::Write;
        let mut child = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// Stage `path` with `mode` and blob `content` straight into the index,
    /// so symlinks and gitlinks need no filesystem support or submodule.
    fn stage_entry(dir: &Path, mode: &str, content: &str, path: &str) {
        let object = if mode == "160000" {
            // A gitlink names a commit; any 40-hex object name will do.
            "c84e8522009cc00c7dfce17118514b9dc1c58779".to_string()
        } else {
            git_out(dir, &["hash-object", "-w", "--stdin"], content)
        };
        let cacheinfo = format!("{mode},{object},{path}");
        git_in(dir, &["update-index", "--add", "--cacheinfo", &cacheinfo]);
    }

    fn commit_all(dir: &Path) {
        git_in(
            dir,
            &[
                "-c",
                "user.name=Phantom Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
    }

    #[test]
    fn staged_type_change_to_a_regular_file_is_scanned() {
        // `app.ts` was committed as a symlink and is now staged as a regular
        // file holding a credential: status `T`, which the listing skipped.
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        stage_entry(dir.path(), "120000", "other.ts", "app.ts");
        commit_all(dir.path());
        let line = format!(
            "const key = \"{}{}\";\n",
            "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"
        );
        stage_entry(dir.path(), "100644", &line, "app.ts");
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    #[test]
    fn staged_type_change_to_a_regular_dotenv_is_scanned() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        stage_entry(dir.path(), "120000", "shared/.env", ".env");
        commit_all(dir.path());
        stage_entry(
            dir.path(),
            "100644",
            "OPENAI_API_KEY=example-real-value-xyz\n",
            ".env",
        );
        let (findings, _) = staged_findings(dir.path()).unwrap();
        let names: Vec<_> = findings
            .iter()
            .filter(|finding| finding.kind == "staged_dotenv")
            .filter_map(|finding| finding.name.as_deref())
            .collect();
        assert_eq!(names, ["OPENAI_API_KEY"]);
    }

    #[test]
    fn staged_dotenv_named_symlink_is_not_parsed_as_dotenv() {
        // The staged blob of a symlink is its target path, not dotenv text;
        // parsing it failed the hook on a commit that holds no secret.
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        stage_entry(dir.path(), "120000", "../outside/.env", ".env");
        stage_entry(dir.path(), "120000", "/etc/hostname", ".phantom.toml");
        let (findings, warnings) = staged_findings(dir.path()).unwrap();
        assert!(findings.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn staged_symlink_target_text_is_still_scanned_as_code() {
        // Skipping dotenv parsing must not hide a credential-shaped target.
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        let target = format!("{}{}", "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW");
        stage_entry(dir.path(), "120000", &target, "prod.env");
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    #[test]
    fn staged_gitlinks_are_skipped_whatever_their_name() {
        // `git show :<gitlink>` has no blob to print; a submodule named like
        // a dotenv or `.phantom.toml` made the hook fail on a clean commit.
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        stage_entry(dir.path(), "160000", "", "vendor.env");
        stage_entry(dir.path(), "160000", "", ".phantom.toml");
        stage_entry(dir.path(), "160000", "", "deps/lib");
        let (findings, warnings) = staged_findings(dir.path()).unwrap();
        assert!(findings.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn raw_listing_takes_the_destination_of_renames_and_fails_closed() {
        let raw = ":100644 100644 aaaaaaa bbbbbbb R087\0old.ts\0new.ts\0\
                   :000000 120000 0000000 ccccccc A\0link\0";
        let entries = parse_raw_entries(raw).unwrap();
        let got: Vec<_> = entries.iter().map(|e| (e.path.as_str(), e.mode)).collect();
        assert_eq!(
            got,
            [
                ("new.ts", StagedMode::Regular),
                ("link", StagedMode::Symlink)
            ]
        );
        assert!(parse_raw_entries("").unwrap().is_empty());
        for bad in [
            "100644 100644 a b M\0x\0",
            ":100644 100644 a b M\0",
            ":100644 040000 a b M\0x\0",
            ":100644 100644 a b R100\0only-source\0",
            ":100644 100644 a b M\0x\0\0junk",
        ] {
            assert!(parse_raw_entries(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn staged_type_change_from_dotenv_to_symlink_is_not_parsed() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        stage_entry(dir.path(), "100644", "NODE_ENV=development\n", ".env");
        commit_all(dir.path());
        stage_entry(dir.path(), "120000", "/etc/hostname", ".env");
        let (findings, _) = staged_findings(dir.path()).unwrap();
        assert!(findings.is_empty());
    }

    /// Assignment lines holding real-looking values, built at runtime so no
    /// credential-shaped literal lives in the source. The database URL and
    /// the signing value carry no prefix the code scan knows.
    fn direnv_assignment_lines() -> String {
        let db_url = format!("postgres://app:{}@db.internal:5432/app", "Vq8rLm2Xz7Kt");
        let signing = ["9f3c1a7e5b", "2d8f4c6a0e", "1b7d3f9a5c"].concat();
        let openai = ["sk", "-proj-", "Q7rT2mVx9KpL4wZs8NdY3hBc"].concat();
        format!(
            "export DATABASE_URL={db_url}\nWEBHOOK_SIGNING={signing}\nexport OPENAI_API_KEY=\"{openai}\"\n"
        )
    }

    fn staged_dotenv_names(cwd: &Path) -> Vec<String> {
        let (findings, _) = staged_findings(cwd).unwrap();
        let mut names: Vec<String> = findings
            .iter()
            .filter(|finding| finding.kind == "staged_dotenv")
            .filter_map(|finding| finding.name.clone())
            .collect();
        names.sort();
        names
    }

    /// A direnv `.envrc` holds the same `export KEY=value` lines as a dotenv
    /// file, mixed with direnv stdlib calls. Its assignments get the same
    /// dotenv classification by name as `.env`, so a database URL or signing
    /// value with no known prefix is no longer committed unreported.
    #[test]
    fn staged_envrc_assignments_are_classified_like_dotenv() {
        let assignments = direnv_assignment_lines();
        let expected = ["DATABASE_URL", "OPENAI_API_KEY", "WEBHOOK_SIGNING"];

        let dotenv = repo_with_staged_bytes(".env", assignments.as_bytes());
        assert_eq!(staged_dotenv_names(dotenv.path()), expected);

        let envrc = format!(
            "use nix\nlayout python\nPATH_add bin\nexport NODE_ENV=development\nPORT=3000\n{assignments}"
        );
        for path in [".envrc", ".envrc.local", "services/api/.envrc"] {
            let dir = tempfile::tempdir().unwrap();
            git_in(dir.path(), &["init", "-q"]);
            let file = dir.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, &envrc).unwrap();
            git_in(dir.path(), &["add", "--", path]);
            assert_eq!(staged_dotenv_names(dir.path()), expected, "{path}");
        }
    }

    /// direnv is shell: stdlib calls, conditionals, repeated names and values
    /// fetched at load time (`$(op read ...)`, `${VAR}`) are the documented
    /// way to keep credentials out of `.envrc`. None of it is a finding, and
    /// none of it fails the hook as malformed dotenv.
    #[test]
    fn staged_envrc_shell_lines_and_config_are_clean() {
        let envrc = concat!(
            "#!/usr/bin/env bash\n",
            "use flake\n",
            "layout python3\n",
            "PATH_add bin\n",
            "source_env_if_exists .envrc.local\n",
            "dotenv_if_exists .env.local\n",
            "watch_file flake.nix\n",
            "if [ -f .env ]; then\n",
            "  dotenv\n",
            "fi\n",
            "export NODE_ENV=production\n",
            "export PORT=3000\n",
            "export PORT=3001\n",
            "export PATH=\"$PWD/node_modules/.bin:$PATH\"\n",
            "export OPENAI_API_KEY=\"$(op read op://dev/openai/credential)\"\n",
            "export GITHUB_TOKEN=$(gh auth token)\n",
            "export AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY:-}\n",
            "export SENTRY_AUTH_TOKEN=`cat ~/.config/sentry`\n",
            "export STRIPE_API_KEY=\n",
        );
        let dir = repo_with_staged_bytes(".envrc", envrc.as_bytes());
        let (findings, _) = staged_findings(dir.path()).unwrap();
        assert!(findings.is_empty(), "{} finding(s)", findings.len());
    }

    /// A credential on a shell line the dotenv parser cannot read is still
    /// caught by the code scan of the staged additions.
    #[test]
    fn staged_envrc_still_gets_the_code_scan() {
        let line = format!(
            "curl -H \"Authorization: {}{}\" https://example.invalid\n",
            "ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"
        );
        let dir = repo_with_staged_bytes(".envrc", line.as_bytes());
        assert_eq!(staged_code_labels(dir.path()), ["GitHub personal token"]);
    }

    /// An unclosed quote is a shell typo, not a reason to stop reading: an
    /// assignment after it is still a committed credential. Unterminated to
    /// end of file, and closed by the next line's opening quote (which
    /// swallowed that line into the bad value), both still report.
    #[test]
    fn staged_envrc_assignments_after_an_unclosed_quote_are_reported() {
        let db_url = format!("postgres://app:{}@db.internal:5432/app", "Vq8rLm2Xz7Kt");
        let signing = ["9f3c1a7e5b", "2d8f4c6a0e", "1b7d3f9a5c"].concat();
        let cases = [
            format!("export BANNER=\"welcome\nexport DATABASE_URL={db_url}\n"),
            format!("export BANNER='welcome\nexport DATABASE_URL={db_url}\n"),
            format!("export BANNER=\"welcome\nexport WEBHOOK_SIGNING=\"{signing}\"\n"),
            format!("export BANNER='welcome\nexport WEBHOOK_SIGNING='{signing}'\n"),
        ];
        let expected = [
            ["DATABASE_URL"],
            ["DATABASE_URL"],
            ["WEBHOOK_SIGNING"],
            ["WEBHOOK_SIGNING"],
        ];
        for (index, (envrc, expected)) in cases.iter().zip(expected).enumerate() {
            let dir = repo_with_staged_bytes(".envrc", envrc.as_bytes());
            assert_eq!(staged_dotenv_names(dir.path()), expected, "case {index}");
        }
    }

    /// Single quotes stop the shell expanding anything, so a single-quoted
    /// value that starts with `$` is the literal text committed. Unquoted and
    /// double-quoted `$VAR`, `${VAR}` and `$(cmd)` stay unflagged.
    #[test]
    fn staged_envrc_single_quoted_dollar_values_are_literals() {
        let literal = ["$Kq9vT2", "mXz7Lp4w", "Rs8NdY3h"].concat();
        let hashed = [
            "$argon2id$v=19$m=65536,t=3,p=1$",
            "c2FsdHNhbHQ$",
            "Q7rT2mVx9KpL4wZs8NdY",
        ]
        .concat();
        let envrc = format!(
            "export DB_PASSWORD='{literal}'\nexport ADMIN_PASSWORD_HASH='{hashed}'\n\
             export API_KEY='$(not run)'\nexport OTHER_KEY=\"$OTHER_KEY\"\n\
             export THIRD_KEY=${{THIRD_KEY}}\nexport FOURTH_KEY=$(op read op://dev/x/y)\n"
        );
        let dir = repo_with_staged_bytes(".envrc", envrc.as_bytes());
        assert_eq!(
            staged_dotenv_names(dir.path()),
            ["ADMIN_PASSWORD_HASH", "API_KEY", "DB_PASSWORD"]
        );
    }

    /// Plain `.env` is strict dotenv: an unclosed quote ahead of an
    /// assignment makes the file unreadable, and both `phantom check` and
    /// `--staged` refuse it (a failed check) rather than reporting it clean.
    #[test]
    fn dotenv_with_an_unclosed_quote_fails_closed_staged_and_worktree() {
        let db_url = format!("postgres://app:{}@db.internal:5432/app", "Vq8rLm2Xz7Kt");
        for opener in ["\"", "'"] {
            let content = format!("BANNER={opener}welcome\nDATABASE_URL={db_url}\n");
            let staged = repo_with_staged_bytes(".env", content.as_bytes());
            assert!(staged_findings(staged.path()).is_err(), "staged {opener}");
            let worktree = tempfile::tempdir().unwrap();
            std::fs::write(worktree.path().join(".env"), &content).unwrap();
            assert!(
                worktree_findings(worktree.path()).is_err(),
                "worktree {opener}"
            );
        }
    }

    /// A name assigned more than once (a default, then an override) is one
    /// finding: the report names the key, so a second entry adds nothing.
    #[test]
    fn staged_envrc_repeated_names_are_reported_once() {
        let first = ["9f3c1a7e5b", "2d8f4c6a0e", "1b7d3f9a5c"].concat();
        let second = ["4e8a2c6f0b", "7d1f5b9e3a", "8c2e6a0d4f"].concat();
        let envrc = format!(
            "export WEBHOOK_SIGNING={first}\nif [ -n \"$CI\" ]; then\n  export WEBHOOK_SIGNING={second}\nfi\n"
        );
        let dir = repo_with_staged_bytes(".envrc", envrc.as_bytes());
        assert_eq!(staged_dotenv_names(dir.path()), ["WEBHOOK_SIGNING"]);
    }

    /// A GitHub-shaped credential, built at runtime.
    fn ghp_shape() -> String {
        ["ghp_", "Q7rT2mVx9KpL4wZs8NdY3hBc6FjGu5EaR1oW"].concat()
    }

    /// Dotenv entries are classified by the parser, which never sees
    /// comments. A credential left in a comment of a committable template
    /// is reported by name or line; the same line is not scanned again,
    /// so the value is never reported twice.
    #[test]
    fn staged_env_template_commented_credentials_are_reported() {
        let shape = ghp_shape();
        for (content, expected) in [
            (
                format!("GITHUB_TOKEN=\n# GITHUB_TOKEN={shape}\n"),
                "GITHUB_TOKEN (commented out, line 2)",
            ),
            (
                format!("GITHUB_TOKEN=your_github_token_here # was {shape}\n"),
                "credential in a comment (line 1)",
            ),
            (
                format!("# rotate: {shape}\nDEBUG=true\n"),
                "credential in a comment (line 1)",
            ),
        ] {
            for name in [".env.example", "config/.env.sample"] {
                let dir = repo_with_staged_bytes_at(name, content.as_bytes());
                assert_eq!(
                    staged_dotenv_names(dir.path()),
                    [expected.to_string()],
                    "{name}"
                );
                assert!(
                    staged_code_labels(dir.path()).is_empty(),
                    "{name} reported the same value twice"
                );
            }
        }
    }

    /// A plain `.env` whose entries are all non-secret config still blocks
    /// on a key left in a comment.
    #[test]
    fn staged_dotenv_commented_secret_is_named() {
        let content = format!("NODE_ENV=production\n# OPENAI_API_KEY={}\n", ghp_shape());
        let dir = repo_with_staged_bytes_at("apps/api/.env.production.local", content.as_bytes());
        assert_eq!(
            staged_dotenv_names(dir.path()),
            ["OPENAI_API_KEY (commented out, line 2)".to_string()]
        );
    }

    /// A `#` line inside a multi-line quoted value is value text, not a
    /// comment: the whole-file comment report never names it, so the
    /// staged code scan must still see the credential on that line.
    #[test]
    fn staged_dotenv_hash_line_inside_quoted_value_keeps_the_code_scan() {
        let content = format!("GREETING=\"hello\n# rotate: {}\n\"\n", ghp_shape());
        for name in [".env", ".env.example"] {
            let dir = repo_with_staged_bytes_at(name, content.as_bytes());
            assert_eq!(
                staged_code_labels(dir.path()),
                ["GitHub personal token"],
                "{name}"
            );
        }
    }

    /// A commented-out assignment whose value carries no known token
    /// prefix — an opaque AWS secret or a database URL — still holds the
    /// plaintext, so it is named like a live entry.
    #[test]
    fn staged_dotenv_commented_secrets_without_token_shapes_are_named() {
        let aws = ["wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEY"].concat();
        let db_url = ["postgres://app:", "Vq8rLm2Xz7Kt", "@db.internal:5432/app"].concat();
        let content = format!(
            "NODE_ENV=production\n# AWS_SECRET_ACCESS_KEY={aws}\n# DATABASE_URL={db_url}\n"
        );
        let dir = repo_with_staged_bytes_at(".env", content.as_bytes());
        assert_eq!(
            staged_dotenv_names(dir.path()),
            [
                "AWS_SECRET_ACCESS_KEY (commented out, line 2)".to_string(),
                "DATABASE_URL (commented out, line 3)".to_string(),
            ]
        );
        assert!(staged_code_labels(dir.path()).is_empty());
    }

    /// The same key commented out on two lines is two leaks at two
    /// locations, so each is named; a live entry of that key is a third,
    /// distinct finding.
    #[test]
    fn staged_dotenv_commented_repeats_name_each_line() {
        let aws = ["wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEY"].concat();
        let older = ["wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEZ"].concat();
        let content = format!(
            "AWS_SECRET_ACCESS_KEY={aws}\n# AWS_SECRET_ACCESS_KEY={older}\n# AWS_SECRET_ACCESS_KEY={aws}\n"
        );
        let dir = repo_with_staged_bytes_at(".env", content.as_bytes());
        assert_eq!(
            staged_dotenv_names(dir.path()),
            [
                "AWS_SECRET_ACCESS_KEY".to_string(),
                "AWS_SECRET_ACCESS_KEY (commented out, line 2)".to_string(),
                "AWS_SECRET_ACCESS_KEY (commented out, line 3)".to_string(),
            ]
        );
        assert!(staged_code_labels(dir.path()).is_empty());
    }

    /// A `.envrc` comment holds the same plaintext: a commented-out export
    /// is named like a live assignment.
    #[test]
    fn staged_envrc_commented_secret_is_named() {
        let aws = ["wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEY"].concat();
        let envrc = format!("use flake\n# export AWS_SECRET_ACCESS_KEY={aws}\nexport PORT=3000\n");
        let dir = repo_with_staged_bytes(".envrc", envrc.as_bytes());
        assert_eq!(
            staged_dotenv_names(dir.path()),
            ["AWS_SECRET_ACCESS_KEY (commented out, line 2)".to_string()]
        );
    }

    /// The worktree scan judges the same comments: a credential left in a
    /// `.env` comment is unprotected plaintext whatever the entries hold.
    #[test]
    fn worktree_dotenv_commented_credentials_are_reported() {
        let aws = ["wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEY"].concat();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            format!(
                "NODE_ENV=production\n# AWS_SECRET_ACCESS_KEY={aws}\n# note: {}\n",
                ghp_shape()
            ),
        )
        .unwrap();
        let names: Vec<String> = worktree_findings(dir.path())
            .unwrap()
            .into_iter()
            .filter_map(|finding| finding.name)
            .collect();
        assert_eq!(
            names,
            [
                "AWS_SECRET_ACCESS_KEY (commented out, line 2)".to_string(),
                "credential in a comment (line 3)".to_string(),
            ]
        );
    }

    /// A docs-style placeholder in a comment is not a credential left
    /// behind, in the worktree scan as in the staged one.
    #[test]
    fn worktree_dotenv_commented_placeholder_stays_clean() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "NODE_ENV=production\n# OPENAI_API_KEY=your_openai_api_key_here\n# TODO rotate\n",
        )
        .unwrap();
        assert!(worktree_findings(dir.path()).unwrap().is_empty());
    }

    /// A template with no credential anywhere stays clean.
    #[test]
    fn staged_env_template_without_credentials_stays_clean() {
        let content = "# Get a key at https://example.invalid\nGITHUB_TOKEN=\nDEBUG=true\n";
        let dir = repo_with_staged_bytes_at(".env.example", content.as_bytes());
        let (findings, _) = staged_findings(dir.path()).unwrap();
        assert!(findings.is_empty());
    }

    /// `.phantom.toml` is committed and was read only for risky routes, so a
    /// credential pasted into it (a comment, a header value) was never scanned.
    #[test]
    fn staged_phantom_config_gets_the_code_scan() {
        let content = format!(
            "[phantom]\nproject_id = \"demo\"\n# old key: {}\n",
            ghp_shape()
        );
        for name in [".phantom.toml", "apps/web/.phantom.toml"] {
            let dir = repo_with_staged_bytes_at(name, content.as_bytes());
            assert_eq!(
                staged_code_labels(dir.path()),
                ["GitHub personal token"],
                "{name}"
            );
        }
        let dir = repo_with_staged_bytes_at(".phantom.toml", b"[phantom]\nproject_id = \"demo\"\n");
        assert!(staged_code_labels(dir.path()).is_empty());
    }

    /// [`repo_with_staged_bytes`] for a path that may sit in a subdirectory.
    fn repo_with_staged_bytes_at(path: &str, bytes: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        let file = dir.path().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, bytes).unwrap();
        git_in(dir.path(), &["add", "--", path]);
        dir
    }

    /// Several staged dotenv/config files are read with one spawn, and the
    /// findings match what per-file reads report.
    #[test]
    fn staged_config_files_are_read_in_one_batch_with_identical_findings() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "-q"]);
        let names = [
            ".env.example",
            ".env.test",
            "a/.env.local",
            ".envrc",
            ".phantom.toml",
            "weird name/.env.sample",
        ];
        for (i, name) in names.iter().enumerate() {
            let file = dir.path().join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            let body = if name.ends_with(".toml") {
                "[phantom]\nproject_id = \"x\"\n".to_string()
            } else {
                format!("PORT={i}\nNODE_ENV=development\n")
            };
            std::fs::write(&file, body).unwrap();
            git_in(dir.path(), &["add", "--", name]);
        }
        let entries = get_staged_entries(dir.path()).unwrap();
        let blobs = StagedBlobs::prefetch(dir.path(), &entries);
        assert_eq!(blobs.cached(), names.len());
        for name in names {
            assert_eq!(
                blobs.bytes(dir.path(), name).unwrap(),
                read_staged_bytes(dir.path(), name).unwrap(),
                "{name}"
            );
        }
        // A name git cannot batch falls back to its own read.
        assert!(blobs.bytes(dir.path(), "missing.env").is_err());
    }
}

#[cfg(test)]
mod shared_redact_tests {
    use super::*;
    use crate::commands::redact_corpus;

    #[test]
    fn shared_golden_corpus_preserves_staged_check_labels() {
        for case in redact_corpus::code_families()
            .into_iter()
            .filter(|case| case.staged)
        {
            let findings = code_pattern_findings("fixture.rs", &case.token);
            assert_eq!(findings.len(), 1, "{}", case.label);
            assert_eq!(findings[0].label, Some(case.label));
            assert_eq!(findings[0].pattern, Some(case.prefix));
            let json = serde_json::to_string(&findings).unwrap();
            assert!(!json.contains(&case.token));
        }
        let findings = code_pattern_findings("fixture.rs", &redact_corpus::litellm());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].label, Some(LITELLM_KEY_LABEL));
    }
}
