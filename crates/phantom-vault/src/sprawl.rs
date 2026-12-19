//! Keychain sprawl inventory: find duplicate and orphaned Phantom items by
//! metadata only.
//!
//! Nothing here reads a secret value. The inventory comes from
//! `security dump-keychain` **without** `-d` (attributes only, no access
//! prompt) and deletion goes through `security delete-generic-password -s -a`
//! (delete by service and account needs no value access and raises no dialog).
//!
//! Item layouts Phantom has written over time (all under service prefix
//! `phantom-secrets`):
//!
//! * v0.1: service `phantom-secrets:<id>`, account = secret NAME (plaintext)
//! * v0.2: service `phantom-secrets:<id>:<NAME>`, account = NAME
//! * F13:  service `phantom-secrets:<id>:h-<hash>`, account = `<hash>`
//! * index: account `phantom-secrets:<id>:__index__`, under service
//!   `phantom-secrets:<id>` (current) or the bare `phantom-secrets` (older)
//!
//! `<id>` is the machine-local project namespace: a 16-hex legacy path hash
//! (before v0.7.1) or a 64-hex SHA-256 of the checkout path (now). Since linked
//! worktrees share their main checkout's namespace, a live checkout can still
//! own namespaces the current release never reads: its legacy 16-hex ID and,
//! for a linked worktree, the 64-hex ID of the worktree path itself. Those are
//! [`Verdict::Superseded`] duplicates. `gc` retires one only when every name
//! it holds is also in the current namespace (see [`superseded_coverage`]).

use phantom_core::config::PhantomConfig;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

pub const SERVICE_PREFIX: &str = "phantom-secrets";

/// One keychain item's metadata. Never carries a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemMeta {
    pub service: String,
    pub account: String,
    /// `YYYYMMDD` creation date when the keychain reports one.
    pub created: Option<String>,
}

impl ItemMeta {
    /// The project namespace this item belongs to, if it is a project item.
    pub fn project_id(&self) -> Option<&str> {
        if self.account.is_empty() {
            return None;
        }
        let id = if self.service == SERVICE_PREFIX {
            let account = self.account.strip_prefix("phantom-secrets:")?;
            let (id, suffix) = account.split_once(':')?;
            if suffix != "__index__" {
                return None;
            }
            id
        } else {
            self.service
                .strip_prefix("phantom-secrets:")?
                .split(':')
                .next()?
        };
        (!id.is_empty()).then_some(id)
    }

    /// The plaintext secret NAME for pre-F13 items (never for hashed ones,
    /// and never an empty name for an account-less item).
    pub fn plaintext_name(&self) -> Option<&str> {
        if self.service == SERVICE_PREFIX || self.is_index() || self.account.is_empty() {
            return None;
        }
        let rest = self.service.strip_prefix("phantom-secrets:")?;
        match rest.split_once(':') {
            Some((_, name)) if !name.starts_with("h-") && name != "__index__" => Some(name),
            Some(_) => None,
            None => Some(self.account.as_str()),
        }
    }

    /// Whether this is a project's name index (holds names, never a secret).
    pub fn is_index(&self) -> bool {
        let Some(id) = self.project_id() else {
            return false;
        };
        self.account == format!("{SERVICE_PREFIX}:{id}:__index__")
            && (self.service == SERVICE_PREFIX || self.service == format!("{SERVICE_PREFIX}:{id}"))
    }

    /// The `<hash>` of an F13 item (`phantom-secrets:<id>:h-<hash>`).
    pub fn name_hash(&self) -> Option<&str> {
        let rest = self.service.strip_prefix("phantom-secrets:")?;
        let (_, hash) = rest.split_once(':')?;
        let hash = hash.strip_prefix("h-")?;
        (!hash.is_empty() && self.account == hash).then_some(hash)
    }

    /// Whether this is the v0.2 per-name layout `phantom-secrets:<id>:<NAME>`.
    fn is_v02_layout(&self) -> bool {
        let Some(rest) = self.service.strip_prefix("phantom-secrets:") else {
            return false;
        };
        matches!(rest.split_once(':'), Some((_, name))
            if !name.starts_with("h-") && name != "__index__" && name == self.account)
    }
}

/// Parse `security dump-keychain` (no `-d`) output into Phantom item metadata.
pub fn parse_dump(text: &str) -> Vec<ItemMeta> {
    let mut out = Vec::new();
    for block in text.split("keychain: ").skip(1) {
        let Some(service) = blob_attr(block, "svce") else {
            continue;
        };
        if service != SERVICE_PREFIX && !service.starts_with("phantom-secrets:") {
            continue;
        }
        out.push(ItemMeta {
            account: blob_attr(block, "acct").unwrap_or_default(),
            created: date_attr(block, "cdat"),
            service,
        });
    }
    out
}

fn blob_attr(block: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"<blob>=");
    let line = block
        .lines()
        .find(|l| l.trim_start().starts_with(&needle))?;
    let value = line.trim_start().strip_prefix(&needle)?.trim();
    if value == "<NULL>" {
        return None;
    }
    // Quoted ASCII is the common case; hex blobs look like 0x... "text".
    let start = value.find('"')?;
    let end = value.rfind('"')?;
    (end > start).then(|| value[start + 1..end].to_string())
}

fn date_attr(block: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"<timedate>=");
    let line = block
        .lines()
        .find(|l| l.trim_start().starts_with(&needle))?;
    let value = line.trim_start().strip_prefix(&needle)?;
    let start = value.find('"')?;
    let digits: String = value[start + 1..].chars().take(8).collect();
    (digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The namespace maps to a checkout that still exists.
    Live(PathBuf),
    /// The namespace maps to a checkout that no longer exists: provably orphaned.
    Orphan(PathBuf),
    /// A known checkout could not be inspected. Its items must be retained.
    Unverified(PathBuf),
    /// No known checkout hashes to this namespace. Not provably orphaned.
    Unmapped,
    /// The namespace maps to a checkout that still exists, but the current
    /// release reads that checkout's secrets from `current` instead (a legacy
    /// 16-hex ID, or a linked worktree's own pre-sharing 64-hex ID). Its items
    /// are a duplicate copy nothing reads any more.
    Superseded { path: PathBuf, current: String },
}

#[derive(Debug, Clone)]
pub struct ProjectReport {
    pub project_id: String,
    pub items: Vec<ItemMeta>,
    pub verdict: Verdict,
}

#[derive(Debug, Default)]
pub struct Report {
    pub projects: Vec<ProjectReport>,
    /// Plaintext secret NAME -> number of distinct projects holding a copy.
    pub copies_by_name: BTreeMap<String, usize>,
    /// Items whose service is not a project item (kept untouched).
    pub foreign_items: usize,
}

impl Report {
    pub fn total_items(&self) -> usize {
        self.projects.iter().map(|p| p.items.len()).sum::<usize>() + self.foreign_items
    }
    pub fn count(&self, pick: impl Fn(&Verdict) -> bool) -> (usize, usize) {
        let ps: Vec<_> = self.projects.iter().filter(|p| pick(&p.verdict)).collect();
        (ps.len(), ps.iter().map(|p| p.items.len()).sum())
    }
    pub fn is_live(v: &Verdict) -> bool {
        matches!(v, Verdict::Live(_))
    }
    pub fn is_orphan(v: &Verdict) -> bool {
        matches!(v, Verdict::Orphan(_))
    }
    pub fn is_unmapped(v: &Verdict) -> bool {
        matches!(v, Verdict::Unmapped)
    }
    pub fn is_superseded(v: &Verdict) -> bool {
        matches!(v, Verdict::Superseded { .. })
    }
}

/// Associate each namespace with the path that was hashed to create it.
pub fn known_namespaces<'a>(paths: impl IntoIterator<Item = &'a Path>) -> HashMap<String, PathBuf> {
    let mut known = HashMap::new();
    for path in paths {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let owner = phantom_core::checkout_identity::checkout_identity_root(&canonical);
        for legacy in [path, canonical.as_path()] {
            known.insert(
                PhantomConfig::legacy_project_id_from_path(legacy),
                legacy.to_path_buf(),
            );
        }
        if owner != canonical {
            // A scan rooted at a worktree may never visit its verified owner.
            known.insert(
                PhantomConfig::legacy_project_id_from_path(&owner),
                owner.clone(),
            );
            // Older releases hashed the linked worktree itself.
            known.insert(
                PhantomConfig::project_id_from_checkout_root(&canonical),
                canonical,
            );
        }
        known.insert(PhantomConfig::project_id_from_checkout_root(&owner), owner);
    }
    known
}

/// Directories under `roots` (bounded depth) that contain a `.phantom.toml`.
pub fn scan_project_dirs(roots: &[PathBuf], max_depth: usize) -> Vec<PathBuf> {
    scan_project_dirs_with_errors(roots, max_depth, |_, _| {})
}

/// As [`scan_project_dirs`], reporting each unreadable directory or entry so
/// callers that act on *absence* can reject an incomplete scan.
pub fn scan_project_dirs_with_errors(
    roots: &[PathBuf],
    max_depth: usize,
    mut on_error: impl FnMut(&Path, std::io::Error),
) -> Vec<PathBuf> {
    const SKIP: [&str; 6] = [
        "node_modules",
        "target",
        ".git",
        "Library",
        ".Trash",
        ".cache",
    ];
    let mut found = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                on_error(&dir, error);
                continue;
            }
        };
        for entry in entries {
            let (entry, kind) = match entry.and_then(|e| e.file_type().map(|kind| (e, kind))) {
                Ok(pair) => pair,
                Err(error) => {
                    on_error(&dir, error);
                    continue;
                }
            };
            let name = entry.file_name();
            if kind.is_file() && name == ".phantom.toml" {
                found.push(dir.clone());
            } else if kind.is_dir()
                && depth < max_depth
                && !SKIP.iter().any(|s| name == std::ffi::OsStr::new(s))
            {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Group items by project and judge each namespace against known checkouts.
pub fn classify(items: Vec<ItemMeta>, known: &HashMap<String, PathBuf>) -> Report {
    let mut report = Report::default();
    let mut by_project: BTreeMap<String, Vec<ItemMeta>> = BTreeMap::new();
    for item in items {
        match item.project_id().map(str::to_string) {
            Some(id) => by_project.entry(id).or_default().push(item),
            None => report.foreign_items += 1,
        }
    }
    let mut holders: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, items) in by_project {
        for item in &items {
            if let Some(name) = item.plaintext_name() {
                holders
                    .entry(name.to_string())
                    .or_default()
                    .insert(id.clone());
            }
        }
        let verdict = match known.get(&id) {
            Some(path) => match path.try_exists() {
                Ok(true) => {
                    // What this live checkout reads today. Anything else that
                    // hashes to it is a copy left by an older release.
                    let current = PhantomConfig::project_id_from_path(path);
                    if current == id {
                        Verdict::Live(path.clone())
                    } else {
                        Verdict::Superseded {
                            path: path.clone(),
                            current,
                        }
                    }
                }
                Ok(false) => Verdict::Orphan(path.clone()),
                Err(_) => Verdict::Unverified(path.clone()),
            },
            None => Verdict::Unmapped,
        };
        report.projects.push(ProjectReport {
            project_id: id,
            items,
            verdict,
        });
    }
    report.copies_by_name = holders.into_iter().map(|(k, v)| (k, v.len())).collect();
    report
}

/// Items safe to delete for a given policy: provable orphans always; unmapped
/// namespaces only when the caller opted in.
/// Superseded duplicates are never in this set; see [`retirable`].
pub fn deletable(report: &Report, include_unmapped: bool) -> Vec<&ItemMeta> {
    report
        .projects
        .iter()
        .filter(|p| match p.verdict {
            Verdict::Orphan(_) => true,
            Verdict::Unmapped => include_unmapped,
            Verdict::Live(_) | Verdict::Unverified(_) | Verdict::Superseded { .. } => false,
        })
        .flat_map(|p| p.items.iter())
        .collect()
}

/// Whether a superseded namespace's names are all held by the current one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coverage {
    /// Every item is the index or a name the current namespace also holds.
    Covered,
    /// The current namespace has no items at all: nothing to compare against.
    CurrentMissing,
    /// This many items hold a name that is missing from the current
    /// namespace, or whose hashed name could not be matched to a known name.
    Uncovered(usize),
}

/// Secret names the current namespace `id` holds, judged from metadata only:
/// plaintext-layout items by their name, F13 items by matching the hash of a
/// candidate name. A hashed name no candidate matches is simply not counted.
fn names_held(items: &[ItemMeta], id: &str, candidates: &BTreeSet<String>) -> BTreeSet<String> {
    let hashes: BTreeSet<&str> = items.iter().filter_map(ItemMeta::name_hash).collect();
    let mut held: BTreeSet<String> = items
        .iter()
        .filter_map(ItemMeta::plaintext_name)
        .map(str::to_string)
        .collect();
    held.extend(
        candidates
            .iter()
            .filter(|name| hashes.contains(crate::keychain::hash_secret_name(id, name).as_str()))
            .cloned(),
    );
    held
}

/// Every plaintext name in the inventory plus `extra` (for example names the
/// operator listed with `--names-file`). Used to recognise hashed items.
pub fn candidate_names(report: &Report, extra: &BTreeSet<String>) -> BTreeSet<String> {
    let mut names = extra.clone();
    names.extend(report.copies_by_name.keys().cloned());
    names
}

/// Whether the superseded namespace `project` duplicates its current one.
///
/// Conservative by construction: an item counts as covered only when its name
/// is known and the current namespace holds that same name. Values are never
/// read or compared; the superseded copy is unreachable either way, because
/// the current release reads only the current namespace.
pub fn superseded_coverage(
    report: &Report,
    project: &ProjectReport,
    candidates: &BTreeSet<String>,
) -> Coverage {
    let Verdict::Superseded { current, .. } = &project.verdict else {
        return Coverage::Uncovered(project.items.len());
    };
    let Some(current_items) = report
        .projects
        .iter()
        .find(|p| &p.project_id == current)
        .map(|p| p.items.as_slice())
        .filter(|items| !items.is_empty())
    else {
        return Coverage::CurrentMissing;
    };
    let held = names_held(current_items, current, candidates);
    let uncovered = project
        .items
        .iter()
        .filter(|item| {
            if item.is_index() {
                return false;
            }
            let name = match (item.plaintext_name(), item.name_hash()) {
                (Some(name), _) => Some(name.to_string()),
                (None, Some(hash)) => candidates
                    .iter()
                    .find(|name| {
                        crate::keychain::hash_secret_name(&project.project_id, name) == hash
                    })
                    .cloned(),
                (None, None) => None,
            };
            !name.is_some_and(|name| held.contains(&name))
        })
        .count();
    if uncovered == 0 {
        Coverage::Covered
    } else {
        Coverage::Uncovered(uncovered)
    }
}

/// v0.2 plaintext-layout items in a live namespace whose F13 hashed item for
/// the same name also exists there. The current release reads the hashed item
/// first, so the plaintext copy is dead weight that also exposes the name.
pub fn stale_layouts(report: &Report) -> Vec<&ItemMeta> {
    report
        .projects
        .iter()
        .filter(|p| matches!(p.verdict, Verdict::Live(_)))
        .flat_map(|p| {
            let hashes: BTreeSet<&str> = p.items.iter().filter_map(ItemMeta::name_hash).collect();
            p.items.iter().filter(move |item| {
                item.is_v02_layout()
                    && hashes.contains(
                        crate::keychain::hash_secret_name(&p.project_id, &item.account).as_str(),
                    )
            })
        })
        .collect()
}

/// Duplicates `gc --include-superseded` may retire: every superseded namespace
/// whose names the current namespace fully covers, plus stale v0.2 layouts.
pub fn retirable<'a>(report: &'a Report, candidates: &BTreeSet<String>) -> Vec<&'a ItemMeta> {
    let mut out: Vec<&ItemMeta> = report
        .projects
        .iter()
        .filter(|p| superseded_coverage(report, p, candidates) == Coverage::Covered)
        .flat_map(|p| p.items.iter())
        .collect();
    out.extend(stale_layouts(report));
    out
}

#[cfg(target_os = "macos")]
const SECURITY: &str = "/usr/bin/security";

/// Metadata-only inventory of the login keychain (macOS).
pub fn list_items() -> Result<Vec<ItemMeta>, String> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new(SECURITY)
            // No -d: attributes only. Never add -d or -g here.
            .arg("dump-keychain")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("could not run security dump-keychain: {e}. The macOS `security` tool ({SECURITY}) must run in this session to read keychain metadata; run from a macOS user session where `security list-keychains` works, then retry"))?;
        inventory_result(output)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("keychain inventory is available only on macOS".to_string())
    }
}

#[cfg(target_os = "macos")]
fn inventory_result(output: std::process::Output) -> Result<Vec<ItemMeta>, String> {
    if !output.status.success() {
        return Err("Keychain inventory failed: `security dump-keychain` could not read the login keychain. Check the login keychain is present and unlocked (`security list-keychains`; `security unlock-keychain` if it is locked), then retry.".into());
    }
    Ok(parse_dump(&String::from_utf8_lossy(&output.stdout)))
}

/// Delete one item by service and account. No value access, no prompt.
pub fn delete_item(item: &ItemMeta) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new(SECURITY)
            .args([
                "delete-generic-password",
                "-s",
                &item.service,
                "-a",
                &item.account,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("could not run security delete-generic-password: {e}"))?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| "item not deleted".to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = item;
        Err("keychain deletion is available only on macOS".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = r#"keychain: "/Users/x/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="OPENAI_API_KEY"
    "cdat"<timedate>=0x32303236303332373030303030305A00  "20260327000000Z\000"
    "svce"<blob>="phantom-secrets:bd536467dae25554"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="phantom-secrets:bd536467dae25554:__index__"
    "cdat"<timedate>=0x32303236303332373030303030305A00  "20260327000000Z\000"
    "svce"<blob>="phantom-secrets"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="a7639c5791074361"
    "svce"<blob>="phantom-secrets:7819574d91ba3e84:h-a7639c5791074361"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="DATABASE_URL"
    "svce"<blob>="phantom-secrets:fb7e37c628eed538:DATABASE_URL"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="api-key"
    "svce"<blob>="ai.ashlr.devin"
"#;

    #[test]
    fn parses_only_phantom_items_and_never_needs_values() {
        let items = parse_dump(DUMP);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].created.as_deref(), Some("20260327"));
        assert_eq!(items[0].project_id(), Some("bd536467dae25554"));
        assert_eq!(items[1].project_id(), Some("bd536467dae25554"));
        assert_eq!(items[2].project_id(), Some("7819574d91ba3e84"));
        assert_eq!(items[2].plaintext_name(), None);
        assert_eq!(items[3].plaintext_name(), Some("DATABASE_URL"));
        assert_eq!(items[0].plaintext_name(), Some("OPENAI_API_KEY"));
    }

    #[test]
    fn live_orphan_and_unmapped_are_kept_apart() {
        let live = tempfile::TempDir::new().unwrap();
        let gone = live.path().join("reaped-worktree");
        let known = known_namespaces([live.path(), gone.as_path()]);
        let items = vec![
            ItemMeta {
                service: format!(
                    "phantom-secrets:{}:h-aa",
                    PhantomConfig::project_id_from_path(live.path())
                ),
                account: "aa".into(),
                created: None,
            },
            ItemMeta {
                service: format!(
                    "phantom-secrets:{}",
                    PhantomConfig::legacy_project_id_from_path(&gone)
                ),
                account: "OPENAI_API_KEY".into(),
                created: None,
            },
            ItemMeta {
                service: "phantom-secrets:ffffffffffffffff".into(),
                account: "X".into(),
                created: None,
            },
            ItemMeta {
                service: "other".into(),
                account: "x".into(),
                created: None,
            },
        ];
        let report = classify(items, &known);
        assert_eq!(report.count(Report::is_live), (1, 1));
        assert_eq!(report.count(Report::is_orphan), (1, 1));
        assert_eq!(report.count(Report::is_unmapped), (1, 1));
        assert_eq!(report.foreign_items, 1);
        assert_eq!(deletable(&report, false).len(), 1);
        assert_eq!(deletable(&report, true).len(), 2);
    }

    #[test]
    fn scan_finds_project_dirs_and_skips_vendored_trees() {
        let tmp = tempfile::TempDir::new().unwrap();
        let a = tmp.path().join("a");
        let nested = tmp.path().join("node_modules/pkg");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(a.join(".phantom.toml"), "").unwrap();
        std::fs::write(nested.join(".phantom.toml"), "").unwrap();
        assert_eq!(scan_project_dirs(&[tmp.path().to_path_buf()], 4), vec![a]);
    }

    #[test]
    fn copies_by_name_counts_distinct_projects() {
        let item = |id: &str| ItemMeta {
            service: format!("phantom-secrets:{id}"),
            account: "OPENAI_API_KEY".into(),
            created: None,
        };
        let report = classify(
            vec![item("aaaaaaaaaaaaaaaa"), item("bbbbbbbbbbbbbbbb")],
            &HashMap::new(),
        );
        assert_eq!(report.copies_by_name["OPENAI_API_KEY"], 2);
    }
    fn item(service: &str, account: &str) -> ItemMeta {
        ItemMeta {
            service: service.into(),
            account: account.into(),
            created: None,
        }
    }

    #[test]
    fn foreign_and_malformed_items_never_get_a_project() {
        assert_eq!(item("ai.ashlr.devin", "k").project_id(), None);
        // The bare service only maps to a project through its index account.
        assert_eq!(item("phantom-secrets", "something-else").project_id(), None);
        assert_eq!(item("phantom-secrets:", "x").project_id(), None);
        assert_eq!(
            item("phantom-secrets", "phantom-secrets::__index__").project_id(),
            None
        );
        assert_eq!(
            item("phantom-secrets", "phantom-secrets:abc:__index__").project_id(),
            Some("abc")
        );
        // Index and hashed entries never expose a plaintext name.
        assert_eq!(
            item("phantom-secrets:abc:__index__", "x").plaintext_name(),
            None
        );
        assert_eq!(
            item("phantom-secrets", "phantom-secrets:abc:__index__").plaintext_name(),
            None
        );
    }

    #[test]
    fn parse_dump_tolerates_missing_account_hex_blobs_and_bad_dates() {
        let dump = r#"keychain: "k"
attributes:
    "acct"<blob>=<NULL>
    "cdat"<timedate>=0x00  "2026Z"
    "svce"<blob>=0x70686E "phantom-secrets:abc"
keychain: "k"
attributes:
    "acct"<blob>="X"
"#;
        let items = parse_dump(dump);
        assert_eq!(items.len(), 1, "block without a service is skipped");
        assert_eq!(items[0].service, "phantom-secrets:abc");
        assert_eq!(items[0].account, "");
        assert_eq!(items[0].project_id(), None);
        assert_eq!(items[0].created, None, "short date is dropped, not guessed");
        assert!(parse_dump("").is_empty());
    }

    #[test]
    fn live_checkouts_are_never_deletable_whatever_the_policy() {
        let live = tempfile::TempDir::new().unwrap();
        let id = PhantomConfig::project_id_from_path(live.path());
        let known = known_namespaces([live.path()]);
        let report = classify(
            vec![item(&format!("phantom-secrets:{id}:h-aa"), "aa")],
            &known,
        );
        assert!(deletable(&report, false).is_empty());
        assert!(deletable(&report, true).is_empty());
    }

    #[test]
    fn shared_namespace_survives_retirement_of_a_linked_worktree() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("main");
        let linked = tmp.path().join("linked");
        let admin = main.join(".git/worktrees/linked");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir(&linked).unwrap();
        let historical_id = PhantomConfig::project_id_from_path(&linked);
        std::fs::write(linked.join(".git"), format!("gitdir: {}", admin.display())).unwrap();
        std::fs::write(admin.join("gitdir"), linked.join(".git").to_str().unwrap()).unwrap();

        let known = known_namespaces([linked.as_path()]);
        let id = PhantomConfig::project_id_from_path(&main);
        let items = vec![
            item(&format!("phantom-secrets:{id}"), "K"),
            item(&format!("phantom-secrets:{historical_id}"), "K"),
        ];
        // While the worktree exists its own pre-sharing namespace is a
        // superseded duplicate: reported, but never in the orphan set.
        let report = classify(items.clone(), &known);
        assert_eq!(report.count(Report::is_live), (1, 1));
        assert_eq!(report.count(Report::is_superseded), (1, 1));
        assert!(deletable(&report, true).is_empty());
        std::fs::remove_dir_all(&linked).unwrap();
        let report = classify(items, &known);
        assert_eq!(report.count(Report::is_live), (1, 1));
        let candidates = deletable(&report, true);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].project_id(), Some(historical_id.as_str()));
    }

    #[cfg(unix)]
    #[test]
    fn checkout_lookup_errors_keep_items_even_with_include_unmapped() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("loop");
        std::os::unix::fs::symlink(&path, &path).unwrap();
        let known = known_namespaces([path.as_path()]);
        let id = PhantomConfig::legacy_project_id_from_path(&path);
        let report = classify(vec![item(&format!("phantom-secrets:{id}"), "K")], &known);
        assert_eq!(report.projects[0].verdict, Verdict::Unverified(path));
        assert_eq!(report.count(Report::is_orphan), (0, 0));
        assert!(deletable(&report, true).is_empty());
    }

    #[test]
    fn bare_service_only_owns_exact_project_index_accounts() {
        let items = [
            "phantom-secrets:abc",
            "phantom-secrets:abc:K",
            "phantom-secrets:abc:K:__index__",
        ]
        .map(|account| item(SERVICE_PREFIX, account));
        let report = classify(items.to_vec(), &HashMap::new());
        assert_eq!(report.foreign_items, 3);
        assert!(deletable(&report, true).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_inventory_discards_partial_output() {
        use std::os::unix::process::ExitStatusExt;
        let output = std::process::Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            stdout: DUMP.as_bytes().to_vec(),
            stderr: b"fixture diagnostic".to_vec(),
        };
        let err = inventory_result(output).unwrap_err();
        assert!(err.contains("inventory failed"));
        assert!(!err.contains("fixture diagnostic"));
    }

    #[test]
    fn scan_honours_the_depth_bound() {
        let tmp = tempfile::TempDir::new().unwrap();
        let deep = tmp.path().join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join(".phantom.toml"), "").unwrap();
        assert!(scan_project_dirs(&[tmp.path().to_path_buf()], 1).is_empty());
        assert_eq!(
            scan_project_dirs(&[tmp.path().to_path_buf()], 3),
            vec![deep]
        );
    }

    use crate::keychain::hash_secret_name;

    /// A main checkout and one verified linked worktree. Returns
    /// (main, linked, current shared ID, the worktree's pre-sharing ID).
    fn repo_with_worktree(root: &Path) -> (PathBuf, PathBuf, String, String) {
        let root = std::fs::canonicalize(root).unwrap();
        let main = root.join("main");
        let linked = root.join("linked");
        let admin = main.join(".git/worktrees/linked");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir(&linked).unwrap();
        let pre_sharing = PhantomConfig::project_id_from_path(&linked);
        std::fs::write(linked.join(".git"), format!("gitdir: {}", admin.display())).unwrap();
        std::fs::write(admin.join("gitdir"), linked.join(".git").to_str().unwrap()).unwrap();
        let current = PhantomConfig::project_id_from_path(&main);
        assert_eq!(PhantomConfig::project_id_from_path(&linked), current);
        assert_ne!(pre_sharing, current);
        (main, linked, current, pre_sharing)
    }

    fn hashed(id: &str, name: &str) -> ItemMeta {
        let hash = hash_secret_name(id, name);
        item(&format!("phantom-secrets:{id}:h-{hash}"), &hash)
    }

    fn index(id: &str) -> ItemMeta {
        item(
            &format!("phantom-secrets:{id}"),
            &format!("phantom-secrets:{id}:__index__"),
        )
    }

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn current_index_layout_is_an_index_not_a_secret_name() {
        let idx = index("abc");
        assert!(idx.is_index());
        assert_eq!(idx.plaintext_name(), None);
        assert!(item(SERVICE_PREFIX, "phantom-secrets:abc:__index__").is_index());
        assert!(!item("phantom-secrets:abc", "OPENAI_API_KEY").is_index());
        let report = classify(vec![idx], &HashMap::new());
        assert!(report.copies_by_name.is_empty());
    }

    #[test]
    fn live_worktree_copy_is_retired_and_the_one_shared_entry_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let (main, linked, current, old) = repo_with_worktree(tmp.path());
        let known = known_namespaces([main.as_path(), linked.as_path()]);
        let items = vec![
            hashed(&current, "OPENAI_API_KEY"),
            index(&current),
            hashed(&old, "OPENAI_API_KEY"),
            index(&old),
        ];
        let report = classify(items, &known);
        assert_eq!(report.count(Report::is_live), (1, 2));
        assert_eq!(report.count(Report::is_superseded), (1, 2));
        // Neither the default policy nor --include-unmapped touches it.
        assert!(deletable(&report, false).is_empty());
        assert!(deletable(&report, true).is_empty());

        // Without the name, the hashed copy cannot be matched: kept.
        assert!(retirable(&report, &candidate_names(&report, &BTreeSet::new())).is_empty());

        let candidates = candidate_names(&report, &names(&["OPENAI_API_KEY"]));
        let doomed = retirable(&report, &candidates);
        assert_eq!(doomed.len(), 2);
        assert!(doomed.iter().all(|i| i.project_id() == Some(old.as_str())));
        // The one correct entry, in the shared namespace, always survives.
        let survivors: Vec<_> = report
            .projects
            .iter()
            .flat_map(|p| p.items.iter())
            .filter(|i| !doomed.contains(i))
            .collect();
        assert_eq!(survivors.len(), 2);
        assert!(survivors
            .iter()
            .all(|i| i.project_id() == Some(current.as_str())));
    }

    #[test]
    fn superseded_copy_holding_a_name_the_shared_set_lacks_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let (main, linked, current, old) = repo_with_worktree(tmp.path());
        let known = known_namespaces([main.as_path(), linked.as_path()]);
        let report = classify(
            vec![
                hashed(&current, "OPENAI_API_KEY"),
                hashed(&old, "OPENAI_API_KEY"),
                hashed(&old, "WORKTREE_ONLY_TOKEN"),
            ],
            &known,
        );
        let candidates = names(&["OPENAI_API_KEY", "WORKTREE_ONLY_TOKEN"]);
        let old_project = report
            .projects
            .iter()
            .find(|p| p.project_id == old)
            .unwrap();
        assert_eq!(
            superseded_coverage(&report, old_project, &candidates),
            Coverage::Uncovered(1)
        );
        assert!(retirable(&report, &candidates).is_empty());
    }

    #[test]
    fn superseded_copy_is_kept_when_the_shared_namespace_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let (main, linked, _current, old) = repo_with_worktree(tmp.path());
        let known = known_namespaces([main.as_path(), linked.as_path()]);
        let report = classify(vec![item(&format!("phantom-secrets:{old}"), "K")], &known);
        assert_eq!(
            superseded_coverage(&report, &report.projects[0], &names(&["K"])),
            Coverage::CurrentMissing
        );
        assert!(retirable(&report, &names(&["K"])).is_empty());
    }

    #[test]
    fn legacy_namespace_of_a_live_checkout_is_superseded_and_plaintext_covered() {
        let live = tempfile::TempDir::new().unwrap();
        let path = std::fs::canonicalize(live.path()).unwrap();
        let current = PhantomConfig::project_id_from_path(&path);
        let legacy = PhantomConfig::legacy_project_id_from_path(&path);
        let known = known_namespaces([path.as_path()]);
        let report = classify(
            vec![
                hashed(&current, "DATABASE_URL"),
                item(&format!("phantom-secrets:{legacy}"), "DATABASE_URL"),
            ],
            &known,
        );
        assert_eq!(report.count(Report::is_superseded), (1, 1));
        // The plaintext legacy item names itself, so no extra names are needed.
        let candidates = candidate_names(&report, &BTreeSet::new());
        let doomed = retirable(&report, &candidates);
        assert_eq!(doomed.len(), 1);
        assert_eq!(doomed[0].project_id(), Some(legacy.as_str()));
    }

    #[test]
    fn stale_v02_layout_is_retired_only_beside_its_hashed_entry() {
        let live = tempfile::TempDir::new().unwrap();
        let id = PhantomConfig::project_id_from_path(live.path());
        let known = known_namespaces([live.path()]);
        let report = classify(
            vec![
                hashed(&id, "A_KEY"),
                item(&format!("phantom-secrets:{id}:A_KEY"), "A_KEY"),
                // No hashed twin: the v0.2 item is still the live copy.
                item(&format!("phantom-secrets:{id}:B_KEY"), "B_KEY"),
                index(&id),
            ],
            &known,
        );
        let stale = stale_layouts(&report);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].service, format!("phantom-secrets:{id}:A_KEY"));
        assert_eq!(retirable(&report, &BTreeSet::new()), stale);
    }

    /// The inventory keeps every item whose service carries the
    /// `phantom-secrets` prefix, from whichever keychain the dump names it —
    /// the `class:` line is not consulted — and drops everything else,
    /// including services that merely share a longer prefix.
    #[test]
    fn parse_dump_collects_phantom_items_across_keychains_by_service_only() {
        let dump = r#"keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="OPENAI_API_KEY"
    "svce"<blob>="phantom-secrets:bd536467dae25554"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "inet"
attributes:
    "acct"<blob>="example.com"
    "svce"<blob>="phantom-secrets:1111111111111111"
keychain: "/Library/Keychains/System.keychain"
class: "genp"
attributes:
    "acct"<blob>="RAILWAY_TOKEN"
    "svce"<blob>="phantom-secrets:2222222222222222:RAILWAY_TOKEN"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="k"
    "svce"<blob>="phantom-secrets-other:abc"
keychain: "/Users/x/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="k"
    "svce"<blob>="phantom-secret"
"#;
        let items = parse_dump(dump);
        assert_eq!(
            items
                .iter()
                .map(|item| (item.service.as_str(), item.account.as_str()))
                .collect::<Vec<_>>(),
            [
                ("phantom-secrets:bd536467dae25554", "OPENAI_API_KEY"),
                ("phantom-secrets:1111111111111111", "example.com"),
                (
                    "phantom-secrets:2222222222222222:RAILWAY_TOKEN",
                    "RAILWAY_TOKEN"
                ),
            ]
        );
    }

    /// A hex-encoded attribute carries its decoded text after the first and
    /// last quote; a blob with no quoted text decodes to nothing, so a
    /// service-less block is skipped rather than invented.
    #[test]
    fn parse_dump_decodes_hex_blobs_and_skips_undecodable_services() {
        // svce "phantom-secrets:aaaabbbbccccdddd", acct "OPENAI_API_KEY"
        let dump = concat!(
            "keychain: \"k\"\n",
            "class: \"genp\"\n",
            "attributes:\n",
            "    \"acct\"<blob>=0x4f50454e41495f4150495f4b4559  \"OPENAI_API_KEY\"\n",
            "    \"cdat\"<timedate>=0x32303236303130313030303030305A00  \"20260101000000Z\\000\"\n",
            "    \"svce\"<blob>=0x7068616e746f6d2d736563726574733a61616161626262626363636364646464  \"phantom-secrets:aaaabbbbccccdddd\"\n",
            "keychain: \"k\"\n",
            "class: \"genp\"\n",
            "attributes:\n",
            "    \"acct\"<blob>=\"X\"\n",
            "    \"svce\"<blob>=0xdeadbeef\n",
        );
        let items = parse_dump(dump);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].service, "phantom-secrets:aaaabbbbccccdddd");
        assert_eq!(items[0].account, "OPENAI_API_KEY");
        assert_eq!(items[0].created.as_deref(), Some("20260101"));
    }

    /// The four layouts the keychain holds map onto exactly one classification
    /// each; a hashed item whose account disagrees with its service hash is
    /// malformed, not an F13 entry.
    #[test]
    fn item_layout_classification_matches_the_documented_shapes() {
        struct Shape {
            project: Option<&'static str>,
            plaintext: Option<&'static str>,
            hash: Option<&'static str>,
            index: bool,
            v02: bool,
        }
        let case = |project, plaintext, hash, index, v02| Shape {
            project,
            plaintext,
            hash,
            index,
            v02,
        };
        let cases: &[(&str, &str, Shape)] = &[
            (
                "phantom-secrets",
                "phantom-secrets:abc:__index__",
                case(Some("abc"), None, None, true, false),
            ),
            (
                "phantom-secrets:abc",
                "phantom-secrets:abc:__index__",
                case(Some("abc"), None, None, true, false),
            ),
            (
                "phantom-secrets:abc",
                "OPENAI_API_KEY",
                case(Some("abc"), Some("OPENAI_API_KEY"), None, false, false),
            ),
            (
                "phantom-secrets:abc:OPENAI_API_KEY",
                "OPENAI_API_KEY",
                case(Some("abc"), Some("OPENAI_API_KEY"), None, false, true),
            ),
            (
                "phantom-secrets:abc:h-deadbeef",
                "deadbeef",
                case(Some("abc"), None, Some("deadbeef"), false, false),
            ),
            // Account does not match the hash in the service: not an F13 item.
            (
                "phantom-secrets:abc:h-deadbeef",
                "cafebabe",
                case(Some("abc"), None, None, false, false),
            ),
            // A service whose per-name segment is the index marker is not an index.
            (
                "phantom-secrets:abc:__index__",
                "whatever",
                case(Some("abc"), None, None, false, false),
            ),
            // Bare service plus a non-index namespaced account: foreign.
            (
                "phantom-secrets",
                "phantom-secrets:abc:K",
                case(None, None, None, false, false),
            ),
            // Empty account cannot map to a project or name at all.
            (
                "phantom-secrets:abc",
                "",
                case(None, None, None, false, false),
            ),
        ];
        for (service, account, shape) in cases {
            let meta = item(service, account);
            assert_eq!(
                meta.project_id(),
                shape.project,
                "project_id({service}, {account})"
            );
            assert_eq!(
                meta.plaintext_name(),
                shape.plaintext,
                "plaintext_name({service}, {account})"
            );
            assert_eq!(
                meta.name_hash(),
                shape.hash,
                "name_hash({service}, {account})"
            );
            assert_eq!(
                meta.is_index(),
                shape.index,
                "is_index({service}, {account})"
            );
            assert_eq!(
                meta.is_v02_layout(),
                shape.v02,
                "is_v02_layout({service}, {account})"
            );
        }
    }

    /// `total_items` counts project items plus foreign entries; `count`
    /// returns (namespaces, items) for whichever verdicts the predicate keeps.
    #[test]
    fn report_counters_cover_projects_and_foreign_items() {
        let items = vec![
            item("phantom-secrets:aaaaaaaaaaaaaaaa", "K1"),
            item("phantom-secrets:aaaaaaaaaaaaaaaa", "K2"),
            item("phantom-secrets:bbbbbbbbbbbbbbbb", "K1"),
            item("other-service", "K1"),
        ];
        let report = classify(items, &HashMap::new());
        assert_eq!(report.foreign_items, 1);
        assert_eq!(report.total_items(), 4);
        assert_eq!(report.count(Report::is_unmapped), (2, 3));
        assert_eq!(report.count(|_| true), (2, 3));
        assert_eq!(report.count(|_| false), (0, 0));
    }

    /// The candidate set `gc` matches hashed names against is the union of
    /// every plaintext name the inventory holds and any operator-supplied
    /// names; hashed items contribute nothing by themselves.
    #[test]
    fn candidate_names_union_inventory_and_operator_names() {
        let report = classify(
            vec![
                item("phantom-secrets:aaaaaaaaaaaaaaaa", "OPENAI_API_KEY"),
                item("phantom-secrets:bbbbbbbbbbbbbbbb", "OPENAI_API_KEY"),
                item("phantom-secrets:bbbbbbbbbbbbbbbb:h-aa", "aa"),
                index("cccccccccccccccc"),
            ],
            &HashMap::new(),
        );
        let candidates = candidate_names(&report, &names(&["STRIPE_KEY"]));
        assert_eq!(candidates, names(&["OPENAI_API_KEY", "STRIPE_KEY"]));
        // An empty extra set still yields every plaintext inventory name.
        assert_eq!(
            candidate_names(&report, &BTreeSet::new()),
            names(&["OPENAI_API_KEY"])
        );
    }

    /// One checkout registers every namespace form an item could carry — the
    /// current id and the legacy 16-hex id, under both the spelling the caller
    /// passed and its canonical path — each resolving to a path that exists.
    #[test]
    fn known_namespaces_registers_current_and_legacy_ids_for_one_checkout() {
        let dir = tempfile::TempDir::new().unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let known = known_namespaces([dir.path()]);
        for id in [
            PhantomConfig::project_id_from_path(dir.path()),
            PhantomConfig::legacy_project_id_from_path(dir.path()),
            PhantomConfig::legacy_project_id_from_path(&canonical),
        ] {
            assert!(
                known.get(&id).is_some_and(|path| path.exists()),
                "namespace {id} is not registered"
            );
        }
    }
}
