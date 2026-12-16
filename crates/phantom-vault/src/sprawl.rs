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
//! * index: service `phantom-secrets`, account `phantom-secrets:<id>:__index__`
//!
//! `<id>` is the machine-local project namespace: a 16-hex legacy path hash
//! (before v0.7.1) or a 64-hex SHA-256 of the checkout path (now).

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

    /// The plaintext secret NAME for pre-F13 items (never for hashed ones).
    pub fn plaintext_name(&self) -> Option<&str> {
        if self.service == SERVICE_PREFIX {
            return None;
        }
        let rest = self.service.strip_prefix("phantom-secrets:")?;
        match rest.split_once(':') {
            Some((_, name)) if !name.starts_with("h-") && name != "__index__" => Some(name),
            Some(_) => None,
            None => Some(self.account.as_str()),
        }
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
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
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
                Ok(true) => Verdict::Live(path.clone()),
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
pub fn deletable(report: &Report, include_unmapped: bool) -> Vec<&ItemMeta> {
    report
        .projects
        .iter()
        .filter(|p| match p.verdict {
            Verdict::Orphan(_) => true,
            Verdict::Unmapped => include_unmapped,
            Verdict::Live(_) | Verdict::Unverified(_) => false,
        })
        .flat_map(|p| p.items.iter())
        .collect()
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
            .map_err(|e| format!("could not run security dump-keychain: {e}"))?;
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
        return Err("Keychain inventory failed. Check access to the login keychain.".into());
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
        assert_eq!(
            classify(items.clone(), &known).count(Report::is_live),
            (2, 2)
        );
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
}
